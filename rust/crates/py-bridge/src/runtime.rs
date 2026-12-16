//! Thin PyO3 wrapper delegating all stateful runtime logic to `mesh_proto::runtime_core::MeshRuntimeCore`.

use mesh_proto::runtime_core::{
    mac_str_to_u64, CommandKind, CoalescedEntry, MeshRuntimeCore, MutationValue, NativeMutation,
    PreparedBatchNative, DEFAULT_SEQ_BLOCK_STEP,
};
use pyo3::exceptions::{PyRuntimeError, PyValueError};
use pyo3::intern;
use pyo3::prelude::*;
use pyo3::types::{PyAny, PyBytes, PyDict, PyInt, PyList, PyString, PyTuple};
use std::sync::{Mutex, MutexGuard};

fn batch_err_to_py(err: impl std::fmt::Display) -> PyErr {
    let msg = err.to_string();
    if msg.contains("exceeds 32 Mesh segments")
        || msg.contains("payload")
        || msg.contains("failed encoding")
        || msg.contains("65535")
        || msg.contains("too large")
    {
        PyValueError::new_err(msg)
    } else {
        PyRuntimeError::new_err(msg)
    }
}

fn dict_opt<'py, T: FromPyObject<'py>>(
    d: &Bound<'py, PyDict>,
    key: &Bound<'py, PyString>,
) -> PyResult<Option<T>> {
    match d.get_item(key)? {
        Some(v) if !v.is_none() => Ok(Some(v.extract::<T>()?)),
        _ => Ok(None),
    }
}

#[inline]
fn same_coalesce_slot(
    target_addr: u16,
    cmd: &CommandKind,
    existing_addr: u16,
    existing_cmd: &CommandKind,
) -> bool {
    if target_addr != existing_addr {
        return false;
    }
    match (cmd, existing_cmd) {
        (CommandKind::MiotGet { siid: s1, piid: p1 }, CommandKind::MiotGet { siid: s2, piid: p2 }) => {
            s1 == s2 && p1 == p2
        }
        (
            CommandKind::MiotProp {
                siid: s1, piid: p1, ..
            },
            CommandKind::MiotProp {
                siid: s2, piid: p2, ..
            },
        ) => s1 == s2 && p1 == p2,
        (CommandKind::GenOnOff { .. }, CommandKind::GenOnOff { .. }) => true,
        (CommandKind::LightCtl { .. }, CommandKind::LightCtl { .. }) => true,
        (CommandKind::LightHsl { .. }, CommandKind::LightHsl { .. }) => true,
        _ => false,
    }
}

fn format_slot_key(target_addr: u16, cmd: &CommandKind) -> String {
    match cmd {
        CommandKind::MiotGet { siid, piid } => format!("{target_addr}:get:{siid}:{piid}"),
        CommandKind::MiotProp { siid, piid, .. } => format!("{target_addr}:set:{siid}:{piid}"),
        CommandKind::GenOnOff { .. } => format!("{target_addr}:onoff"),
        CommandKind::LightCtl { .. } => format!("{target_addr}:ctl"),
        CommandKind::LightHsl { .. } => format!("{target_addr}:hsl"),
    }
}

fn batch_to_py(
    py: Python<'_>,
    batch: PreparedBatchNative,
    with_pending_flag: bool,
) -> PyResult<PyObject> {
    let d = PyDict::new_bound(py);
    if with_pending_flag {
        d.set_item(intern!(py, "coalesced_pending"), false)?;
    }
    d.set_item(intern!(py, "target_addr"), batch.target_addr)?;
    d.set_item(intern!(py, "seq_start"), batch.seq_start)?;
    d.set_item(intern!(py, "need_persist_seq"), batch.need_persist_seq)?;
    d.set_item(intern!(py, "pdus"), batch.pdus)?;
    d.set_item(intern!(py, "route_kind"), batch.route_kind)?;
    d.set_item(intern!(py, "route_proxies"), batch.route_proxies)?;
    d.set_item(intern!(py, "interval_ms"), batch.interval_ms)?;
    d.set_item(intern!(py, "repeat"), batch.repeat)?;
    Ok(d.into())
}

fn mutation_val_to_py(py: Python<'_>, val: MutationValue) -> PyResult<PyObject> {
    Ok(match val {
        MutationValue::Bool(b) => b.into_py(py),
        MutationValue::UInt(u) => u.into_py(py),
        MutationValue::Int(i) => i.into_py(py),
        MutationValue::Float(f) => f.into_py(py),
        MutationValue::Str(s) => s.as_ref().into_py(py),
        MutationValue::Bytes(bs) => hex::encode(&bs).into_py(py),
        MutationValue::SigLight {
            lightness,
            temp_k,
            hue,
            sat,
            rgb24,
            level,
            on,
        } => {
            let d = PyDict::new_bound(py);
            if let Some(v) = lightness {
                d.set_item(intern!(py, "lightness"), v)?;
            }
            if let Some(v) = temp_k {
                d.set_item(intern!(py, "temp_k"), v)?;
            }
            if let Some(v) = hue {
                d.set_item(intern!(py, "hue"), v)?;
            }
            if let Some(v) = sat {
                d.set_item(intern!(py, "sat"), v)?;
            }
            if let Some(v) = rgb24 {
                d.set_item(intern!(py, "rgb24"), v)?;
            }
            if let Some(v) = level {
                d.set_item(intern!(py, "level"), v)?;
            }
            if let Some(v) = on {
                d.set_item(intern!(py, "on"), v)?;
            }
            d.into()
        }
        MutationValue::AccessMessage(msg) => crate::decoded_access_message_to_py(py, *msg)?,
    })
}

fn mutations_to_py(py: Python<'_>, muts: Vec<NativeMutation>) -> PyResult<PyObject> {
    if muts.is_empty() {
        return Ok(PyTuple::empty_bound(py).into());
    }
    let k_source = intern!(py, "source");
    let k_did = intern!(py, "did");
    let k_mac = intern!(py, "mac");
    let k_kind = intern!(py, "kind");
    let k_siid = intern!(py, "siid");
    let k_piid = intern!(py, "piid");
    let k_eiid = intern!(py, "eiid");
    let k_key = intern!(py, "key");
    let k_value = intern!(py, "value");
    let k_component = intern!(py, "component");
    let k_rssi = intern!(py, "rssi");
    let k_proxy_id = intern!(py, "proxy_id");
    let k_nearest_proxy = intern!(py, "nearest_proxy");

    let mut last_did: Option<(std::sync::Arc<str>, Py<PyString>)> = None;
    let mut last_mac: Option<(std::sync::Arc<str>, Py<PyString>)> = None;
    let mut last_proxy: Option<(std::sync::Arc<str>, Py<PyString>)> = None;
    let mut last_nearest: Option<(std::sync::Arc<str>, Py<PyString>)> = None;
    let mut last_key: Option<(String, Py<PyString>)> = None;
    let mut last_source: Option<(*const u8, Py<PyString>)> = None;
    let mut last_component: Option<(*const u8, Py<PyString>)> = None;
    let mut last_kind: Option<(String, Py<PyString>)> = None;

    let mut dicts: Vec<PyObject> = Vec::with_capacity(muts.len());
    for m in muts {
        let d = PyDict::new_bound(py);

        let src_ptr = m.source.as_ptr();
        let py_src = match &last_source {
            Some((p, s)) if *p == src_ptr => s.bind(py).clone(),
            _ => {
                let s = PyString::new_bound(py, m.source);
                last_source = Some((src_ptr, s.clone().unbind()));
                s
            }
        };
        d.set_item(k_source, py_src)?;

        let py_did = match &last_did {
            Some((prev, s)) if std::sync::Arc::ptr_eq(prev, &m.did) => s.bind(py).clone(),
            _ => {
                let s = PyString::new_bound(py, m.did.as_ref());
                last_did = Some((std::sync::Arc::clone(&m.did), s.clone().unbind()));
                s
            }
        };
        d.set_item(k_did, py_did)?;

        let py_mac = match &last_mac {
            Some((prev, s)) if std::sync::Arc::ptr_eq(prev, &m.mac) => s.bind(py).clone(),
            _ => {
                let s = PyString::new_bound(py, m.mac.as_ref());
                last_mac = Some((std::sync::Arc::clone(&m.mac), s.clone().unbind()));
                s
            }
        };
        d.set_item(k_mac, py_mac)?;

        let py_kind = match &last_kind {
            Some((prev, s)) if prev == m.kind.as_ref() => s.bind(py).clone(),
            _ => {
                let s = PyString::new_bound(py, m.kind.as_ref());
                last_kind = Some((m.kind.to_string(), s.clone().unbind()));
                s
            }
        };
        d.set_item(k_kind, py_kind)?;

        d.set_item(k_siid, m.siid)?;
        d.set_item(k_piid, m.piid)?;
        d.set_item(k_eiid, m.eiid)?;

        let py_key = match &last_key {
            Some((prev, s)) if prev == m.key.as_ref() => s.bind(py).clone(),
            _ => {
                let s = PyString::new_bound(py, m.key.as_ref());
                last_key = Some((m.key.to_string(), s.clone().unbind()));
                s
            }
        };
        d.set_item(k_key, py_key)?;

        let py_val = match (&*m.kind, m.value) {
            ("mesh_seg_ack" | "mesh_ind_ack", MutationValue::Bytes(bs)) => {
                PyBytes::new_bound(py, &bs).into()
            }
            (_, val) => mutation_val_to_py(py, val)?,
        };
        d.set_item(k_value, py_val)?;

        let comp_ptr = m.component.as_ptr();
        let py_comp = match &last_component {
            Some((p, s)) if *p == comp_ptr => s.bind(py).clone(),
            _ => {
                let s = PyString::new_bound(py, m.component);
                last_component = Some((comp_ptr, s.clone().unbind()));
                s
            }
        };
        d.set_item(k_component, py_comp)?;

        d.set_item(k_rssi, m.rssi)?;

        let py_proxy = match &last_proxy {
            Some((prev, s)) if std::sync::Arc::ptr_eq(prev, &m.proxy_id) => s.bind(py).clone(),
            _ => {
                let s = PyString::new_bound(py, m.proxy_id.as_ref());
                last_proxy = Some((std::sync::Arc::clone(&m.proxy_id), s.clone().unbind()));
                s
            }
        };
        d.set_item(k_proxy_id, py_proxy)?;

        match m.nearest_proxy {
            Some(ref np) => {
                let py_np = match &last_nearest {
                    Some((prev, s)) if std::sync::Arc::ptr_eq(prev, np) => s.bind(py).clone(),
                    _ => {
                        let s = PyString::new_bound(py, np.as_ref());
                        last_nearest = Some((std::sync::Arc::clone(np), s.clone().unbind()));
                        s
                    }
                };
                d.set_item(k_nearest_proxy, py_np)?;
            }
            None => d.set_item(k_nearest_proxy, py.None())?,
        }
        dicts.push(d.into());
    }
    Ok(PyList::new_bound(py, dicts).into())
}

#[inline]
fn try_ingest_exact_tuple(
    core: &mut MeshRuntimeCore,
    entry: &Bound<'_, PyAny>,
    out: &mut Vec<NativeMutation>,
) -> PyResult<bool> {
    let Ok(tuple) = entry.downcast_exact::<PyTuple>() else {
        return Ok(false);
    };
    if tuple.len() != 6 {
        return Err(PyValueError::new_err(
            "expected 6-tuple (proxy_id, mac, rssi, svc_uuid, payload, now_ms)",
        ));
    }
    let p_item = tuple.get_borrowed_item(0)?;
    let Ok(p_str) = p_item.downcast_exact::<PyString>() else {
        return Ok(false);
    };
    let p_id = p_str.to_str()?;

    let mac_item = tuple.get_borrowed_item(1)?;
    let mac_u64 = if let Ok(s) = mac_item.downcast_exact::<PyString>() {
        mac_str_to_u64(s.to_str()?)
    } else if let Ok(i) = mac_item.downcast_exact::<PyInt>() {
        i.extract::<u64>()?
    } else {
        return Ok(false);
    };

    let rssi_item = tuple.get_borrowed_item(2)?;
    let Ok(rssi_int) = rssi_item.downcast_exact::<PyInt>() else {
        return Ok(false);
    };
    let rssi = rssi_int.extract::<i16>()?;

    let uuid_item = tuple.get_borrowed_item(3)?;
    let Ok(uuid_int) = uuid_item.downcast_exact::<PyInt>() else {
        return Ok(false);
    };
    let svc_uuid = uuid_int.extract::<u16>()?;

    let raw_item = tuple.get_borrowed_item(4)?;
    let Ok(raw_bytes) = raw_item.downcast_exact::<PyBytes>() else {
        return Ok(false);
    };
    let payload = raw_bytes.as_bytes();

    let now_item = tuple.get_borrowed_item(5)?;
    let Ok(now_int) = now_item.downcast_exact::<PyInt>() else {
        return Ok(false);
    };
    let now_ms = now_int.extract::<u64>()?;

    core.ingest_ble_adv_into(p_id, mac_u64, rssi, svc_uuid, payload, now_ms, out);
    Ok(true)
}

type ParsedAdvTuple = (String, u64, i16, u16, Vec<u8>, u64);

fn extract_adv_entry(entry: &Bound<'_, PyAny>) -> PyResult<ParsedAdvTuple> {
    let (p_id, mac_any, rssi, svc_uuid, payload_any, now_ms): (
        String,
        Bound<'_, PyAny>,
        i16,
        u16,
        Bound<'_, PyAny>,
        u64,
    ) = entry.extract()?;
    let mac_u64 = if let Ok(s) = mac_any.downcast::<PyString>() {
        mac_str_to_u64(s.to_str()?)
    } else {
        mac_any.extract::<u64>()?
    };
    let payload = if let Ok(slice) = payload_any.extract::<&[u8]>() {
        slice.to_vec()
    } else {
        payload_any.extract::<Vec<u8>>()?
    };
    Ok((p_id, mac_u64, rssi, svc_uuid, payload, now_ms))
}

#[pyclass(module = "xiaomi_mesh_native")]
pub struct MeshRuntime {
    core: Mutex<MeshRuntimeCore>,
}

impl MeshRuntime {
    #[inline]
    fn lock_core(&self) -> PyResult<MutexGuard<'_, MeshRuntimeCore>> {
        self.core
            .lock()
            .map_err(|_| PyRuntimeError::new_err("MeshRuntime mutex poisoned"))
    }

    fn ingest_parsed_advs(
        &self,
        py: Python<'_>,
        parsed: &[ParsedAdvTuple],
        total_bytes: usize,
        out: &mut Vec<NativeMutation>,
    ) -> PyResult<()> {
        if parsed.is_empty() {
            return Ok(());
        }
        if total_bytes < 512 {
            let mut core = self.lock_core()?;
            for (p_id, mac_u64, rssi, svc_uuid, payload, now_ms) in parsed {
                core.ingest_ble_adv_into(p_id, *mac_u64, *rssi, *svc_uuid, payload, *now_ms, out);
            }
        } else {
            py.allow_threads(|| -> PyResult<()> {
                let mut core = self.lock_core()?;
                for (p_id, mac_u64, rssi, svc_uuid, payload, now_ms) in parsed {
                    core.ingest_ble_adv_into(
                        p_id, *mac_u64, *rssi, *svc_uuid, payload, *now_ms, out,
                    );
                }
                Ok(())
            })?;
        }
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    fn ingest_ble_adv_with_status_inner(
        &self,
        py: Python<'_>,
        proxy_id: &str,
        mac: &str,
        rssi: i16,
        service_uuid: u16,
        raw_payload: &[u8],
        now_ms: u64,
    ) -> PyResult<(u8, Vec<NativeMutation>)> {
        let mac_u64 = mac_str_to_u64(mac);
        if raw_payload.len() < 512 {
            let mut core = self.lock_core()?;
            let muts = core.ingest_ble_adv_inner(
                proxy_id,
                mac_u64,
                rssi,
                service_uuid,
                raw_payload,
                now_ms,
            );
            Ok((core.last_ingest_status(), muts))
        } else {
            let p_id = proxy_id.to_string();
            let payload = raw_payload.to_vec();
            py.allow_threads(|| -> PyResult<_> {
                let mut core = self.lock_core()?;
                let muts = core.ingest_ble_adv_inner(
                    &p_id,
                    mac_u64,
                    rssi,
                    service_uuid,
                    &payload,
                    now_ms,
                );
                Ok((core.last_ingest_status(), muts))
            })
        }
    }
}

#[pymethods]
impl MeshRuntime {
    #[new]
    #[pyo3(signature = (dedup_capacity=2048))]
    pub fn new(dedup_capacity: usize) -> Self {
        Self {
            core: Mutex::new(MeshRuntimeCore::new(dedup_capacity)),
        }
    }

    #[pyo3(signature = (net_key, app_key, iv_index=0, unicast_address=0x7E88, seq=1, committed_watermark=None))]
    pub fn configure(
        &self,
        net_key: &[u8],
        app_key: &[u8],
        iv_index: u32,
        unicast_address: u16,
        seq: u32,
        committed_watermark: Option<u32>,
    ) -> PyResult<()> {
        self.lock_core()?
            .configure(
                net_key,
                app_key,
                iv_index,
                unicast_address,
                seq,
                committed_watermark,
            )
            .map_err(|e| PyValueError::new_err(e.to_string()))
    }

    #[pyo3(signature = (block_size=DEFAULT_SEQ_BLOCK_STEP))]
    pub fn reserve_seq_block(&self, block_size: u32) -> PyResult<(u32, u32)> {
        Ok(self.lock_core()?.reserve_seq_block(block_size))
    }

    pub fn commit_seq_watermark(&self, persisted_ceiling: u32) -> PyResult<u32> {
        self.lock_core()?
            .commit_seq_watermark(persisted_ceiling)
            .map_err(|e| PyValueError::new_err(e.to_string()))
    }

    #[pyo3(signature = (did, pri_address, mac="", model="", category="switch", dev_key=None, rules=None))]
    #[allow(clippy::too_many_arguments)]
    pub fn register_mesh_device(
        &self,
        did: &str,
        pri_address: u16,
        mac: &str,
        model: &str,
        category: &str,
        dev_key: Option<&[u8]>,
        rules: Option<Vec<(u8, u8, String, String)>>,
    ) -> PyResult<()> {
        let _ = (model, category);
        self.lock_core()?
            .register_mesh_device(did, pri_address, mac, dev_key, rules);
        Ok(())
    }

    pub fn unregister_mesh_device(&self, did: &str) -> PyResult<bool> {
        Ok(self.lock_core()?.unregister_mesh_device(did))
    }

    #[pyo3(signature = (mac, bindkey, model=""))]
    pub fn register_mibeacon_key(&self, mac: &str, bindkey: &[u8], model: &str) -> PyResult<()> {
        self.lock_core()?
            .register_mibeacon_key(mac, bindkey, model)
            .map_err(|e| PyValueError::new_err(e.to_string()))
    }

    pub fn unregister_mibeacon_key(&self, mac: &str) -> PyResult<bool> {
        Ok(self.lock_core()?.unregister_mibeacon_key(mac))
    }

    #[pyo3(signature = (proxy_id, gatt_online, adv_tx_capable=false))]
    pub fn set_proxy_gatt_state(
        &self,
        proxy_id: &str,
        gatt_online: bool,
        adv_tx_capable: bool,
    ) -> PyResult<()> {
        self.lock_core()?
            .set_proxy_gatt_state(proxy_id, gatt_online, adv_tx_capable);
        Ok(())
    }

    #[pyo3(signature = (proxy_id, online, gatt_online, adv_tx_capable = None))]
    pub fn set_proxy_state(
        &self,
        proxy_id: &str,
        online: bool,
        gatt_online: bool,
        adv_tx_capable: Option<bool>,
    ) -> PyResult<()> {
        self.lock_core()?
            .set_proxy_state(proxy_id, online, gatt_online, adv_tx_capable);
        Ok(())
    }

    pub fn remove_proxy(&self, proxy_id: &str) -> PyResult<bool> {
        Ok(self.lock_core()?.remove_proxy(proxy_id))
    }

    pub fn network_generation(&self) -> PyResult<u64> {
        Ok(self.lock_core()?.network_generation())
    }

    pub fn last_ingest_status(&self) -> PyResult<u8> {
        Ok(self.lock_core()?.last_ingest_status())
    }

    #[pyo3(signature = (proxy_id, mac, rssi, service_uuid, raw_payload, now_ms=0))]
    #[allow(clippy::too_many_arguments)]
    pub fn ingest_ble_adv(
        &self,
        py: Python<'_>,
        proxy_id: &str,
        mac: &str,
        rssi: i16,
        service_uuid: u16,
        raw_payload: &[u8],
        now_ms: u64,
    ) -> PyResult<PyObject> {
        let (_status, muts) = self.ingest_ble_adv_with_status_inner(
            py,
            proxy_id,
            mac,
            rssi,
            service_uuid,
            raw_payload,
            now_ms,
        )?;
        mutations_to_py(py, muts)
    }

    #[pyo3(signature = (proxy_id, mac, rssi, service_uuid, raw_payload, now_ms=0))]
    #[allow(clippy::too_many_arguments)]
    pub fn ingest_ble_adv_with_status(
        &self,
        py: Python<'_>,
        proxy_id: &str,
        mac: &str,
        rssi: i16,
        service_uuid: u16,
        raw_payload: &[u8],
        now_ms: u64,
    ) -> PyResult<(u8, PyObject)> {
        let (status, muts) = self.ingest_ble_adv_with_status_inner(
            py,
            proxy_id,
            mac,
            rssi,
            service_uuid,
            raw_payload,
            now_ms,
        )?;
        Ok((status, mutations_to_py(py, muts)?))
    }

    pub fn ingest_ble_adv_batch(
        &self,
        py: Python<'_>,
        items: &Bound<'_, PyAny>,
    ) -> PyResult<PyObject> {
        // Zero-copy fast path for exact list/tuple of exact 6-tuples with exact CPython primitives.
        // Never calls arbitrary Python extract() while holding Mutex; falls back to pre-extracting
        // before locking if any element is not an exact CPython primitive.
        if let Ok(list) = items.downcast_exact::<PyList>() {
            let n = list.len();
            let mut out = Vec::with_capacity(n.min(65536));
            let mut fallback_from: Option<usize> = None;
            {
                let mut core = self.lock_core()?;
                for (idx, entry) in list.iter().enumerate() {
                    if !try_ingest_exact_tuple(&mut core, &entry, &mut out)? {
                        fallback_from = Some(idx);
                        break;
                    }
                }
            }
            if let Some(start_idx) = fallback_from {
                let mut parsed = Vec::with_capacity(n.saturating_sub(start_idx));
                let mut total_bytes = 0usize;
                for idx in start_idx..n {
                    let item = list.get_item(idx)?;
                    let row = extract_adv_entry(&item)?;
                    total_bytes += row.4.len();
                    parsed.push(row);
                }
                self.ingest_parsed_advs(py, &parsed, total_bytes, &mut out)?;
            }
            return mutations_to_py(py, out);
        }

        if let Ok(tup) = items.downcast_exact::<PyTuple>() {
            let n = tup.len();
            let mut out = Vec::with_capacity(n.min(65536));
            let mut fallback_from: Option<usize> = None;
            {
                let mut core = self.lock_core()?;
                for (idx, entry) in tup.iter().enumerate() {
                    if !try_ingest_exact_tuple(&mut core, &entry, &mut out)? {
                        fallback_from = Some(idx);
                        break;
                    }
                }
            }
            if let Some(start_idx) = fallback_from {
                let mut parsed = Vec::with_capacity(n.saturating_sub(start_idx));
                let mut total_bytes = 0usize;
                for idx in start_idx..n {
                    let item = tup.get_borrowed_item(idx)?;
                    let row = extract_adv_entry(&item)?;
                    total_bytes += row.4.len();
                    parsed.push(row);
                }
                self.ingest_parsed_advs(py, &parsed, total_bytes, &mut out)?;
            }
            return mutations_to_py(py, out);
        }

        // General iterable fallback: drain before acquiring core lock
        let iter = items.iter()?;
        let mut parsed: Vec<ParsedAdvTuple> = Vec::new();
        if let Ok(len_hint) = items.len() {
            parsed.reserve(len_hint);
        }
        let mut total_bytes = 0usize;
        for entry in iter {
            let entry = entry?;
            let row = extract_adv_entry(&entry)?;
            total_bytes += row.4.len();
            parsed.push(row);
        }
        let mut out = Vec::new();
        self.ingest_parsed_advs(py, &parsed, total_bytes, &mut out)?;
        mutations_to_py(py, out)
    }

    #[pyo3(signature = (proxy_id, payload, now_ms=0))]
    pub fn ingest_esphome_raw_adv_batch(
        &self,
        py: Python<'_>,
        proxy_id: &str,
        payload: &[u8],
        now_ms: u64,
    ) -> PyResult<PyObject> {
        let muts = if payload.len() < 512 {
            self.lock_core()?
                .ingest_esphome_raw_adv_batch(proxy_id, payload, now_ms)
        } else {
            let p_id = proxy_id.to_string();
            let buf = payload.to_vec();
            py.allow_threads(|| -> PyResult<_> {
                Ok(self
                    .lock_core()?
                    .ingest_esphome_raw_adv_batch(&p_id, &buf, now_ms))
            })?
        };
        mutations_to_py(py, muts)
    }

    #[pyo3(signature = (target_addr, command_dict, now_ms=0, force_flush=true, repeat=1, interval_ms=120))]
    #[allow(clippy::too_many_arguments)]
    pub fn prepare_commands(
        &self,
        py: Python<'_>,
        target_addr: u16,
        command_dict: &Bound<'_, PyDict>,
        now_ms: u64,
        force_flush: bool,
        repeat: u8,
        interval_ms: u16,
    ) -> PyResult<PyObject> {
        let op = dict_opt::<String>(command_dict, intern!(py, "op"))?
            .unwrap_or_else(|| "miot_set".to_string());
        let ack = dict_opt::<bool>(command_dict, intern!(py, "ack"))?.unwrap_or(true);
        let cmd = match op.as_str() {
            "miot_get" => {
                let siid = dict_opt::<u8>(command_dict, intern!(py, "siid"))?.unwrap_or(2);
                let piid = dict_opt::<u8>(command_dict, intern!(py, "piid"))?.unwrap_or(1);
                CommandKind::MiotGet { siid, piid }
            }
            "onoff" => {
                let on = dict_opt::<bool>(command_dict, intern!(py, "on"))?.unwrap_or(true);
                CommandKind::GenOnOff { on, ack }
            }
            "ctl" => {
                let lightness =
                    dict_opt::<u16>(command_dict, intern!(py, "lightness"))?.unwrap_or(32768);
                let temp_k =
                    dict_opt::<u16>(command_dict, intern!(py, "temp_k"))?.unwrap_or(4000);
                CommandKind::LightCtl {
                    lightness,
                    temp_k,
                    ack,
                }
            }
            "hsl" => {
                let rgb24 =
                    dict_opt::<u32>(command_dict, intern!(py, "rgb24"))?.unwrap_or(0xFFFFFF);
                let lightness =
                    dict_opt::<u16>(command_dict, intern!(py, "lightness"))?.unwrap_or(32768);
                CommandKind::LightHsl {
                    rgb24,
                    lightness,
                    ack,
                }
            }
            "miot_set" | "miot_prop" => {
                let siid = dict_opt::<u8>(command_dict, intern!(py, "siid"))?.unwrap_or(2);
                let piid = dict_opt::<u8>(command_dict, intern!(py, "piid"))?.unwrap_or(1);
                let fmt = dict_opt::<String>(command_dict, intern!(py, "fmt"))?.unwrap_or_default();
                let val_obj = match command_dict.get_item(intern!(py, "value"))? {
                    Some(v) => v,
                    None => command_dict
                        .get_item(intern!(py, "val"))?
                        .ok_or_else(|| PyValueError::new_err("missing value"))?,
                };
                let val = crate::py_to_miot_val(&val_obj)?;
                CommandKind::MiotProp {
                    siid,
                    piid,
                    fmt,
                    val,
                    ack,
                }
            }
            other => {
                return Err(PyValueError::new_err(format!("unsupported op: {other}")));
            }
        };

        let mut core = self.lock_core()?;
        if force_flush {
            if !core.coalesce.is_empty() {
                core.coalesce
                    .retain(|(_, entry)| !same_coalesce_slot(target_addr, &cmd, entry.target_addr, &entry.cmd));
            }
            let batch = core
                .build_batch_for_cmd(target_addr, &cmd, repeat, interval_ms)
                .map_err(batch_err_to_py)?;
            drop(core);
            return batch_to_py(py, batch, true);
        }

        if let Some(pos) = core
            .coalesce
            .iter()
            .position(|(_, entry)| same_coalesce_slot(target_addr, &cmd, entry.target_addr, &entry.cmd))
        {
            core.coalesce[pos].1.cmd = cmd;
        } else {
            let slot_key = format_slot_key(target_addr, &cmd);
            core.coalesce.push((
                slot_key,
                CoalescedEntry {
                    target_addr,
                    cmd,
                    first_ms: now_ms,
                },
            ));
        }

        let d = PyDict::new_bound(py);
        d.set_item(intern!(py, "coalesced_pending"), true)?;
        d.set_item(intern!(py, "pdus"), PyList::empty_bound(py))?;
        Ok(d.into())
    }

    #[pyo3(signature = (now_ms, repeat=1, interval_ms=120))]
    pub fn flush_coalesced(
        &self,
        py: Python<'_>,
        now_ms: u64,
        repeat: u8,
        interval_ms: u16,
    ) -> PyResult<PyObject> {
        let batches = self
            .lock_core()?
            .flush_coalesced(now_ms, repeat, interval_ms)
            .map_err(batch_err_to_py)?;
        let out = PyList::empty_bound(py);
        for batch in batches {
            out.append(batch_to_py(py, batch, false)?)?;
        }
        Ok(out.into())
    }

    #[pyo3(signature = (mac_or_did, current_proxy=None, hysteresis_db=5))]
    pub fn resolve_nearest_proxy(
        &self,
        mac_or_did: &str,
        current_proxy: Option<&str>,
        hysteresis_db: i16,
    ) -> PyResult<Option<String>> {
        Ok(self
            .lock_core()?
            .resolve_nearest_proxy(mac_or_did, current_proxy, hysteresis_db))
    }

    pub fn proxy_rssi_map(&self, mac_or_did: &str) -> PyResult<BTreeMapWrapper> {
        Ok(BTreeMapWrapper(self.lock_core()?.proxy_rssi_map(mac_or_did)))
    }

    pub fn diagnostics_snapshot(&self, py: Python<'_>) -> PyResult<PyObject> {
        let diag = self.lock_core()?.diagnostics();
        let cat_counts = catalog_store::counts();
        let cat_stats = catalog_store::stats();
        let d = PyDict::new_bound(py);
        let core_rev = crate::resolved_core_rev();
        let short_rev = &core_rev[..core_rev.len().min(7)];
        d.set_item(
            "core_version",
            format!("{}+core.{short_rev}", env!("CARGO_PKG_VERSION")),
        )?;
        d.set_item("core_rev", core_rev)?;
        d.set_item("abi", "abi3-py312")?;
        d.set_item("catalog_models", cat_counts.total_models)?;
        d.set_item("catalog_bundled_specs", cat_counts.bundled_specs)?;
        d.set_item("catalog_rodata_bytes", catalog_store::rodata_bytes())?;
        d.set_item("catalog_entry_cached_bytes", cat_stats.entry_cached_bytes)?;
        d.set_item("catalog_block_cached_bytes", cat_stats.block_cached_bytes)?;
        d.set_item(
            "catalog_block_allocated_bytes",
            cat_stats.block_allocated_bytes,
        )?;
        d.set_item(
            "catalog_block_cached_entries",
            cat_stats.block_cached_entries,
        )?;
        d.set_item("total_adv_ingested", diag.total_adv_in)?;
        d.set_item("ble_engine_total", diag.ble_engine_total)?;
        d.set_item("ble_engine_duplicates", diag.ble_engine_duplicates)?;
        d.set_item("ble_engine_unique", diag.ble_engine_unique)?;
        let dedup_pct = if diag.ble_engine_total > 0 {
            (diag.ble_engine_duplicates as f64) * 100.0 / (diag.ble_engine_total as f64)
        } else {
            0.0
        };
        d.set_item("dedup_drop_pct", (dedup_pct * 100.0).round() / 100.0)?;
        d.set_item("foreign_nid_drops", diag.foreign_nid_drops)?;
        d.set_item("dirty_state_filtered", diag.dirty_filtered)?;
        d.set_item("mesh_packets_decoded", diag.mesh_ok)?;
        d.set_item("sar_reassembled_count", diag.sar_reassembled)?;
        d.set_item("sar_active_sessions", diag.sar_active_sessions)?;
        d.set_item("mibeacon_decoded", diag.mibeacon_ok)?;
        d.set_item("unique_events", diag.unique_events)?;
        d.set_item("emitted_mutations", diag.emitted_total)?;
        d.set_item("tracked_devices", diag.tracked_devices)?;
        d.set_item("registered_mesh_devices", diag.registered_mesh_devices)?;
        d.set_item(
            "registered_mibeacon_devices",
            diag.registered_mibeacon_devices,
        )?;
        d.set_item("seq_current", diag.seq_current)?;
        d.set_item("seq_watermark", diag.seq_watermark)?;
        d.set_item("network_generation", diag.network_generation)?;
        d.set_item("coalesce_queue_len", diag.coalesce_queue_len)?;

        let proxy_dict = PyDict::new_bound(py);
        for p in diag.proxies {
            let pd = PyDict::new_bound(py);
            pd.set_item("id", p.id)?;
            pd.set_item("online", p.online)?;
            pd.set_item("gatt_online", p.gatt_online)?;
            pd.set_item("adv_tx_capable", p.adv_tx_capable)?;
            proxy_dict.set_item(&p.name, pd)?;
        }
        d.set_item("proxies", proxy_dict)?;

        let rssi_topology = PyDict::new_bound(py);
        for (mac_u64, nearest_proxy, best_rssi) in diag.rssi_topology {
            let mac_lbl = format!("dev_{:04x}", mac_u64 & 0xFFFF);
            let td = PyDict::new_bound(py);
            td.set_item("nearest_proxy", nearest_proxy)?;
            td.set_item("best_rssi", (best_rssi * 10.0).round() / 10.0)?;
            rssi_topology.set_item(mac_lbl, td)?;
        }
        d.set_item("rssi_topology", rssi_topology)?;
        Ok(d.into())
    }
}

pub struct BTreeMapWrapper(std::collections::BTreeMap<String, f64>);

impl IntoPy<PyObject> for BTreeMapWrapper {
    fn into_py(self, py: Python<'_>) -> PyObject {
        let d = PyDict::new_bound(py);
        for (k, v) in self.0 {
            let _ = d.set_item(k, v);
        }
        d.into()
    }
}
