//! Thin PyO3 wrapper delegating all stateful runtime logic to `mesh_proto::runtime_core::MeshRuntimeCore`.

use mesh_proto::access::MiotValue;
use mesh_proto::runtime_core::{
    mac_str_to_u64, CommandKind, CoalescedEntry, MeshRuntimeCore, MutationValue, NativeMutation,
    PreparedBatchNative, DEFAULT_SEQ_BLOCK_STEP,
};
use pyo3::exceptions::{PyRuntimeError, PyValueError};
use pyo3::intern;
use pyo3::prelude::*;
use pyo3::types::{PyAny, PyDict, PyList, PyTuple};

fn py_to_miot_val(obj: &Bound<'_, PyAny>) -> PyResult<MiotValue> {
    if let Ok(b) = obj.extract::<bool>() {
        return Ok(MiotValue::Bool(b));
    }
    if let Ok(i) = obj.extract::<i64>() {
        return Ok(if i >= 0 { MiotValue::UInt(i as u64) } else { MiotValue::Int(i) });
    }
    if let Ok(f) = obj.extract::<f64>() {
        return Ok(MiotValue::Float(f));
    }
    if let Ok(s) = obj.extract::<String>() {
        return Ok(MiotValue::Str(s));
    }
    if let Ok(bs) = obj.extract::<Vec<u8>>() {
        return Ok(MiotValue::Bytes(bs));
    }
    Ok(MiotValue::Str(obj.str()?.to_string()))
}

fn batch_to_py(py: Python<'_>, batch: PreparedBatchNative, with_pending_flag: bool) -> PyResult<PyObject> {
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
        MutationValue::RawJson(s) => {
            let loads = py.import_bound(intern!(py, "json"))?.getattr(intern!(py, "loads"))?;
            loads.call1((s,))?.into_py(py)
        }
    })
}

fn mutations_to_py(py: Python<'_>, muts: Vec<NativeMutation>) -> PyResult<PyObject> {
    if muts.is_empty() {
        return Ok(PyTuple::empty_bound(py).into());
    }
    let lst = PyList::empty_bound(py);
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

    for m in muts {
        let d = PyDict::new_bound(py);
        d.set_item(k_source, m.source)?;
        d.set_item(k_did, m.did.as_ref())?;
        d.set_item(k_mac, m.mac.as_ref())?;
        d.set_item(k_kind, m.kind.as_ref())?;
        d.set_item(k_siid, m.siid)?;
        d.set_item(k_piid, m.piid)?;
        d.set_item(k_eiid, m.eiid)?;
        d.set_item(k_key, m.key.as_ref())?;
        d.set_item(k_value, mutation_val_to_py(py, m.value)?)?;
        d.set_item(k_component, m.component)?;
        d.set_item(k_rssi, m.rssi)?;
        d.set_item(k_proxy_id, m.proxy_id.as_ref())?;
        d.set_item(k_nearest_proxy, m.nearest_proxy.as_deref())?;
        lst.append(d)?;
    }
    Ok(lst.into())
}

#[pyclass(module = "xiaomi_mesh_native")]
pub struct MeshRuntime {
    core: MeshRuntimeCore,
}

#[pymethods]
impl MeshRuntime {
    #[new]
    #[pyo3(signature = (dedup_capacity=2048))]
    pub fn new(dedup_capacity: usize) -> Self {
        Self {
            core: MeshRuntimeCore::new(dedup_capacity),
        }
    }

    #[pyo3(signature = (net_key, app_key, iv_index=0, unicast_address=0x7E88, seq=1, committed_watermark=None))]
    pub fn configure(
        &mut self,
        net_key: &[u8],
        app_key: &[u8],
        iv_index: u32,
        unicast_address: u16,
        seq: u32,
        committed_watermark: Option<u32>,
    ) -> PyResult<()> {
        self.core
            .configure(net_key, app_key, iv_index, unicast_address, seq, committed_watermark)
            .map_err(|e| PyValueError::new_err(e.to_string()))
    }

    #[pyo3(signature = (block_size=DEFAULT_SEQ_BLOCK_STEP))]
    pub fn reserve_seq_block(&self, block_size: u32) -> (u32, u32) {
        self.core.reserve_seq_block(block_size)
    }

    pub fn commit_seq_watermark(&mut self, persisted_ceiling: u32) -> PyResult<u32> {
        self.core
            .commit_seq_watermark(persisted_ceiling)
            .map_err(|e| PyValueError::new_err(e.to_string()))
    }

    #[pyo3(signature = (did, pri_address, mac="", model="", category="switch", dev_key=None, rules=None))]
    #[allow(clippy::too_many_arguments)]
    pub fn register_mesh_device(
        &mut self,
        did: &str,
        pri_address: u16,
        mac: &str,
        model: &str,
        category: &str,
        dev_key: Option<&[u8]>,
        rules: Option<Vec<(u8, u8, String, String)>>,
    ) {
        let _ = (model, category);
        self.core
            .register_mesh_device(did, pri_address, mac, dev_key, rules);
    }

    #[pyo3(signature = (mac, bindkey, model=""))]
    pub fn register_mibeacon_key(&mut self, mac: &str, bindkey: &[u8], model: &str) -> PyResult<()> {
        self.core
            .register_mibeacon_key(mac, bindkey, model)
            .map_err(|e| PyValueError::new_err(e.to_string()))
    }

    #[pyo3(signature = (proxy_id, gatt_online, adv_tx_capable=false))]
    pub fn set_proxy_gatt_state(&mut self, proxy_id: &str, gatt_online: bool, adv_tx_capable: bool) {
        self.core
            .set_proxy_gatt_state(proxy_id, gatt_online, adv_tx_capable);
    }

    pub fn last_ingest_status(&self) -> u8 {
        self.core.last_ingest_status()
    }

    #[pyo3(signature = (proxy_id, mac, rssi, service_uuid, raw_payload, now_ms=0))]
    #[allow(clippy::too_many_arguments)]
    pub fn ingest_ble_adv(
        &mut self,
        py: Python<'_>,
        proxy_id: &str,
        mac: &str,
        rssi: i16,
        service_uuid: u16,
        raw_payload: &[u8],
        now_ms: u64,
    ) -> PyResult<PyObject> {
        let mac_u64 = mac_str_to_u64(mac);
        let muts = if raw_payload.len() < 4096 {
            self.core
                .ingest_ble_adv_inner(proxy_id, mac_u64, rssi, service_uuid, raw_payload, now_ms)
        } else {
            let p_id = proxy_id.to_string();
            let payload = raw_payload.to_vec();
            py.allow_threads(|| {
                self.core
                    .ingest_ble_adv_inner(&p_id, mac_u64, rssi, service_uuid, &payload, now_ms)
            })
        };
        mutations_to_py(py, muts)
    }

    pub fn ingest_ble_adv_batch(
        &mut self,
        py: Python<'_>,
        items: &Bound<'_, PyAny>,
    ) -> PyResult<PyObject> {
        let iter = items.iter()?;
        let mut parsed: Vec<(String, u64, i16, u16, Vec<u8>, u64)> = Vec::new();
        if let Ok(len_hint) = items.len() {
            parsed.reserve(len_hint);
        }
        for entry in iter {
            let entry = entry?;
            let (p_id, mac_any, rssi, svc_uuid, payload_any, now_ms): (
                String,
                Bound<'_, PyAny>,
                i16,
                u16,
                Bound<'_, PyAny>,
                u64,
            ) = entry.extract()?;
            let mac_u64 = if let Ok(s) = mac_any.extract::<&str>() {
                mac_str_to_u64(s)
            } else {
                mac_any.extract::<u64>()?
            };
            let payload = if let Ok(slice) = payload_any.extract::<&[u8]>() {
                slice.to_vec()
            } else {
                payload_any.extract::<Vec<u8>>()?
            };
            parsed.push((p_id, mac_u64, rssi, svc_uuid, payload, now_ms));
        }
        let muts = py.allow_threads(|| {
            let mut out = Vec::new();
            for (p_id, mac_u64, rssi, svc_uuid, payload, now_ms) in &parsed {
                self.core
                    .ingest_ble_adv_into(p_id, *mac_u64, *rssi, *svc_uuid, payload, *now_ms, &mut out);
            }
            out
        });
        mutations_to_py(py, muts)
    }

    #[pyo3(signature = (proxy_id, payload, now_ms=0))]
    pub fn ingest_esphome_raw_adv_batch(
        &mut self,
        py: Python<'_>,
        proxy_id: &str,
        payload: &[u8],
        now_ms: u64,
    ) -> PyResult<PyObject> {
        let p_id = proxy_id.to_string();
        let buf = payload.to_vec();
        let muts = py.allow_threads(|| {
            self.core
                .ingest_esphome_raw_adv_batch(&p_id, &buf, now_ms)
        });
        mutations_to_py(py, muts)
    }

    #[pyo3(signature = (target_addr, command_dict, now_ms=0, force_flush=true, repeat=1, interval_ms=120))]
    #[allow(clippy::too_many_arguments)]
    pub fn prepare_commands(
        &mut self,
        py: Python<'_>,
        target_addr: u16,
        command_dict: &Bound<'_, PyDict>,
        now_ms: u64,
        force_flush: bool,
        repeat: u8,
        interval_ms: u16,
    ) -> PyResult<PyObject> {
        let op = command_dict
            .get_item(intern!(py, "op"))?
            .and_then(|v| v.extract::<String>().ok())
            .unwrap_or_else(|| "miot_set".to_string());
        let ack = command_dict
            .get_item(intern!(py, "ack"))?
            .and_then(|v| v.extract::<bool>().ok())
            .unwrap_or(true);
        let (slot_key, cmd) = match op.as_str() {
            "miot_get" => {
                let siid = command_dict
                    .get_item(intern!(py, "siid"))?
                    .map(|v| v.extract::<u8>())
                    .transpose()?
                    .unwrap_or(2);
                let piid = command_dict
                    .get_item(intern!(py, "piid"))?
                    .map(|v| v.extract::<u8>())
                    .transpose()?
                    .unwrap_or(1);
                (format!("{target_addr}:get:{siid}:{piid}"), CommandKind::MiotGet { siid, piid })
            }
            "onoff" => {
                let on = command_dict
                    .get_item(intern!(py, "on"))?
                    .and_then(|v| v.extract::<bool>().ok())
                    .unwrap_or(true);
                (format!("{target_addr}:onoff"), CommandKind::GenOnOff { on, ack })
            }
            "ctl" => {
                let lightness = command_dict
                    .get_item(intern!(py, "lightness"))?
                    .and_then(|v| v.extract::<u16>().ok())
                    .unwrap_or(32768);
                let temp_k = command_dict
                    .get_item(intern!(py, "temp_k"))?
                    .and_then(|v| v.extract::<u16>().ok())
                    .unwrap_or(4000);
                (format!("{target_addr}:ctl"), CommandKind::LightCtl { lightness, temp_k, ack })
            }
            "hsl" => {
                let rgb24 = command_dict
                    .get_item(intern!(py, "rgb24"))?
                    .and_then(|v| v.extract::<u32>().ok())
                    .unwrap_or(0xFFFFFF);
                let lightness = command_dict
                    .get_item(intern!(py, "lightness"))?
                    .and_then(|v| v.extract::<u16>().ok())
                    .unwrap_or(32768);
                (format!("{target_addr}:hsl"), CommandKind::LightHsl { rgb24, lightness, ack })
            }
            _ => {
                let siid = command_dict
                    .get_item(intern!(py, "siid"))?
                    .map(|v| v.extract::<u8>())
                    .transpose()?
                    .unwrap_or(2);
                let piid = command_dict
                    .get_item(intern!(py, "piid"))?
                    .map(|v| v.extract::<u8>())
                    .transpose()?
                    .unwrap_or(1);
                let fmt = command_dict
                    .get_item(intern!(py, "fmt"))?
                    .and_then(|v| v.extract::<String>().ok())
                    .unwrap_or_default();
                let val_obj = match command_dict.get_item(intern!(py, "value"))? {
                    Some(v) => v,
                    None => command_dict
                        .get_item(intern!(py, "val"))?
                        .ok_or_else(|| PyValueError::new_err("missing value"))?,
                };
                let val = py_to_miot_val(&val_obj)?;
                (
                    format!("{target_addr}:set:{siid}:{piid}"),
                    CommandKind::MiotProp { siid, piid, fmt, val, ack },
                )
            }
        };

        if let Some(pos) = self.core.coalesce.iter().position(|(k, _)| k == &slot_key) {
            self.core.coalesce[pos].1.cmd = cmd;
        } else {
            self.core.coalesce.push((
                slot_key.clone(),
                CoalescedEntry {
                    target_addr,
                    cmd,
                    first_ms: now_ms,
                },
            ));
        }

        if !force_flush {
            let d = PyDict::new_bound(py);
            d.set_item(intern!(py, "coalesced_pending"), true)?;
            d.set_item(intern!(py, "pdus"), PyList::empty_bound(py))?;
            return Ok(d.into());
        }

        let pos = self.core.coalesce.iter().position(|(k, _)| k == &slot_key).unwrap();
        let (_, entry) = self.core.coalesce.remove(pos);
        let batch = self
            .core
            .build_batch_for_cmd(entry.target_addr, &entry.cmd, repeat, interval_ms)
            .map_err(|e| PyRuntimeError::new_err(e.to_string()))?;
        batch_to_py(py, batch, true)
    }

    #[pyo3(signature = (now_ms, repeat=1, interval_ms=120))]
    pub fn flush_coalesced(
        &mut self,
        py: Python<'_>,
        now_ms: u64,
        repeat: u8,
        interval_ms: u16,
    ) -> PyResult<PyObject> {
        let batches = self
            .core
            .flush_coalesced(now_ms, repeat, interval_ms)
            .map_err(|e| PyRuntimeError::new_err(e.to_string()))?;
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
    ) -> Option<String> {
        self.core
            .resolve_nearest_proxy(mac_or_did, current_proxy, hysteresis_db)
    }

    pub fn proxy_rssi_map(&self, mac_or_did: &str) -> BTreeMapWrapper {
        BTreeMapWrapper(self.core.proxy_rssi_map(mac_or_did))
    }

    pub fn diagnostics_snapshot(&self, py: Python<'_>) -> PyResult<PyObject> {
        let diag = self.core.diagnostics();
        let cat_counts = catalog_store::counts();
        let d = PyDict::new_bound(py);
        let core_rev = crate::resolved_core_rev();
        let short_rev = &core_rev[..core_rev.len().min(7)];
        d.set_item("core_version", format!("{}+core.{short_rev}", env!("CARGO_PKG_VERSION")))?;
        d.set_item("core_rev", core_rev)?;
        d.set_item("abi", "abi3-py312")?;
        d.set_item("catalog_models", cat_counts.total_models)?;
        d.set_item("catalog_bundled_specs", cat_counts.bundled_specs)?;
        d.set_item("catalog_rodata_bytes", catalog_store::rodata_bytes())?;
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
        d.set_item("registered_mibeacon_devices", diag.registered_mibeacon_devices)?;
        d.set_item("seq_current", diag.seq_current)?;
        d.set_item("seq_watermark", diag.seq_watermark)?;
        d.set_item("coalesce_queue_len", diag.coalesce_queue_len)?;

        let proxy_dict = PyDict::new_bound(py);
        for p in diag.proxies {
            let pd = PyDict::new_bound(py);
            pd.set_item("id", p.id)?;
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
