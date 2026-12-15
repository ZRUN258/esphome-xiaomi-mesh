//! Pure-Rust stateful whole-home Mesh/MiBeacon runtime engine (PyO3-free).
//!
//! Enforces:
//! - Full 32-bit MiBeacon replay counter verification + short-TTL full-frame dedup;
//! - Pre-registration isolation (unknown/unauthenticated frames never occupy dedup/replay windows);
//! - Bounded Q8.8 RSSI matrix with hysteresis-consistent nearest-proxy resolution;
//! - Fail-closed 24-bit Mesh SEQ allocation backed by host durable watermark commits (`commit_seq_watermark`).

use crate::access::{
    decode_access_message, decode_miot_value, encode_hsl_set, encode_miot_get_property,
    encode_miot_set_property, encode_miot_typed_value, rgb24_to_hsl16, MiotValue,
};
use crate::mibeacon::{
    decode_mibeacon_payload_into, DecodedEidItem, EidVal,
};
use crate::net_pdu::{decrypt_network_pdu_with_ciphers, encrypt_network_pdu_with_ciphers};
use crate::transport::{
    decrypt_access_payload_with_cipher, encrypt_access_payload_with_cipher, segment_access_pdu,
    SarReassembler,
};
use anyhow::{bail, Result};
use mesh_core::crypto::{mesh_k2, mesh_k4, Aes128Enc, AesKeyInit};
use mesh_core::esphome::{
    for_each_esphome_raw_adv, AD_MESH_BEACON, AD_MESH_MESSAGE, AD_SERVICE_DATA_16,
};
use mesh_core::mibeacon::{
    decrypt_mibeacon_ref_with_cipher, expand_legacy_beaconkey, extract_mibeacon_full_counter_ref,
    parse_mac_u64, parse_mibeacon_ref, u64_to_mac_le, MiBeaconFrameRef, MiBeaconReplayWindow,
};
use mesh_core::{BleMeshEngine, CommittedSeqWindow, SEQ_MAX};
use rustc_hash::FxHashMap;
use smallvec::SmallVec;
use std::borrow::Cow;
use std::collections::BTreeMap;
use std::sync::Arc;

pub const DEFAULT_SEQ_BLOCK_STEP: u32 = 128;
pub const COALESCE_WINDOW_MS: u64 = 40;
pub const MAX_SEQ_INCLUSIVE: u32 = SEQ_MAX;
pub const MAX_SEQ_EXCLUSIVE: u32 = SEQ_MAX + 1;

#[derive(Clone)]
pub struct NetKeys {
    pub app_key: [u8; 16],
    pub app_cipher: Aes128Enc,
    pub nid: u8,
    pub enc_key: [u8; 16],
    pub enc_cipher: Aes128Enc,
    pub priv_key: [u8; 16],
    pub priv_cipher: Aes128Enc,
    pub aid: u8,
    pub iv_index: u32,
    pub unicast_address: u16,
}

#[derive(Clone)]
pub struct DeviceState {
    pub did: Arc<str>,
    pub mac_u64: u64,
    pub mac_str: Arc<str>,
    pub dev_key: Option<[u8; 16]>,
    pub dev_cipher: Option<Aes128Enc>,
    pub rules_fmt: FxHashMap<(u8, u8), String>,
    pub last_props: FxHashMap<(u8, u8), MiotValue>,
    pub current_proxy: Option<u16>,
}

#[derive(Clone)]
pub struct MiBeaconKeyEntry {
    pub did: Arc<str>,
    pub mac_str: Arc<str>,
    pub key: [u8; 16],
    pub cipher: Aes128Enc,
    pub model: Arc<str>,
    pub last_values: FxHashMap<&'static str, EidVal>,
    pub current_proxy: Option<u16>,
}

#[derive(Clone, Debug)]
pub struct ProxyState {
    pub id: u16,
    pub name: String,
    pub gatt_online: bool,
    pub adv_tx_capable: bool,
}

#[derive(Clone, Debug)]
pub enum CommandKind {
    MiotProp {
        siid: u8,
        piid: u8,
        fmt: String,
        val: MiotValue,
        ack: bool,
    },
    MiotGet {
        siid: u8,
        piid: u8,
    },
    GenOnOff {
        on: bool,
        ack: bool,
    },
    LightCtl {
        lightness: u16,
        temp_k: u16,
        ack: bool,
    },
    LightHsl {
        rgb24: u32,
        lightness: u16,
        ack: bool,
    },
}

#[derive(Clone, Debug)]
pub struct CoalescedEntry {
    pub target_addr: u16,
    pub cmd: CommandKind,
    pub first_ms: u64,
}

#[derive(Clone, Debug)]
pub struct NativeMutation {
    pub source: &'static str,
    pub did: Arc<str>,
    pub mac: Arc<str>,
    pub kind: Cow<'static, str>,
    pub siid: Option<u8>,
    pub piid: Option<u8>,
    pub eiid: Option<u8>,
    pub key: Cow<'static, str>,
    pub val_json: String,
    pub component: &'static str,
    pub rssi: i16,
    pub proxy_id: Arc<str>,
    pub nearest_proxy: Option<Arc<str>>,
}

#[derive(Clone, Debug)]
pub struct PreparedBatchNative {
    pub target_addr: u16,
    pub seq_start: u32,
    pub need_persist_seq: Option<u32>,
    pub pdus: Vec<Vec<u8>>,
    pub route_kind: &'static str,
    pub route_proxies: Vec<String>,
    pub interval_ms: u16,
    pub repeat: u8,
}

#[derive(Clone, Debug)]
pub struct RuntimeDiagnostics {
    pub total_adv_in: u64,
    pub ble_engine_total: u64,
    pub ble_engine_duplicates: u64,
    pub ble_engine_unique: u64,
    pub foreign_nid_drops: u64,
    pub dirty_filtered: u64,
    pub mesh_ok: u64,
    pub sar_reassembled: u64,
    pub sar_active_sessions: usize,
    pub mibeacon_ok: u64,
    pub unique_events: u64,
    pub emitted_total: u64,
    pub tracked_devices: usize,
    pub registered_mesh_devices: usize,
    pub registered_mibeacon_devices: usize,
    pub seq_current: u32,
    pub seq_watermark: u32,
    pub coalesce_queue_len: usize,
    pub proxies: Vec<ProxyState>,
    pub rssi_topology: Vec<(u64, String, f64)>,
}

#[inline]
pub fn mac_str_to_u64(mac: &str) -> u64 {
    parse_mac_u64(mac).unwrap_or(0)
}

pub fn format_mac_u64(v: u64) -> String {
    format!(
        "{:02X}:{:02X}:{:02X}:{:02X}:{:02X}:{:02X}",
        (v >> 40) & 0xFF,
        (v >> 32) & 0xFF,
        (v >> 24) & 0xFF,
        (v >> 16) & 0xFF,
        (v >> 8) & 0xFF,
        v & 0xFF
    )
}

fn miot_val_to_json(val: &MiotValue) -> String {
    match val {
        MiotValue::Bool(b) => serde_json::to_string(b).unwrap_or_default(),
        MiotValue::UInt(u) => u.to_string(),
        MiotValue::Int(i) => i.to_string(),
        MiotValue::Float(f) => f.to_string(),
        MiotValue::Str(s) => serde_json::to_string(s).unwrap_or_default(),
        MiotValue::Bytes(bs) => serde_json::to_string(&hex::encode(bs)).unwrap_or_default(),
    }
}

fn eid_val_to_json(val: &EidVal) -> String {
    match val {
        EidVal::Str(s) => serde_json::to_string(s.as_ref()).unwrap_or_default(),
        EidVal::Int(i) => i.to_string(),
        EidVal::Float(f) => f.to_string(),
    }
}

pub struct MeshRuntimeCore {
    ble_engine: BleMeshEngine,
    sar: SarReassembler,
    mb_replay: MiBeaconReplayWindow,
    keys: Option<NetKeys>,
    seq_window: CommittedSeqWindow,
    tid_counter: u8,
    devices_by_addr: FxHashMap<u16, DeviceState>,
    mac_to_addr: FxHashMap<u64, u16>,
    did_to_mac: FxHashMap<String, u64>,
    mibeacon_keys: FxHashMap<u64, MiBeaconKeyEntry>,
    proxy_by_name: FxHashMap<String, u16>,
    proxies: Vec<ProxyState>,
    proxy_arcs: Vec<Arc<str>>,
    pub coalesce: Vec<(String, CoalescedEntry)>,
    total_adv_in: u64,
    mesh_ok: u64,
    foreign_nid_drops: u64,
    dirty_filtered: u64,
    sar_reassembled: u64,
    mibeacon_ok: u64,
    unique_events: u64,
    emitted_total: u64,
    last_ingest_status: u8,
}

impl MeshRuntimeCore {
    pub fn new(dedup_capacity: usize) -> Self {
        Self {
            ble_engine: BleMeshEngine::new(dedup_capacity),
            sar: SarReassembler::new(),
            mb_replay: MiBeaconReplayWindow::new(),
            keys: None,
            seq_window: CommittedSeqWindow::new(1, 1),
            tid_counter: 0,
            devices_by_addr: FxHashMap::default(),
            mac_to_addr: FxHashMap::default(),
            did_to_mac: FxHashMap::default(),
            mibeacon_keys: FxHashMap::default(),
            proxy_by_name: FxHashMap::default(),
            proxies: Vec::new(),
            proxy_arcs: Vec::new(),
            coalesce: Vec::new(),
            total_adv_in: 0,
            mesh_ok: 0,
            foreign_nid_drops: 0,
            dirty_filtered: 0,
            sar_reassembled: 0,
            mibeacon_ok: 0,
            unique_events: 0,
            emitted_total: 0,
            last_ingest_status: 0,
        }
    }

    #[inline]
    pub fn last_ingest_status(&self) -> u8 {
        self.last_ingest_status
    }

    fn intern_proxy(&mut self, name: &str) -> u16 {
        let key = name.trim();
        if let Some(&id) = self.proxy_by_name.get(key) {
            return id;
        }
        let id = (self.proxies.len() + 1) as u16;
        self.proxy_by_name.insert(key.to_string(), id);
        self.proxies.push(ProxyState {
            id,
            name: key.to_string(),
            gatt_online: false,
            adv_tx_capable: false,
        });
        self.proxy_arcs.push(Arc::from(key));
        id
    }

    #[inline]
    fn proxy_name(&self, id: u16) -> Option<&str> {
        self.proxies
            .get((id as usize).saturating_sub(1))
            .map(|p| p.name.as_str())
    }

    #[inline]
    fn proxy_arc(&self, id: u16) -> Option<Arc<str>> {
        self.proxy_arcs
            .get((id as usize).saturating_sub(1))
            .map(Arc::clone)
    }

    fn pin_mac(&mut self, mac_u64: u64) {
        if mac_u64 != 0 {
            self.ble_engine.pin_device(mac_u64);
            self.mb_replay.pin_device(mac_u64);
        }
    }

    fn invalidate_mac(&mut self, mac_u64: u64) {
        if mac_u64 != 0 {
            self.ble_engine.invalidate_device(mac_u64);
            self.mb_replay.invalidate_device(mac_u64);
        }
    }

    pub fn configure(
        &mut self,
        net_key: &[u8],
        app_key: &[u8],
        iv_index: u32,
        unicast_address: u16,
        seq: u32,
        committed_watermark: Option<u32>,
    ) -> Result<()> {
        if net_key.len() != 16 || app_key.len() != 16 {
            bail!("net_key and app_key must be 16 bytes");
        }
        if seq > MAX_SEQ_INCLUSIVE {
            bail!("seq {seq} exceeds 24-bit BLE Mesh maximum 0x00FFFFFF");
        }
        let s = seq.max(1);
        let wm = committed_watermark.unwrap_or(s);
        if wm > MAX_SEQ_EXCLUSIVE {
            bail!("committed_watermark {wm} exceeds 0x01000000");
        }
        if wm < s {
            bail!("committed_watermark {wm} < initial seq {s}");
        }
        let nk: [u8; 16] = net_key.try_into().unwrap();
        let ak: [u8; 16] = app_key.try_into().unwrap();
        let (nid, enc_key, priv_key) = mesh_k2(&nk, &[0x00]);
        let aid = mesh_k4(&ak);
        self.keys = Some(NetKeys {
            app_key: ak,
            app_cipher: Aes128Enc::new((&ak).into()),
            nid,
            enc_key,
            enc_cipher: Aes128Enc::new((&enc_key).into()),
            priv_key,
            priv_cipher: Aes128Enc::new((&priv_key).into()),
            aid,
            iv_index,
            unicast_address,
        });
        self.seq_window = CommittedSeqWindow::new(s, wm);
        Ok(())
    }

    pub fn reserve_seq_block(&self, block_size: u32) -> (u32, u32) {
        let step = block_size.max(1);
        let cur = self.seq_window.current();
        let proposed = cur.saturating_add(step).min(MAX_SEQ_EXCLUSIVE);
        (cur, proposed)
    }

    pub fn commit_seq_watermark(&mut self, persisted_ceiling: u32) -> Result<u32> {
        if persisted_ceiling > MAX_SEQ_EXCLUSIVE {
            bail!("persisted_ceiling {persisted_ceiling} exceeds 0x01000000");
        }
        let cur = self.seq_window.current();
        if persisted_ceiling < cur {
            bail!("persisted_ceiling {persisted_ceiling} is behind current seq {cur}");
        }
        self.seq_window.commit_ceiling(persisted_ceiling);
        Ok(self.seq_window.committed_ceiling())
    }

    pub fn register_mesh_device(
        &mut self,
        did: &str,
        pri_address: u16,
        mac: &str,
        dev_key: Option<&[u8]>,
        rules: Option<Vec<(u8, u8, String, String)>>,
    ) {
        let mac_u64 = mac_str_to_u64(mac);
        let dk: Option<[u8; 16]> = dev_key.and_then(|b| b.try_into().ok());
        let dev_cipher = dk.as_ref().map(|k| Aes128Enc::new(k.into()));
        let mut rules_fmt = FxHashMap::default();
        if let Some(rs) = rules {
            for (s, p, fmt, _ntf) in rs {
                rules_fmt.insert((s, p), fmt);
            }
        }
        if mac_u64 != 0 {
            self.pin_mac(mac_u64);
            self.invalidate_mac(mac_u64);
            self.mac_to_addr.insert(mac_u64, pri_address);
            self.did_to_mac.insert(did.to_string(), mac_u64);
        }
        let mac_str: Arc<str> = if mac_u64 != 0 {
            Arc::from(format_mac_u64(mac_u64))
        } else {
            Arc::from("")
        };
        self.devices_by_addr.insert(
            pri_address,
            DeviceState {
                did: Arc::from(did),
                mac_u64,
                mac_str,
                dev_key: dk,
                dev_cipher,
                rules_fmt,
                last_props: FxHashMap::default(),
                current_proxy: None,
            },
        );
    }

    pub fn register_mibeacon_key(&mut self, mac: &str, bindkey: &[u8], model: &str) -> Result<()> {
        let mac_u64 = mac_str_to_u64(mac);
        if mac_u64 == 0 {
            bail!("invalid MAC address");
        }
        let key16: [u8; 16] = if bindkey.len() == 12 {
            let expanded = expand_legacy_beaconkey(bindkey, true)?;
            expanded
                .as_slice()
                .try_into()
                .map_err(|_| anyhow::anyhow!("expanded key must be 16 bytes"))?
        } else if bindkey.len() == 16 {
            bindkey.try_into().unwrap()
        } else {
            bail!("bindkey must be 12 or 16 bytes");
        };
        let cipher = Aes128Enc::new((&key16).into());
        let mac_norm = format_mac_u64(mac_u64);
        let did_str = format!("ble_{}", mac_norm.replace(':', "").to_ascii_lowercase());
        self.pin_mac(mac_u64);
        self.invalidate_mac(mac_u64);
        self.mibeacon_keys.insert(
            mac_u64,
            MiBeaconKeyEntry {
                did: Arc::from(did_str),
                mac_str: Arc::from(mac_norm),
                key: key16,
                cipher,
                model: Arc::from(model),
                last_values: FxHashMap::default(),
                current_proxy: None,
            },
        );
        Ok(())
    }

    pub fn set_proxy_gatt_state(&mut self, proxy_id: &str, gatt_online: bool, adv_tx_capable: bool) {
        let pid = self.intern_proxy(proxy_id);
        if let Some(p) = self.proxies.get_mut((pid as usize).saturating_sub(1)) {
            p.gatt_online = gatt_online;
            p.adv_tx_capable = adv_tx_capable;
        }
    }

    fn choose_route(&self, target_mac: u64) -> (&'static str, Vec<String>) {
        let rssi_slots = if target_mac != 0 {
            self.ble_engine.proxy_rssi_map(target_mac)
        } else {
            Vec::new()
        };

        let mut gatt_cands: Vec<(i32, &str)> = self
            .proxies
            .iter()
            .filter(|p| p.gatt_online)
            .map(|p| {
                let rssi = rssi_slots
                    .iter()
                    .find(|(pid, _)| *pid == p.id)
                    .map(|(_, v)| *v)
                    .unwrap_or(-120 * 16);
                (rssi, p.name.as_str())
            })
            .collect();
        gatt_cands.sort_by(|a, b| b.0.cmp(&a.0));
        if let Some((_, best_gatt)) = gatt_cands.first() {
            return ("gatt_proxy", vec![(*best_gatt).to_string()]);
        }

        let mut tx_cands: Vec<(i32, &str)> = self
            .proxies
            .iter()
            .filter(|p| p.adv_tx_capable)
            .map(|p| {
                let rssi = rssi_slots
                    .iter()
                    .find(|(pid, _)| *pid == p.id)
                    .map(|(_, v)| *v)
                    .unwrap_or(-90 * 16);
                (rssi, p.name.as_str())
            })
            .collect();
        if tx_cands.is_empty() {
            tx_cands = self
                .proxies
                .iter()
                .map(|p| {
                    let rssi = rssi_slots
                        .iter()
                        .find(|(pid, _)| *pid == p.id)
                        .map(|(_, v)| *v)
                        .unwrap_or(-95 * 16);
                    (rssi, p.name.as_str())
                })
                .collect();
        }
        tx_cands.sort_by(|a, b| b.0.cmp(&a.0));
        let top2: Vec<String> = tx_cands
            .into_iter()
            .take(2)
            .map(|(_, name)| name.to_string())
            .collect();
        if !top2.is_empty() {
            return ("adv_0x2a", top2);
        }
        ("local", Vec::new())
    }

    pub fn build_batch_for_cmd(
        &mut self,
        target_addr: u16,
        cmd: &CommandKind,
        repeat: u8,
        interval_ms: u16,
    ) -> Result<PreparedBatchNative> {
        if self.keys.is_none() {
            bail!("mesh keys not configured");
        }
        let first_seq = self.seq_window.current();
        if first_seq > MAX_SEQ_INCLUSIVE {
            bail!("SEQ 24-bit space exhausted ({first_seq})");
        }

        // Encode payload without advancing tid or seq until atomic SEQ budget is confirmed
        let next_tid = self.tid_counter.wrapping_add(1);
        let access_payload = match cmd {
            CommandKind::MiotProp { siid, piid, fmt, val, ack } => {
                let Some((vbytes, mtype)) = encode_miot_typed_value(fmt, val) else {
                    bail!("failed encoding MIoT value");
                };
                encode_miot_set_property(*siid, *piid, &vbytes, *ack, Some(next_tid), Some(mtype), true, true)
            }
            CommandKind::MiotGet { siid, piid } => encode_miot_get_property(*siid, *piid),
            CommandKind::GenOnOff { on, ack } => {
                vec![0x82, if *ack { 0x02 } else { 0x03 }, u8::from(*on), next_tid]
            }
            CommandKind::LightCtl { lightness, temp_k, ack } => {
                let mut v = vec![0x82, if *ack { 0x5E } else { 0x5F }];
                v.extend_from_slice(&lightness.to_le_bytes());
                v.extend_from_slice(&(*temp_k).clamp(800u16, 20000u16).to_le_bytes());
                v.extend_from_slice(&0i16.to_le_bytes());
                v.push(next_tid);
                v
            }
            CommandKind::LightHsl { rgb24, lightness, ack } => {
                let (h16, s16, _l16) = rgb24_to_hsl16(*rgb24);
                encode_hsl_set(*lightness, h16, s16, next_tid, *ack)
            }
        };

        let segs = {
            let keys = self.keys.as_ref().unwrap();
            let enc_app = encrypt_access_payload_with_cipher(
                &keys.app_cipher,
                keys.iv_index,
                first_seq,
                keys.unicast_address,
                target_addr,
                &access_payload,
                0,
                false,
            );
            segment_access_pdu(Some(keys.aid), (first_seq & 0x1FFF) as u16, 0, &enc_app)
        };
        let seg_count = u32::try_from(segs.len()).unwrap_or(u32::MAX);
        if seg_count == 0 || seg_count > 32 {
            bail!("invalid segment count {seg_count}");
        }
        let reserved_start = self.seq_window.reserve(seg_count)?;
        debug_assert_eq!(reserved_start, first_seq);

        let pdus = {
            let keys = self.keys.as_ref().unwrap();
            let mut pdus = Vec::with_capacity(segs.len());
            for (i, seg) in segs.iter().enumerate() {
                let cur_seq = first_seq + (i as u32);
                let pdu = encrypt_network_pdu_with_ciphers(
                    keys.nid,
                    &keys.enc_cipher,
                    &keys.priv_cipher,
                    keys.iv_index,
                    false,
                    7,
                    cur_seq,
                    keys.unicast_address,
                    target_addr,
                    seg,
                    false,
                );
                pdus.push(pdu);
            }
            pdus
        };

        self.tid_counter = next_tid;
        let cur_after = self.seq_window.current();
        let need_persist_seq = if cur_after >= self.seq_window.committed_ceiling()
            && cur_after < MAX_SEQ_EXCLUSIVE
        {
            Some(cur_after.saturating_add(DEFAULT_SEQ_BLOCK_STEP).min(MAX_SEQ_EXCLUSIVE))
        } else {
            None
        };

        let target_mac = self
            .devices_by_addr
            .get(&target_addr)
            .map(|d| d.mac_u64)
            .unwrap_or(0);
        let (route_kind, route_proxies) = self.choose_route(target_mac);

        Ok(PreparedBatchNative {
            target_addr,
            seq_start: first_seq,
            need_persist_seq,
            pdus,
            route_kind,
            route_proxies,
            interval_ms: interval_ms.clamp(20, 500),
            repeat: repeat.clamp(1, 5),
        })
    }

    pub fn ingest_ble_adv_inner(
        &mut self,
        proxy_name: &str,
        mac_u64: u64,
        rssi: i16,
        service_uuid: u16,
        raw_payload: &[u8],
        now_ms: u64,
    ) -> Vec<NativeMutation> {
        let mut out = Vec::new();
        self.ingest_ble_adv_into(proxy_name, mac_u64, rssi, service_uuid, raw_payload, now_ms, &mut out);
        out
    }

    #[allow(clippy::too_many_arguments)]
    pub fn ingest_ble_adv_into(
        &mut self,
        proxy_name: &str,
        mac_u64: u64,
        rssi: i16,
        service_uuid: u16,
        raw_payload: &[u8],
        now_ms: u64,
        out: &mut Vec<NativeMutation>,
    ) {
        let pid = self.intern_proxy(proxy_name);
        let proxy_arc = self.proxy_arc(pid).unwrap_or_else(|| Arc::from(proxy_name));
        self.ingest_ble_adv_into_with_pid(
            pid,
            &proxy_arc,
            mac_u64,
            rssi,
            service_uuid,
            raw_payload,
            now_ms,
            out,
        );
    }

    pub fn ingest_esphome_raw_adv_batch(
        &mut self,
        proxy_name: &str,
        payload: &[u8],
        now_ms: u64,
    ) -> Vec<NativeMutation> {
        let pid = self.intern_proxy(proxy_name);
        let proxy_arc = self.proxy_arc(pid).unwrap_or_else(|| Arc::from(proxy_name));
        let mut out = Vec::new();
        for_each_esphome_raw_adv(payload, true, |adv| {
            let rssi = adv.rssi.clamp(i16::MIN as i32, i16::MAX as i32) as i16;
            let data = adv.data;
            let mut pos = 0usize;
            let n = data.len();
            while pos < n {
                let ln = data[pos] as usize;
                pos += 1;
                if ln == 0 || pos + ln > n {
                    break;
                }
                let ad_type = data[pos];
                let body = &data[pos + 1..pos + ln];
                pos += ln;
                match ad_type {
                    AD_MESH_MESSAGE if body.len() >= 14 => {
                        self.ingest_ble_adv_into_with_pid(
                            pid,
                            &proxy_arc,
                            adv.address,
                            rssi,
                            0x002A,
                            body,
                            now_ms,
                            &mut out,
                        );
                    }
                    AD_MESH_BEACON if body.len() >= 14 => {
                        let v0 = body[0];
                        let is_beacon = (v0 == 0x00 && body.len() >= 17)
                            || (v0 == 0x01 && body.len() >= 22 && body[1] <= 0x03);
                        if !is_beacon {
                            self.ingest_ble_adv_into_with_pid(
                                pid,
                                &proxy_arc,
                                adv.address,
                                rssi,
                                0x002A,
                                body,
                                now_ms,
                                &mut out,
                            );
                        }
                    }
                    AD_SERVICE_DATA_16 if body.len() >= 2 => {
                        let uuid16 = u16::from_le_bytes([body[0], body[1]]);
                        if uuid16 == 0xFE95 {
                            self.ingest_ble_adv_into_with_pid(
                                pid,
                                &proxy_arc,
                                adv.address,
                                rssi,
                                0xFE95,
                                &body[2..],
                                now_ms,
                                &mut out,
                            );
                        }
                    }
                    _ => {}
                }
            }
        });
        out
    }

    #[allow(clippy::too_many_arguments)]
    fn ingest_ble_adv_into_with_pid(
        &mut self,
        pid: u16,
        proxy_arc: &Arc<str>,
        mac_u64: u64,
        rssi: i16,
        service_uuid: u16,
        raw_payload: &[u8],
        now_ms: u64,
        out: &mut Vec<NativeMutation>,
    ) {
        self.total_adv_in += 1;
        self.last_ingest_status = 0;

        if service_uuid == 0xFE95 {
            let fb_ml = if raw_payload.len() >= 2
                && (u16::from_le_bytes([raw_payload[0], raw_payload[1]]) & 0x0010) == 0
                && mac_u64 != 0
            {
                Some(u64_to_mac_le(mac_u64))
            } else {
                None
            };
            let Ok(frame) = parse_mibeacon_ref(raw_payload, fb_ml) else {
                return;
            };
            self.ingest_mibeacon_ref(pid, proxy_arc, &frame, rssi, raw_payload, now_ms, out);
            return;
        }

        // Default / 0x2A Mesh Network PDU path
        if raw_payload.len() < 14 {
            return;
        }
        let (keys_nid, keys_aid, keys_iv) = {
            let Some(ref keys) = self.keys else {
                return;
            };
            if (raw_payload[0] & 0x7F) != (keys.nid & 0x7F) {
                self.foreign_nid_drops += 1;
                self.last_ingest_status = 1;
                return;
            }
            (keys.nid, keys.aid, keys.iv_index)
        };
        let dedup_mac = if mac_u64 != 0 {
            mac_u64
        } else {
            u16::from_be_bytes([raw_payload[5], raw_payload[6]]) as u64
        };
        if !self
            .ble_engine
            .ingest_frame_and_check_new(pid, dedup_mac, raw_payload, rssi, now_ms)
        {
            self.last_ingest_status = 1;
            return;
        }

        let net_dec = {
            let Some(ref keys) = self.keys else {
                return;
            };
            let Some(d) = decrypt_network_pdu_with_ciphers(
                raw_payload,
                keys_nid,
                &keys.enc_cipher,
                &keys.priv_cipher,
                keys_iv,
                false,
            ) else {
                return;
            };
            d
        };
        if net_dec.ctl || net_dec.transport_pdu.is_empty() {
            return;
        }

        let dev_mac = self
            .devices_by_addr
            .get(&net_dec.src)
            .map(|d| d.mac_u64)
            .filter(|&m| m != 0)
            .unwrap_or(dedup_mac);
        if dev_mac != dedup_mac && dev_mac != 0 {
            self.ble_engine.observe_rssi(pid, dev_mac, rssi);
        }

        let (reassembled_opt, _) = self.sar.feed_transport_pdu(
            net_dec.src,
            net_dec.dst,
            net_dec.iv_index,
            net_dec.seq,
            &net_dec.transport_pdu,
            now_ms,
        );

        let Some(re) = reassembled_opt else {
            return;
        };
        if re.enc_access.len() > 15 {
            self.sar_reassembled += 1;
        }

        let access_plain = if let Some(expected_aid) = re.aid {
            if expected_aid != keys_aid {
                return;
            }
            let Some(ref keys) = self.keys else {
                return;
            };
            let Some(p) = decrypt_access_payload_with_cipher(
                &keys.app_cipher,
                re.iv_index,
                re.seq_auth,
                re.src,
                re.dst,
                &re.enc_access,
                re.szmic,
                false,
            ) else {
                return;
            };
            p
        } else {
            let Some(dev) = self.devices_by_addr.get(&net_dec.src) else {
                return;
            };
            let Some(ref d_cipher) = dev.dev_cipher else {
                return;
            };
            let Some(p) = decrypt_access_payload_with_cipher(
                d_cipher,
                re.iv_index,
                re.seq_auth,
                re.src,
                re.dst,
                &re.enc_access,
                re.szmic,
                true,
            ) else {
                return;
            };
            p
        };

        self.mesh_ok += 1;
        self.unique_events += 1;
        let Some(decoded) = decode_access_message(net_dec.src, net_dec.dst, &access_plain) else {
            self.last_ingest_status = 3;
            return;
        };

        let cur_proxy = self.devices_by_addr.get(&net_dec.src).and_then(|d| d.current_proxy);
        let nearest_id = if dev_mac != 0 {
            self.ble_engine.resolve_nearest_proxy(dev_mac, cur_proxy, 5)
        } else {
            None
        };
        if let Some(dev) = self.devices_by_addr.get_mut(&net_dec.src) {
            dev.current_proxy = nearest_id;
        }
        let nearest = nearest_id.and_then(|nid| self.proxy_arc(nid));

        let (dev_did, mac_s): (Arc<str>, Arc<str>) = match self.devices_by_addr.get(&net_dec.src) {
            Some(d) => (
                Arc::clone(&d.did),
                if !d.mac_str.is_empty() {
                    Arc::clone(&d.mac_str)
                } else if dev_mac != 0 {
                    Arc::from(format_mac_u64(dev_mac))
                } else {
                    Arc::from("")
                },
            ),
            None => (
                Arc::from(format!("0x{:04x}", net_dec.src)),
                if dev_mac != 0 {
                    Arc::from(format_mac_u64(dev_mac))
                } else {
                    Arc::from("")
                },
            ),
        };

        match decoded.kind.as_str() {
            "miot_status" => {
                if let (Some(siid), Some(piid), Some(raw_data)) =
                    (decoded.siid, decoded.piid, decoded.raw_data.as_deref())
                {
                    let fmt = self
                        .devices_by_addr
                        .get(&net_dec.src)
                        .and_then(|d| d.rules_fmt.get(&(siid, piid)))
                        .map(String::as_str)
                        .unwrap_or("");
                    if let Some(mval) = decode_miot_value(fmt, raw_data, decoded.miot_type, false) {
                        let is_changed = if let Some(dev) = self.devices_by_addr.get_mut(&net_dec.src) {
                            let same = dev
                                .last_props
                                .get(&(siid, piid))
                                .map(|prev| prev == &mval)
                                .unwrap_or(false);
                            if !same {
                                dev.last_props.insert((siid, piid), mval.clone());
                            }
                            !same
                        } else {
                            true
                        };
                        if is_changed {
                            self.emitted_total += 1;
                            self.last_ingest_status = 4;
                            out.push(NativeMutation {
                                source: "mesh",
                                did: dev_did,
                                mac: mac_s,
                                kind: Cow::Borrowed("prop"),
                                siid: Some(siid),
                                piid: Some(piid),
                                eiid: None,
                                key: Cow::Owned(format!("{siid}:{piid}")),
                                val_json: miot_val_to_json(&mval),
                                component: "miot",
                                rssi,
                                proxy_id: Arc::clone(proxy_arc),
                                nearest_proxy: nearest,
                            });
                        } else {
                            self.dirty_filtered += 1;
                            self.last_ingest_status = 2;
                        }
                    } else {
                        self.last_ingest_status = 3;
                    }
                } else {
                    self.last_ingest_status = 3;
                }
            }
            "miot_event" => {
                self.emitted_total += 1;
                self.last_ingest_status = 4;
                out.push(NativeMutation {
                    source: "mesh",
                    did: dev_did,
                    mac: mac_s,
                    kind: Cow::Borrowed("event"),
                    siid: decoded.siid,
                    piid: None,
                    eiid: decoded.eiid,
                    key: Cow::Owned(format!("{}:e:{}", decoded.siid.unwrap_or(0), decoded.eiid.unwrap_or(0))),
                    val_json: serde_json::to_string(&decoded.data_hex.unwrap_or_default()).unwrap_or_default(),
                    component: "event",
                    rssi,
                    proxy_id: Arc::clone(proxy_arc),
                    nearest_proxy: nearest,
                });
            }
            "gen_onoff_status" => {
                let on = decoded.present_onoff.unwrap_or(0) != 0;
                let mval = MiotValue::Bool(on);
                let is_changed = if let Some(dev) = self.devices_by_addr.get_mut(&net_dec.src) {
                    let same = dev.last_props.get(&(2, 1)).map(|p| p == &mval).unwrap_or(false);
                    if !same {
                        dev.last_props.insert((2, 1), mval);
                    }
                    !same
                } else {
                    true
                };
                if is_changed {
                    self.emitted_total += 1;
                    self.last_ingest_status = 4;
                    out.push(NativeMutation {
                        source: "mesh",
                        did: dev_did,
                        mac: mac_s,
                        kind: Cow::Borrowed("sig"),
                        siid: Some(2),
                        piid: Some(1),
                        eiid: None,
                        key: Cow::Borrowed("on"),
                        val_json: if on { "true" } else { "false" }.to_string(),
                        component: "sig",
                        rssi,
                        proxy_id: Arc::clone(proxy_arc),
                        nearest_proxy: nearest,
                    });
                } else {
                    self.dirty_filtered += 1;
                    self.last_ingest_status = 2;
                }
            }
            _ => {
                if let Some(json_s) = serde_json::to_string(&decoded).ok() {
                    self.emitted_total += 1;
                    self.last_ingest_status = 4;
                    out.push(NativeMutation {
                        source: "mesh",
                        did: dev_did,
                        mac: mac_s,
                        kind: Cow::Owned(decoded.kind),
                        siid: decoded.siid,
                        piid: decoded.piid,
                        eiid: decoded.eiid,
                        key: decoded
                            .notify
                            .map(Cow::Owned)
                            .unwrap_or(Cow::Borrowed("sig")),
                        val_json: json_s,
                        component: "sig",
                        rssi,
                        proxy_id: Arc::clone(proxy_arc),
                        nearest_proxy: nearest,
                    });
                } else {
                    self.last_ingest_status = 3;
                }
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn ingest_mibeacon_ref(
        &mut self,
        pid: u16,
        proxy_arc: &Arc<str>,
        frame: &MiBeaconFrameRef<'_>,
        rssi: i16,
        raw_payload: &[u8],
        now_ms: u64,
        out: &mut Vec<NativeMutation>,
    ) {
        let eff_mac = frame.mac_u64;
        if !self.mibeacon_keys.contains_key(&eff_mac) {
            // Unregistered MiBeacon device: ignore without mutating dedup or replay windows
            self.last_ingest_status = 0;
            return;
        }
        if !self
            .ble_engine
            .ingest_frame_and_check_new(pid, eff_mac, raw_payload, rssi, now_ms)
        {
            self.last_ingest_status = 1;
            return;
        }
        if frame.encrypted && frame.has_object {
            let pre_cnt = extract_mibeacon_full_counter_ref(frame);
            if !self
                .mb_replay
                .should_decrypt(eff_mac, pre_cnt, now_ms, frame.payload)
            {
                self.last_ingest_status = 1;
                return;
            }
        }
        let (plain, full_cnt) = {
            let mb_dev = self.mibeacon_keys.get(&eff_mac).unwrap();
            let Ok(dec) = decrypt_mibeacon_ref_with_cipher(frame, Some(&mb_dev.cipher), &mb_dev.key) else {
                self.last_ingest_status = 0;
                return;
            };
            dec
        };
        if frame.encrypted
            && frame.has_object
            && !self
                .mb_replay
                .commit(eff_mac, full_cnt, now_ms, frame.payload)
        {
            self.last_ingest_status = 1;
            return;
        }
        self.mibeacon_ok += 1;
        self.unique_events += 1;

        let mut items: SmallVec<[DecodedEidItem; 4]> = SmallVec::new();
        let cur_proxy = {
            let mb_dev = self.mibeacon_keys.get(&eff_mac).unwrap();
            decode_mibeacon_payload_into(&plain, &mb_dev.model, &mut items);
            mb_dev.current_proxy
        };
        let nearest_id = self
            .ble_engine
            .resolve_nearest_proxy(eff_mac, cur_proxy, 5);
        let nearest = nearest_id.and_then(|nid| self.proxy_arc(nid));

        let mut emitted_here = 0usize;
        let mut filtered_here = 0usize;
        if let Some(dev_entry) = self.mibeacon_keys.get_mut(&eff_mac) {
            dev_entry.current_proxy = nearest_id;
            for item in items {
                let is_event = item.key == "action"
                    || item.key == "lock_action"
                    || item.component == "event";
                if !is_event && dev_entry.last_values.get(item.key) == Some(&item.val) {
                    self.dirty_filtered += 1;
                    filtered_here += 1;
                    continue;
                }
                let vj = eid_val_to_json(&item.val);
                dev_entry.last_values.insert(item.key, item.val);
                self.emitted_total += 1;
                emitted_here += 1;
                out.push(NativeMutation {
                    source: "mibeacon",
                    did: Arc::clone(&dev_entry.did),
                    mac: Arc::clone(&dev_entry.mac_str),
                    kind: Cow::Borrowed(if is_event { "event" } else { "mibeacon" }),
                    siid: None,
                    piid: None,
                    eiid: None,
                    key: Cow::Borrowed(item.key),
                    val_json: vj,
                    component: item.component,
                    rssi,
                    proxy_id: Arc::clone(proxy_arc),
                    nearest_proxy: nearest.clone(),
                });
            }
        }
        self.last_ingest_status = if emitted_here > 0 {
            4
        } else if filtered_here > 0 {
            2
        } else {
            3
        };
    }

    pub fn flush_coalesced(
        &mut self,
        now_ms: u64,
        repeat: u8,
        interval_ms: u16,
    ) -> Result<Vec<PreparedBatchNative>> {
        let mut ready = Vec::new();
        let mut keep = Vec::new();
        for item in self.coalesce.drain(..) {
            if now_ms.saturating_sub(item.1.first_ms) >= COALESCE_WINDOW_MS {
                ready.push(item.1);
            } else {
                keep.push(item);
            }
        }
        self.coalesce = keep;

        let mut out = Vec::with_capacity(ready.len());
        for entry in ready {
            out.push(self.build_batch_for_cmd(entry.target_addr, &entry.cmd, repeat, interval_ms)?);
        }
        Ok(out)
    }

    pub fn resolve_nearest_proxy(
        &self,
        mac_or_did: &str,
        current_proxy: Option<&str>,
        hysteresis_db: i16,
    ) -> Option<String> {
        let mac_u64 = self
            .did_to_mac
            .get(mac_or_did)
            .copied()
            .unwrap_or_else(|| mac_str_to_u64(mac_or_did));
        if mac_u64 == 0 {
            return None;
        }
        let cur_id = current_proxy.and_then(|s| self.proxy_by_name.get(s.trim()).copied());
        let best_id = self
            .ble_engine
            .resolve_nearest_proxy(mac_u64, cur_id, hysteresis_db)?;
        self.proxy_name(best_id).map(ToString::to_string)
    }

    pub fn proxy_rssi_map(&self, mac_or_did: &str) -> BTreeMap<String, f64> {
        let mac_u64 = self
            .did_to_mac
            .get(mac_or_did)
            .copied()
            .unwrap_or_else(|| mac_str_to_u64(mac_or_did));
        let mut out = BTreeMap::new();
        if mac_u64 != 0 {
            for (pid, q4) in self.ble_engine.proxy_rssi_map(mac_u64) {
                if let Some(name) = self.proxy_name(pid) {
                    out.insert(name.to_string(), (q4 as f64) / 16.0);
                }
            }
        }
        out
    }

    pub fn diagnostics(&self) -> RuntimeDiagnostics {
        let eng_stats = self.ble_engine.stats();
        let topo: Vec<(u64, String, f64)> = self
            .ble_engine
            .all_strongest_proxies()
            .into_iter()
            .filter_map(|(mac_u64, pid, best_q4)| {
                self.proxy_name(pid)
                    .map(|name| (mac_u64, name.to_string(), (best_q4 as f64) / 16.0))
            })
            .collect();
        RuntimeDiagnostics {
            total_adv_in: self.total_adv_in,
            ble_engine_total: eng_stats.total_packets,
            ble_engine_duplicates: eng_stats.duplicate_packets,
            ble_engine_unique: eng_stats.unique_packets,
            foreign_nid_drops: self.foreign_nid_drops,
            dirty_filtered: self.dirty_filtered,
            mesh_ok: self.mesh_ok,
            sar_reassembled: self.sar_reassembled,
            sar_active_sessions: self.sar.active_sessions(),
            mibeacon_ok: self.mibeacon_ok,
            unique_events: self.unique_events,
            emitted_total: self.emitted_total,
            tracked_devices: eng_stats.tracked_devices,
            registered_mesh_devices: self.devices_by_addr.len(),
            registered_mibeacon_devices: self.mibeacon_keys.len(),
            seq_current: self.seq_window.current(),
            seq_watermark: self.seq_window.committed_ceiling(),
            coalesce_queue_len: self.coalesce.len(),
            proxies: self.proxies.clone(),
            rssi_topology: topo,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use mesh_core::crypto::aes128_ccm_encrypt;
    use mesh_core::mibeacon::build_mibeacon_v4_nonce;

    fn make_v4_frame(cnt: u32, action: bool) -> Vec<u8> {
        let mac_le: [u8; 6] = [0xFF, 0xEE, 0xDD, 0xCC, 0xBB, 0xAA];
        let key: [u8; 16] = core::array::from_fn(|i| i as u8);
        let pdid: u16 = 0x055B;
        let fc0 = (cnt & 0xFF) as u8;
        let e0 = ((cnt >> 8) & 0xFF) as u8;
        let e1 = ((cnt >> 16) & 0xFF) as u8;
        let e2 = ((cnt >> 24) & 0xFF) as u8;
        let nonce = build_mibeacon_v4_nonce(&mac_le, pdid, fc0, e0, e1, e2);
        let obj: Vec<u8> = if action {
            vec![0x01, 0x10, 0x03, 0x01, 0x00, 0x01]
        } else {
            let temp = (230i16 + (cnt % 10) as i16).to_le_bytes();
            vec![0x0D, 0x10, 0x04, temp[0], temp[1], 0x26, 0x02]
        };
        let (ct, tag) = aes128_ccm_encrypt(&key, &nonce, &[0x11], &obj, 4).unwrap();
        let mut raw = Vec::new();
        raw.extend_from_slice(&0x5058u16.to_le_bytes());
        raw.extend_from_slice(&pdid.to_le_bytes());
        raw.push(fc0);
        raw.extend_from_slice(&mac_le);
        raw.extend_from_slice(&ct);
        raw.extend_from_slice(&[e0, e1, e2]);
        raw.extend_from_slice(&tag);
        raw
    }

    #[test]
    fn p0_1_mibeacon_32bit_sequential_dedup_and_prereg() {
        let mac = "AA:BB:CC:DD:EE:FF";
        let mac_u64 = mac_str_to_u64(mac);
        let key: [u8; 16] = core::array::from_fn(|i| i as u8);

        let mut rt = MeshRuntimeCore::new(2048);
        rt.register_mibeacon_key(mac, &key, "miaomiaoce.sensor_ht.t2").unwrap();
        for c in 1..=10_000u32 {
            rt.ingest_ble_adv_inner("p0", mac_u64, -55, 0xFE95, &make_v4_frame(c, false), (c as u64) * 1000);
        }
        assert_eq!(rt.diagnostics().mibeacon_ok, 10_000);
        assert_eq!(rt.diagnostics().ble_engine_duplicates, 0);

        // 255->256 and 65535->65536
        for start in [254u32, 65534u32] {
            let mut rt_b = MeshRuntimeCore::new(256);
            rt_b.register_mibeacon_key(mac, &key, "").unwrap();
            for (idx, c) in (start..start + 4).enumerate() {
                rt_b.ingest_ble_adv_inner("p0", mac_u64, -55, 0xFE95, &make_v4_frame(c, false), (idx as u64 + 1) * 1000);
            }
            assert_eq!(rt_b.diagnostics().mibeacon_ok, 4);
        }

        // Pre-registration isolation + 6-proxy dedup + cnt 10 vs 266 collision
        let mut rt_pre = MeshRuntimeCore::new(256);
        let f11 = make_v4_frame(11, false);
        rt_pre.ingest_ble_adv_inner("p0", mac_u64, -55, 0xFE95, &f11, 1);
        rt_pre.register_mibeacon_key(mac, &key, "").unwrap();
        let muts = rt_pre.ingest_ble_adv_inner("p0", mac_u64, -55, 0xFE95, &f11, 2);
        assert!(!muts.is_empty());

        let mut rt_mp = MeshRuntimeCore::new(256);
        rt_mp.register_mibeacon_key(mac, &key, "").unwrap();
        let f42 = make_v4_frame(42, false);
        for p in 0..6u64 {
            rt_mp.ingest_ble_adv_inner(&format!("p{p}"), mac_u64, -60 - (p as i16), 0xFE95, &f42, 1000 + p * 20);
        }
        assert_eq!(rt_mp.diagnostics().mibeacon_ok, 1);
        assert_eq!(rt_mp.diagnostics().ble_engine_duplicates, 5);
        assert_eq!(rt_mp.proxy_rssi_map(mac).len(), 6);

        let mut rt_col = MeshRuntimeCore::new(256);
        rt_col.register_mibeacon_key(mac, &key, "").unwrap();
        rt_col.ingest_ble_adv_inner("p0", mac_u64, -55, 0xFE95, &make_v4_frame(10, false), 1000);
        rt_col.ingest_ble_adv_inner("p0", mac_u64, -55, 0xFE95, &make_v4_frame(266, false), 1100);
        assert_eq!(rt_col.diagnostics().mibeacon_ok, 2);
    }

    #[test]
    fn p0_2_fail_closed_seq_window() {
        let mut rt = MeshRuntimeCore::new(256);
        rt.configure(&[1u8; 16], &[2u8; 16], 0, 0x7E88, MAX_SEQ_INCLUSIVE, None).unwrap();
        assert!(rt.build_batch_for_cmd(42, &CommandKind::MiotGet { siid: 2, piid: 1 }, 1, 120).is_err());
        assert_eq!(rt.diagnostics().seq_current, MAX_SEQ_INCLUSIVE);

        let mut rt2 = MeshRuntimeCore::new(256);
        rt2.configure(&[1u8; 16], &[2u8; 16], 0, 0x7E88, 100, None).unwrap();
        assert!(rt2.build_batch_for_cmd(42, &CommandKind::MiotGet { siid: 2, piid: 1 }, 1, 120).is_err());
        let (cur, prop) = rt2.reserve_seq_block(128);
        assert_eq!((cur, prop), (100, 228));
        assert!(rt2.build_batch_for_cmd(42, &CommandKind::MiotGet { siid: 2, piid: 1 }, 1, 120).is_err());
        rt2.commit_seq_watermark(prop).unwrap();
        assert!(rt2.build_batch_for_cmd(42, &CommandKind::MiotGet { siid: 2, piid: 1 }, 1, 120).is_ok());
        assert_eq!(rt2.diagnostics().seq_current, 101);
    }

    #[test]
    fn p1_bounded_rssi_and_hysteresis() {
        let mac = "AA:BB:CC:DD:EE:FF";
        let mac_u64 = mac_str_to_u64(mac);
        let key: [u8; 16] = core::array::from_fn(|i| i as u8);
        let mut rt = MeshRuntimeCore::new(2048);
        rt.register_mibeacon_key(mac, &key, "").unwrap();
        let f = make_v4_frame(1, false);
        for i in 1..=65u32 {
            let pid = rt.intern_proxy(&format!("proxy_{i}"));
            rt.ble_engine.observe_rssi(pid, mac_u64, -70);
        }
        assert!(rt.proxy_rssi_map(mac).len() <= 32);

        let mut rt_h = MeshRuntimeCore::new(256);
        rt_h.register_mibeacon_key(mac, &key, "").unwrap();
        rt_h.ingest_ble_adv_inner("room_a", mac_u64, -50, 0xFE95, &f, 1000);
        assert_eq!(rt_h.resolve_nearest_proxy(mac, None, 5).as_deref(), Some("room_a"));
        let p_b = rt_h.intern_proxy("room_b");
        rt_h.ble_engine.observe_rssi(p_b, mac_u64, -47);
        assert_eq!(rt_h.resolve_nearest_proxy(mac, Some("room_a"), 5).as_deref(), Some("room_a"));
        for _ in 0..8 {
            rt_h.ble_engine.observe_rssi(p_b, mac_u64, -35);
        }
        assert_eq!(rt_h.resolve_nearest_proxy(mac, Some("room_a"), 5).as_deref(), Some("room_b"));
    }
}
