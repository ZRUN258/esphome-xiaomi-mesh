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
use crate::mibeacon::{decode_mibeacon_payload, DecodedEidItem, EidVal};
use crate::net_pdu::{decrypt_network_pdu, encrypt_network_pdu};
use crate::transport::{
    decrypt_access_payload, encrypt_access_payload, segment_access_pdu, SarReassembler,
};
use anyhow::{bail, Result};
use mesh_core::crypto::{mesh_k2, mesh_k4};
use mesh_core::mibeacon::{
    decrypt_mibeacon_frame, expand_legacy_beaconkey, extract_mibeacon_full_counter, parse_mac_le,
    parse_mibeacon, MiBeaconReplayWindow,
};
use mesh_core::{BleMeshEngine, CommittedSeqWindow, SEQ_MAX};
use rustc_hash::FxHashMap;
use std::collections::BTreeMap;

pub const DEFAULT_SEQ_BLOCK_STEP: u32 = 128;
pub const COALESCE_WINDOW_MS: u64 = 40;
pub const MAX_SEQ_INCLUSIVE: u32 = SEQ_MAX;
pub const MAX_SEQ_EXCLUSIVE: u32 = SEQ_MAX + 1;

#[derive(Clone, Debug)]
pub struct NetKeys {
    pub app_key: [u8; 16],
    pub nid: u8,
    pub enc_key: [u8; 16],
    pub priv_key: [u8; 16],
    pub aid: u8,
    pub iv_index: u32,
    pub unicast_address: u16,
}

#[derive(Clone, Debug)]
pub struct DeviceState {
    pub did: String,
    pub mac_u64: u64,
    pub dev_key: Option<[u8; 16]>,
    pub rules_fmt: FxHashMap<(u8, u8), String>,
    pub last_props: FxHashMap<(u8, u8), String>,
    pub current_proxy: Option<u16>,
}

#[derive(Clone, Debug)]
pub struct MiBeaconDeviceKey {
    pub mac_str: String,
    pub key: Vec<u8>,
    pub model: String,
    pub last_values: FxHashMap<String, String>,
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
    pub did: String,
    pub mac: String,
    pub kind: String,
    pub siid: Option<u8>,
    pub piid: Option<u8>,
    pub eiid: Option<u8>,
    pub key: String,
    pub val_json: String,
    pub component: String,
    pub rssi: i16,
    pub proxy_id: String,
    pub nearest_proxy: Option<String>,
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

pub fn mac_str_to_u64(mac: &str) -> u64 {
    parse_mac_le(mac)
        .map(|le| {
            ((le[5] as u64) << 40)
                | ((le[4] as u64) << 32)
                | ((le[3] as u64) << 24)
                | ((le[2] as u64) << 16)
                | ((le[1] as u64) << 8)
                | (le[0] as u64)
        })
        .unwrap_or(0)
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
        EidVal::Str(s) => serde_json::to_string(s).unwrap_or_default(),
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
    mibeacon_keys: FxHashMap<u64, MiBeaconDeviceKey>,
    proxy_by_name: FxHashMap<String, u16>,
    proxies: Vec<ProxyState>,
    pub coalesce: Vec<(String, CoalescedEntry)>,
    total_adv_in: u64,
    mesh_ok: u64,
    foreign_nid_drops: u64,
    dirty_filtered: u64,
    sar_reassembled: u64,
    mibeacon_ok: u64,
    unique_events: u64,
    emitted_total: u64,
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
            coalesce: Vec::new(),
            total_adv_in: 0,
            mesh_ok: 0,
            foreign_nid_drops: 0,
            dirty_filtered: 0,
            sar_reassembled: 0,
            mibeacon_ok: 0,
            unique_events: 0,
            emitted_total: 0,
        }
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
        id
    }

    fn proxy_name(&self, id: u16) -> Option<&str> {
        self.proxies
            .get((id as usize).saturating_sub(1))
            .map(|p| p.name.as_str())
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
            nid,
            enc_key,
            priv_key,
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
        self.devices_by_addr.insert(
            pri_address,
            DeviceState {
                did: did.to_string(),
                mac_u64,
                dev_key: dk,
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
        let expanded = if bindkey.len() == 12 {
            expand_legacy_beaconkey(bindkey, true)?
        } else if bindkey.len() == 16 {
            bindkey.to_vec()
        } else {
            bail!("bindkey must be 12 or 16 bytes");
        };
        let mac_norm = format_mac_u64(mac_u64);
        self.pin_mac(mac_u64);
        self.invalidate_mac(mac_u64);
        self.mibeacon_keys.insert(
            mac_u64,
            MiBeaconDeviceKey {
                mac_str: mac_norm,
                key: expanded,
                model: model.to_string(),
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
        let Some(keys) = self.keys.clone() else {
            bail!("mesh keys not configured");
        };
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

        let enc_app = encrypt_access_payload(
            &keys.app_key,
            keys.iv_index,
            first_seq,
            keys.unicast_address,
            target_addr,
            &access_payload,
            0,
            false,
        );
        let segs = segment_access_pdu(Some(keys.aid), (first_seq & 0x1FFF) as u16, 0, &enc_app);
        let seg_count = u32::try_from(segs.len()).unwrap_or(u32::MAX);
        if seg_count == 0 || seg_count > 32 {
            bail!("invalid segment count {seg_count}");
        }
        let reserved_start = self.seq_window.reserve(seg_count)?;
        debug_assert_eq!(reserved_start, first_seq);

        let mut pdus = Vec::with_capacity(segs.len());
        for (i, seg) in segs.iter().enumerate() {
            let cur_seq = first_seq + (i as u32);
            let pdu = encrypt_network_pdu(
                keys.nid,
                &keys.enc_key,
                &keys.priv_key,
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
        self.total_adv_in += 1;
        let mut out = Vec::new();
        let pid = self.intern_proxy(proxy_name);

        if service_uuid == 0xFE95 {
            // Check MiBeacon registration BEFORE any dedup or replay mutation
            let Ok(prelim) = parse_mibeacon(raw_payload, None) else {
                // Allow fallback MAC when header omits explicit MAC bytes
                let fb_s = if mac_u64 != 0 {
                    Some(format_mac_u64(mac_u64))
                } else {
                    None
                };
                let Ok(fb_frame) = parse_mibeacon(raw_payload, fb_s.as_deref()) else {
                    return out;
                };
                return self.ingest_parsed_mibeacon(pid, proxy_name, fb_frame, rssi, raw_payload, now_ms);
            };
            return self.ingest_parsed_mibeacon(pid, proxy_name, prelim, rssi, raw_payload, now_ms);
        }

        // Default / 0x2A Mesh Network PDU path
        if raw_payload.len() < 14 {
            return out;
        }
        let Some(keys) = self.keys.clone() else {
            return out;
        };
        if (raw_payload[0] & 0x7F) != (keys.nid & 0x7F) {
            self.foreign_nid_drops += 1;
            return out;
        }
        let dedup_mac = if mac_u64 != 0 {
            mac_u64
        } else {
            u16::from_be_bytes([raw_payload[5], raw_payload[6]]) as u64
        };
        if !self
            .ble_engine
            .ingest_frame_and_check_new(pid, dedup_mac, raw_payload, rssi, now_ms)
        {
            return out;
        }

        let Some(net_dec) = decrypt_network_pdu(
            raw_payload,
            keys.nid,
            &keys.enc_key,
            &keys.priv_key,
            keys.iv_index,
            false,
        ) else {
            return out;
        };
        if net_dec.ctl || net_dec.transport_pdu.is_empty() {
            return out;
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
            return out;
        };
        if re.enc_access.len() > 15 {
            self.sar_reassembled += 1;
        }

        let access_plain = if let Some(expected_aid) = re.aid {
            if expected_aid != keys.aid {
                return out;
            }
            let Some(p) = decrypt_access_payload(
                &keys.app_key,
                re.iv_index,
                re.seq_auth,
                re.src,
                re.dst,
                &re.enc_access,
                re.szmic,
                false,
            ) else {
                return out;
            };
            p
        } else {
            let Some(dev) = self.devices_by_addr.get(&net_dec.src) else {
                return out;
            };
            let Some(dk) = dev.dev_key else {
                return out;
            };
            let Some(p) = decrypt_access_payload(
                &dk,
                re.iv_index,
                re.seq_auth,
                re.src,
                re.dst,
                &re.enc_access,
                re.szmic,
                true,
            ) else {
                return out;
            };
            p
        };

        self.mesh_ok += 1;
        self.unique_events += 1;
        let Some(decoded) = decode_access_message(net_dec.src, net_dec.dst, &access_plain) else {
            return out;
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
        let nearest = nearest_id.and_then(|nid| self.proxy_name(nid).map(ToString::to_string));

        let dev_did = self
            .devices_by_addr
            .get(&net_dec.src)
            .map(|d| d.did.clone())
            .unwrap_or_else(|| format!("0x{:04x}", net_dec.src));
        let mac_s = if dev_mac != 0 {
            format_mac_u64(dev_mac)
        } else {
            String::new()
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
                        let vj = miot_val_to_json(&mval);
                        let is_changed = if let Some(dev) = self.devices_by_addr.get_mut(&net_dec.src) {
                            let same = dev
                                .last_props
                                .get(&(siid, piid))
                                .map(|prev| prev == &vj)
                                .unwrap_or(false);
                            if !same {
                                dev.last_props.insert((siid, piid), vj.clone());
                            }
                            !same
                        } else {
                            true
                        };
                        if is_changed {
                            self.emitted_total += 1;
                            out.push(NativeMutation {
                                source: "mesh",
                                did: dev_did,
                                mac: mac_s,
                                kind: "prop".into(),
                                siid: Some(siid),
                                piid: Some(piid),
                                eiid: None,
                                key: format!("{siid}:{piid}"),
                                val_json: vj,
                                component: "miot".into(),
                                rssi,
                                proxy_id: proxy_name.to_string(),
                                nearest_proxy: nearest,
                            });
                        } else {
                            self.dirty_filtered += 1;
                        }
                    }
                }
            }
            "miot_event" => {
                self.emitted_total += 1;
                out.push(NativeMutation {
                    source: "mesh",
                    did: dev_did,
                    mac: mac_s,
                    kind: "event".into(),
                    siid: decoded.siid,
                    piid: None,
                    eiid: decoded.eiid,
                    key: format!("{}:e:{}", decoded.siid.unwrap_or(0), decoded.eiid.unwrap_or(0)),
                    val_json: serde_json::to_string(&decoded.data_hex.unwrap_or_default()).unwrap_or_default(),
                    component: "event".into(),
                    rssi,
                    proxy_id: proxy_name.to_string(),
                    nearest_proxy: nearest,
                });
            }
            "gen_onoff_status" => {
                let on = decoded.present_onoff.unwrap_or(0) != 0;
                let vj = if on { "true" } else { "false" }.to_string();
                let is_changed = if let Some(dev) = self.devices_by_addr.get_mut(&net_dec.src) {
                    let same = dev.last_props.get(&(2, 1)).map(|p| p == &vj).unwrap_or(false);
                    if !same {
                        dev.last_props.insert((2, 1), vj.clone());
                    }
                    !same
                } else {
                    true
                };
                if is_changed {
                    self.emitted_total += 1;
                    out.push(NativeMutation {
                        source: "mesh",
                        did: dev_did,
                        mac: mac_s,
                        kind: "sig".into(),
                        siid: Some(2),
                        piid: Some(1),
                        eiid: None,
                        key: "on".into(),
                        val_json: vj,
                        component: "sig".into(),
                        rssi,
                        proxy_id: proxy_name.to_string(),
                        nearest_proxy: nearest,
                    });
                } else {
                    self.dirty_filtered += 1;
                }
            }
            _ => {
                if let Some(json_s) = serde_json::to_string(&decoded).ok() {
                    self.emitted_total += 1;
                    out.push(NativeMutation {
                        source: "mesh",
                        did: dev_did,
                        mac: mac_s,
                        kind: decoded.kind,
                        siid: decoded.siid,
                        piid: decoded.piid,
                        eiid: decoded.eiid,
                        key: decoded.notify.unwrap_or_else(|| "sig".to_string()),
                        val_json: json_s,
                        component: "sig".into(),
                        rssi,
                        proxy_id: proxy_name.to_string(),
                        nearest_proxy: nearest,
                    });
                }
            }
        }

        out
    }

    fn ingest_parsed_mibeacon(
        &mut self,
        pid: u16,
        proxy_name: &str,
        frame: mesh_core::mibeacon::MiBeaconFrame,
        rssi: i16,
        raw_payload: &[u8],
        now_ms: u64,
    ) -> Vec<NativeMutation> {
        let mut out = Vec::new();
        let eff_mac = mac_str_to_u64(&frame.mac);
        let Some(mb_dev) = self.mibeacon_keys.get(&eff_mac).cloned() else {
            // Unregistered MiBeacon device: ignore without mutating dedup or replay windows
            return out;
        };
        if !self
            .ble_engine
            .ingest_frame_and_check_new(pid, eff_mac, raw_payload, rssi, now_ms)
        {
            return out;
        }
        if frame.encrypted && frame.has_object {
            let pre_cnt = extract_mibeacon_full_counter(&frame);
            if !self
                .mb_replay
                .should_decrypt(eff_mac, pre_cnt, now_ms, &frame.payload)
            {
                return out;
            }
        }
        let Ok((plain, full_cnt)) = decrypt_mibeacon_frame(&frame, &mb_dev.key) else {
            return out;
        };
        if frame.encrypted
            && frame.has_object
            && !self
                .mb_replay
                .commit(eff_mac, full_cnt, now_ms, &frame.payload)
        {
            return out;
        }
        self.mibeacon_ok += 1;
        self.unique_events += 1;

        let items: Vec<DecodedEidItem> = decode_mibeacon_payload(&plain, &mb_dev.model);
        let nearest_id = self
            .ble_engine
            .resolve_nearest_proxy(eff_mac, mb_dev.current_proxy, 5);
        let nearest = nearest_id.and_then(|nid| self.proxy_name(nid).map(ToString::to_string));

        if let Some(dev_entry) = self.mibeacon_keys.get_mut(&eff_mac) {
            dev_entry.current_proxy = nearest_id;
            for item in items {
                let vj = eid_val_to_json(&item.val);
                let is_event = item.key == "action"
                    || item.key == "lock_action"
                    || item.component == "event";
                if !is_event
                    && dev_entry
                        .last_values
                        .get(&item.key)
                        .map(|v| v == &vj)
                        .unwrap_or(false)
                {
                    self.dirty_filtered += 1;
                    continue;
                }
                dev_entry.last_values.insert(item.key.clone(), vj.clone());
                self.emitted_total += 1;
                out.push(NativeMutation {
                    source: "mibeacon",
                    did: format!("ble_{}", mb_dev.mac_str.replace(':', "").to_ascii_lowercase()),
                    mac: mb_dev.mac_str.clone(),
                    kind: if is_event {
                        "event".into()
                    } else {
                        "mibeacon".into()
                    },
                    siid: None,
                    piid: None,
                    eiid: None,
                    key: item.key,
                    val_json: vj,
                    component: item.component,
                    rssi,
                    proxy_id: proxy_name.to_string(),
                    nearest_proxy: nearest.clone(),
                });
            }
        }
        out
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
