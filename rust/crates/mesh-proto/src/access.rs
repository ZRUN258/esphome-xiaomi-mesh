//! SIG Mesh Access layer codecs (Generic OnOff/Level, Light Lightness/CTL/HSL,
//! Foundation Config) and Xiaomi Vendor Model `0x038F` MIoT-Spec property/event/action frames.

use mesh_core::crypto::rgb_to_hsl16;
use serde::Serialize;

pub const MIOT_TYPE_NUMBER: u8 = 0;
pub const MIOT_TYPE_BOOL: u8 = 1;
pub const MIOT_TYPE_FLOAT: u8 = 2;
pub const MIOT_TYPE_STRING: u8 = 3;

pub const OP_MIOT_GET: [u8; 3] = [0xC1, 0x8F, 0x03];
pub const OP_MIOT_SET: [u8; 3] = [0xC3, 0x8F, 0x03];
pub const OP_MIOT_SET_UNACK: [u8; 3] = [0xC4, 0x8F, 0x03];
pub const OP_MIOT_STATUS: u8 = 0xC5;
pub const OP_MIOT_ACTION_ACK: u8 = 0xC6;
pub const OP_MIOT_EVENT: u8 = 0xC8;
pub const OP_MIOT_ACTION: [u8; 3] = [0xCA, 0x8F, 0x03];
pub const OP_MIOT_EVENT_IND: u8 = 0xCB;
pub const OP_MIOT_INDICATION: u8 = 0xCE;
pub const OP_MIOT_INDICATION_ACK: [u8; 3] = [0xCF, 0x8F, 0x03];

#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(tag = "val_kind", content = "val")]
pub enum MiotValue {
    Bool(bool),
    UInt(u64),
    Int(i64),
    Float(f64),
    Str(String),
    Bytes(Vec<u8>),
}

/// Convert SIG Mesh `(hue16, sat16, light16)` into 8-bit `(r, g, b)` matching Python `colorsys.hls_to_rgb`.
pub fn hsl16_to_rgb(hue16: u16, sat16: u16, light16: u16) -> (u8, u8, u8) {
    let h = (hue16 as f64) / 65536.0;
    let s = (sat16 as f64) / 65535.0;
    let l = (light16 as f64) / 65535.0;

    let (r, g, b) = if s == 0.0 {
        (l, l, l)
    } else {
        let m2 = if l <= 0.5 {
            l * (1.0 + s)
        } else {
            l + s - (l * s)
        };
        let m1 = 2.0 * l - m2;
        fn v(m1: f64, m2: f64, hue: f64) -> f64 {
            let hue = hue.rem_euclid(1.0);
            if hue < 1.0 / 6.0 {
                m1 + (m2 - m1) * hue * 6.0
            } else if hue < 0.5 {
                m2
            } else if hue < 2.0 / 3.0 {
                m1 + (m2 - m1) * (2.0 / 3.0 - hue) * 6.0
            } else {
                m1
            }
        }
        (
            v(m1, m2, h + 1.0 / 3.0),
            v(m1, m2, h),
            v(m1, m2, h - 1.0 / 3.0),
        )
    };
    (
        ((r * 255.0).round() as i64).clamp(0, 255) as u8,
        ((g * 255.0).round() as i64).clamp(0, 255) as u8,
        ((b * 255.0).round() as i64).clamp(0, 255) as u8,
    )
}

#[inline]
pub fn rgb24_to_hsl16(rgb24: u32) -> (u16, u16, u16) {
    let v = rgb24 & 0xFF_FFFF;
    rgb_to_hsl16(((v >> 16) & 0xFF) as u8, ((v >> 8) & 0xFF) as u8, (v & 0xFF) as u8)
}

#[inline]
pub fn hsl16_to_rgb24(hue16: u16, sat16: u16, light16: u16) -> u32 {
    let (r, g, b) = hsl16_to_rgb(hue16, sat16, light16);
    ((r as u32) << 16) | ((g as u32) << 8) | (b as u32)
}

pub fn encode_hsl_set(lightness: u16, hue: u16, saturation: u16, tid: u8, ack: bool) -> Vec<u8> {
    let mut out = Vec::with_capacity(9);
    out.extend_from_slice(if ack { &[0x82, 0x76] } else { &[0x82, 0x77] });
    out.extend_from_slice(&lightness.to_le_bytes());
    out.extend_from_slice(&hue.to_le_bytes());
    out.extend_from_slice(&saturation.to_le_bytes());
    out.push(tid);
    out
}

pub fn encode_miot_value(fmt: &str, val: &MiotValue) -> Option<Vec<u8>> {
    let mut f = fmt.trim().to_ascii_lowercase();
    if f.is_empty() {
        f = match val {
            MiotValue::Bool(_) => "bool".to_string(),
            MiotValue::UInt(u) => {
                if *u <= 255 {
                    "uint8".to_string()
                } else if *u <= 65535 {
                    "uint16".to_string()
                } else {
                    "int32".to_string()
                }
            }
            MiotValue::Int(i) => {
                if (0..=255).contains(i) {
                    "uint8".to_string()
                } else if (0..=65535).contains(i) {
                    "uint16".to_string()
                } else {
                    "int32".to_string()
                }
            }
            MiotValue::Float(_) => "float".to_string(),
            MiotValue::Str(_) => "string".to_string(),
            MiotValue::Bytes(_) => "hex".to_string(),
        };
    }

    let as_i64 = |v: &MiotValue| -> Option<i64> {
        match v {
            MiotValue::Bool(b) => Some(i64::from(*b)),
            MiotValue::UInt(u) => i64::try_from(*u).ok(),
            MiotValue::Int(i) => Some(*i),
            MiotValue::Float(fv) => fv.is_finite().then_some(*fv as i64),
            MiotValue::Str(s) => s.trim().parse::<i64>().ok(),
            MiotValue::Bytes(_) => None,
        }
    };

    match f.as_str() {
        "bool" => {
            let b = match val {
                MiotValue::Bool(b) => *b,
                MiotValue::UInt(u) => *u != 0,
                MiotValue::Int(i) => *i != 0,
                MiotValue::Float(fv) => *fv != 0.0,
                MiotValue::Str(s) => matches!(s.trim().to_ascii_lowercase().as_str(), "1" | "true" | "on" | "yes"),
                MiotValue::Bytes(bs) => bs.first().copied().unwrap_or(0) != 0,
            };
            Some(vec![u8::from(b)])
        }
        "uint8" => Some(vec![as_i64(val)?.clamp(0, 255) as u8]),
        "int8" => Some((as_i64(val)?.clamp(-128, 127) as i8).to_le_bytes().to_vec()),
        "uint16" => Some((as_i64(val)?.clamp(0, 65535) as u16).to_le_bytes().to_vec()),
        "int16" => Some((as_i64(val)?.clamp(-32768, 32767) as i16).to_le_bytes().to_vec()),
        "uint32" => Some((as_i64(val)?.clamp(0, u32::MAX as i64) as u32).to_le_bytes().to_vec()),
        "int32" => Some((as_i64(val)?.clamp(i32::MIN as i64, i32::MAX as i64) as i32).to_le_bytes().to_vec()),
        "float" => {
            let fv = match val {
                MiotValue::Float(x) => *x as f32,
                MiotValue::UInt(u) => *u as f32,
                MiotValue::Int(i) => *i as f32,
                MiotValue::Bool(b) => if *b { 1.0 } else { 0.0 },
                MiotValue::Str(s) => s.trim().parse::<f32>().ok()?,
                MiotValue::Bytes(_) => return None,
            };
            if !fv.is_finite() {
                return None;
            }
            Some(fv.to_le_bytes().to_vec())
        }
        "string" => {
            let s = match val {
                MiotValue::Str(s) => s.clone(),
                MiotValue::UInt(u) => u.to_string(),
                MiotValue::Int(i) => i.to_string(),
                MiotValue::Float(fv) => fv.to_string(),
                MiotValue::Bool(b) => b.to_string(),
                MiotValue::Bytes(bs) => hex::encode(bs),
            };
            let b = s.as_bytes();
            Some(b[..b.len().min(64)].to_vec())
        }
        "hex" => {
            let b = match val {
                MiotValue::Bytes(bs) => bs.clone(),
                MiotValue::Str(s) => hex::decode(s.trim()).ok()?,
                _ => return None,
            };
            Some(b[..b.len().min(64)].to_vec())
        }
        _ => None,
    }
}

pub fn encode_miot_typed_value(fmt: &str, val: &MiotValue) -> Option<(Vec<u8>, u8)> {
    let mut f = fmt.trim().to_ascii_lowercase();
    if f.is_empty() {
        f = match val {
            MiotValue::Bool(_) => "bool".to_string(),
            MiotValue::UInt(_) => "uint32".to_string(),
            MiotValue::Int(i) => {
                if *i < 0 {
                    "int32".to_string()
                } else {
                    "uint32".to_string()
                }
            }
            MiotValue::Float(_) => "float".to_string(),
            _ => "string".to_string(),
        };
    }
    let as_i64 = |v: &MiotValue| -> Option<i64> {
        match v {
            MiotValue::Bool(b) => Some(i64::from(*b)),
            MiotValue::UInt(u) => i64::try_from(*u).ok(),
            MiotValue::Int(i) => Some(*i),
            MiotValue::Float(fv) => fv.is_finite().then_some(*fv as i64),
            MiotValue::Str(s) => s.trim().parse::<i64>().ok(),
            MiotValue::Bytes(_) => None,
        }
    };

    match f.as_str() {
        "bool" => {
            let b = match val {
                MiotValue::Bool(b) => *b,
                MiotValue::UInt(u) => *u != 0,
                MiotValue::Int(i) => *i != 0,
                MiotValue::Float(fv) => *fv != 0.0,
                MiotValue::Str(s) => matches!(s.trim().to_ascii_lowercase().as_str(), "1" | "true" | "on" | "yes"),
                MiotValue::Bytes(bs) => bs.first().copied().unwrap_or(0) != 0,
            };
            let v = if b { [1u8, 0, 0, 0] } else { [0u8, 0, 0, 0] };
            Some((v.to_vec(), MIOT_TYPE_BOOL))
        }
        "uint8" => {
            let v = as_i64(val)?.clamp(0, 255) as u32;
            Some((v.to_le_bytes().to_vec(), MIOT_TYPE_NUMBER))
        }
        "int8" => {
            let v = as_i64(val)?.clamp(-128, 127) as i32;
            Some((v.to_le_bytes().to_vec(), MIOT_TYPE_NUMBER))
        }
        "uint16" => {
            let v = as_i64(val)?.clamp(0, 65535) as u32;
            Some((v.to_le_bytes().to_vec(), MIOT_TYPE_NUMBER))
        }
        "int16" => {
            let v = as_i64(val)?.clamp(-32768, 32767) as i32;
            Some((v.to_le_bytes().to_vec(), MIOT_TYPE_NUMBER))
        }
        "uint32" => {
            let v = as_i64(val)?.clamp(0, u32::MAX as i64) as u32;
            Some((v.to_le_bytes().to_vec(), MIOT_TYPE_NUMBER))
        }
        "int32" => {
            let v = as_i64(val)?.clamp(i32::MIN as i64, i32::MAX as i64) as i32;
            Some((v.to_le_bytes().to_vec(), MIOT_TYPE_NUMBER))
        }
        "float" => {
            let fv = match val {
                MiotValue::Float(x) => *x as f32,
                MiotValue::UInt(u) => *u as f32,
                MiotValue::Int(i) => *i as f32,
                MiotValue::Bool(b) => if *b { 1.0 } else { 0.0 },
                MiotValue::Str(s) => s.trim().parse::<f32>().ok()?,
                MiotValue::Bytes(_) => return None,
            };
            if !fv.is_finite() {
                return None;
            }
            Some((fv.to_le_bytes().to_vec(), MIOT_TYPE_FLOAT))
        }
        "hex" => {
            let mut raw = match val {
                MiotValue::Bytes(bs) => bs[..bs.len().min(64)].to_vec(),
                MiotValue::Str(s) => {
                    let bs = hex::decode(s.trim()).ok()?;
                    bs[..bs.len().min(64)].to_vec()
                }
                _ => return None,
            };
            if raw.len() < 4 {
                raw.resize(4, 0);
            }
            Some((raw, MIOT_TYPE_STRING))
        }
        _ => {
            let s = match val {
                MiotValue::Str(s) => s.clone(),
                MiotValue::UInt(u) => u.to_string(),
                MiotValue::Int(i) => i.to_string(),
                MiotValue::Float(fv) => fv.to_string(),
                MiotValue::Bool(b) => b.to_string(),
                MiotValue::Bytes(bs) => hex::encode(bs),
            };
            let b = s.as_bytes();
            let mut raw = b[..b.len().min(64)].to_vec();
            if raw.len() < 4 {
                raw.resize(4, 0);
            }
            Some((raw, MIOT_TYPE_STRING))
        }
    }
}

pub fn decode_miot_value(fmt: &str, raw: &[u8], miot_type: Option<u8>, strict_len: bool) -> Option<MiotValue> {
    if raw.is_empty() {
        return None;
    }
    let mut f = fmt.trim().to_ascii_lowercase();
    if f.is_empty() {
        if let Some(mt) = miot_type {
            f = match mt {
                MIOT_TYPE_BOOL => "bool".to_string(),
                MIOT_TYPE_FLOAT => "float".to_string(),
                MIOT_TYPE_STRING => "string".to_string(),
                MIOT_TYPE_NUMBER if raw.len() >= 4 => "uint32".to_string(),
                _ => String::new(),
            };
        }
    }

    match f.as_str() {
        "bool" => return Some(MiotValue::Bool(raw[0] != 0)),
        "uint8" => {
            if !raw.is_empty() {
                return Some(MiotValue::UInt(raw[0] as u64));
            }
        }
        "int8" => {
            if !raw.is_empty() {
                return Some(MiotValue::Int((raw[0] as i8) as i64));
            }
        }
        "uint16" => {
            if raw.len() >= 2 {
                return Some(MiotValue::UInt(u16::from_le_bytes([raw[0], raw[1]]) as u64));
            } else if strict_len {
                return None;
            }
        }
        "int16" => {
            if raw.len() >= 2 {
                return Some(MiotValue::Int(i16::from_le_bytes([raw[0], raw[1]]) as i64));
            } else if strict_len {
                return None;
            }
        }
        "uint32" => {
            if raw.len() >= 4 {
                return Some(MiotValue::UInt(u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]) as u64));
            } else if strict_len {
                return None;
            }
        }
        "int32" => {
            if raw.len() >= 4 {
                return Some(MiotValue::Int(i32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]) as i64));
            } else if strict_len {
                return None;
            }
        }
        "float" => {
            if raw.len() >= 4 {
                let fv = f32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]) as f64;
                if fv.is_finite() {
                    return Some(MiotValue::Float((fv * 10_000.0).round() / 10_000.0));
                }
                return None;
            } else if strict_len {
                return None;
            }
        }
        "string" => {
            let s = String::from_utf8_lossy(raw).trim_end_matches('\0').to_string();
            return Some(MiotValue::Str(s));
        }
        "hex" => {
            return Some(MiotValue::Str(hex::encode(raw)));
        }
        _ => {}
    }

    match raw.len() {
        1 => Some(MiotValue::UInt(raw[0] as u64)),
        2 => Some(MiotValue::UInt(u16::from_le_bytes([raw[0], raw[1]]) as u64)),
        4 => Some(MiotValue::UInt(u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]) as u64)),
        _ => Some(MiotValue::Str(hex::encode(raw))),
    }
}

pub fn encode_miot_get_property(siid: u8, piid: u8) -> Vec<u8> {
    vec![OP_MIOT_GET[0], OP_MIOT_GET[1], OP_MIOT_GET[2], siid, piid]
}

pub fn encode_miot_set_property(
    siid: u8,
    piid: u8,
    value: &[u8],
    ack: bool,
    tid: Option<u8>,
    miot_type: Option<u8>,
    pad_to_4: bool,
    omit_tail_when_no_tid: bool,
) -> Vec<u8> {
    let op = if ack { OP_MIOT_SET } else { OP_MIOT_SET_UNACK };
    let mut val = value.to_vec();
    if pad_to_4 && val.len() < 4 {
        val.resize(4, 0);
    }
    let mut out = Vec::with_capacity(7 + val.len());
    out.extend_from_slice(&op);
    out.push(siid);
    out.push(piid);
    out.extend_from_slice(&val);
    match miot_type {
        None => {
            if let Some(t) = tid {
                out.push(t);
            }
        }
        Some(mt) => {
            if !(tid.is_none() && val.len() == 4 && pad_to_4 && omit_tail_when_no_tid) {
                out.push(tid.unwrap_or(0));
                out.push(mt & 0x03);
            }
        }
    }
    out
}

pub fn encode_miot_action(siid: u8, aiid: u8, tid: u8, in_bytes: &[u8], tid_after: bool) -> Vec<u8> {
    let mut out = Vec::with_capacity(6 + in_bytes.len());
    out.extend_from_slice(&OP_MIOT_ACTION);
    out.push(siid);
    out.push(aiid);
    if tid_after {
        out.extend_from_slice(in_bytes);
        out.push(tid);
    } else {
        out.push(tid);
        out.extend_from_slice(in_bytes);
    }
    out
}

pub fn pack_two_key_indexes(first: u16, second: u16) -> [u8; 3] {
    let a = first & 0x0FFF;
    let b = second & 0x0FFF;
    [
        (a & 0xFF) as u8,
        (((a >> 8) & 0x0F) | ((b & 0x0F) << 4)) as u8,
        ((b >> 4) & 0xFF) as u8,
    ]
}

pub fn encode_config_composition_data_get(page: u8) -> Vec<u8> {
    vec![0x80, 0x08, page]
}

pub fn encode_config_appkey_add(app_key: &[u8; 16], net_key_idx: u16, app_key_idx: u16) -> Vec<u8> {
    let mut out = Vec::with_capacity(20);
    out.push(0x00);
    out.extend_from_slice(&pack_two_key_indexes(net_key_idx, app_key_idx));
    out.extend_from_slice(app_key);
    out
}

pub fn encode_config_model_app_bind(
    elem_addr: u16,
    model_id: u16,
    app_key_idx: u16,
    company_id: Option<u16>,
) -> Vec<u8> {
    let mut out = Vec::with_capacity(10);
    out.extend_from_slice(&[0x80, 0x3D]);
    out.extend_from_slice(&(elem_addr & 0x7FFF).to_le_bytes());
    out.extend_from_slice(&(app_key_idx & 0x0FFF).to_le_bytes());
    if let Some(cid) = company_id {
        out.extend_from_slice(&cid.to_le_bytes());
        out.extend_from_slice(&model_id.to_le_bytes());
    } else {
        out.extend_from_slice(&model_id.to_le_bytes());
    }
    out
}

#[derive(Debug, Clone, Serialize)]
pub struct CompElement {
    pub loc: u16,
    pub sig_models: Vec<u16>,
    pub vendor_models: Vec<(u16, u16)>,
}

#[derive(Debug, Clone, Serialize)]
pub struct CompositionDataPage0 {
    pub cid: u16,
    pub pid: u16,
    pub vid: u16,
    pub crpl: u16,
    pub features: u16,
    pub elements: Vec<CompElement>,
    pub inferred_category: String,
}

pub fn parse_composition_data_page0(data: &[u8]) -> Option<CompositionDataPage0> {
    if data.len() < 10 {
        return None;
    }
    let cid = u16::from_le_bytes([data[0], data[1]]);
    let pid = u16::from_le_bytes([data[2], data[3]]);
    let vid = u16::from_le_bytes([data[4], data[5]]);
    let crpl = u16::from_le_bytes([data[6], data[7]]);
    let features = u16::from_le_bytes([data[8], data[9]]);
    let mut pos = 10usize;
    let mut elements = Vec::new();
    let mut has_hsl = false;
    let mut has_ctl = false;
    let mut has_lightness = false;

    while pos + 4 <= data.len() {
        let loc = u16::from_le_bytes([data[pos], data[pos + 1]]);
        let num_s = data[pos + 2] as usize;
        let num_v = data[pos + 3] as usize;
        pos += 4;
        if pos + num_s * 2 + num_v * 4 > data.len() {
            break;
        }
        let mut sig_models = Vec::with_capacity(num_s);
        for _ in 0..num_s {
            let mid = u16::from_le_bytes([data[pos], data[pos + 1]]);
            pos += 2;
            if mid == 0x1307 {
                has_hsl = true;
            } else if mid == 0x1303 || mid == 0x1306 {
                has_ctl = true;
            } else if mid == 0x1300 {
                has_lightness = true;
            }
            sig_models.push(mid);
        }
        let mut vendor_models = Vec::with_capacity(num_v);
        for _ in 0..num_v {
            let vcid = u16::from_le_bytes([data[pos], data[pos + 1]]);
            let vmid = u16::from_le_bytes([data[pos + 2], data[pos + 3]]);
            pos += 4;
            vendor_models.push((vcid, vmid));
        }
        elements.push(CompElement {
            loc,
            sig_models,
            vendor_models,
        });
    }

    let inferred_category = if has_hsl {
        "rgb_light"
    } else if has_ctl {
        "cct_light"
    } else if has_lightness {
        "light"
    } else {
        "switch"
    }
    .to_string();

    Some(CompositionDataPage0 {
        cid,
        pid,
        vid,
        crpl,
        features,
        elements,
        inferred_category,
    })
}

#[derive(Debug, Clone, Serialize)]
pub struct DecodedAccessMessage {
    pub kind: String,
    pub notify: Option<String>,
    pub src: u16,
    pub dst: u16,
    pub siid: Option<u8>,
    pub piid: Option<u8>,
    pub aiid: Option<u8>,
    pub eiid: Option<u8>,
    pub tid: Option<u8>,
    pub miot_type: Option<u8>,
    pub raw_data: Option<Vec<u8>>,
    pub raw_params: Option<Vec<u8>>,
    pub indication: bool,
    pub data_hex: Option<String>,
    pub opcode: Option<String>,
    pub present_onoff: Option<u8>,
    pub target_onoff: Option<u8>,
    pub remaining_time: Option<u8>,
    pub present_level: Option<i16>,
    pub present_lightness: Option<u16>,
    pub target_lightness: Option<u16>,
    pub present_temperature: Option<u16>,
    pub target_temperature: Option<u16>,
    pub delta_uv: Option<i16>,
    pub target_delta_uv: Option<i16>,
    pub present_hue: Option<u16>,
    pub present_saturation: Option<u16>,
    pub rgb24: Option<u32>,
    pub cfg_status: Option<u8>,
    pub elem_addr: Option<u16>,
    pub app_key_idx: Option<u16>,
    pub company_id: Option<u16>,
    pub model_id: Option<u16>,
    pub indexes_hex: Option<String>,
    pub page: Option<u8>,
    pub composition: Option<CompositionDataPage0>,
}

impl DecodedAccessMessage {
    fn base(kind: &str, src: u16, dst: u16) -> Self {
        Self {
            kind: kind.to_string(),
            notify: None,
            src,
            dst,
            siid: None,
            piid: None,
            aiid: None,
            eiid: None,
            tid: None,
            miot_type: None,
            raw_data: None,
            raw_params: None,
            indication: false,
            data_hex: None,
            opcode: None,
            present_onoff: None,
            target_onoff: None,
            remaining_time: None,
            present_level: None,
            present_lightness: None,
            target_lightness: None,
            present_temperature: None,
            target_temperature: None,
            delta_uv: None,
            target_delta_uv: None,
            present_hue: None,
            present_saturation: None,
            rgb24: None,
            cfg_status: None,
            elem_addr: None,
            app_key_idx: None,
            company_id: None,
            model_id: None,
            indexes_hex: None,
            page: None,
            composition: None,
        }
    }
}

pub fn decode_access_message(src: u16, dst: u16, access: &[u8]) -> Option<DecodedAccessMessage> {
    if access.is_empty() {
        return None;
    }
    let b0 = access[0];
    if (b0 & 0xC0) == 0xC0 && access.len() >= 3 && access[1] == 0x8F && access[2] == 0x03 {
        let params = &access[3..];
        if (b0 == OP_MIOT_STATUS || b0 == OP_MIOT_INDICATION) && params.len() >= 2 {
            let is_typed8 = params.len() == 8
                && matches!(params[7], MIOT_TYPE_NUMBER | MIOT_TYPE_BOOL | MIOT_TYPE_FLOAT);
            let mut m = DecodedAccessMessage::base("miot_status", src, dst);
            m.notify = Some("C5".to_string());
            m.siid = Some(params[0]);
            m.piid = Some(params[1]);
            m.raw_data = Some(if is_typed8 {
                params[2..6].to_vec()
            } else {
                params[2..].to_vec()
            });
            if is_typed8 {
                m.tid = Some(params[6]);
                m.miot_type = Some(params[7]);
            }
            if b0 == OP_MIOT_INDICATION {
                m.indication = true;
                m.raw_params = Some(params[..8.min(params.len())].to_vec());
            }
            return Some(m);
        }
        if (b0 == OP_MIOT_EVENT || b0 == OP_MIOT_EVENT_IND) && params.len() >= 2 {
            let mut m = DecodedAccessMessage::base("miot_event", src, dst);
            m.notify = Some(format!("{b0:02X}"));
            m.siid = Some(params[0]);
            m.eiid = Some(params[1]);
            m.data_hex = Some(hex::encode(&params[2..]));
            return Some(m);
        }
        if b0 == OP_MIOT_ACTION_ACK && params.len() >= 2 {
            let mut m = DecodedAccessMessage::base("miot_action_ack", src, dst);
            m.notify = Some("C6".to_string());
            m.siid = Some(params[0]);
            m.aiid = Some(params[1]);
            m.data_hex = Some(hex::encode(&params[2..]));
            return Some(m);
        }
        let mut m = DecodedAccessMessage::base("miot_vendor", src, dst);
        m.opcode = Some(hex::encode(&access[..3]));
        m.data_hex = Some(hex::encode(params));
        return Some(m);
    }

    if (b0 & 0xC0) == 0xC0 && access.len() >= 3 {
        let mut m = DecodedAccessMessage::base("vendor_3b", src, dst);
        m.opcode = Some(hex::encode(&access[..3]));
        m.data_hex = Some(hex::encode(&access[3..]));
        return Some(m);
    }

    if (b0 & 0xC0) == 0x80 && access.len() >= 2 {
        let op2 = &access[..2];
        let params = &access[2..];
        match op2 {
            [0x80, 0x03] if params.len() >= 4 => {
                let mut m = DecodedAccessMessage::base("cfg_appkey_status", src, dst);
                m.cfg_status = Some(params[0]);
                m.indexes_hex = Some(hex::encode(&params[1..4]));
                return Some(m);
            }
            [0x80, 0x3E] if params.len() >= 7 => {
                let mut m = DecodedAccessMessage::base("cfg_model_app_status", src, dst);
                m.cfg_status = Some(params[0]);
                m.elem_addr = Some(u16::from_le_bytes([params[1], params[2]]));
                m.app_key_idx = Some(u16::from_le_bytes([params[3], params[4]]));
                let mr = &params[5..];
                if mr.len() >= 4 {
                    m.company_id = Some(u16::from_le_bytes([mr[0], mr[1]]));
                    m.model_id = Some(u16::from_le_bytes([mr[2], mr[3]]));
                } else if mr.len() >= 2 {
                    m.model_id = Some(u16::from_le_bytes([mr[0], mr[1]]));
                }
                return Some(m);
            }
            [0x80, 0x4A] => {
                return Some(DecodedAccessMessage::base("cfg_node_reset_status", src, dst));
            }
            [0x82, 0x04] if !params.is_empty() => {
                let mut m = DecodedAccessMessage::base("gen_onoff_status", src, dst);
                m.notify = Some("8204".to_string());
                m.present_onoff = Some(u8::from(params[0] != 0));
                if params.len() >= 3 {
                    m.target_onoff = Some(u8::from(params[1] != 0));
                    m.remaining_time = Some(params[2]);
                }
                return Some(m);
            }
            [0x82, 0x08] if params.len() >= 2 => {
                let mut m = DecodedAccessMessage::base("gen_level_status", src, dst);
                m.notify = Some("8208".to_string());
                m.present_level = Some(i16::from_le_bytes([params[0], params[1]]));
                return Some(m);
            }
            [0x82, 0x4E] if params.len() >= 2 => {
                let mut m = DecodedAccessMessage::base("lightness_status", src, dst);
                m.notify = Some("824E".to_string());
                m.present_lightness = Some(u16::from_le_bytes([params[0], params[1]]));
                if params.len() >= 5 {
                    m.target_lightness = Some(u16::from_le_bytes([params[2], params[3]]));
                    m.remaining_time = Some(params[4]);
                }
                return Some(m);
            }
            [0x82, 0x60] if params.len() >= 4 => {
                let mut m = DecodedAccessMessage::base("ctl_status", src, dst);
                m.notify = Some("8260".to_string());
                m.present_lightness = Some(u16::from_le_bytes([params[0], params[1]]));
                m.present_temperature = Some(u16::from_le_bytes([params[2], params[3]]));
                if params.len() >= 9 {
                    m.target_lightness = Some(u16::from_le_bytes([params[4], params[5]]));
                    m.target_temperature = Some(u16::from_le_bytes([params[6], params[7]]));
                    m.remaining_time = Some(params[8]);
                }
                return Some(m);
            }
            [0x82, 0x66] if params.len() >= 2 => {
                let mut m = DecodedAccessMessage::base("ctl_temp_status", src, dst);
                m.notify = Some("8266".to_string());
                m.present_temperature = Some(u16::from_le_bytes([params[0], params[1]]));
                if params.len() >= 4 {
                    m.delta_uv = Some(i16::from_le_bytes([params[2], params[3]]));
                }
                if params.len() >= 9 {
                    m.target_temperature = Some(u16::from_le_bytes([params[4], params[5]]));
                    m.target_delta_uv = Some(i16::from_le_bytes([params[6], params[7]]));
                    m.remaining_time = Some(params[8]);
                }
                return Some(m);
            }
            [0x82, 0x78] if params.len() >= 6 => {
                let lightness = u16::from_le_bytes([params[0], params[1]]);
                let hue = u16::from_le_bytes([params[2], params[3]]);
                let sat = u16::from_le_bytes([params[4], params[5]]);
                let eff_l = if lightness > 0 && lightness < 65535 { lightness } else { 32768 };
                let rgb24 = hsl16_to_rgb24(hue, sat, eff_l);
                let mut m = DecodedAccessMessage::base("light_hsl_status", src, dst);
                m.notify = Some("8278".to_string());
                m.present_lightness = Some(lightness);
                m.present_hue = Some(hue);
                m.present_saturation = Some(sat);
                m.rgb24 = Some(rgb24);
                if params.len() >= 7 {
                    m.remaining_time = Some(params[6]);
                }
                return Some(m);
            }
            _ => {
                let mut m = DecodedAccessMessage::base("sig_2b", src, dst);
                m.opcode = Some(hex::encode(op2));
                m.data_hex = Some(hex::encode(params));
                return Some(m);
            }
        }
    }

    if b0 == 0x02 && access.len() >= 12 {
        let page = access[1];
        let mut m = DecodedAccessMessage::base("cfg_composition_data_status", src, dst);
        m.page = Some(page);
        m.data_hex = Some(hex::encode(&access[2..]));
        if page == 0 {
            m.composition = parse_composition_data_page0(&access[2..]);
        }
        return Some(m);
    }

    let mut m = DecodedAccessMessage::base("sig_1b", src, dst);
    m.opcode = Some(format!("{b0:02x}"));
    m.data_hex = Some(hex::encode(&access[1..]));
    Some(m)
}
