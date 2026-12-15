//! Semantic MiBeacon v2-v5 EID decoder, replay protection window, and raw BLE AD parser
//! layered cleanly over `smarthome-core::mesh-core::{mibeacon, esphome}`.

pub use mesh_core::esphome::{decode_esphome_raw_advs, has_relevant_ble_ad, EspHomeRawAdv};
pub use mesh_core::mibeacon::{
    build_mibeacon_v2_nonce, build_mibeacon_v4_nonce, decrypt_mibeacon_frame,
    decrypt_mibeacon_ref_with_cipher, expand_legacy_beaconkey, extract_fe95_dedup_fields,
    extract_mibeacon_full_counter, extract_mibeacon_full_counter_ref, is_placeholder_beaconkey,
    mac_le_to_u64, parse_beaconkey_hex, parse_mac_le, parse_mac_u64, parse_mibeacon,
    parse_mibeacon_objects, parse_mibeacon_objects_ref, parse_mibeacon_ref, u64_to_mac_le,
    MiBeaconDedupFields, MiBeaconFrame, MiBeaconFrameRef, MiBeaconObject, MiBeaconReplayWindow,
    LEGACY_MIBEACON_KEY_PAD,
};

use serde::Serialize;
use smallvec::SmallVec;
use std::borrow::Cow;

const MIOT_TS_MIN: u32 = 1_500_000_000;
const MIOT_TS_MAX: u32 = 2_500_000_000;

#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(tag = "k", content = "v")]
pub enum EidVal {
    Str(Cow<'static, str>),
    Int(i64),
    Float(f64),
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct DecodedEidItem {
    pub key: &'static str,
    pub val: EidVal,
    pub component: &'static str,
    pub meta_kind: &'static str,
}

#[inline]
fn push_str(
    out: &mut SmallVec<[DecodedEidItem; 4]>,
    key: &'static str,
    v: impl Into<Cow<'static, str>>,
    comp: &'static str,
    meta: &'static str,
) {
    out.push(DecodedEidItem {
        key,
        val: EidVal::Str(v.into()),
        component: comp,
        meta_kind: meta,
    });
}

#[inline]
fn push_int(
    out: &mut SmallVec<[DecodedEidItem; 4]>,
    key: &'static str,
    v: i64,
    comp: &'static str,
    meta: &'static str,
) {
    out.push(DecodedEidItem {
        key,
        val: EidVal::Int(v),
        component: comp,
        meta_kind: meta,
    });
}

#[inline]
fn push_float(
    out: &mut SmallVec<[DecodedEidItem; 4]>,
    key: &'static str,
    v: f64,
    comp: &'static str,
    meta: &'static str,
) {
    out.push(DecodedEidItem {
        key,
        val: EidVal::Float(v),
        component: comp,
        meta_kind: meta,
    });
}

fn round_digits(val: f64, digits: u32) -> f64 {
    if digits == 0 {
        val.round()
    } else {
        let p = 10f64.powi(digits as i32);
        (val * p).round() / p
    }
}

fn emit_temp(out: &mut SmallVec<[DecodedEidItem; 4]>, raw_t: f64, digits: u32) {
    if raw_t.is_finite() {
        let t = round_digits(raw_t, digits);
        if (-60.0..=125.0).contains(&t) {
            push_float(out, "temperature", t, "sensor", "temp");
        }
    }
}

fn emit_hum(out: &mut SmallVec<[DecodedEidItem; 4]>, raw_h: f64, digits: u32) {
    if raw_h.is_finite() {
        let h = if digits > 0 { round_digits(raw_h, digits) } else { raw_h };
        if (0.0..=100.0).contains(&h) {
            push_float(out, "humidity", h, "sensor", "hum");
        }
    }
}

fn emit_bat(out: &mut SmallVec<[DecodedEidItem; 4]>, val: u8) {
    push_int(out, "battery", val.min(100) as i64, "sensor", "bat");
}

fn emit_lux(out: &mut SmallVec<[DecodedEidItem; 4]>, raw_l: f64, digits: u32) {
    if raw_l.is_finite() {
        let lx = if digits > 0 { round_digits(raw_l, digits) } else { raw_l };
        if (0.0..=200_000.0).contains(&lx) {
            push_float(out, "illuminance", lx, "sensor", "lux");
        }
    }
}

#[inline]
fn u24_le(b: &[u8]) -> u32 {
    (b[0] as u32) | ((b[1] as u32) << 8) | ((b[2] as u32) << 16)
}

#[inline]
fn f32_le(b: &[u8]) -> f64 {
    f32::from_le_bytes([b[0], b[1], b[2], b[3]]) as f64
}

#[inline]
fn unpack_uint_le_strict(b: &[u8]) -> Option<u32> {
    match b.len() {
        4 => Some(u32::from_le_bytes([b[0], b[1], b[2], b[3]])),
        2 => Some(u16::from_le_bytes([b[0], b[1]]) as u32),
        1 => Some(b[0] as u32),
        _ => None,
    }
}

fn lock_action_name(code: u8) -> Option<&'static str> {
    match code {
        0 => Some("unlock_outside"),
        1 => Some("lock"),
        2 => Some("anti_lock_on"),
        3 => Some("anti_lock_off"),
        4 => Some("unlock_inside"),
        5 => Some("lock_inside"),
        6 => Some("child_lock_on"),
        7 => Some("child_lock_off"),
        8 => Some("lock_outside"),
        15 => Some("abnormal"),
        _ => None,
    }
}

fn lock_method_name(code: u8) -> Option<&'static str> {
    match code {
        0 => Some("bluetooth"),
        1 => Some("password"),
        2 => Some("biometrics"),
        3 => Some("key"),
        4 => Some("turntable"),
        5 => Some("nfc"),
        6 => Some("one_time_password"),
        7 => Some("two_step"),
        8 => Some("coercion"),
        9 => Some("manual"),
        10 => Some("automatic"),
        15 => Some("abnormal"),
        _ => None,
    }
}

fn fingerprint_res_name(code: u8) -> Option<&'static str> {
    match code {
        0 => Some("match_successful"),
        1 => Some("match_failed"),
        2 => Some("timeout"),
        3 => Some("low_quality"),
        4 => Some("insufficient_area"),
        5 => Some("skin_too_dry"),
        6 => Some("skin_too_wet"),
        _ => None,
    }
}

fn es5b_event_name(code: u8) -> Option<&'static str> {
    match code {
        0 => Some("device_reset"),
        1 => Some("off_light_leave"),
        2 => Some("off_light_leave_exit"),
        3 => Some("off_light_sleep"),
        4 => Some("off_light_sleep_exit"),
        5 => Some("radar_noise_minor"),
        6 => Some("radar_noise_critical"),
        7 => Some("radar_noise_normal"),
        8 => Some("radar_noise_error"),
        _ => None,
    }
}

fn miot_std_action(a: u8) -> Option<&'static str> {
    match a {
        1 => Some("lock"),
        2 => Some("unlock"),
        3 => Some("lock_outside"),
        4 => Some("lock_inside"),
        5 => Some("release_lock_inside"),
        6 => Some("child_lock_on"),
        7 => Some("child_lock_off"),
        8 => Some("away_mode_on"),
        9 => Some("away_mode_off"),
        10 | 12 => Some("add_key"),
        11 | 13 => Some("delete_key"),
        14 => Some("cancel_share"),
        _ => None,
    }
}

fn miot_v2_action(a: u8) -> Option<&'static str> {
    match a {
        1 => Some("lock"),
        2 => Some("unlock"),
        3 => Some("lock_inside"),
        4 => Some("release_lock_inside"),
        5 => Some("child_lock_on"),
        6 => Some("child_lock_off"),
        7 => Some("away_mode_on"),
        8 => Some("away_mode_off"),
        9 => Some("close_door"),
        10 => Some("child_and_inside_lock_on"),
        11 => Some("child_and_inside_lock_off"),
        _ => None,
    }
}

fn miot_4cs_action(a: u8) -> Option<&'static str> {
    match a {
        2 => Some("unlock"),
        7 => Some("away_mode_on"),
        8 => Some("away_mode_off"),
        _ => None,
    }
}

fn miot_std_method(m: u8) -> Option<&'static str> {
    match m {
        1 => Some("mobile"),
        2 => Some("fingerprint"),
        3 => Some("password"),
        4 => Some("nfc"),
        5 => Some("face"),
        6 => Some("finger_vein"),
        7 => Some("palm_print"),
        8 => Some("key"),
        9 => Some("one_time_password"),
        10 => Some("periodic_password"),
        11 => Some("homekit"),
        12 => Some("coerce"),
        13 => Some("two_step_verification"),
        14 => Some("turntable"),
        15 => Some("manual"),
        16 => Some("auto"),
        20 => Some("member"),
        _ => None,
    }
}

fn miot_v2_method(m: u8) -> Option<&'static str> {
    match m {
        1 => Some("mobile"),
        2 => Some("fingerprint"),
        3 => Some("password"),
        4 => Some("nfc"),
        5 => Some("key"),
        6 => Some("one_time_password"),
        7 => Some("periodic_password"),
        8 => Some("coerce"),
        9 => Some("button_unlock_inside"),
        11 => Some("face"),
        12 => Some("palm_print"),
        13 => Some("remote"),
        _ => None,
    }
}

fn miot_4cs_method(m: u8) -> Option<&'static str> {
    match m {
        1 => Some("mobile"),
        2 => Some("fingerprint"),
        3 => Some("password"),
        4 => Some("nfc"),
        7 => Some("one_time_password"),
        8 => Some("periodic_password"),
        9 => Some("coerce"),
        11 => Some("manual"),
        15 => Some("remote"),
        16 => Some("wechat"),
        18 => Some("temp_passcode"),
        _ => None,
    }
}

fn miot_std_error(e: u8) -> Option<&'static str> {
    Some(match e {
        1 => "frequent_unlock_failed",
        2 => "frequent_password_failed",
        3 => "frequent_fingerprint_failed",
        4 => "frequent_nfc_failed",
        5 => "frequent_face_failed",
        6 => "frequent_palm_vein_failed",
        7 => "frequent_finger_vein_failed",
        8 => "frequent_key_failed",
        9 => "lock_damaged",
        10 => "locked_from_outside_timeout",
        11 => "away_mode_unlock",
        12 => "lock_reset",
        13 => "key_left_unremoved",
        14 => "frequent_unlock_error",
        15 => "doorbell_pressed",
        16 => "timeout_not_locked",
        17 => "bolt_stuck_unlock",
        18 => "bolt_stuck_lock",
        19 => "battery_low",
        20 => "battery_depleted",
        21 => "sub_battery_low",
        22 => "sub_battery_depleted",
        23 => "door_left_open",
        24 => "door_ajar",
        25 => "door_forced_open",
        26 => "small_battery_depleted",
        27 => "small_battery_depleted_large_low",
        28 => "large_battery_depleted",
        29 => "large_battery_depleted_small_low",
        30 => "large_battery_removed",
        31 => "large_battery_installed",
        32 => "small_battery_removed",
        33 => "small_battery_installed",
        34 => "battery_low_cat_eye_suspended",
        35 => "ultrasonic_sensitivity_decreased",
        _ => return None,
    })
}

fn miot_v2_error(e: u8) -> Option<&'static str> {
    Some(match e {
        1 => "frequent_unlock_failed",
        2 => "lock_damaged",
        3 => "lock_reset",
        4 => "battery_low",
        5 => "battery_depleted",
        6 => "unlock_inside_after_away",
        7 => "door_ajar",
        9 => "door_left_open",
        10 => "door_closed_after_ajar",
        11 => "door_not_closed",
        12 => "unlock_exception",
        13 => "battery_overheat",
        14 => "camera_battery_low",
        15 => "camera_battery_depleted",
        16 => "lithium_battery_overheat",
        19 => "lithium_battery_removed",
        20 => "aa_battery_removed",
        21 => "lithium_battery_installed",
        22 => "aa_battery_installed",
        23 => "lithium_battery_temp_normal",
        _ => return None,
    })
}

fn miot_oms_error(e: u8) -> Option<&'static str> {
    match e {
        23 => Some("door_ajar"),
        24 => Some("door_left_open"),
        25 => Some("unlock_inside_after_away"),
        _ => miot_std_error(e),
    }
}

#[inline]
fn starts_with_ignore_ascii_case(haystack: &str, prefix: &str) -> bool {
    haystack
        .get(..prefix.len())
        .is_some_and(|p| p.eq_ignore_ascii_case(prefix))
}

fn is_xiaomi_v2_lock(model: &str) -> bool {
    let m = model.trim();
    starts_with_ignore_ascii_case(m, "xiaomi.lock.") && !starts_with_ignore_ascii_case(m, "xiaomi.lock.4cs")
}

fn is_loock_lock(model: &str) -> bool {
    starts_with_ignore_ascii_case(model.trim(), "loock.lock.")
}

fn emit_miot_lock_fields(
    out: &mut SmallVec<[DecodedEidItem; 4]>,
    action: u8,
    method: u8,
    position: u8,
    op_id: u16,
    schema: u8, // 0=std, 1=v2, 2=4cs
) {
    let pos_name = match position {
        1 => Some("indoor"),
        2 => Some("outdoor"),
        3 => Some("unknown"),
        _ => None,
    };
    let mut act_name = match schema {
        1 => miot_v2_action(action),
        2 => miot_4cs_action(action),
        _ => miot_std_action(action),
    };
    if action == 2 {
        if pos_name == Some("outdoor") {
            act_name = Some("unlock_outside");
        } else if pos_name == Some("indoor") {
            act_name = Some("unlock_inside");
        }
    }
    let method_name = match schema {
        1 => miot_v2_method(method),
        2 => miot_4cs_method(method),
        _ => miot_std_method(method),
    };

    match act_name {
        Some(n) => push_str(out, "lock_action", n, "sensor", "lock_info"),
        None => push_int(out, "lock_action", action as i64, "sensor", "lock_info"),
    }
    match method_name {
        Some(n) => push_str(out, "lock_method", n, "sensor", "lock_info"),
        None => push_int(out, "lock_method", method as i64, "sensor", "lock_info"),
    }
    push_int(out, "lock_key_id", op_id as i64, "sensor", "lock_info");
    if let Some(n) = act_name {
        push_str(out, "lock_action_name", n, "sensor", "lock_info");
        push_str(out, "action", n, "sensor", "action");
    }
    if let Some(n) = method_name {
        push_str(out, "lock_method_name", n, "sensor", "lock_info");
    }
    if let Some(pn) = pos_name {
        push_str(out, "lock_position", pn, "sensor", "lock_info");
    }
    let lock_actions = match schema {
        1 => &[1u8, 3][..],
        _ => &[1u8, 3, 4][..],
    };
    if action == 2 {
        push_str(out, "locked", "OFF", "binary_sensor", "lock");
    } else if lock_actions.contains(&action) {
        push_str(out, "locked", "ON", "binary_sensor", "lock");
    }
    let (away_on, away_off) = if schema == 0 { (8, 9) } else { (7, 8) };
    if action == away_on {
        push_str(out, "armed", "ON", "binary_sensor", "lock_info");
    } else if action == away_off {
        push_str(out, "armed", "OFF", "binary_sensor", "lock_info");
    }
}

fn decode_miot_lock_event(edata: &[u8], out: &mut SmallVec<[DecodedEidItem; 4]>, model: &str, svc3: bool) {
    if edata.len() < 9 {
        return;
    }
    if svc3 {
        let ts_d = u32::from_le_bytes([edata[5], edata[6], edata[7], edata[8]]);
        if (MIOT_TS_MIN..=MIOT_TS_MAX).contains(&ts_d)
            && miot_std_method(edata[2]).is_some()
            && miot_std_action(edata[3]).is_some()
            && matches!(edata[4], 1..=3)
        {
            let op_id = u16::from_le_bytes([edata[0], edata[1]]);
            emit_miot_lock_fields(out, edata[3], edata[2], edata[4], op_id, 0);
            return;
        }
    }

    let m_trim = model.trim();
    let schema_b = if starts_with_ignore_ascii_case(m_trim, "xiaomi.lock.4cs") { 2u8 } else { 0u8 };
    let cand_a = (
        u32::from_le_bytes([edata[2], edata[3], edata[4], edata[5]]),
        edata[6],
        edata[7],
        edata[8],
        u16::from_le_bytes([edata[0], edata[1]]),
        0u8,
    );
    let cand_c = (
        u32::from_le_bytes([edata[3], edata[4], edata[5], edata[6]]),
        edata[8],
        edata[0],
        edata[7],
        u16::from_le_bytes([edata[1], edata[2]]),
        1u8,
    );
    let cand_b = (
        u32::from_le_bytes([edata[5], edata[6], edata[7], edata[8]]),
        edata[2],
        edata[1],
        edata[0],
        u16::from_le_bytes([edata[3], edata[4]]),
        schema_b,
    );
    let ordered = if is_xiaomi_v2_lock(m_trim) {
        [cand_c, cand_a, cand_b]
    } else if is_loock_lock(m_trim) || starts_with_ignore_ascii_case(m_trim, "xiaomi.lock.4cs") {
        [cand_b, cand_a, cand_c]
    } else {
        [cand_a, cand_c, cand_b]
    };

    let enums_valid = |act: u8, meth: u8, pos: u8, sch: u8| -> bool {
        let a_ok = match sch {
            1 => miot_v2_action(act).is_some(),
            2 => miot_4cs_action(act).is_some(),
            _ => miot_std_action(act).is_some(),
        };
        let m_ok = match sch {
            1 => miot_v2_method(meth).is_some(),
            2 => miot_4cs_method(meth).is_some(),
            _ => miot_std_method(meth).is_some(),
        };
        a_ok && m_ok && matches!(pos, 1..=3)
    };

    for (need_ts, need_en) in [(true, true), (true, false), (false, true)] {
        for &(ts, act, meth, pos, op_id, sch) in &ordered {
            let ts_ok = (MIOT_TS_MIN..=MIOT_TS_MAX).contains(&ts);
            let en_ok = enums_valid(act, meth, pos, sch);
            if (!need_ts || ts_ok) && (!need_en || en_ok) {
                emit_miot_lock_fields(out, act, meth, pos, op_id, sch);
                return;
            }
        }
    }
}

fn decode_miot_lock_exception(edata: &[u8], out: &mut SmallVec<[DecodedEidItem; 4]>, model: &str, svc3: bool) {
    if edata.len() < 5 {
        return;
    }
    let ts_after = u32::from_le_bytes([edata[1], edata[2], edata[3], edata[4]]);
    let ts_before = u32::from_le_bytes([edata[0], edata[1], edata[2], edata[3]]);
    let is_v2 = !svc3 && is_xiaomi_v2_lock(model);

    let (err_id, layout_bi) = if (MIOT_TS_MIN..=MIOT_TS_MAX).contains(&ts_after) {
        (edata[0], true)
    } else if (MIOT_TS_MIN..=MIOT_TS_MAX).contains(&ts_before) {
        (edata[4], false)
    } else {
        let prefer_bi = is_v2 || svc3;
        let bi_ok = if is_v2 {
            miot_v2_error(edata[0]).is_some()
        } else {
            miot_std_error(edata[0]).is_some()
        };
        let ib_ok = miot_std_error(edata[4]).is_some();
        if prefer_bi && bi_ok {
            (edata[0], true)
        } else if ib_ok && !bi_ok {
            (edata[4], false)
        } else if bi_ok && !ib_ok {
            (edata[0], true)
        } else if ib_ok {
            (edata[4], false)
        } else {
            return;
        }
    };

    let (err_name, tamper, bat, left_open, ajar, closed_after_ajar) = if svc3 {
        (
            miot_oms_error(err_id),
            err_id == 9,
            matches!(err_id, 19 | 20),
            err_id == 24,
            err_id == 23,
            false,
        )
    } else if layout_bi && is_v2 {
        (
            miot_v2_error(err_id),
            err_id == 2,
            matches!(err_id, 4 | 5 | 14 | 15),
            err_id == 9,
            matches!(err_id, 7 | 11),
            err_id == 10,
        )
    } else {
        (
            miot_std_error(err_id),
            matches!(err_id, 9 | 25),
            matches!(err_id, 19..=22 | 26..=29 | 34),
            err_id == 23,
            err_id == 24,
            false,
        )
    };

    let ename: Cow<'static, str> = err_name
        .map(Cow::Borrowed)
        .unwrap_or_else(|| Cow::Owned(format!("error_{err_id}")));
    push_str(out, "lock_error", ename.clone(), "sensor", "lock_info");
    push_str(out, "action", ename, "sensor", "action");
    if tamper {
        push_str(out, "tamper", "ON", "binary_sensor", "tamper");
    } else if bat {
        push_str(out, "battery_low", "ON", "binary_sensor", "bat_low");
    } else if left_open {
        push_str(out, "opening", "ON", "binary_sensor", "door");
        push_str(out, "door_left_open", "ON", "binary_sensor", "problem");
    } else if ajar {
        push_str(out, "opening", "ON", "binary_sensor", "door");
        push_str(out, "door_stuck", "ON", "binary_sensor", "problem");
    } else if closed_after_ajar {
        push_str(out, "opening", "OFF", "binary_sensor", "door");
        push_str(out, "door_stuck", "OFF", "binary_sensor", "problem");
    }
}

pub fn decode_mibeacon_eid_into(
    eid: u16,
    edata: &[u8],
    out: &mut SmallVec<[DecodedEidItem; 4]>,
    model: &str,
) {
    match eid {
        0x1004 if edata.len() >= 2 => {
            emit_temp(out, (i16::from_le_bytes([edata[0], edata[1]]) as f64) / 10.0, 1);
        }
        0x4801 | 0x4C01 if edata.len() >= 4 => emit_temp(out, f32_le(edata), 1),
        0x000A if edata.len() >= 2 => {
            let t = (u16::from_le_bytes([edata[0], edata[1]]) as f64) / 100.0;
            if (25.0..=45.0).contains(&t) {
                emit_temp(out, t, 2);
            }
        }
        0x2000 if edata.len() >= 5 => {
            let t1 = i16::from_le_bytes([edata[0], edata[1]]);
            let t2 = i16::from_le_bytes([edata[2], edata[3]]);
            let unit_type = edata[4];
            if (unit_type & 0x06) == 0 {
                let raw = (t1 as f64) / 100.0;
                if raw > 0.0 && (raw - 37.0).abs() > f64::EPSILON {
                    emit_temp(out, raw, 2);
                } else if t2 != 0 {
                    emit_temp(out, (t2 as f64) / 100.0, 2);
                }
            } else {
                let raw = (t1 as f64) / 100.0;
                let base = if raw > 0.0 && (raw - 98.6).abs() > f64::EPSILON {
                    raw
                } else if t2 != 0 {
                    (t2 as f64) / 100.0
                } else {
                    0.0
                };
                if base > 0.0 {
                    emit_temp(out, (base - 32.0) * 5.0 / 9.0, 2);
                }
            }
        }
        0x1006 if edata.len() >= 2 => {
            emit_hum(out, (u16::from_le_bytes([edata[0], edata[1]]) as f64) / 10.0, 1);
        }
        0x4802 | 0x4C02 => {
            if edata.len() >= 4 {
                emit_hum(out, f32_le(edata), 1);
            } else if edata.len() == 1 {
                emit_hum(out, edata[0] as f64, 0);
            }
        }
        0x4808 | 0x4C08 if edata.len() >= 4 => emit_hum(out, f32_le(edata), 1),
        0x100D if edata.len() >= 4 => {
            let ti = i16::from_le_bytes([edata[0], edata[1]]);
            let hu = u16::from_le_bytes([edata[2], edata[3]]);
            emit_temp(out, (ti as f64) / 10.0, 1);
            emit_hum(out, (hu as f64) / 10.0, 1);
        }
        0x100A | 0x4803 | 0x4C03 | 0x5003 | 0x5403 | 0x5803 | 0x5C03 | 0x6003 if !edata.is_empty() => {
            emit_bat(out, edata[0]);
        }
        0x5201 | 0x5601 | 0x5A01 | 0x5E01 => push_str(out, "battery_low", "ON", "binary_sensor", "bat_low"),
        0x1007 if edata.len() >= 3 => push_int(out, "illuminance", u24_le(edata) as i64, "sensor", "lux"),
        0x1018 if !edata.is_empty() => push_str(out, "light", if edata[0] != 0 { "ON" } else { "OFF" }, "binary_sensor", "light"),
        0x4805 | 0x4807 if edata.len() >= 4 => emit_lux(out, f32_le(edata), 1),
        0x1008 if !edata.is_empty() && edata[0] <= 100 => {
            push_int(out, "soil_moisture", edata[0] as i64, "sensor", "soil_moisture");
        }
        0x1009 if edata.len() >= 2 => {
            push_int(out, "conductivity", u16::from_le_bytes([edata[0], edata[1]]) as i64, "sensor", "conductivity");
        }
        0x1010 if edata.len() >= 2 => {
            let val = round_digits((u16::from_le_bytes([edata[0], edata[1]]) as f64) / 100.0, 2);
            push_float(out, "formaldehyde", val, "sensor", "formaldehyde");
        }
        0x1005 if edata.len() >= 2 => {
            push_str(out, "power_switch", if edata[0] != 0 { "ON" } else { "OFF" }, "binary_sensor", "power_bin");
            emit_temp(out, edata[1] as f64, 0);
        }
        0x1012 if !edata.is_empty() => {
            push_str(out, "power_switch", if edata[0] != 0 { "ON" } else { "OFF" }, "binary_sensor", "power_bin");
        }
        0x1013 if !edata.is_empty() => push_int(out, "consumable", edata[0].min(100) as i64, "sensor", "percent"),
        0x0010 if !edata.is_empty() => {
            if edata[0] == 0 {
                push_str(out, "toothbrush", "ON", "binary_sensor", "toothbrush");
                if edata.len() >= 2 {
                    push_int(out, "toothbrush_counter", edata[1] as i64, "sensor", "counter");
                }
            } else if edata[0] == 1 {
                push_str(out, "toothbrush", "OFF", "binary_sensor", "toothbrush");
                if edata.len() >= 2 {
                    push_int(out, "toothbrush_score", edata[1] as i64, "sensor", "score");
                }
            }
        }
        0x3003 if !edata.is_empty() => {
            if edata[0] == 0 {
                push_str(out, "toothbrush", "ON", "binary_sensor", "toothbrush");
            } else if edata[0] == 1 {
                push_str(out, "toothbrush", "OFF", "binary_sensor", "toothbrush");
            } else {
                return;
            }
            if edata.len() >= 6 {
                push_int(out, "toothbrush_score", edata[5] as i64, "sensor", "score");
            }
        }
        0x5422 if !edata.is_empty() => {
            let lbl = match edata[0] {
                0 => Some("Charging"),
                1 => Some("Not Charging"),
                2 => Some("Full"),
                _ => None,
            };
            if let Some(s) = lbl {
                push_str(out, "charging_state", s, "sensor", "charging");
            }
        }
        0x6E16 if edata.len() >= 5 => {
            let packed = u32::from_le_bytes([edata[1], edata[2], edata[3], edata[4]]);
            if packed != 0 {
                let mass = packed & 0x7FF;
                let hr = (packed >> 11) & 0x7F;
                let imp = packed >> 18;
                if mass != 0 {
                    push_float(out, "weight", round_digits((mass as f64) / 10.0, 1), "sensor", "weight");
                }
                if hr > 0 && hr < 127 {
                    push_int(out, "heart_rate", (hr + 50) as i64, "sensor", "heart_rate");
                }
                if imp != 0 {
                    push_float(out, "impedance", round_digits((imp as f64) / 10.0, 1), "sensor", "impedance");
                }
            }
        }
        0x1019 if !edata.is_empty() => match edata[0] {
            0 => push_str(out, "opening", "ON", "binary_sensor", "door"),
            1 => {
                push_str(out, "opening", "OFF", "binary_sensor", "door");
                push_str(out, "door_left_open", "OFF", "binary_sensor", "problem");
            }
            2 => {
                push_str(out, "opening", "ON", "binary_sensor", "door");
                push_str(out, "door_left_open", "ON", "binary_sensor", "problem");
            }
            _ => {}
        },
        0x4804 if !edata.is_empty() => match edata[0] {
            1 => push_str(out, "opening", "ON", "binary_sensor", "door"),
            2 => {
                push_str(out, "opening", "OFF", "binary_sensor", "door");
                push_str(out, "door_left_open", "OFF", "binary_sensor", "problem");
                push_str(out, "tamper", "OFF", "binary_sensor", "tamper");
            }
            _ => {}
        },
        0x480C if !edata.is_empty() && matches!(edata[0], 0 | 1) => {
            push_str(out, "opening", if edata[0] == 0 { "ON" } else { "OFF" }, "binary_sensor", "door");
        }
        0x4A0F if !edata.is_empty() && edata[0] == 1 => {
            push_str(out, "opening", "ON", "binary_sensor", "door");
            push_str(out, "tamper", "ON", "binary_sensor", "tamper");
        }
        0x4A1A if !edata.is_empty() && edata[0] == 1 => {
            push_str(out, "opening", "ON", "binary_sensor", "door");
            push_str(out, "door_left_open", "ON", "binary_sensor", "problem");
        }
        0x0006 if edata.len() >= 5 => {
            let res = edata[4];
            if res == 0x00 {
                push_int(out, "lock_key_id", u32::from_le_bytes([edata[0], edata[1], edata[2], edata[3]]) as i64, "sensor", "lock_info");
                push_int(out, "lock_method", 1, "sensor", "lock_info");
            } else if res >= 2 {
                if let Some(rn) = fingerprint_res_name(res) {
                    push_str(out, "fingerprint_result", rn, "sensor", "lock_info");
                }
            }
        }
        0x0007 if !edata.is_empty() => match edata[0] {
            0x00 => {
                push_str(out, "opening", "ON", "binary_sensor", "door");
                push_str(out, "door_stuck", "OFF", "binary_sensor", "problem");
                push_str(out, "knock", "OFF", "binary_sensor", "vibration");
            }
            0x01 => {
                push_str(out, "opening", "OFF", "binary_sensor", "door");
                push_str(out, "door_stuck", "OFF", "binary_sensor", "problem");
            }
            0x02 => {
                push_str(out, "opening", "ON", "binary_sensor", "door");
                push_str(out, "door_left_open", "ON", "binary_sensor", "problem");
            }
            0x03 => push_str(out, "knock", "ON", "binary_sensor", "vibration"),
            0x04 => push_str(out, "tamper", "ON", "binary_sensor", "tamper"),
            0x05 => push_str(out, "door_stuck", "ON", "binary_sensor", "problem"),
            _ => {}
        },
        0x0008 if !edata.is_empty() => {
            push_str(out, "armed", if edata[0] == 0 { "ON" } else { "OFF" }, "binary_sensor", "lock_info");
        }
        0x000B if edata.len() >= 9 => {
            let action = edata[0] & 0x0F;
            let method = (edata[0] >> 4) & 0x0F;
            let key_id = u32::from_le_bytes([edata[1], edata[2], edata[3], edata[4]]);
            push_int(out, "lock_action", action as i64, "sensor", "lock_info");
            push_int(out, "lock_method", method as i64, "sensor", "lock_info");
            push_int(out, "lock_key_id", key_id as i64, "sensor", "lock_info");
            if let Some(an) = lock_action_name(action) {
                push_str(out, "lock_action_name", an, "sensor", "lock_info");
            }
            if let Some(mn) = lock_method_name(method) {
                push_str(out, "lock_method_name", mn, "sensor", "lock_info");
            }
            if matches!(action, 0x00 | 0x04) {
                push_str(out, "locked", "OFF", "binary_sensor", "lock");
            } else if matches!(action, 0x01 | 0x02 | 0x05..=0x08) {
                push_str(out, "locked", "ON", "binary_sensor", "lock");
            }
        }
        0x100E if !edata.is_empty() => {
            push_str(out, "locked", if (edata[0] & 0x01) != 0 { "ON" } else { "OFF" }, "binary_sensor", "lock");
        }
        0x4A14 => decode_miot_lock_event(edata, out, model, false),
        0x4E14 => decode_miot_lock_event(edata, out, model, true),
        0x4A07 => decode_miot_lock_exception(edata, out, model, false),
        0x4E07 => decode_miot_lock_exception(edata, out, model, true),
        0x4C15 | 0x5015 if !edata.is_empty() => {
            let code = edata[0];
            let loock = is_loock_lock(model);
            let v2 = is_xiaomi_v2_lock(model);
            if matches!(code, 1 | 16 | 17 | 24 | 28 | 33 | 49) || (code == 20 && loock) {
                push_str(out, "opening", "OFF", "binary_sensor", "door");
                push_str(out, "locked", "ON", "binary_sensor", "lock");
                push_str(out, "door_left_open", "OFF", "binary_sensor", "problem");
                push_str(out, "door_stuck", "OFF", "binary_sensor", "problem");
            } else if matches!(code, 2 | 18 | 32 | 34 | 40 | 44 | 50) || (code == 36 && loock) {
                push_str(out, "opening", "ON", "binary_sensor", "door");
                push_str(out, "locked", "OFF", "binary_sensor", "lock");
                push_str(out, "door_left_open", "OFF", "binary_sensor", "problem");
                push_str(out, "door_stuck", "OFF", "binary_sensor", "problem");
            } else if matches!(code, 19 | 35 | 51) || (code == 3 && v2) {
                push_str(out, "opening", "OFF", "binary_sensor", "door");
                push_str(out, "door_left_open", "OFF", "binary_sensor", "problem");
                push_str(out, "door_stuck", "OFF", "binary_sensor", "problem");
            } else if matches!(code, 5 | 21 | 37 | 48 | 53 | 56 | 60) || (code == 3 && !v2) || (code == 52 && loock) {
                push_str(out, "opening", "ON", "binary_sensor", "door");
                push_str(out, "door_left_open", "ON", "binary_sensor", "problem");
            } else if matches!(code, 4 | 6 | 20 | 22 | 36 | 38 | 52 | 54 | 64 | 68 | 72 | 76) {
                push_str(out, "opening", "ON", "binary_sensor", "door");
                push_str(out, "door_stuck", "ON", "binary_sensor", "problem");
            }
        }
        0x5606 | 0x5A06 | 0x5E06 => push_str(out, "action", "doorbell", "sensor", "action"),
        0x484E if !edata.is_empty() => {
            let mask = edata[0];
            push_str(out, "occupancy", if mask > 0 { "ON" } else { "OFF" }, "binary_sensor", "occ");
            push_int(out, "occupancy_zones_mask", mask as i64, "sensor", "zones");
            if mask > 0 {
                let low_bit = mask.trailing_zeros();
                let dist = round_digits(((low_bit + 1) as f64) * 0.75, 2);
                push_float(out, "occupancy_distance_m", dist, "sensor", "dist");
            }
        }
        0x4835 | 0x4852 => {
            if let Some(mins) = unpack_uint_le_strict(edata) {
                if mins <= 100_000 {
                    push_int(out, "no_motion_seconds", (mins * 60) as i64, "sensor", "dur");
                    push_str(out, "occupancy", if mins > 0 { "OFF" } else { "ON" }, "binary_sensor", "occ");
                }
            }
        }
        0x4851 => {
            if let Some(mins) = unpack_uint_le_strict(edata) {
                if mins <= 100_000 {
                    push_int(out, "has_someone_seconds", (mins * 60) as i64, "sensor", "dur");
                    if mins > 0 {
                        push_str(out, "occupancy", "ON", "binary_sensor", "occ");
                    }
                }
            }
        }
        0x4A1C => push_str(out, "action", "device_reset", "sensor", "action"),
        0x5661 if !edata.is_empty() => {
            let name: Cow<'static, str> = es5b_event_name(edata[0])
                .map(Cow::Borrowed)
                .unwrap_or_else(|| Cow::Owned(format!("custom_event_{}", edata[0])));
            push_str(out, "action", name, "sensor", "action");
        }
        0x483C | 0x4A01 if !edata.is_empty() => {
            push_str(out, "occupancy", if edata[0] > 0 { "ON" } else { "OFF" }, "binary_sensor", "occ");
        }
        0x101B | 0x4E17 => push_str(out, "occupancy", "OFF", "binary_sensor", "occ"),
        0x5412 | 0x5413 if !edata.is_empty() => {
            push_str(out, "occupancy_close_range", if edata[0] > 0 { "ON" } else { "OFF" }, "binary_sensor", "occ");
        }
        0x4C1D if edata.len() >= 2 => {
            let co2 = u16::from_le_bytes([edata[0], edata[1]]);
            if (200..=10000).contains(&co2) {
                push_int(out, "co2", co2 as i64, "sensor", "co2");
            }
        }
        0x4A08 => {
            if edata.len() >= 4 {
                push_str(out, "occupancy", "ON", "binary_sensor", "occ");
                emit_lux(out, f32_le(edata), 1);
            } else if !edata.is_empty() {
                push_str(out, "occupancy", if edata[0] != 0 { "ON" } else { "OFF" }, "binary_sensor", "occ");
            }
        }
        0x0003 => push_str(out, "occupancy", "ON", "binary_sensor", "occ"),
        0x000F if edata.len() >= 3 => {
            push_str(out, "occupancy", "ON", "binary_sensor", "occ");
            push_int(out, "illuminance", u24_le(edata) as i64, "sensor", "lux");
        }
        0x100F => {
            if edata.len() >= 4 {
                push_str(out, "occupancy", if edata[0] != 0 { "ON" } else { "OFF" }, "binary_sensor", "occ");
                push_int(out, "illuminance", u24_le(&edata[1..4]) as i64, "sensor", "lux");
            } else if edata.len() == 1 && edata[0] <= 1 {
                push_str(out, "door", if edata[0] == 0 { "ON" } else { "OFF" }, "binary_sensor", "door");
            }
        }
        0x4818 if edata.len() >= 2 => {
            let idle_s = if edata.len() >= 4 {
                u32::from_le_bytes([edata[0], edata[1], edata[2], edata[3]])
            } else {
                u16::from_le_bytes([edata[0], edata[1]]) as u32
            };
            push_int(out, "no_motion_seconds", idle_s as i64, "sensor", "dur");
            push_str(out, "occupancy", if idle_s == 0 { "ON" } else { "OFF" }, "binary_sensor", "occ");
        }
        0x1017 if edata.len() >= 4 => {
            let idle_s = u32::from_le_bytes([edata[0], edata[1], edata[2], edata[3]]);
            push_int(out, "no_motion_seconds", idle_s as i64, "sensor", "dur");
            if idle_s > 0 {
                push_str(out, "occupancy", "OFF", "binary_sensor", "occ");
            }
        }
        0x4E16 => {
            let occ = edata.first().copied().map(|b| b != 0).unwrap_or(true);
            push_str(out, "occupancy", if occ { "ON" } else { "OFF" }, "binary_sensor", "occ");
        }
        0x1014 | 0x4A12 | 0x4806 | 0x487B | 0x4A68 if !edata.is_empty() => {
            push_str(out, "moisture", if edata[0] != 0 { "ON" } else { "OFF" }, "binary_sensor", "moisture");
        }
        0x1015 if !edata.is_empty() => {
            push_str(out, "smoke", if edata[0] != 0 { "ON" } else { "OFF" }, "binary_sensor", "smoke");
        }
        0x1016 if !edata.is_empty() => {
            push_str(out, "gas", if edata[0] != 0 { "ON" } else { "OFF" }, "binary_sensor", "gas");
        }
        0x1001 if edata.len() >= 3 => {
            let btn_idx = edata[0];
            let btn_type = match edata[2] {
                0 => Some("single"),
                1 => Some("double"),
                2 => Some("long"),
                3 => Some("triple"),
                4 => Some("rotate"),
                5 => Some("hold"),
                _ => None,
            };
            if let Some(bt) = btn_type {
                if btn_idx <= 16 {
                    let act: Cow<'static, str> = if btn_idx > 0 {
                        Cow::Owned(format!("button_{btn_idx}_{bt}"))
                    } else {
                        Cow::Borrowed(bt)
                    };
                    push_str(out, "action", act, "sensor", "action");
                }
            }
        }
        _ => {
            let act_base = match eid {
                0x4E01 | 0x4E0C | 0x4A0C | 0x4A13 | 0x560C => Some("single"),
                0x4E02 | 0x4E0D | 0x4A0D | 0x560D => Some("double"),
                0x4E0E | 0x4A0E | 0x560E => Some("long"),
                _ => None,
            };
            if let Some(base) = act_base {
                let sfx: Cow<'static, str> = if !edata.is_empty() && edata[0] > 1 {
                    Cow::Owned(format!("{base}_{}", edata[0]))
                } else {
                    Cow::Borrowed(base)
                };
                push_str(out, "action", sfx, "sensor", "action");
            }
        }
    }
}

pub fn decode_mibeacon_eid(eid: u16, edata: &[u8], model: &str) -> Vec<DecodedEidItem> {
    let mut out = SmallVec::new();
    decode_mibeacon_eid_into(eid, edata, &mut out, model);
    out.into_vec()
}

pub fn decode_mibeacon_payload_into(
    plaintext: &[u8],
    model: &str,
    out: &mut SmallVec<[DecodedEidItem; 4]>,
) {
    for (eid, edata) in parse_mibeacon_objects_ref(plaintext, false) {
        decode_mibeacon_eid_into(eid, edata, out, model);
    }
}

pub fn decode_mibeacon_payload(plaintext: &[u8], model: &str) -> Vec<DecodedEidItem> {
    let mut out = SmallVec::new();
    decode_mibeacon_payload_into(plaintext, model, &mut out);
    out.into_vec()
}

// Full 32-bit counter extraction and replay window are re-exported directly from
// `mesh_core::mibeacon::{extract_mibeacon_full_counter, MiBeaconReplayWindow}`.

#[derive(Debug, Clone, Default)]
pub struct ParsedBleAdv {
    pub mesh_message: Vec<Vec<u8>>,
    pub mesh_beacon: Vec<Vec<u8>>,
    pub svc_data_16: Vec<(u16, Vec<u8>)>,
    pub uuids_16: Vec<u16>,
    pub mfr_data: Vec<(u16, Vec<u8>)>,
    pub local_name: String,
    pub relevant: bool,
}

const RELEVANT_SVCS: &[u16] = &[0xFE95, 0x1828, 0x1827, 0xFCD2, 0x181C, 0x181E, 0xFDCD, 0x181A, 0xFD3D, 0x181D, 0x181B, 0xFD50];
const RELEVANT_LIST_UUIDS: &[u16] = &[0x1828, 0x1827];

pub fn parse_raw_ble_adv(raw_ad: &[u8], require_relevant: bool) -> Option<ParsedBleAdv> {
    let mut out = ParsedBleAdv::default();
    let mut pos = 0usize;
    let n = raw_ad.len();
    while pos < n {
        let ln = raw_ad[pos] as usize;
        pos += 1;
        if ln == 0 || pos + ln > n {
            break;
        }
        let ad_type = raw_ad[pos];
        let body = &raw_ad[pos + 1..pos + ln];
        pos += ln;
        match ad_type {
            0x2A if body.len() >= 14 => {
                out.mesh_message.push(body.to_vec());
                out.relevant = true;
            }
            0x2B if body.len() >= 14 => {
                let v0 = body[0];
                if (v0 == 0x00 && body.len() >= 17)
                    || (v0 == 0x01 && body.len() >= 22 && body[1] <= 0x03)
                {
                    out.mesh_beacon.push(body.to_vec());
                } else {
                    out.mesh_message.push(body.to_vec());
                }
                out.relevant = true;
            }
            0x08 | 0x09 if out.local_name.is_empty() && !body.is_empty() => {
                out.local_name = String::from_utf8_lossy(body)
                    .trim_matches(|c| c == '\0' || c == ' ')
                    .to_string();
            }
            0x02 | 0x03 if body.len() >= 2 => {
                for chunk in body.chunks_exact(2) {
                    let u16v = u16::from_le_bytes([chunk[0], chunk[1]]);
                    if RELEVANT_LIST_UUIDS.contains(&u16v) {
                        out.relevant = true;
                        if !out.uuids_16.contains(&u16v) {
                            out.uuids_16.push(u16v);
                        }
                    } else if !require_relevant && !out.uuids_16.contains(&u16v) {
                        out.uuids_16.push(u16v);
                    }
                }
            }
            0x16 if body.len() >= 2 => {
                let uuid16 = u16::from_le_bytes([body[0], body[1]]);
                if RELEVANT_SVCS.contains(&uuid16) {
                    if let Some(slot) = out.svc_data_16.iter_mut().find(|(u, _)| *u == uuid16) {
                        slot.1 = body[2..].to_vec();
                    } else {
                        out.svc_data_16.push((uuid16, body[2..].to_vec()));
                    }
                    out.relevant = true;
                }
            }
            0xFF if body.len() >= 2 => {
                let cid = u16::from_le_bytes([body[0], body[1]]);
                if cid == 0x0969 {
                    if let Some(slot) = out.mfr_data.iter_mut().find(|(c, _)| *c == cid) {
                        slot.1 = body[2..].to_vec();
                    } else {
                        out.mfr_data.push((cid, body[2..].to_vec()));
                    }
                    out.relevant = true;
                }
            }
            _ => {}
        }
    }
    if require_relevant && !out.relevant {
        return None;
    }
    Some(out)
}
