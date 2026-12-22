#![allow(clippy::useless_conversion, clippy::type_complexity)]
//! PyO3 `xiaomi_mesh_native` (`abi3-py312`) module exports.

mod cloud;
mod runtime;

use mesh_core::esphome::{for_each_esphome_raw_adv, has_relevant_ble_ad};
use mesh_core::mibeacon::{
    build_mibeacon_v2_nonce, build_mibeacon_v4_nonce, decrypt_mibeacon_frame,
    expand_legacy_beaconkey, is_placeholder_beaconkey, parse_mibeacon, parse_mibeacon_objects,
    MiBeaconFrame,
};
use mesh_proto::access::{
    decode_access_message, decode_miot_value, encode_config_appkey_add,
    encode_config_composition_data_get, encode_config_model_app_bind, encode_hsl_set,
    encode_miot_action, encode_miot_get_property, encode_miot_set_property,
    encode_miot_typed_value, encode_miot_value, hsl16_to_rgb, hsl16_to_rgb24,
    pack_two_key_indexes, parse_composition_data_page0, rgb24_to_hsl16, CompositionDataPage0,
    DecodedAccessMessage, MiotValue,
};
use mesh_proto::crypto::{
    aes128_ccm_decrypt, aes128_cmac, aes128_ecb_encrypt, derive_beacon_key, derive_identity_key,
    match_proxy_service_data, mesh_k1, mesh_k2, mesh_k3, mesh_k4, mesh_s1, rgb_to_hsl16,
    sar_encode, verify_secure_network_beacon,
};
use mesh_proto::mibeacon::{
    decode_mibeacon_eid, decode_mibeacon_payload, parse_raw_ble_adv, EidVal, ParsedBleAdv,
};
use mesh_proto::net_pdu::{decrypt_network_pdu, encrypt_network_pdu};
use mesh_proto::proximity::{
    canonicalize_room_name, infer_nearest_room, infer_proxy_room_from_peers, normalize_proxy_key,
    normalize_room_key, PeerRoomSample,
};
use mesh_proto::transport::{build_segment_ack_pdu, decrypt_access_payload, encrypt_access_payload};
use pyo3::exceptions::PyValueError;
use pyo3::intern;
use pyo3::prelude::*;
use pyo3::types::{PyAny, PyBytes, PyDict, PyList, PyTuple};
use runtime::MeshRuntime;

fn miot_val_to_py(py: Python<'_>, v: MiotValue) -> PyObject {
    match v {
        MiotValue::Bool(b) => b.into_py(py),
        MiotValue::UInt(u) => u.into_py(py),
        MiotValue::Int(i) => i.into_py(py),
        MiotValue::Float(f) => f.into_py(py),
        MiotValue::Str(s) => s.into_py(py),
        MiotValue::Bytes(bs) => PyBytes::new_bound(py, &bs).into(),
    }
}

pub(crate) fn py_to_miot_val(obj: &Bound<'_, PyAny>) -> PyResult<MiotValue> {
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

fn eid_items_to_py(py: Python<'_>, items: Vec<mesh_proto::mibeacon::DecodedEidItem>) -> PyResult<PyObject> {
    let lst = PyList::empty_bound(py);
    for it in items {
        let v_obj: PyObject = match it.val {
            EidVal::Str(s) => s.as_ref().into_py(py),
            EidVal::Int(i) => i.into_py(py),
            EidVal::Float(f) => f.into_py(py),
        };
        let tup: PyObject = (it.key, v_obj, it.component, it.meta_kind).into_py(py);
        lst.append(tup)?;
    }
    Ok(lst.into())
}

pub(crate) fn resolved_core_rev() -> &'static str {
    let r = mesh_core::core_git_rev();
    if !r.is_empty() && r != "unknown" {
        r
    } else {
        env!("SMARTHOME_CORE_REV")
    }
}

#[pyfunction]
fn native_version() -> String {
    let core_rev = resolved_core_rev();
    let short_rev = &core_rev[..core_rev.len().min(7)];
    format!("{}+core.{short_rev}", env!("CARGO_PKG_VERSION"))
}

#[pyfunction]
fn native_build_info(py: Python<'_>) -> PyResult<PyObject> {
    let d = PyDict::new_bound(py);
    d.set_item("version", native_version())?;
    d.set_item("core_rev", resolved_core_rev())?;
    d.set_item("host_rev", env!("HOST_GIT_REV"))?;
    d.set_item("bridge_api_version", mesh_core::BRIDGE_API_VERSION)?;
    d.set_item("catalog_format", "UHCB-v2")?;
    d.set_item(
        "features",
        vec!["mesh-proto", "catalog-rodata", "rustls-cloud", "panic-unwind"],
    )?;
    d.set_item("target", env!("BUILD_TARGET"))?;
    d.set_item("abi", "abi3-py312")?;
    Ok(d.into())
}

#[pyfunction]
fn s1<'py>(py: Python<'py>, m: &[u8]) -> Bound<'py, PyBytes> {
    PyBytes::new_bound(py, &mesh_s1(m))
}

#[pyfunction]
fn k1<'py>(py: Python<'py>, n: &[u8], salt: &[u8], p: &[u8]) -> PyResult<Bound<'py, PyBytes>> {
    let s16: &[u8; 16] = salt
        .try_into()
        .map_err(|_| PyValueError::new_err("salt must be 16 bytes"))?;
    Ok(PyBytes::new_bound(py, &mesh_k1(n, s16, p)))
}

#[pyfunction]
#[pyo3(signature = (net_key, p=None))]
fn k2<'py>(
    py: Python<'py>,
    net_key: &[u8],
    p: Option<&[u8]>,
) -> PyResult<(u8, Bound<'py, PyBytes>, Bound<'py, PyBytes>)> {
    let nk: &[u8; 16] = net_key
        .try_into()
        .map_err(|_| PyValueError::new_err("net_key must be 16 bytes"))?;
    let (nid, enc, priv_k) = mesh_k2(nk, p.unwrap_or(&[0x00]));
    Ok((
        nid,
        PyBytes::new_bound(py, &enc),
        PyBytes::new_bound(py, &priv_k),
    ))
}

#[pyfunction]
fn k3<'py>(py: Python<'py>, net_key: &[u8]) -> PyResult<Bound<'py, PyBytes>> {
    let nk: &[u8; 16] = net_key
        .try_into()
        .map_err(|_| PyValueError::new_err("net_key must be 16 bytes"))?;
    Ok(PyBytes::new_bound(py, &mesh_k3(nk)))
}

#[pyfunction]
fn k4(app_key: &[u8]) -> PyResult<u8> {
    let ak: &[u8; 16] = app_key
        .try_into()
        .map_err(|_| PyValueError::new_err("app_key must be 16 bytes"))?;
    Ok(mesh_k4(ak))
}

#[pyfunction]
fn aes_cmac<'py>(py: Python<'py>, key: &[u8], msg: &[u8]) -> PyResult<Bound<'py, PyBytes>> {
    let k: &[u8; 16] = key
        .try_into()
        .map_err(|_| PyValueError::new_err("key must be 16 bytes"))?;
    Ok(PyBytes::new_bound(py, &aes128_cmac(k, msg)))
}

#[pyfunction]
#[pyo3(name = "aes_ecb")]
fn aes_ecb<'py>(py: Python<'py>, key: &[u8], block: &[u8]) -> PyResult<Bound<'py, PyBytes>> {
    let k: &[u8; 16] = key
        .try_into()
        .map_err(|_| PyValueError::new_err("key must be 16 bytes"))?;
    let b: &[u8; 16] = block
        .try_into()
        .map_err(|_| PyValueError::new_err("block must be 16 bytes"))?;
    Ok(PyBytes::new_bound(py, &aes128_ecb_encrypt(k, b)))
}

#[pyfunction]
#[pyo3(name = "derive_identity_key")]
fn py_derive_identity_key<'py>(py: Python<'py>, net_key: &[u8]) -> PyResult<Bound<'py, PyBytes>> {
    let nk: &[u8; 16] = net_key
        .try_into()
        .map_err(|_| PyValueError::new_err("net_key must be 16 bytes"))?;
    Ok(PyBytes::new_bound(py, &derive_identity_key(nk)))
}

#[pyfunction]
#[pyo3(name = "derive_beacon_key")]
fn py_derive_beacon_key<'py>(py: Python<'py>, net_key: &[u8]) -> PyResult<Bound<'py, PyBytes>> {
    let nk: &[u8; 16] = net_key
        .try_into()
        .map_err(|_| PyValueError::new_err("net_key must be 16 bytes"))?;
    Ok(PyBytes::new_bound(py, &derive_beacon_key(nk)))
}

#[pyfunction]
#[pyo3(name = "verify_secure_network_beacon")]
fn py_verify_secure_network_beacon(
    py: Python<'_>,
    beacon: &[u8],
    network_id: &[u8],
    beacon_key: &[u8],
) -> PyResult<Option<PyObject>> {
    let nid8: &[u8; 8] = network_id
        .try_into()
        .map_err(|_| PyValueError::new_err("network_id must be 8 bytes"))?;
    let bk16: &[u8; 16] = beacon_key
        .try_into()
        .map_err(|_| PyValueError::new_err("beacon_key must be 16 bytes"))?;
    let Some((flags, iv_index)) = verify_secure_network_beacon(beacon, nid8, bk16) else {
        return Ok(None);
    };
    let d = PyDict::new_bound(py);
    d.set_item("key_refresh", (flags & 0x01) != 0)?;
    d.set_item("iv_update", (flags & 0x02) != 0)?;
    d.set_item("flags", flags)?;
    d.set_item("iv_index", iv_index)?;
    Ok(Some(d.into()))
}

#[pyfunction]
#[pyo3(name = "match_proxy_service_data", signature = (service_data, network_id, identity_key=None, known_addresses=None))]
fn py_match_proxy_service_data(
    service_data: &[u8],
    network_id: &[u8],
    identity_key: Option<&[u8]>,
    known_addresses: Option<Vec<u16>>,
) -> PyResult<(bool, Option<u16>)> {
    let nid8: &[u8; 8] = network_id
        .try_into()
        .map_err(|_| PyValueError::new_err("network_id must be 8 bytes"))?;
    let ik16: Option<[u8; 16]> = identity_key.and_then(|b| b.try_into().ok());
    Ok(match_proxy_service_data(
        service_data,
        nid8,
        ik16.as_ref(),
        &known_addresses.unwrap_or_default(),
    ))
}

#[pyfunction]
#[pyo3(name = "sar_encode", signature = (msg_type, payload, mtu=23))]
fn py_sar_encode<'py>(
    py: Python<'py>,
    msg_type: u8,
    payload: &[u8],
    mtu: usize,
) -> Vec<Bound<'py, PyBytes>> {
    sar_encode(msg_type, payload, mtu)
        .into_iter()
        .map(|v| PyBytes::new_bound(py, &v))
        .collect()
}

#[pyfunction]
#[allow(clippy::too_many_arguments)]
#[pyo3(name = "encrypt_network_pdu", signature = (nid, enc_key, priv_key, iv_index, ctl, ttl, seq, src, dst, transport_pdu, is_proxy_config=false))]
fn py_encrypt_network_pdu<'py>(
    py: Python<'py>,
    nid: u8,
    enc_key: &[u8],
    priv_key: &[u8],
    iv_index: u32,
    ctl: bool,
    ttl: u8,
    seq: u32,
    src: u16,
    dst: u16,
    transport_pdu: &[u8],
    is_proxy_config: bool,
) -> PyResult<Bound<'py, PyBytes>> {
    let ek: &[u8; 16] = enc_key.try_into().map_err(|_| PyValueError::new_err("bad enc_key"))?;
    let pk: &[u8; 16] = priv_key.try_into().map_err(|_| PyValueError::new_err("bad priv_key"))?;
    let pdu = encrypt_network_pdu(
        nid,
        ek,
        pk,
        iv_index,
        ctl,
        ttl,
        seq,
        src,
        dst,
        transport_pdu,
        is_proxy_config,
    )
    .map_err(|e| PyValueError::new_err(e.to_string()))?;
    Ok(PyBytes::new_bound(py, &pdu))
}

#[pyfunction]
#[pyo3(name = "decrypt_network_pdu", signature = (pdu, nid, enc_key, priv_key, iv_index, is_proxy_config=false))]
fn py_decrypt_network_pdu(
    py: Python<'_>,
    pdu: &[u8],
    nid: u8,
    enc_key: &[u8],
    priv_key: &[u8],
    iv_index: u32,
    is_proxy_config: bool,
) -> PyResult<Option<PyObject>> {
    let ek: &[u8; 16] = enc_key.try_into().map_err(|_| PyValueError::new_err("bad enc_key"))?;
    let pk: &[u8; 16] = priv_key.try_into().map_err(|_| PyValueError::new_err("bad priv_key"))?;
    let Some(dec) = decrypt_network_pdu(pdu, nid, ek, pk, iv_index, is_proxy_config) else {
        return Ok(None);
    };
    let d = PyDict::new_bound(py);
    d.set_item(intern!(py, "iv_index"), dec.iv_index)?;
    d.set_item(intern!(py, "nid"), dec.nid)?;
    d.set_item(intern!(py, "ctl"), dec.ctl)?;
    d.set_item(intern!(py, "ttl"), dec.ttl)?;
    d.set_item(intern!(py, "seq"), dec.seq)?;
    d.set_item(intern!(py, "src"), dec.src)?;
    d.set_item(intern!(py, "dst"), dec.dst)?;
    d.set_item(intern!(py, "transport_pdu"), PyBytes::new_bound(py, &dec.transport_pdu))?;
    Ok(Some(d.into()))
}

#[pyfunction]
#[allow(clippy::too_many_arguments)]
#[pyo3(name = "encrypt_access_payload", signature = (app_key, iv_index, seq, src, dst, access_payload, aszmic=0, is_dev_key=false))]
fn py_encrypt_access_payload<'py>(
    py: Python<'py>,
    app_key: &[u8],
    iv_index: u32,
    seq: u32,
    src: u16,
    dst: u16,
    access_payload: &[u8],
    aszmic: u8,
    is_dev_key: bool,
) -> PyResult<Bound<'py, PyBytes>> {
    let k: &[u8; 16] = app_key.try_into().map_err(|_| PyValueError::new_err("bad key"))?;
    let enc = encrypt_access_payload(k, iv_index, seq, src, dst, access_payload, aszmic, is_dev_key)
        .map_err(|e| PyValueError::new_err(e.to_string()))?;
    Ok(PyBytes::new_bound(py, &enc))
}

#[pyfunction]
#[allow(clippy::too_many_arguments)]
#[pyo3(name = "decrypt_access_payload", signature = (app_key, iv_index, seq, src, dst, enc_access, aszmic=0, is_dev_key=false))]
fn py_decrypt_access_payload<'py>(
    py: Python<'py>,
    app_key: &[u8],
    iv_index: u32,
    seq: u32,
    src: u16,
    dst: u16,
    enc_access: &[u8],
    aszmic: u8,
    is_dev_key: bool,
) -> PyResult<Option<Bound<'py, PyBytes>>> {
    let k: &[u8; 16] = app_key.try_into().map_err(|_| PyValueError::new_err("bad key"))?;
    Ok(
        decrypt_access_payload(k, iv_index, seq, src, dst, enc_access, aszmic, is_dev_key)
            .map(|v| PyBytes::new_bound(py, &v)),
    )
}

#[pyfunction]
#[pyo3(name = "build_segment_ack_pdu")]
fn py_build_segment_ack_pdu<'py>(
    py: Python<'py>,
    obo: bool,
    seq_zero: u16,
    block_ack: u32,
) -> Bound<'py, PyBytes> {
    PyBytes::new_bound(py, &build_segment_ack_pdu(obo, seq_zero, block_ack))
}

pub(crate) fn decoded_access_message_to_py(
    py: Python<'_>,
    msg: DecodedAccessMessage,
) -> PyResult<PyObject> {
    let d = PyDict::new_bound(py);
    d.set_item(intern!(py, "kind"), msg.kind)?;
    d.set_item(intern!(py, "notify"), msg.notify)?;
    d.set_item(intern!(py, "src"), msg.src)?;
    d.set_item(intern!(py, "dst"), msg.dst)?;
    if let Some(s) = msg.siid {
        d.set_item(intern!(py, "siid"), s)?;
    }
    if let Some(p) = msg.piid {
        d.set_item(intern!(py, "piid"), p)?;
    }
    if let Some(a) = msg.aiid {
        d.set_item(intern!(py, "aiid"), a)?;
    }
    if let Some(e) = msg.eiid {
        d.set_item(intern!(py, "eiid"), e)?;
    }
    if let Some(t) = msg.tid {
        d.set_item(intern!(py, "tid"), t)?;
    }
    if let Some(mt) = msg.miot_type {
        d.set_item(intern!(py, "miot_type"), mt)?;
    }
    if let Some(rd) = msg.raw_data {
        d.set_item(intern!(py, "_raw_data"), PyBytes::new_bound(py, &rd))?;
    }
    if let Some(rp) = msg.raw_params {
        d.set_item(intern!(py, "_raw_params"), PyBytes::new_bound(py, &rp))?;
    }
    if msg.indication {
        d.set_item(intern!(py, "indication"), true)?;
    }
    if let Some(dh) = msg.data_hex {
        d.set_item(intern!(py, "data_hex"), dh)?;
    }
    if let Some(op) = msg.opcode {
        d.set_item(intern!(py, "opcode"), op)?;
    }
    if let Some(po) = msg.present_onoff {
        d.set_item(intern!(py, "present_onoff"), po)?;
    }
    if let Some(to) = msg.target_onoff {
        d.set_item(intern!(py, "target_onoff"), to)?;
    }
    if let Some(rt) = msg.remaining_time {
        d.set_item(intern!(py, "remaining_time"), rt)?;
    }
    if let Some(pl) = msg.present_level {
        d.set_item(intern!(py, "present_level"), pl)?;
    }
    if let Some(tl) = msg.target_level {
        d.set_item(intern!(py, "target_level"), tl)?;
    }
    if let Some(pli) = msg.present_lightness {
        d.set_item(intern!(py, "present_lightness"), pli)?;
    }
    if let Some(tli) = msg.target_lightness {
        d.set_item(intern!(py, "target_lightness"), tli)?;
    }
    if let Some(pt) = msg.present_temperature {
        d.set_item(intern!(py, "present_temperature"), pt)?;
    }
    if let Some(tt) = msg.target_temperature {
        d.set_item(intern!(py, "target_temperature"), tt)?;
    }
    if let Some(duv) = msg.delta_uv {
        d.set_item(intern!(py, "delta_uv"), duv)?;
    }
    if let Some(tduv) = msg.target_delta_uv {
        d.set_item(intern!(py, "target_delta_uv"), tduv)?;
    }
    if let Some(ph) = msg.present_hue {
        d.set_item(intern!(py, "present_hue"), ph)?;
    }
    if let Some(ps) = msg.present_saturation {
        d.set_item(intern!(py, "present_saturation"), ps)?;
    }
    if let Some(rgb) = msg.rgb24 {
        d.set_item(intern!(py, "rgb24"), rgb)?;
    }
    if let Some(cs) = msg.cfg_status {
        d.set_item(intern!(py, "status"), cs)?;
    }
    if let Some(ea) = msg.elem_addr {
        d.set_item(intern!(py, "elem_addr"), ea)?;
    }
    if let Some(aki) = msg.app_key_idx {
        d.set_item(intern!(py, "app_key_idx"), aki)?;
    }
    if let Some(ci) = msg.company_id {
        d.set_item(intern!(py, "company_id"), ci)?;
    }
    if let Some(mi) = msg.model_id {
        d.set_item(intern!(py, "model_id"), mi)?;
    }
    if let Some(ih) = msg.indexes_hex {
        d.set_item(intern!(py, "indexes_hex"), ih)?;
    }
    if let Some(pg) = msg.page {
        d.set_item(intern!(py, "page"), pg)?;
    }
    if let Some(comp) = msg.composition {
        d.set_item(intern!(py, "composition"), comp_to_py(py, comp)?)?;
    }
    Ok(d.into())
}

#[pyfunction]
#[pyo3(name = "decode_access_message")]
fn py_decode_access_message(
    py: Python<'_>,
    src: u16,
    dst: u16,
    access: &[u8],
) -> PyResult<Option<PyObject>> {
    let Some(msg) = decode_access_message(src, dst, access) else {
        return Ok(None);
    };
    Ok(Some(decoded_access_message_to_py(py, msg)?))
}

fn comp_to_py(py: Python<'_>, comp: CompositionDataPage0) -> PyResult<PyObject> {
    let cd = PyDict::new_bound(py);
    cd.set_item("cid", comp.cid)?;
    cd.set_item("pid", comp.pid)?;
    cd.set_item("vid", comp.vid)?;
    cd.set_item("crpl", comp.crpl)?;
    cd.set_item("features", comp.features)?;
    cd.set_item("inferred_category", comp.inferred_category)?;
    let els = PyList::empty_bound(py);
    for el in comp.elements {
        let ed = PyDict::new_bound(py);
        ed.set_item("loc", el.loc)?;
        ed.set_item("sig_models", el.sig_models)?;
        ed.set_item("vendor_models", el.vendor_models)?;
        els.append(ed)?;
    }
    cd.set_item("elements", els)?;
    Ok(cd.into())
}

#[pyfunction]
#[pyo3(name = "parse_composition_data_page0")]
fn py_parse_composition_data_page0(py: Python<'_>, data: &[u8]) -> PyResult<Option<PyObject>> {
    match parse_composition_data_page0(data) {
        Some(c) => Ok(Some(comp_to_py(py, c)?)),
        None => Ok(None),
    }
}

#[pyfunction]
#[pyo3(name = "rgb_to_hsl16")]
fn py_rgb_to_hsl16(r: u8, g: u8, b: u8) -> (u16, u16, u16) {
    rgb_to_hsl16(r, g, b)
}

#[pyfunction]
#[pyo3(name = "hsl16_to_rgb")]
fn py_hsl16_to_rgb(hue16: u16, sat16: u16, light16: u16) -> (u8, u8, u8) {
    hsl16_to_rgb(hue16, sat16, light16)
}

#[pyfunction]
#[pyo3(name = "rgb24_to_hsl16")]
fn py_rgb24_to_hsl16(rgb24: u32) -> (u16, u16, u16) {
    rgb24_to_hsl16(rgb24)
}

#[pyfunction]
#[pyo3(name = "hsl16_to_rgb24")]
fn py_hsl16_to_rgb24(hue16: u16, sat16: u16, light16: u16) -> u32 {
    hsl16_to_rgb24(hue16, sat16, light16)
}

#[pyfunction]
#[pyo3(name = "encode_hsl_set", signature = (lightness, hue, saturation, tid, ack=true))]
fn py_encode_hsl_set<'py>(
    py: Python<'py>,
    lightness: u16,
    hue: u16,
    saturation: u16,
    tid: u8,
    ack: bool,
) -> Bound<'py, PyBytes> {
    PyBytes::new_bound(py, &encode_hsl_set(lightness, hue, saturation, tid, ack))
}

#[pyfunction]
#[pyo3(name = "encode_miot_value")]
fn py_encode_miot_value<'py>(
    py: Python<'py>,
    fmt: &str,
    value: &Bound<'_, PyAny>,
) -> PyResult<Option<Bound<'py, PyBytes>>> {
    let mv = py_to_miot_val(value)?;
    Ok(encode_miot_value(fmt, &mv).map(|v| PyBytes::new_bound(py, &v)))
}

#[pyfunction]
#[pyo3(name = "encode_miot_typed_value")]
fn py_encode_miot_typed_value<'py>(
    py: Python<'py>,
    fmt: &str,
    value: &Bound<'_, PyAny>,
) -> PyResult<Option<(Bound<'py, PyBytes>, u8)>> {
    let mv = py_to_miot_val(value)?;
    Ok(encode_miot_typed_value(fmt, &mv).map(|(b, mt)| (PyBytes::new_bound(py, &b), mt)))
}

#[pyfunction]
#[pyo3(name = "decode_miot_value", signature = (fmt, raw, miot_type=None, strict_len=true))]
fn py_decode_miot_value(
    py: Python<'_>,
    fmt: &str,
    raw: &[u8],
    miot_type: Option<u8>,
    strict_len: bool,
) -> Option<PyObject> {
    decode_miot_value(fmt, raw, miot_type, strict_len).map(|mv| miot_val_to_py(py, mv))
}

#[pyfunction]
#[pyo3(name = "encode_miot_get_property")]
fn py_encode_miot_get_property<'py>(py: Python<'py>, siid: u8, piid: u8) -> Bound<'py, PyBytes> {
    PyBytes::new_bound(py, &encode_miot_get_property(siid, piid))
}

#[pyfunction]
#[allow(clippy::too_many_arguments)]
#[pyo3(name = "encode_miot_set_property", signature = (siid, piid, value, ack=true, tid=None, miot_type=Some(0), pad_to_4=true, omit_tail_when_no_tid=true))]
fn py_encode_miot_set_property<'py>(
    py: Python<'py>,
    siid: u8,
    piid: u8,
    value: &[u8],
    ack: bool,
    tid: Option<u8>,
    miot_type: Option<u8>,
    pad_to_4: bool,
    omit_tail_when_no_tid: bool,
) -> Bound<'py, PyBytes> {
    PyBytes::new_bound(
        py,
        &encode_miot_set_property(
            siid,
            piid,
            value,
            ack,
            tid,
            miot_type,
            pad_to_4,
            omit_tail_when_no_tid,
        ),
    )
}

#[pyfunction]
#[pyo3(name = "encode_miot_action", signature = (siid, aiid, tid, in_bytes=None, tid_after=true))]
fn py_encode_miot_action<'py>(
    py: Python<'py>,
    siid: u8,
    aiid: u8,
    tid: u8,
    in_bytes: Option<&[u8]>,
    tid_after: bool,
) -> Bound<'py, PyBytes> {
    PyBytes::new_bound(
        py,
        &encode_miot_action(siid, aiid, tid, in_bytes.unwrap_or(&[]), tid_after),
    )
}

#[pyfunction]
#[pyo3(name = "pack_two_key_indexes")]
fn py_pack_two_key_indexes<'py>(py: Python<'py>, first: u16, second: u16) -> Bound<'py, PyBytes> {
    PyBytes::new_bound(py, &pack_two_key_indexes(first, second))
}

#[pyfunction]
#[pyo3(name = "encode_config_composition_data_get", signature = (page=0))]
fn py_encode_config_composition_data_get<'py>(py: Python<'py>, page: u8) -> Bound<'py, PyBytes> {
    PyBytes::new_bound(py, &encode_config_composition_data_get(page))
}

#[pyfunction]
#[pyo3(name = "encode_config_appkey_add", signature = (app_key, net_key_idx=0, app_key_idx=0))]
fn py_encode_config_appkey_add<'py>(
    py: Python<'py>,
    app_key: &[u8],
    net_key_idx: u16,
    app_key_idx: u16,
) -> PyResult<Bound<'py, PyBytes>> {
    let k: &[u8; 16] = app_key.try_into().map_err(|_| PyValueError::new_err("app_key must be 16 bytes"))?;
    Ok(PyBytes::new_bound(py, &encode_config_appkey_add(k, net_key_idx, app_key_idx)))
}

#[pyfunction]
#[pyo3(name = "encode_config_model_app_bind", signature = (elem_addr, model_id, app_key_idx=0, company_id=None))]
fn py_encode_config_model_app_bind<'py>(
    py: Python<'py>,
    elem_addr: u16,
    model_id: u16,
    app_key_idx: u16,
    company_id: Option<u16>,
) -> Bound<'py, PyBytes> {
    PyBytes::new_bound(
        py,
        &encode_config_model_app_bind(elem_addr, model_id, app_key_idx, company_id),
    )
}

#[pyfunction]
#[pyo3(name = "is_placeholder_beaconkey")]
fn py_is_placeholder_beaconkey(raw: &[u8]) -> bool {
    is_placeholder_beaconkey(raw)
}

#[pyfunction]
#[pyo3(name = "expand_legacy_beaconkey", signature = (beaconkey, strict=false))]
fn py_expand_legacy_beaconkey<'py>(
    py: Python<'py>,
    beaconkey: &[u8],
    strict: bool,
) -> PyResult<Bound<'py, PyBytes>> {
    let out = expand_legacy_beaconkey(beaconkey, strict)
        .map_err(|e| PyValueError::new_err(e.to_string()))?;
    Ok(PyBytes::new_bound(py, &out))
}

#[pyfunction]
#[pyo3(name = "build_mibeacon_v4_nonce")]
fn py_build_mibeacon_v4_nonce<'py>(
    py: Python<'py>,
    mac_le: &[u8],
    pdid: u16,
    frame_cnt: u8,
    ext0: u8,
    ext1: u8,
    ext2: u8,
) -> PyResult<Bound<'py, PyBytes>> {
    let m: &[u8; 6] = mac_le.try_into().map_err(|_| PyValueError::new_err("mac_le must be 6 bytes"))?;
    Ok(PyBytes::new_bound(
        py,
        &build_mibeacon_v4_nonce(m, pdid, frame_cnt, ext0, ext1, ext2),
    ))
}

#[pyfunction]
#[allow(clippy::too_many_arguments)]
#[pyo3(name = "build_mibeacon_v2_nonce")]
fn py_build_mibeacon_v2_nonce<'py>(
    py: Python<'py>,
    frame_ctrl: u16,
    pdid: u16,
    frame_cnt: u8,
    ext0: u8,
    ext1: u8,
    ext2: u8,
    mac_le: &[u8],
) -> PyResult<Bound<'py, PyBytes>> {
    let m: &[u8; 6] = mac_le.try_into().map_err(|_| PyValueError::new_err("mac_le must be 6 bytes"))?;
    Ok(PyBytes::new_bound(
        py,
        &build_mibeacon_v2_nonce(frame_ctrl, pdid, frame_cnt, ext0, ext1, ext2, m),
    ))
}

#[pyfunction]
#[pyo3(name = "parse_mibeacon", signature = (raw, fallback_mac=""))]
fn py_parse_mibeacon(py: Python<'_>, raw: &[u8], fallback_mac: &str) -> PyResult<Option<PyObject>> {
    let fb = if fallback_mac.is_empty() { None } else { Some(fallback_mac) };
    let Ok(f) = parse_mibeacon(raw, fb) else {
        return Ok(None);
    };
    let d = PyDict::new_bound(py);
    d.set_item(intern!(py, "version"), f.version)?;
    d.set_item(intern!(py, "frame_ctrl"), f.frame_ctrl)?;
    d.set_item(intern!(py, "product_id"), f.product_id)?;
    d.set_item(intern!(py, "frame_cnt"), f.frame_cnt)?;
    d.set_item(intern!(py, "mac"), f.mac)?;
    d.set_item(intern!(py, "mac_le"), PyBytes::new_bound(py, &f.mac_le))?;
    d.set_item(intern!(py, "encrypted"), f.encrypted)?;
    d.set_item(intern!(py, "has_object"), f.has_object)?;
    d.set_item(intern!(py, "is_mesh"), f.is_mesh)?;
    d.set_item(intern!(py, "registered"), f.registered)?;
    d.set_item(intern!(py, "auth_mode"), f.auth_mode)?;
    d.set_item(intern!(py, "capability"), f.capability)?;
    d.set_item(intern!(py, "payload"), PyBytes::new_bound(py, &f.payload))?;
    d.set_item(intern!(py, "mesh_info"), f.mesh_info)?;
    Ok(Some(d.into()))
}

#[pyfunction]
#[pyo3(name = "decrypt_mibeacon", signature = (raw, bindkey, fallback_mac=""))]
fn py_decrypt_mibeacon<'py>(
    py: Python<'py>,
    raw: &[u8],
    bindkey: &[u8],
    fallback_mac: &str,
) -> Option<(Bound<'py, PyBytes>, u32)> {
    let fb = if fallback_mac.is_empty() { None } else { Some(fallback_mac) };
    let frame = parse_mibeacon(raw, fb).ok()?;
    let (plain, cnt) = decrypt_mibeacon_frame(&frame, bindkey).ok()?;
    Some((PyBytes::new_bound(py, &plain), cnt))
}

#[pyfunction]
#[allow(clippy::too_many_arguments)]
#[pyo3(name = "decrypt_mibeacon_parts")]
fn py_decrypt_mibeacon_parts<'py>(
    py: Python<'py>,
    version: u8,
    frame_ctrl: u16,
    pdid: u16,
    frame_cnt: u8,
    mac_le: &[u8],
    payload: &[u8],
    bindkey: &[u8],
    has_object: bool,
    encrypted: bool,
) -> Option<(Bound<'py, PyBytes>, u32)> {
    let ml: [u8; 6] = mac_le.try_into().ok()?;
    let frame = MiBeaconFrame {
        version,
        frame_ctrl,
        product_id: pdid,
        frame_cnt,
        mac: String::new(),
        mac_le: ml,
        encrypted,
        has_object,
        is_mesh: (frame_ctrl & 0x0080) != 0,
        registered: (frame_ctrl & 0x0100) != 0,
        auth_mode: ((frame_ctrl >> 10) & 0x03) as u8,
        capability: None,
        payload: payload.to_vec(),
        mesh_info: 0,
    };
    let (plain, cnt) = decrypt_mibeacon_frame(&frame, bindkey).ok()?;
    Some((PyBytes::new_bound(py, &plain), cnt))
}

#[pyfunction]
#[pyo3(name = "aes128_ccm_decrypt")]
fn py_aes128_ccm_decrypt<'py>(
    py: Python<'py>,
    key: &[u8],
    nonce: &[u8],
    aad: &[u8],
    ciphertext: &[u8],
    tag: &[u8],
) -> Option<Bound<'py, PyBytes>> {
    let k16: &[u8; 16] = key.try_into().ok()?;
    let plain = aes128_ccm_decrypt(k16, nonce, aad, ciphertext, tag).ok()?;
    Some(PyBytes::new_bound(py, &plain))
}

#[pyfunction]
#[pyo3(name = "parse_mibeacon_objects", signature = (plaintext, stop_on_zero_len=true))]
fn py_parse_mibeacon_objects<'py>(
    py: Python<'py>,
    plaintext: &[u8],
    stop_on_zero_len: bool,
) -> Vec<(u16, Bound<'py, PyBytes>)> {
    parse_mibeacon_objects(plaintext, stop_on_zero_len)
        .into_iter()
        .map(|(eid, data)| (eid, PyBytes::new_bound(py, &data)))
        .collect()
}

#[pyfunction]
#[pyo3(name = "decode_mibeacon_eid", signature = (eid, edata, model=""))]
fn py_decode_mibeacon_eid(
    py: Python<'_>,
    eid: u16,
    edata: &[u8],
    model: &str,
) -> PyResult<PyObject> {
    eid_items_to_py(py, decode_mibeacon_eid(eid, edata, model))
}

#[pyfunction]
#[pyo3(name = "decode_mibeacon_payload", signature = (plaintext, model=""))]
fn py_decode_mibeacon_payload(
    py: Python<'_>,
    plaintext: &[u8],
    model: &str,
) -> PyResult<PyObject> {
    eid_items_to_py(py, decode_mibeacon_payload(plaintext, model))
}

#[pyfunction]
#[pyo3(name = "has_relevant_ble_ad")]
fn py_has_relevant_ble_ad(raw: &[u8]) -> bool {
    has_relevant_ble_ad(raw)
}

fn parsed_ble_adv_to_py_dict(py: Python<'_>, p: ParsedBleAdv) -> PyResult<Bound<'_, PyDict>> {
    let d = PyDict::new_bound(py);
    let mm: Vec<Bound<'_, PyBytes>> = p.mesh_message.iter().map(|v| PyBytes::new_bound(py, v)).collect();
    let mb: Vec<Bound<'_, PyBytes>> = p.mesh_beacon.iter().map(|v| PyBytes::new_bound(py, v)).collect();
    let sd16 = PyDict::new_bound(py);
    for (u, v) in p.svc_data_16 {
        sd16.set_item(u, PyBytes::new_bound(py, &v))?;
    }
    let mfr = PyDict::new_bound(py);
    for (cid, v) in p.mfr_data {
        mfr.set_item(cid, PyBytes::new_bound(py, &v))?;
    }
    d.set_item(intern!(py, "mesh_message"), mm)?;
    d.set_item(intern!(py, "mesh_beacon"), mb)?;
    d.set_item(intern!(py, "service_data_16"), sd16)?;
    d.set_item(intern!(py, "uuids_16"), p.uuids_16)?;
    d.set_item(intern!(py, "manufacturer_data"), mfr)?;
    d.set_item(intern!(py, "local_name"), p.local_name)?;
    d.set_item(intern!(py, "relevant"), p.relevant)?;
    Ok(d)
}

#[pyfunction]
#[pyo3(name = "parse_raw_ble_adv", signature = (raw_ad, require_relevant=false))]
fn py_parse_raw_ble_adv(py: Python<'_>, raw_ad: &[u8], require_relevant: bool) -> PyResult<Option<PyObject>> {
    let Some(p) = parse_raw_ble_adv(raw_ad, require_relevant) else {
        return Ok(None);
    };
    Ok(Some(parsed_ble_adv_to_py_dict(py, p)?.into()))
}

#[pyfunction]
#[pyo3(name = "decode_esphome_raw_advs", signature = (payload, relevant_only=true, collect_adv=true))]
fn py_decode_esphome_raw_advs(
    py: Python<'_>,
    payload: &[u8],
    relevant_only: bool,
    collect_adv: bool,
) -> PyResult<(usize, PyObject)> {
    let mut total_count = 0usize;
    if !collect_adv {
        for_each_esphome_raw_adv(payload, false, |_adv| {
            total_count += 1;
        });
        return Ok((total_count, PyList::empty_bound(py).into()));
    }
    let out = PyList::empty_bound(py);
    let k_address = intern!(py, "address");
    let k_rssi = intern!(py, "rssi");
    let k_address_type = intern!(py, "address_type");
    let mut err: Option<PyErr> = None;
    for_each_esphome_raw_adv(payload, false, |adv| {
        if err.is_some() {
            return;
        }
        total_count += 1;
        if adv.data.is_empty() && relevant_only {
            return;
        }
        if let Some(parsed) = parse_raw_ble_adv(adv.data, relevant_only) {
            match parsed_ble_adv_to_py_dict(py, parsed) {
                Ok(d) => {
                    if let Err(e) = d
                        .set_item(k_address, adv.address)
                        .and_then(|_| d.set_item(k_rssi, adv.rssi))
                        .and_then(|_| d.set_item(k_address_type, adv.address_type))
                        .and_then(|_| out.append(d))
                    {
                        err = Some(e);
                    }
                }
                Err(e) => err = Some(e),
            }
        }
    });
    if let Some(e) = err {
        return Err(e);
    }
    Ok((total_count, out.into()))
}

#[pyfunction]
#[pyo3(name = "normalize_proxy_key")]
fn py_normalize_proxy_key(raw: &str) -> String {
    normalize_proxy_key(raw)
}

#[pyfunction]
#[pyo3(name = "normalize_room_key")]
fn py_normalize_room_key(name: &str) -> String {
    normalize_room_key(name)
}

#[pyfunction]
#[pyo3(name = "canonicalize_room_name", signature = (candidate, known_rooms=vec![]))]
fn py_canonicalize_room_name(candidate: &str, known_rooms: Vec<String>) -> String {
    canonicalize_room_name(candidate, &known_rooms)
}

fn parse_peers(peers_raw: Vec<(String, String, Vec<(String, f64)>)>) -> Vec<PeerRoomSample> {
    peers_raw
        .into_iter()
        .map(|(key, room, proxy_rssi)| PeerRoomSample {
            key,
            room,
            proxy_rssi,
        })
        .collect()
}

#[pyfunction]
#[pyo3(name = "infer_proxy_room_from_peers", signature = (proxy_aliases, peers, forward_hits=vec![], known_rooms=vec![]))]
fn py_infer_proxy_room_from_peers(
    proxy_aliases: Vec<String>,
    peers: Vec<(String, String, Vec<(String, f64)>)>,
    forward_hits: Vec<(String, f64)>,
    known_rooms: Vec<String>,
) -> Option<(String, String)> {
    infer_proxy_room_from_peers(&proxy_aliases, &parse_peers(peers), &forward_hits, &known_rooms)
}

#[pyfunction]
#[pyo3(name = "infer_nearest_room", signature = (target_key, proxy_scores, proxy_rooms=vec![], peers=vec![], known_rooms=vec![]))]
fn py_infer_nearest_room(
    target_key: &str,
    proxy_scores: Vec<(String, f64)>,
    proxy_rooms: Vec<(String, String)>,
    peers: Vec<(String, String, Vec<(String, f64)>)>,
    known_rooms: Vec<String>,
) -> Option<(String, String)> {
    infer_nearest_room(target_key, &proxy_scores, &proxy_rooms, &parse_peers(peers), &known_rooms)
}

// ---------------------------------------------------------------------------
// Catalog (.rodata zero-IO) bindings
// ---------------------------------------------------------------------------

#[pyfunction]
fn catalog_has_template(urn: &str) -> bool {
    catalog_store::has_template(urn)
}

#[pyfunction]
fn catalog_lookup_model_urn(model: &str) -> Option<String> {
    catalog_store::lookup_model_urn(model)
}

#[pyfunction]
fn catalog_lookup_template_by_urn<'py>(
    py: Python<'py>,
    urn: &str,
) -> Option<Bound<'py, PyBytes>> {
    catalog_store::lookup_template_arc_by_urn(urn).map(|v| PyBytes::new_bound(py, &v))
}

#[pyfunction]
fn catalog_lookup_template_for_model<'py>(
    py: Python<'py>,
    model: &str,
) -> Option<(String, Bound<'py, PyBytes>)> {
    catalog_store::lookup_template_arc_for_model(model)
        .map(|(urn, tpl)| (urn, PyBytes::new_bound(py, &tpl)))
}

#[pyfunction]
fn catalog_counts(py: Python<'_>) -> PyResult<PyObject> {
    let c = catalog_store::counts();
    let d = PyDict::new_bound(py);
    d.set_item(intern!(py, "total_models"), c.total_models)?;
    d.set_item(intern!(py, "bundled_specs"), c.bundled_specs)?;
    d.set_item(intern!(py, "dt_count"), c.dt_count)?;
    d.set_item(intern!(py, "template_count"), c.template_count)?;
    d.set_item(intern!(py, "rodata_bytes"), catalog_store::rodata_bytes())?;
    Ok(d.into())
}

#[pyfunction]
fn catalog_all_models() -> PyResult<Vec<String>> {
    Ok(catalog_store::all_models_slice().to_vec())
}

#[pyfunction]
fn catalog_bundled_urns(py: Python<'_>) -> PyResult<PyObject> {
    let map = catalog_store::bundled_urns_map();
    let d = PyDict::new_bound(py);
    for (k, v) in map {
        d.set_item(k, *v)?;
    }
    Ok(d.into())
}

#[pyfunction]
fn catalog_clear_cache() {
    catalog_store::clear_cache();
}

fn extract_bytes_cow(obj: &Bound<'_, PyAny>) -> PyResult<Vec<u8>> {
    if let Ok(b) = obj.extract::<&[u8]>() {
        return Ok(b.to_vec());
    }
    obj.extract::<Vec<u8>>()
}

#[pyfunction]
#[pyo3(signature = (uuid16, payload, mac = "", bindkey = None))]
fn bthome_parse_service_data<'py>(
    py: Python<'py>,
    uuid16: u16,
    payload: &Bound<'py, PyAny>,
    mac: &str,
    bindkey: Option<&Bound<'py, PyAny>>,
) -> PyResult<(
    u8,
    String,
    bool,
    bool,
    Option<i64>,
    Option<u32>,
    Bound<'py, PyList>,
)> {
    let payload_vec = extract_bytes_cow(payload)?;
    let bk_vec = match bindkey {
        Some(b) if !b.is_none() => Some(extract_bytes_cow(b)?),
        _ => None,
    };
    let frame = mesh_core::bthome::parse_bthome_service_data(
        uuid16,
        &payload_vec,
        mac,
        bk_vec.as_deref(),
    )
    .map_err(|e| PyValueError::new_err(e.to_string()))?;
    let meas_list = PyList::empty_bound(py);
    for m in frame.measurements {
        let py_val: PyObject = match m.value {
            mesh_core::bthome::BthomeVal::Bool(b) => b.into_py(py),
            mesh_core::bthome::BthomeVal::Int(i) => i.into_py(py),
            mesh_core::bthome::BthomeVal::Float(f) => f.into_py(py),
            mesh_core::bthome::BthomeVal::Str(s) => s.into_py(py),
        };
        let tup = PyTuple::new_bound(
            py,
            [
                m.obj_id.into_py(py),
                m.name.into_py(py),
                m.kind.into_py(py),
                py_val,
                m.unit.into_py(py),
                m.event_steps.into_py(py),
            ],
        );
        meas_list.append(tup)?;
    }
    Ok((
        frame.version,
        frame.mac,
        frame.encrypted,
        frame.trigger_based,
        frame.packet_id,
        frame.counter,
        meas_list,
    ))
}

#[pyfunction]
fn bthome_resolve_mac_be<'py>(
    py: Python<'py>,
    mac: &str,
) -> (String, Bound<'py, PyBytes>) {
    let (clean, be_opt) = mesh_core::bthome::resolve_bthome_mac_be(mac);
    match be_opt {
        Some(be) => (clean, PyBytes::new_bound(py, &be)),
        None => (clean, PyBytes::new_bound(py, &[])),
    }
}

#[pyfunction]
fn mesh_health_percentile(samples: Vec<f64>, pct: f64) -> Option<f64> {
    mesh_core::health::percentile_slice(&samples, pct)
}

#[pyfunction]
#[pyo3(signature = (
    has_periodic_traffic,
    ema_interval,
    passive_intervals,
    is_unknown_power,
    packet_loss_rate,
    jitter_s,
    min_silence_timeout_s,
    max_silence_timeout_s,
    fallback_silence_timeout_s,
    unknown_silence_timeout_s,
    silence_multiplier,
    direct_jitter_max_s,
    fallback_jitter_max_s
))]
#[allow(clippy::too_many_arguments)]
fn mesh_health_silence_timeout(
    has_periodic_traffic: bool,
    ema_interval: Option<f64>,
    passive_intervals: Vec<f64>,
    is_unknown_power: bool,
    packet_loss_rate: f64,
    jitter_s: f64,
    min_silence_timeout_s: f64,
    max_silence_timeout_s: f64,
    fallback_silence_timeout_s: f64,
    unknown_silence_timeout_s: f64,
    silence_multiplier: f64,
    direct_jitter_max_s: f64,
    fallback_jitter_max_s: f64,
) -> f64 {
    let p75 = mesh_core::health::percentile_slice(&passive_intervals, 0.75);
    mesh_core::health::compute_silence_timeout(
        has_periodic_traffic,
        ema_interval,
        p75,
        is_unknown_power,
        packet_loss_rate,
        jitter_s,
        min_silence_timeout_s,
        max_silence_timeout_s,
        fallback_silence_timeout_s,
        unknown_silence_timeout_s,
        silence_multiplier,
        direct_jitter_max_s,
        fallback_jitter_max_s,
    )
}

#[pyfunction]
fn mesh_health_probe_timeout(
    rtt_samples_ms: Vec<f64>,
    packet_loss_rate: f64,
    probe_timeout_s: f64,
    min_probe_timeout_s: f64,
    max_probe_timeout_s: f64,
) -> f64 {
    let p90 = mesh_core::health::percentile_slice(&rtt_samples_ms, 0.90);
    mesh_core::health::compute_probe_timeout(
        p90,
        packet_loss_rate,
        probe_timeout_s,
        min_probe_timeout_s,
        max_probe_timeout_s,
    )
}

#[pyclass(name = "EsphomeStreamCodec")]
struct PyEsphomeStreamCodec {
    inner: protocols_core::esphome_frame::EsphomeStreamCodec,
}

#[pymethods]
impl PyEsphomeStreamCodec {
    #[new]
    #[pyo3(signature = (use_noise=false))]
    fn new(use_noise: bool) -> Self {
        Self {
            inner: protocols_core::esphome_frame::EsphomeStreamCodec::new(use_noise),
        }
    }

    fn is_noise(&self) -> bool {
        self.inner.is_noise()
    }

    fn is_ready(&self) -> bool {
        self.inner.is_ready()
    }

    fn start_handshake<'py>(
        &mut self,
        py: Python<'py>,
        psk: &str,
    ) -> PyResult<Bound<'py, PyBytes>> {
        let out = self
            .inner
            .start_handshake(psk)
            .map_err(|e| PyValueError::new_err(e.to_string()))?;
        Ok(PyBytes::new_bound(py, &out))
    }

    fn complete_handshake(&mut self, chunk: &[u8]) -> PyResult<bool> {
        self.inner
            .complete_handshake(chunk)
            .map_err(|e| PyValueError::new_err(e.to_string()))
    }

    fn feed_bytes<'py>(
        &mut self,
        py: Python<'py>,
        chunk: &[u8],
    ) -> PyResult<Bound<'py, PyList>> {
        let frames = self
            .inner
            .feed_bytes(chunk)
            .map_err(|e| PyValueError::new_err(e.to_string()))?;
        let out = PyList::empty_bound(py);
        for (msg_type, payload) in frames {
            let tup = PyTuple::new_bound(
                py,
                [
                    msg_type.into_py(py),
                    PyBytes::new_bound(py, &payload).into_py(py),
                ],
            );
            out.append(tup)?;
        }
        Ok(out)
    }

    fn encode_frame<'py>(
        &mut self,
        py: Python<'py>,
        msg_type: u32,
        payload: &[u8],
    ) -> PyResult<Bound<'py, PyBytes>> {
        let out = self
            .inner
            .encode_frame(msg_type, payload)
            .map_err(|e| PyValueError::new_err(e.to_string()))?;
        Ok(PyBytes::new_bound(py, &out))
    }
}

#[pyclass(name = "TelemetryGate")]
struct PyTelemetryGate {
    inner: mesh_core::telemetry::TelemetryGate,
}

#[pymethods]
impl PyTelemetryGate {
    #[new]
    #[pyo3(signature = (min_capacity=512, window_s=60.0))]
    fn new(min_capacity: usize, window_s: f64) -> Self {
        Self {
            inner: mesh_core::telemetry::TelemetryGate::new(min_capacity, window_s),
        }
    }

    #[getter]
    fn window_s(&self) -> f64 {
        self.inner.window_s()
    }

    #[setter]
    fn set_window_s(&mut self, window_s: f64) {
        self.inner.set_window_s(window_s);
    }

    fn should_emit(&mut self, key: &str, device_class: &str, new_val: f64, now_s: f64) -> bool {
        self.inner.should_emit(key, device_class, new_val, now_s)
    }

    fn invalidate(&mut self, key: &str) -> bool {
        self.inner.invalidate(key)
    }

    fn clear(&mut self) {
        self.inner.clear();
    }

    fn stats(&self, py: Python<'_>) -> PyResult<PyObject> {
        let st = self.inner.stats();
        let d = PyDict::new_bound(py);
        d.set_item(intern!(py, "total_checks"), st.total_checks)?;
        d.set_item(intern!(py, "emitted_writes"), st.emitted_writes)?;
        d.set_item(intern!(py, "suppressed_writes"), st.suppressed_writes)?;
        d.set_item(intern!(py, "active_slots"), st.active_slots)?;
        d.set_item(intern!(py, "capacity"), st.capacity)?;
        Ok(d.into())
    }
}

#[pyfunction]
#[pyo3(name = "is_mains_occupancy_model")]
fn py_is_mains_occupancy_model(model: &str) -> bool {
    mesh_core::classify::is_mains_occupancy_model(model)
}

#[pyfunction]
#[pyo3(name = "is_wifi_override_model")]
fn py_is_wifi_override_model(model: &str) -> bool {
    mesh_core::classify::is_wifi_override_model(model)
}

#[pyfunction]
#[pyo3(name = "is_stateless_event_or_presence_blt", signature = (did, model="", urn=""))]
fn py_is_stateless_event_or_presence_blt(did: &str, model: &str, urn: &str) -> bool {
    mesh_core::classify::is_stateless_event_or_presence_blt(did, model, urn)
}

#[pyfunction]
#[pyo3(
    name = "classify_mesh_power_source",
    signature = (model="", category="", urn="", has_battery_service=false, has_ac_service=false, is_event_only=false)
)]
fn py_classify_mesh_power_source(
    model: &str,
    category: &str,
    urn: &str,
    has_battery_service: bool,
    has_ac_service: bool,
    is_event_only: bool,
) -> &'static str {
    mesh_core::classify::classify_mesh_power_source(
        model,
        category,
        urn,
        has_battery_service,
        has_ac_service,
        is_event_only,
    )
    .as_str()
}

#[pyfunction]
#[pyo3(
    name = "is_sleepy_mesh_device",
    signature = (model="", category="", urn="", has_battery_only=false)
)]
fn py_is_sleepy_mesh_device(
    model: &str,
    category: &str,
    urn: &str,
    has_battery_only: bool,
) -> bool {
    mesh_core::classify::is_sleepy_mesh_device(model, category, urn, has_battery_only)
}

#[pyfunction]
#[pyo3(
    name = "is_sleepy_device_meta",
    signature = (did="", model="", protocol="", urn="", extra_sleepy=false)
)]
fn py_is_sleepy_device_meta(
    did: &str,
    model: &str,
    protocol: &str,
    urn: &str,
    extra_sleepy: bool,
) -> bool {
    mesh_core::classify::is_sleepy_device_meta(did, model, protocol, urn, extra_sleepy)
}

#[pyfunction]
#[pyo3(name = "deadband_threshold_for_class", signature = (device_class, prev_val=0.0))]
fn py_deadband_threshold_for_class(device_class: &str, prev_val: f64) -> Option<f64> {
    mesh_core::classify::deadband_threshold_for_class(device_class, prev_val)
}

#[pyfunction]
#[pyo3(name = "should_suppress_jitter", signature = (device_class, prev_val, new_val, elapsed_s, window_s=60.0))]
fn py_should_suppress_jitter(
    device_class: &str,
    prev_val: f64,
    new_val: f64,
    elapsed_s: f64,
    window_s: f64,
) -> bool {
    mesh_core::classify::should_suppress_jitter(device_class, prev_val, new_val, elapsed_s, window_s)
}

#[pyfunction]
#[pyo3(name = "content_fingerprint_hex")]
fn py_content_fingerprint_hex(data: &[u8]) -> String {
    mesh_core::persist::content_fingerprint_hex(data)
}

#[pyfunction]
#[pyo3(name = "atomic_write_if_changed", signature = (path, data, mode=None, fsync=false))]
fn py_atomic_write_if_changed(
    path: std::path::PathBuf,
    data: &[u8],
    mode: Option<u32>,
    fsync: bool,
) -> PyResult<bool> {
    mesh_core::persist::atomic_write_if_changed(&path, data, mode, fsync)
        .map_err(|e| pyo3::exceptions::PyOSError::new_err(e.to_string()))
}

#[pymodule]
fn xiaomi_mesh_native(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_class::<MeshRuntime>()?;
    m.add_class::<PyEsphomeStreamCodec>()?;
    m.add_class::<PyTelemetryGate>()?;
    m.add_function(wrap_pyfunction!(native_version, m)?)?;
    m.add_function(wrap_pyfunction!(native_build_info, m)?)?;
    m.add_function(wrap_pyfunction!(s1, m)?)?;
    m.add_function(wrap_pyfunction!(k1, m)?)?;
    m.add_function(wrap_pyfunction!(k2, m)?)?;
    m.add_function(wrap_pyfunction!(k3, m)?)?;
    m.add_function(wrap_pyfunction!(k4, m)?)?;
    m.add_function(wrap_pyfunction!(aes_cmac, m)?)?;
    m.add_function(wrap_pyfunction!(aes_ecb, m)?)?;
    m.add_function(wrap_pyfunction!(py_derive_identity_key, m)?)?;
    m.add_function(wrap_pyfunction!(py_derive_beacon_key, m)?)?;
    m.add_function(wrap_pyfunction!(py_verify_secure_network_beacon, m)?)?;
    m.add_function(wrap_pyfunction!(py_match_proxy_service_data, m)?)?;
    m.add_function(wrap_pyfunction!(py_sar_encode, m)?)?;
    m.add_function(wrap_pyfunction!(py_encrypt_network_pdu, m)?)?;
    m.add_function(wrap_pyfunction!(py_decrypt_network_pdu, m)?)?;
    m.add_function(wrap_pyfunction!(py_encrypt_access_payload, m)?)?;
    m.add_function(wrap_pyfunction!(py_decrypt_access_payload, m)?)?;
    m.add_function(wrap_pyfunction!(py_build_segment_ack_pdu, m)?)?;
    m.add_function(wrap_pyfunction!(py_decode_access_message, m)?)?;
    m.add_function(wrap_pyfunction!(py_parse_composition_data_page0, m)?)?;
    m.add_function(wrap_pyfunction!(py_rgb_to_hsl16, m)?)?;
    m.add_function(wrap_pyfunction!(py_hsl16_to_rgb, m)?)?;
    m.add_function(wrap_pyfunction!(py_rgb24_to_hsl16, m)?)?;
    m.add_function(wrap_pyfunction!(py_hsl16_to_rgb24, m)?)?;
    m.add_function(wrap_pyfunction!(py_encode_hsl_set, m)?)?;
    m.add_function(wrap_pyfunction!(py_encode_miot_value, m)?)?;
    m.add_function(wrap_pyfunction!(py_encode_miot_typed_value, m)?)?;
    m.add_function(wrap_pyfunction!(py_decode_miot_value, m)?)?;
    m.add_function(wrap_pyfunction!(py_encode_miot_get_property, m)?)?;
    m.add_function(wrap_pyfunction!(py_encode_miot_set_property, m)?)?;
    m.add_function(wrap_pyfunction!(py_encode_miot_action, m)?)?;
    m.add_function(wrap_pyfunction!(py_pack_two_key_indexes, m)?)?;
    m.add_function(wrap_pyfunction!(py_encode_config_composition_data_get, m)?)?;
    m.add_function(wrap_pyfunction!(py_encode_config_appkey_add, m)?)?;
    m.add_function(wrap_pyfunction!(py_encode_config_model_app_bind, m)?)?;
    m.add_function(wrap_pyfunction!(py_is_placeholder_beaconkey, m)?)?;
    m.add_function(wrap_pyfunction!(py_expand_legacy_beaconkey, m)?)?;
    m.add_function(wrap_pyfunction!(py_build_mibeacon_v4_nonce, m)?)?;
    m.add_function(wrap_pyfunction!(py_build_mibeacon_v2_nonce, m)?)?;
    m.add_function(wrap_pyfunction!(py_parse_mibeacon, m)?)?;
    m.add_function(wrap_pyfunction!(py_decrypt_mibeacon, m)?)?;
    m.add_function(wrap_pyfunction!(py_decrypt_mibeacon_parts, m)?)?;
    m.add_function(wrap_pyfunction!(py_aes128_ccm_decrypt, m)?)?;
    m.add_function(wrap_pyfunction!(py_parse_mibeacon_objects, m)?)?;
    m.add_function(wrap_pyfunction!(py_decode_mibeacon_eid, m)?)?;
    m.add_function(wrap_pyfunction!(py_decode_mibeacon_payload, m)?)?;
    m.add_function(wrap_pyfunction!(py_has_relevant_ble_ad, m)?)?;
    m.add_function(wrap_pyfunction!(py_parse_raw_ble_adv, m)?)?;
    m.add_function(wrap_pyfunction!(py_decode_esphome_raw_advs, m)?)?;
    m.add_function(wrap_pyfunction!(py_normalize_proxy_key, m)?)?;
    m.add_function(wrap_pyfunction!(py_normalize_room_key, m)?)?;
    m.add_function(wrap_pyfunction!(py_canonicalize_room_name, m)?)?;
    m.add_function(wrap_pyfunction!(py_infer_proxy_room_from_peers, m)?)?;
    m.add_function(wrap_pyfunction!(py_infer_nearest_room, m)?)?;
    m.add_function(wrap_pyfunction!(catalog_has_template, m)?)?;
    m.add_function(wrap_pyfunction!(catalog_lookup_model_urn, m)?)?;
    m.add_function(wrap_pyfunction!(catalog_lookup_template_by_urn, m)?)?;
    m.add_function(wrap_pyfunction!(catalog_lookup_template_for_model, m)?)?;
    m.add_function(wrap_pyfunction!(catalog_counts, m)?)?;
    m.add_function(wrap_pyfunction!(catalog_all_models, m)?)?;
    m.add_function(wrap_pyfunction!(catalog_bundled_urns, m)?)?;
    m.add_function(wrap_pyfunction!(catalog_clear_cache, m)?)?;
    m.add_function(wrap_pyfunction!(cloud::cloud_make_nonce, m)?)?;
    m.add_function(wrap_pyfunction!(cloud::py_cloud_sign_nonce, m)?)?;
    m.add_function(wrap_pyfunction!(cloud::py_cloud_signature, m)?)?;
    m.add_function(wrap_pyfunction!(cloud::py_cloud_rc4_crypt, m)?)?;
    m.add_function(wrap_pyfunction!(cloud::py_cloud_encrypt_params, m)?)?;
    m.add_function(wrap_pyfunction!(cloud::py_cloud_decrypt_response_json, m)?)?;
    m.add_function(wrap_pyfunction!(cloud::py_cloud_validate_url, m)?)?;
    m.add_function(wrap_pyfunction!(cloud::py_cloud_start_qr_login, m)?)?;
    m.add_function(wrap_pyfunction!(cloud::py_cloud_poll_lp_once, m)?)?;
    m.add_function(wrap_pyfunction!(cloud::py_cloud_finish_sts, m)?)?;
    m.add_function(wrap_pyfunction!(cloud::py_cloud_api_post_rc4, m)?)?;
    m.add_function(wrap_pyfunction!(cloud::cloud_origin_tuple, m)?)?;
    m.add_function(wrap_pyfunction!(bthome_parse_service_data, m)?)?;
    m.add_function(wrap_pyfunction!(bthome_resolve_mac_be, m)?)?;
    m.add_function(wrap_pyfunction!(mesh_health_percentile, m)?)?;
    m.add_function(wrap_pyfunction!(mesh_health_silence_timeout, m)?)?;
    m.add_function(wrap_pyfunction!(mesh_health_probe_timeout, m)?)?;
    m.add_function(wrap_pyfunction!(py_is_mains_occupancy_model, m)?)?;
    m.add_function(wrap_pyfunction!(py_is_wifi_override_model, m)?)?;
    m.add_function(wrap_pyfunction!(py_is_stateless_event_or_presence_blt, m)?)?;
    m.add_function(wrap_pyfunction!(py_classify_mesh_power_source, m)?)?;
    m.add_function(wrap_pyfunction!(py_is_sleepy_mesh_device, m)?)?;
    m.add_function(wrap_pyfunction!(py_is_sleepy_device_meta, m)?)?;
    m.add_function(wrap_pyfunction!(py_deadband_threshold_for_class, m)?)?;
    m.add_function(wrap_pyfunction!(py_should_suppress_jitter, m)?)?;
    m.add_function(wrap_pyfunction!(py_content_fingerprint_hex, m)?)?;
    m.add_function(wrap_pyfunction!(py_atomic_write_if_changed, m)?)?;
    Ok(())
}
