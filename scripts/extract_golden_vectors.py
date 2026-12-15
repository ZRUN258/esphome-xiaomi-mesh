#!/usr/bin/env python3
"""Extract 100% golden behavior snapshots from the baseline Python core.

Saves `tests/fixtures/golden_vectors.json` before Rust migration edits begin so
Rust crates and py-bridge can verify exact byte-for-byte & semantic parity.
"""
from __future__ import annotations

import base64
import gzip
import json
import struct
import sys
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from cryptography.hazmat.primitives.ciphers.aead import AESCCM  # noqa: E402

from xiaomi_mesh import mi_cloud, mibeacon, miot_spec, protocol_core, proximity_room  # noqa: E402
from xiaomi_mesh.mesh_crypto import (  # noqa: E402
    MeshDevice,
    MeshEngine,
    decode_access_message,
    decrypt_access_payload,
    decrypt_network_pdu,
    encrypt_access_payload,
    encrypt_network_pdu,
    k1,
    k2,
    k3,
    k4,
    match_proxy_service_data,
    s1,
)


def _json_safe(obj: Any) -> Any:
    if isinstance(obj, bytes):
        return obj.hex()
    if isinstance(obj, tuple):
        return [_json_safe(x) for x in obj]
    if isinstance(obj, list):
        return [_json_safe(x) for x in obj]
    if isinstance(obj, dict):
        return {str(k): _json_safe(v) for k, v in obj.items()}
    if isinstance(obj, (set, frozenset)):
        return sorted(_json_safe(x) for x in obj)
    return obj


def extract_sig_and_mesh_vectors() -> dict[str, Any]:
    net_key = bytes.fromhex("7dd7364cd842ad18c17c2b820c84c3d6")
    app_key = bytes.fromhex("63964771734fbd76e3b40519d1d94a48")
    dev_key = bytes.fromhex("9d6dd0e96eb25dc19a40ed9914f8f03f")
    iv_index = 0x12345678
    nid, enc_key, priv_key = k2(net_key, b"\x00")
    aid = k4(app_key)
    net_id = k3(net_key)
    ident_key = k1(net_key, s1(b"nkik"), b"id128\x01")
    beac_key = k1(net_key, s1(b"nkbk"), b"id128\x01")

    # 1. Single-segment Access + Transport + Network PDU (MIoT C3 set & C5 status & Light HSL)
    v_bool, mt_bool = protocol_core.encode_miot_typed_value("bool", True) or (b"\x01\x00\x00\x00", 1)
    v_num, mt_num = protocol_core.encode_miot_typed_value("uint8", 75) or (b"\x4b\x00\x00\x00", 0)
    vendor_set = protocol_core.encode_miot_set_property(2, 1, v_bool, miot_type=mt_bool)
    hsl_set = protocol_core.encode_hsl_set(0x7FFF, 0xA000, 0xFFFF, tid=7)

    seq = 0x000105
    src = 0x7E88
    dst = 0x0020
    access_cases = []
    for name, acc in (("miot_set_bool", vendor_set), ("hsl_set", hsl_set), ("gen_onoff_set", b"\x82\x02\x01\x05\x00\x00")):
        enc_app = encrypt_access_payload(
            app_key=app_key, iv_index=iv_index, seq=seq, src=src, dst=dst, access_payload=acc, aszmic=0
        )
        utran = bytes([0x40 | (aid & 0x3F)]) + enc_app  # AKF=1, AID
        pdu = encrypt_network_pdu(
            nid=nid, enc_key=enc_key, priv_key=priv_key, iv_index=iv_index,
            ctl=False, ttl=7, seq=seq, src=src, dst=dst, transport_pdu=utran
        )
        dec_net = decrypt_network_pdu(pdu, nid=nid, enc_key=enc_key, priv_key=priv_key, iv_index=iv_index)
        assert dec_net is not None
        dec_app = decrypt_access_payload(
            app_key=app_key, iv_index=iv_index, seq=dec_net.seq, src=dec_net.src, dst=dec_net.dst,
            enc_access=dec_net.transport_pdu[1:]
        )
        assert dec_app == acc
        access_cases.append({
            "name": name,
            "seq": seq,
            "src": src,
            "dst": dst,
            "access_hex": acc.hex(),
            "utran_hex": utran.hex(),
            "net_pdu_hex": pdu.hex(),
            "decoded": _json_safe(decode_access_message(src, dst, acc)),
        })
        seq += 1

    # 2. Multi-segment SAR TX & RX round-trip via MeshEngine
    eng = MeshEngine()
    assert eng.configure(
        net_key_hex=net_key.hex(),
        app_key_hex=app_key.hex(),
        iv_index=iv_index,
        unicast_address=src,
        seq=0x000200,
    )
    eng.register_device(
        MeshDevice(did="900001", name="TestSwitch", mac="AA:BB:CC:11:22:33", pri_address=dst, ele_num=2, dev_key=dev_key)
    )
    long_miot = b"\xc5\x8f\x03" + bytes([2, 1, 1, 2, 2, 100, 3, 1, 0, 1, 2, 3, 4, 5, 6, 7])
    enc_long = encrypt_access_payload(
        app_key=app_key, iv_index=iv_index, seq=0x000300, src=dst, dst=src, access_payload=long_miot
    )
    # Build 2 SAR Lower Transport segments manually (SEG=1, AKF=1, AID, SZMIC=0, SeqZero, SegO, SegN=1)
    seq_zero = 0x000300 & 0x1FFF
    seg_hdr_hi = (1 << 7) | (1 << 6) | (aid & 0x3F)
    hdr0 = bytes([seg_hdr_hi, (seq_zero >> 6) & 0x7F, ((seq_zero & 0x3F) << 2) | 0, (0 << 5) | 1]) + enc_long[:12]
    hdr1 = bytes([seg_hdr_hi, (seq_zero >> 6) & 0x7F, ((seq_zero & 0x3F) << 2) | 0, (1 << 5) | 1]) + enc_long[12:]
    pdu0 = encrypt_network_pdu(nid=nid, enc_key=enc_key, priv_key=priv_key, iv_index=iv_index, ctl=False, ttl=5, seq=0x000300, src=dst, dst=src, transport_pdu=hdr0)
    pdu1 = encrypt_network_pdu(nid=nid, enc_key=enc_key, priv_key=priv_key, iv_index=iv_index, ctl=False, ttl=5, seq=0x000301, src=dst, dst=src, transport_pdu=hdr1)
    assert not eng.ingest_adv_mesh_pdu(pdu0)
    sar_res = eng.ingest_adv_mesh_pdu(pdu1)
    assert sar_res

    # 3. Node Identity Proxy Service Data match
    random8 = bytes.fromhex("0102030405060708")
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
    ecb = Cipher(algorithms.AES(ident_key), modes.ECB()).encryptor()
    h = ecb.update(b"\x00\x00\x00\x00\x00\x00" + random8 + dst.to_bytes(2, "big")) + ecb.finalize()
    svc_node_id = bytes([0x01]) + h[8:16] + random8
    assert match_proxy_service_data(svc_node_id, net_id, identity_key=ident_key, known_addresses=[dst]) == (True, dst)

    # 4. Proxy SAR framing
    sar_frames = protocol_core.sar_encode(0x00, pdu0 + pdu1, mtu=20)

    # 5. Color & MIoT typed value conversions
    hsl_triples = [
        (r, g, b, list(protocol_core.rgb_to_hsl16(r, g, b)))
        for r, g, b in ((255, 0, 0), (0, 255, 0), (0, 128, 255), (255, 220, 180))
    ]
    typed_vals = {}
    for k, fmt, val in (
        ("bool_true", "bool", True),
        ("int_42", "int32", 42),
        ("float_23_5", "float", 23.5),
        ("str_ok", "string", "ok"),
    ):
        pair = protocol_core.encode_miot_typed_value(fmt, val)
        assert pair is not None
        typed_vals[k] = [pair[0].hex(), pair[1]]

    return {
        "net_key": net_key.hex(),
        "app_key": app_key.hex(),
        "dev_key": dev_key.hex(),
        "iv_index": iv_index,
        "nid": nid,
        "aid": aid,
        "enc_key": enc_key.hex(),
        "priv_key": priv_key.hex(),
        "network_id": net_id.hex(),
        "identity_key": ident_key.hex(),
        "beacon_key": beac_key.hex(),
        "s1_test": s1(b"test").hex(),
        "access_cases": access_cases,
        "sar_pair": {"pdu0": pdu0.hex(), "pdu1": pdu1.hex(), "plain_hex": long_miot.hex(), "decoded": _json_safe(sar_res)},
        "proxy_node_id_svc": svc_node_id.hex(),
        "proxy_node_id_dst": dst,
        "proxy_sar_frames": [f.hex() for f in sar_frames],
        "hsl_triples": hsl_triples,
        "typed_vals": typed_vals,
    }


def extract_mibeacon_vectors() -> dict[str, Any]:
    mac = "AA:BB:CC:DD:EE:FF"
    mac_le = bytes.fromhex(mac.replace(":", ""))[::-1]
    bkey16 = bytes.fromhex("00112233445566778899aabbccddeeff")
    bkey12 = bytes.fromhex("00112233445566778899aabb")

    # Build v5 encrypted MiBeacon (temp+hum 0x100D + battery 0x4803)
    obj_th = struct.pack("<HBhH", 0x100D, 4, 245, 562)
    obj_bat = struct.pack("<HBB", 0x4803, 1, 91)
    plain = obj_th + obj_bat
    fctrl = 0x5058  # v5 + mesh=0, obj=1, cap=0, mac=1, enc=1 -> bits: ver=5(0x5000), obj(0x0040), mac(0x0010), enc(0x0008)
    pid = 0x055B
    cnt = 0x2A
    ext = b"\x01\x00\x00"
    nonce = mac_le + struct.pack("<HB", pid, cnt) + ext
    ct = AESCCM(bkey16, tag_length=4).encrypt(nonce, plain, b"\x11")
    v5_raw = struct.pack("<HHB", fctrl, pid, cnt) + mac_le + ct[:-4] + ext + ct[-4:]
    fr = mibeacon.parse_mibeacon(v5_raw)
    assert fr is not None
    dec_plain, full_cnt = mibeacon.decrypt_mibeacon(fr, bkey16)
    assert dec_plain == plain

    # PR #7 lock & Linptech EID direct vectors
    eid_samples = [
        ("0x4A14_std", 0x4A14, struct.pack("<HIBBB", 0x0001, 1_750_000_000, 1, 2, 1), ""),
        ("0x4A14_v2_s20pro", 0x4A14, struct.pack("<BHIBB", 5, 0x0007, 1_750_000_123, 2, 4), "xiaomi.lock.s20pro"),
        ("0x4E14_oms", 0x4E14, struct.pack("<HBBBI", 0x0003, 2, 4, 1, 1_750_000_200), "oms.lock.dl01"),
        ("0x4A07_v2", 0x4A07, struct.pack("<BI", 9, 1_750_000_300), "xiaomi.lock.m30fc"),
        ("0x4E07_oms", 0x4E07, struct.pack("<BI", 23, 1_750_000_400), "oms.lock.dl01"),
        ("0x4C15_v2", 0x4C15, bytes([51]), "xiaomi.lock.s20pro"),
        ("0x4C15_loock", 0x4C15, bytes([20]), "loock.lock.s50pro"),
        ("0x5606_doorbell", 0x5606, b"\x00", ""),
        ("0x4851_hs1bb2", 0x4851, struct.pack("<H", 300), "linp.sensor_occupy.hs1bb2"),
        ("0x5661_es5b", 0x5661, b"\x03", "linp.sensor_occupy.es5b"),
        ("0x6E16_s400", 0x6E16, b"\x00" + struct.pack("<I", 650 | (25 << 11) | (4800 << 18)), ""),
    ]
    eid_vectors = []
    for label, eid, data, model in eid_samples:
        eid_vectors.append({
            "label": label,
            "eid": eid,
            "data_hex": data.hex(),
            "model": model,
            "items": [[k, v, plat] for k, v, plat, _meta in mibeacon.decode_mibeacon_eid(eid, data, model=model)],
        })

    # Legacy expand key
    expanded12 = protocol_core.expand_legacy_beaconkey(bkey12).hex()

    return {
        "mac": mac,
        "bkey16": bkey16.hex(),
        "bkey12": bkey12.hex(),
        "expanded12": expanded12,
        "v5_raw_hex": v5_raw.hex(),
        "v5_plain_hex": plain.hex(),
        "v5_full_cnt": full_cnt,
        "v5_items": [[k, v, plat] for k, v, plat, _meta in mibeacon.decode_mibeacon_payload(dec_plain)],
        "eid_vectors": eid_vectors,
    }


def extract_catalog_vectors() -> dict[str, Any]:
    reg = miot_spec.MiotSpecRegistry()
    reg._ensure_catalog_loaded()
    all_models = sorted(reg._models_to_urn.keys())
    bundled_models = [m for m in all_models if reg._models_to_urn[m] in reg._bundled_urn_tpl][:120]
    urn_samples = [[m, reg.resolve_urn(model=m)] for m in all_models[::35][:120]]
    out = []
    for m in bundled_models:
        spec = reg.get_cached_spec(model=m)
        assert spec is not None, f"Missing spec for {m}"
        out.append({
            "model": m,
            "urn": spec.urn,
            "category": spec.category,
            "manufacturer": miot_spec.infer_brand_manufacturer(m, protocol="mesh"),
            "is_sleepy": miot_spec.is_sleepy_mesh_device(model=m, category=spec.category, urn=spec.urn),
            "switch_siids": list(spec.switch_siids),
            "lights": [(ls.siid, ls.on_piid, ls.brightness_piid, ls.color_temp_piid, ls.color_piid) for ls in spec.light_specs()],
            "curtains": [(cs.siid, cs.motor_control_piid, cs.target_position_piid, cs.current_position_piid) for cs in spec.curtain_specs()],
            "climates": [(cl.siid, cl.on_piid, cl.mode_piid, cl.target_temp_piid, cl.fan_piid) for cl in spec.climate_specs()],
            "ext_props": [(p.siid, p.piid, p.prop_type, p.fmt, p.writable) for p in spec.extended_properties[:12]],
            "event_groups": [(g.siid, g.name, [(e.eiid, e.slug) for e in g.events]) for g in spec.event_groups],
        })
    return {
        "total_models": reg.catalog_model_count,
        "bundled_specs": reg.bundled_spec_count,
        "urn_samples": urn_samples,
        "samples": out,
    }


def extract_cloud_and_room_vectors() -> dict[str, Any]:
    ssecurity = base64.b64encode(b"0123456789abcdef").decode("ascii")
    nonce = "MTIzNDU2Nzg5MDEyMzQ1Ng=="
    sn = mi_cloud.sign_nonce(ssecurity, nonce)
    sig = mi_cloud.signature("POST", "/v2/blemesh/ctl_info", sn, {"data": "{}"})
    enc, sn2 = mi_cloud.encrypt_params("POST", "/v2/blemesh/ctl_info", ssecurity, nonce, {"data": '{"did":"1"}'})
    assert sn == sn2
    plain_b64 = base64.b64encode(mi_cloud._rc4_stream(sn).crypt(b'{"code":0,"result":{"ok":true}}'))
    dec = mi_cloud.decrypt_response(sn, plain_b64)

    # Room inference
    nearest = proximity_room.infer_nearest_room(
        proxy_scores={"esp-living": -52.0, "esp-bed": -68.0},
        proxy_rooms={"esp-living": "客厅", "esp-bed": "卧室"},
    )
    peer_room = proximity_room.infer_proxy_room_from_peers(
        "esp-study",
        peers=[
            proximity_room.PeerRoomSample(key="d1", room="书房", proxy_rssi={"esp-study": -48.0, "esp-living": -76.0}),
            proximity_room.PeerRoomSample(key="d2", room="客厅", proxy_rssi={"esp-study": -78.0, "esp-living": -50.0}),
        ],
    )
    return {
        "cloud": {
            "ssecurity": ssecurity,
            "nonce": nonce,
            "signed_nonce": sn,
            "signature_empty": sig,
            "encrypt_params": enc,
            "decrypt_sample": dec,
        },
        "room": {
            "nearest": list(nearest) if nearest else None,
            "peer_room": list(peer_room) if peer_room else None,
        },
    }


def main() -> None:
    vectors = {
        "version": 1,
        "mesh": extract_sig_and_mesh_vectors(),
        "mibeacon": extract_mibeacon_vectors(),
        "catalog": extract_catalog_vectors(),
        **extract_cloud_and_room_vectors(),
    }
    out_path = ROOT / "tests" / "fixtures" / "golden_vectors.json"
    out_path.write_text(json.dumps(vectors, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print(f"Wrote golden vectors -> {out_path} ({out_path.stat().st_size} bytes, {len(vectors['catalog']['samples'])} catalog models)")


if __name__ == "__main__":
    main()
