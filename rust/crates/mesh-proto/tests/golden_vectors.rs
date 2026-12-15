use mesh_proto::access::{
    decode_access_message, encode_miot_typed_value, rgb24_to_hsl16, MiotValue,
};
use mesh_proto::crypto::{
    derive_beacon_key, derive_identity_key, match_proxy_service_data, mesh_k2, mesh_k3, mesh_k4,
    mesh_s1, rgb_to_hsl16, sar_encode,
};
use mesh_proto::mibeacon::{
    decode_mibeacon_eid, decode_mibeacon_payload, decrypt_mibeacon_frame, expand_legacy_beaconkey,
    parse_mibeacon, EidVal,
};
use mesh_proto::net_pdu::{decrypt_network_pdu, encrypt_network_pdu};
use mesh_proto::proximity::{infer_nearest_room, infer_proxy_room_from_peers, PeerRoomSample};
use mesh_proto::transport::{
    decrypt_access_payload, encrypt_access_payload, segment_access_pdu, SarReassembler,
};
use serde_json::Value;
use std::path::PathBuf;

fn load_golden() -> Value {
    let p = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../../tests/fixtures/golden_vectors.json");
    let raw = std::fs::read_to_string(p).expect("golden_vectors.json exists");
    serde_json::from_str(&raw).expect("valid json")
}

#[test]
fn golden_mesh_kdf_pdu_sar_access_and_hsl() {
    let gv = load_golden();
    let mesh = &gv["mesh"];
    let nk: [u8; 16] = hex::decode(mesh["net_key"].as_str().unwrap())
        .unwrap()
        .try_into()
        .unwrap();
    let ak: [u8; 16] = hex::decode(mesh["app_key"].as_str().unwrap())
        .unwrap()
        .try_into()
        .unwrap();
    let iv_index = mesh["iv_index"].as_u64().unwrap() as u32;

    let (nid, enc_key, priv_key) = mesh_k2(&nk, &[0x00]);
    assert_eq!(nid, mesh["nid"].as_u64().unwrap() as u8);
    assert_eq!(hex::encode(enc_key), mesh["enc_key"].as_str().unwrap());
    assert_eq!(hex::encode(priv_key), mesh["priv_key"].as_str().unwrap());
    assert_eq!(mesh_k4(&ak), mesh["aid"].as_u64().unwrap() as u8);
    assert_eq!(hex::encode(mesh_k3(&nk)), mesh["network_id"].as_str().unwrap());
    assert_eq!(
        hex::encode(derive_identity_key(&nk)),
        mesh["identity_key"].as_str().unwrap()
    );
    assert_eq!(
        hex::encode(derive_beacon_key(&nk)),
        mesh["beacon_key"].as_str().unwrap()
    );
    assert_eq!(hex::encode(mesh_s1(b"test")), mesh["s1_test"].as_str().unwrap());

    for case in mesh["access_cases"].as_array().unwrap() {
        let seq = case["seq"].as_u64().unwrap() as u32;
        let src = case["src"].as_u64().unwrap() as u16;
        let dst = case["dst"].as_u64().unwrap() as u16;
        let acc = hex::decode(case["access_hex"].as_str().unwrap()).unwrap();
        let enc_app = encrypt_access_payload(&ak, iv_index, seq, src, dst, &acc, 0, false);
        let utran = segment_access_pdu(Some(mesh_k4(&ak)), (seq & 0x1FFF) as u16, 0, &enc_app);
        assert_eq!(utran.len(), 1);
        assert_eq!(hex::encode(&utran[0]), case["utran_hex"].as_str().unwrap());

        let net_pdu = encrypt_network_pdu(nid, &enc_key, &priv_key, iv_index, false, 7, seq, src, dst, &utran[0], false);
        assert_eq!(hex::encode(&net_pdu), case["net_pdu_hex"].as_str().unwrap());

        let dec_net = decrypt_network_pdu(&net_pdu, nid, &enc_key, &priv_key, iv_index, false).unwrap();
        assert_eq!(dec_net.src, src);
        assert_eq!(dec_net.dst, dst);
        let dec_acc = decrypt_access_payload(&ak, dec_net.iv_index, dec_net.seq, dec_net.src, dec_net.dst, &dec_net.transport_pdu[1..], 0, false).unwrap();
        assert_eq!(dec_acc, acc);
        let dmsg = decode_access_message(src, dst, &dec_acc).unwrap();
        assert_eq!(dmsg.kind, case["decoded"]["kind"].as_str().unwrap());
    }

    // SAR 2-segment reassembly vector
    let sar = &mesh["sar_pair"];
    let mut reasm = SarReassembler::new();
    let p0 = hex::decode(sar["pdu0"].as_str().unwrap()).unwrap();
    let p1 = hex::decode(sar["pdu1"].as_str().unwrap()).unwrap();
    let d0 = decrypt_network_pdu(&p0, nid, &enc_key, &priv_key, iv_index, false).unwrap();
    let d1 = decrypt_network_pdu(&p1, nid, &enc_key, &priv_key, iv_index, false).unwrap();
    let (r0, _) = reasm.feed_transport_pdu(d0.src, d0.dst, d0.iv_index, d0.seq, &d0.transport_pdu, 1000);
    assert!(r0.is_none());
    let (r1, ack) = reasm.feed_transport_pdu(d1.src, d1.dst, d1.iv_index, d1.seq, &d1.transport_pdu, 1010);
    let r = r1.unwrap();
    assert!(ack.is_some());
    let plain = decrypt_access_payload(&ak, r.iv_index, r.seq_auth, r.src, r.dst, &r.enc_access, r.szmic, false).unwrap();
    assert_eq!(hex::encode(plain), sar["plain_hex"].as_str().unwrap());

    // Proxy Node Identity & SAR framing
    let svc = hex::decode(mesh["proxy_node_id_svc"].as_str().unwrap()).unwrap();
    let net_id: [u8; 8] = hex::decode(mesh["network_id"].as_str().unwrap()).unwrap().try_into().unwrap();
    let id_key: [u8; 16] = hex::decode(mesh["identity_key"].as_str().unwrap()).unwrap().try_into().unwrap();
    let matched = match_proxy_service_data(&svc, &net_id, Some(&id_key), &[0x0010, 0x0020, 0x0030]);
    assert_eq!(matched, (true, Some(mesh["proxy_node_id_dst"].as_u64().unwrap() as u16)));

    let mut sar_blob = Vec::with_capacity(p0.len() + p1.len());
    sar_blob.extend_from_slice(&p0);
    sar_blob.extend_from_slice(&p1);
    let sar_frames = sar_encode(0x00, &sar_blob, 20);
    let expected_sar: Vec<String> = mesh["proxy_sar_frames"].as_array().unwrap().iter().map(|v| v.as_str().unwrap().to_string()).collect();
    assert_eq!(sar_frames.iter().map(hex::encode).collect::<Vec<_>>(), expected_sar);

    // HSL conversions
    for row in mesh["hsl_triples"].as_array().unwrap() {
        let r = row[0].as_u64().unwrap() as u8;
        let g = row[1].as_u64().unwrap() as u8;
        let b = row[2].as_u64().unwrap() as u8;
        let exp = (row[3][0].as_u64().unwrap() as u16, row[3][1].as_u64().unwrap() as u16, row[3][2].as_u64().unwrap() as u16);
        assert_eq!(rgb_to_hsl16(r, g, b), exp);
        let _ = rgb24_to_hsl16(((r as u32) << 16) | ((g as u32) << 8) | (b as u32));
    }

    // Typed MIoT encoding
    let tv = &mesh["typed_vals"];
    assert_eq!(encode_miot_typed_value("bool", &MiotValue::Bool(true)).map(|(b, t)| (hex::encode(b), t)), Some((tv["bool_true"][0].as_str().unwrap().to_string(), tv["bool_true"][1].as_u64().unwrap() as u8)));
    assert_eq!(encode_miot_typed_value("uint32", &MiotValue::UInt(42)).map(|(b, t)| (hex::encode(b), t)), Some((tv["int_42"][0].as_str().unwrap().to_string(), tv["int_42"][1].as_u64().unwrap() as u8)));
    assert_eq!(encode_miot_typed_value("float", &MiotValue::Float(23.5)).map(|(b, t)| (hex::encode(b), t)), Some((tv["float_23_5"][0].as_str().unwrap().to_string(), tv["float_23_5"][1].as_u64().unwrap() as u8)));
    assert_eq!(encode_miot_typed_value("string", &MiotValue::Str("ok".into())).map(|(b, t)| (hex::encode(b), t)), Some((tv["str_ok"][0].as_str().unwrap().to_string(), tv["str_ok"][1].as_u64().unwrap() as u8)));
}

fn eid_val_matches_json(val: &EidVal, jv: &Value) -> bool {
    match val {
        EidVal::Str(s) => jv.as_str() == Some(s.as_ref()),
        EidVal::Int(i) => jv.as_i64() == Some(*i),
        EidVal::Float(f) => jv.as_f64().is_some_and(|x| (x - f).abs() < 1e-4),
    }
}

#[test]
fn golden_mibeacon_and_proximity() {
    let gv = load_golden();
    let mb = &gv["mibeacon"];
    let b12 = hex::decode(mb["bkey12"].as_str().unwrap()).unwrap();
    assert_eq!(hex::encode(expand_legacy_beaconkey(&b12, true).unwrap()), mb["expanded12"].as_str().unwrap());

    let b16 = hex::decode(mb["bkey16"].as_str().unwrap()).unwrap();
    let v5_raw = hex::decode(mb["v5_raw_hex"].as_str().unwrap()).unwrap();
    let fr = parse_mibeacon(&v5_raw, Some(mb["mac"].as_str().unwrap())).unwrap();
    let (plain, cnt) = decrypt_mibeacon_frame(&fr, &b16).unwrap();
    assert_eq!(hex::encode(&plain), mb["v5_plain_hex"].as_str().unwrap());
    assert_eq!(cnt, mb["v5_full_cnt"].as_u64().unwrap() as u32);

    let items = decode_mibeacon_payload(&plain, "");
    let exp_items = mb["v5_items"].as_array().unwrap();
    assert_eq!(items.len(), exp_items.len());
    for (got, exp) in items.iter().zip(exp_items.iter()) {
        assert_eq!(got.key, exp[0].as_str().unwrap());
        assert!(eid_val_matches_json(&got.val, &exp[1]));
        assert_eq!(got.component, exp[2].as_str().unwrap());
    }

    for vec in mb["eid_vectors"].as_array().unwrap() {
        let eid = vec["eid"].as_u64().unwrap() as u16;
        let data = hex::decode(vec["data_hex"].as_str().unwrap()).unwrap();
        let model = vec["model"].as_str().unwrap();
        let got = decode_mibeacon_eid(eid, &data, model);
        let exp = vec["items"].as_array().unwrap();
        assert_eq!(got.len(), exp.len(), "eid vector {} len mismatch", vec["label"]);
        for (g, e) in got.iter().zip(exp.iter()) {
            assert_eq!(g.key, e[0].as_str().unwrap(), "eid vector {}", vec["label"]);
            assert!(eid_val_matches_json(&g.val, &e[1]), "eid vector {} val mismatch", vec["label"]);
            assert_eq!(g.component, e[2].as_str().unwrap());
        }
    }

    let room = &gv["room"];
    let peers = vec![
        PeerRoomSample { key: "k1".into(), room: "客厅".into(), proxy_rssi: vec![("esp-living".into(), -50.0), ("esp-study".into(), -78.0)] },
        PeerRoomSample { key: "k2".into(), room: "书房".into(), proxy_rssi: vec![("esp-study".into(), -48.0), ("esp-living".into(), -82.0)] },
    ];
    let nearest = infer_nearest_room(
        "target",
        &[("esp-living".into(), -52.0), ("esp-study".into(), -74.0)],
        &[("esp-living".into(), "客厅".into()), ("esp-study".into(), "书房".into())],
        &peers,
        &["客厅".into(), "书房".into()],
    ).unwrap();
    assert_eq!(nearest.0, room["nearest"][0].as_str().unwrap());
    assert_eq!(nearest.1, room["nearest"][1].as_str().unwrap());

    let peer_room = infer_proxy_room_from_peers(
        &["esp-study".into()],
        &peers,
        &[],
        &["客厅".into(), "书房".into()],
    ).unwrap();
    assert_eq!(peer_room.0, room["peer_room"][0].as_str().unwrap());
    assert_eq!(peer_room.1, room["peer_room"][1].as_str().unwrap());
}
