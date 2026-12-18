"""Unit tests for SIG BLE Mesh 1.0/2.0 crypto, 0x2B ADV, GATT Proxy SAR & Xiaomi 0x038F."""
from __future__ import annotations

import hashlib
import struct
import unittest
from pathlib import Path

from xiaomi_mesh.mesh_crypto import (
    MIOT_TYPE_BOOL,
    MIOT_TYPE_FLOAT,
    MIOT_TYPE_NUMBER,
    OP_CTL_SET_UNACK,
    OP_CTL_TEMP_SET_UNACK,
    OP_GEN_ONOFF_SET,
    OP_GEN_ONOFF_SET_UNACK,
    OP_GEN_ONOFF_STATUS,
    OP_LIGHTNESS_SET_UNACK,
    OP_LIGHTNESS_STATUS,
    OP_MIOT_EVENT,
    OP_MIOT_INDICATION,
    OP_MIOT_INDICATION_ACK,
    OP_MIOT_SET,
    OP_MIOT_SET_UNACK,
    OP_MIOT_STATUS,
    PROXY_CFG_SET_FILTER_TYPE,
    PROXY_FILTER_BLACKLIST,
    PROXY_MSG_CONFIG,
    PROXY_MSG_NETWORK,
    MeshDevice,
    MeshEngine,
    MeshSpecRule,
    ProxySarAssembler,
    aes_cmac,
    decrypt_access_payload,
    decrypt_network_pdu,
    derive_beacon_key,
    derive_identity_key,
    encode_property_set,
    is_group_address,
    k1,
    k2,
    k3,
    k4,
    match_proxy_service_data,
    mesh_values_match,
    s1,
    sar_encode,
)
from xiaomi_mesh.miot_spec import build_device_spec


class TestSigMeshVectors(unittest.TestCase):
    """Verify against official Bluetooth SIG Mesh Profile v1.0.1 Section 8.1 Sample Data."""

    def test_s1_vector(self) -> None:
        self.assertEqual(s1(b"test").hex(), "b73cefbd641ef2ea598c2b6efb62f79c")

    def test_k1_vector(self) -> None:
        n = bytes.fromhex("3216d1509884b533248541792b877f98")
        salt = s1(b"salt")
        p = s1(b"info")
        self.assertEqual(salt.hex(), "2ba14ffa0df84a2831938d57d276cab4")
        self.assertEqual(p.hex(), "5a09d60797eeb4478aada59db3352a0d")
        self.assertEqual(k1(n, salt, p).hex(), "f6ed15a8934afbe7d83e8dcb57fcf5d7")

    def test_k2_vector(self) -> None:
        n = bytes.fromhex("f7a2a44f8e8a8029064f173ddc1e2b00")
        nid, enc_k, priv_k = k2(n, b"\x00")
        self.assertEqual(nid, 0x7F)
        self.assertEqual(enc_k.hex(), "9f589181a0f50de73c8070c7a6d27f46")
        self.assertEqual(priv_k.hex(), "4c715bd4a64b938f99b453351653124f")

    def test_k3_vector(self) -> None:
        n = bytes.fromhex("f7a2a44f8e8a8029064f173ddc1e2b00")
        self.assertEqual(k3(n).hex(), "ff046958233db014")

    def test_k4_vector(self) -> None:
        n = bytes.fromhex("3216d1509884b533248541792b877f98")
        self.assertEqual(k4(n), 0x38)

    def test_hacs_bundled_crypto_parity(self) -> None:
        root = Path(__file__).resolve().parents[1]
        for a, b in (
            (root / "xiaomi_mesh/mesh_crypto.py", root / "custom_components/esphome_xiaomi_mesh/mesh/_mesh_crypto.py"),
            (root / "xiaomi_mesh/mibeacon.py", root / "custom_components/esphome_xiaomi_mesh/mesh/_mibeacon.py"),
            (root / "xiaomi_mesh/mesh_provisioner.py", root / "custom_components/esphome_xiaomi_mesh/mesh/_mesh_provisioner.py"),
        ):
            self.assertEqual(
                hashlib.sha256(a.read_bytes()).hexdigest(),
                hashlib.sha256(b.read_bytes()).hexdigest(),
                f"HACS bundled copy out of sync: {b.name}",
            )


class TestMeshEngineRoundtrip(unittest.TestCase):
    def setUp(self) -> None:
        self.nk = "00112233445566778899aabbccddeeff"
        self.ak = "ffeeddccbbaa99887766554433221100"
        self.gw = MeshEngine()
        self.assertTrue(self.gw.configure(net_key_hex=self.nk, app_key_hex=self.ak, iv_index=0x12345678, unicast_address=0x0001))
        self.node = MeshEngine()
        self.assertTrue(self.node.configure(net_key_hex=self.nk, app_key_hex=self.ak, iv_index=0x12345678, unicast_address=0x0020))

    def test_proxy_service_data_match(self) -> None:
        svc = b"\x00" + self.gw.network_id
        matched, addr = self.gw.match_proxy_adv(svc)
        self.assertTrue(matched)
        self.assertIsNone(addr)
        # Wrong network ID must not match
        matched_bad, _ = match_proxy_service_data(b"\x00" + b"\x99" * 8, self.gw.network_id)
        self.assertFalse(matched_bad)

    def test_sar_fragment_and_reassemble(self) -> None:
        payload = bytes(range(50))
        chunks = sar_encode(PROXY_MSG_NETWORK, payload, mtu=23)
        self.assertGreater(len(chunks), 2)
        asm = ProxySarAssembler()
        out = None
        for ch in chunks:
            out = asm.feed(ch)
        self.assertEqual(out, (PROXY_MSG_NETWORK, payload))

    def test_gatt_proxy_and_0x2b_adv_roundtrip_and_replay_dedup(self) -> None:
        # Register a 2-gang switch at 0x0020
        dev = MeshDevice(did="sw_0020", name="Hall Switch", pri_address=0x0020, ele_num=2, category="switch")
        self.gw.register_device(dev)

        # Gateway builds OnOff Set for element 1 (siid=3 -> addr 0x0021)
        pdus = self.gw.build_set_property_pdus("sw_0020", 3, 1, True)
        self.assertEqual(len(pdus), 1)
        dec = decrypt_network_pdu(
            pdus[0],
            nid=self.node.nid,
            enc_key=self.node.enc_key,
            priv_key=self.node.priv_key,
            iv_index=0x12345678,
        )
        self.assertIsNotNone(dec)
        assert dec is not None
        self.assertEqual(dec.src, 0x0001)
        self.assertEqual(dec.dst, 0x0021)

        # Node sends OnOff Status (0x8204) via passive AD Type 0x2A broadcast
        status_access = OP_GEN_ONOFF_STATUS + b"\x01"
        node_pdus = self.node.build_network_pdus_for_access(0x0001, status_access)
        self.assertEqual(len(node_pdus), 1)
        evts = self.gw.ingest_adv_mesh_pdu(node_pdus[0])
        self.assertEqual(len(evts), 1)
        self.assertEqual(evts[0]["kind"], "gen_onoff_status")
        self.assertEqual(evts[0]["present_onoff"], 1)
        self.assertEqual(evts[0]["bearer"], "adv_0x2a")

        # Duplicate 0x2A packet received by a second ESP32 proxy is deduplicated
        dup = self.gw.ingest_adv_mesh_pdu(node_pdus[0])
        self.assertEqual(dup, [])

        # Resolve into device property update
        rdev, props, ev = self.gw.resolve_decoded_event(evts[0], now=100.0)
        self.assertIs(rdev, dev)
        self.assertIsNone(ev)
        self.assertEqual(props[0]["siid"], 2)
        self.assertEqual(props[0]["piid"], 1)
        self.assertIs(props[0]["value"], True)

    def test_segmented_miot_status_over_gatt_proxy(self) -> None:
        dev = MeshDevice(did="lamp_20", name="Desk Lamp", pdid=777, pri_address=0x0020, category="cct_light")
        self.gw.register_device(dev)
        self.gw.add_rule(777, MeshSpecRule(siid=4, piid=2, fmt="string", notify="C5"))

        # Long MIoT string (>11 bytes) forces Lower Transport segmentation!
        long_access = OP_MIOT_STATUS + bytes([4, 2]) + b"hello_xiaomi_mesh_2.0"
        chunks = self.node.build_mesh_access_tx(0x0001, long_access, mtu=23)
        self.assertGreater(len(chunks), 2)

        received = []
        for ch in chunks:
            received.extend(self.gw.ingest_proxy_chunk(ch))
        self.assertEqual(len(received), 1)
        self.assertEqual(received[0]["kind"], "miot_status")
        _, props, _ = self.gw.resolve_decoded_event(received[0], now=200.0)
        self.assertEqual(props[0]["value"], "hello_xiaomi_mesh_2.0")

    def test_secure_network_beacon_updates_iv_index(self) -> None:
        bkey = derive_beacon_key(bytes.fromhex(self.nk))
        new_iv = 0x12345679
        body = bytes([0x00]) + self.gw.network_id + struct.pack(">I", new_iv)
        auth = aes_cmac(bkey, body)[:8]
        beacon = b"\x01" + body + auth
        info = self.gw.ingest_adv_beacon(beacon)
        self.assertIsNotNone(info)
        self.assertEqual(self.gw.iv_index, new_iv)

    def test_proxy_filter_blacklist_and_auto_discover(self) -> None:
        chunks = self.gw.build_proxy_set_filter_blacklist(mtu=23)
        self.assertGreaterEqual(len(chunks), 1)

        # Auto-discover an unregistered node broadcasting Lightness Status
        access = OP_LIGHTNESS_STATUS + struct.pack("<H", 32768)
        node2 = MeshEngine()
        node2.configure(net_key_hex=self.nk, app_key_hex=self.ak, iv_index=0x12345678, unicast_address=0x0055)
        pdus = node2.build_network_pdus_for_access(0x0001, access)
        evts = self.gw.ingest_adv_mesh_pdu(pdus[0])
        self.assertEqual(len(evts), 1)
        dev, props, _ = self.gw.resolve_decoded_event(evts[0], now=300.0)
        self.assertIsNotNone(dev)
        assert dev is not None
        self.assertEqual(dev.did, "mesh_0055")
        self.assertEqual(dev.category, "light")
        self.assertEqual(props[0]["value"], 50)

    def test_miot_auto_learning_and_dual_protocol_fallback(self) -> None:
        # Unlearned switch with dual_fallback=True emits BOTH SIG (0x8202) and Xiaomi MIoT (0xC3 0x8F 0x03)
        sw = MeshDevice(did="linp_30", name="Linptech 2-Gang", pri_address=0x0030, ele_num=2, category="switch")
        self.gw.register_device(sw)
        dual_pdus = self.gw.build_set_property_pdus("linp_30", 3, 1, True, dual_fallback=True)
        self.assertEqual(len(dual_pdus), 2)

        decoded_ops = []
        for pdu in dual_pdus:
            dec = decrypt_network_pdu(
                pdu,
                nid=self.node.nid,
                enc_key=self.node.enc_key,
                priv_key=self.node.priv_key,
                iv_index=0x12345678,
            )
            self.assertIsNotNone(dec)
            assert dec is not None
            acc = decrypt_access_payload(
                app_key=self.node.app_key,
                iv_index=0x12345678,
                seq=dec.seq,
                src=dec.src,
                dst=dec.dst,
                enc_access=dec.transport_pdu[1:],
            )
            self.assertIsNotNone(acc)
            assert acc is not None
            decoded_ops.append((dec.dst, acc))
        self.assertEqual(decoded_ops[0][0], 0x0031)
        self.assertTrue(decoded_ops[0][1].startswith(OP_GEN_ONOFF_SET))
        self.assertEqual(decoded_ops[1][0], 0x0030)
        self.assertTrue(decoded_ops[1][1].startswith(OP_MIOT_SET + bytes([3, 1, 1])))

        # Once switch reports MIoT 0xC5 status, gateway auto-learns MIoT and emits ONLY 0xC3 to pri_address
        sw_node = MeshEngine()
        sw_node.configure(net_key_hex=self.nk, app_key_hex=self.ak, iv_index=0x12345678, unicast_address=0x0030)
        miot_stat = sw_node.build_network_pdus_for_access(0x0001, OP_MIOT_STATUS + bytes([3, 1, 1]))
        evts = self.gw.ingest_adv_mesh_pdu(miot_stat[0])
        rdev, props, _ = self.gw.resolve_decoded_event(evts[0], now=400.0)
        self.assertIs(rdev, sw)
        self.assertEqual(sw.learned_proto, "miot")
        self.assertIs(props[0]["value"], True)

        learned_pdus = self.gw.build_set_property_pdus("linp_30", 3, 1, False, dual_fallback=True)
        self.assertEqual(len(learned_pdus), 1)
        dec2 = decrypt_network_pdu(
            learned_pdus[0],
            nid=self.node.nid,
            enc_key=self.node.enc_key,
            priv_key=self.node.priv_key,
            iv_index=0x12345678,
        )
        assert dec2 is not None
        acc2 = decrypt_access_payload(
            app_key=self.node.app_key,
            iv_index=0x12345678,
            seq=dec2.seq,
            src=dec2.src,
            dst=dec2.dst,
            enc_access=dec2.transport_pdu[1:],
        )
        assert acc2 is not None
        self.assertEqual(dec2.dst, 0x0030)
        self.assertTrue(acc2.startswith(OP_MIOT_SET + bytes([3, 1, 0])))

    def test_hybrid_3gang_switch_per_channel_learning_and_middle_key_coalescing(self) -> None:
        # 1. User binds a 3-gang switch by MAC and presses MIDDLE key (0x0041) first, then LEFT (0x0040), then RIGHT (0x0042)
        sw = MeshDevice(did="linp_3g", name="客厅三键", mac="AA:BB:CC:00:00:40", pri_address=0, ele_num=3, category="switch")
        self.gw.register_device(sw)
        for addr in (0x0041, 0x0040, 0x0042):
            n = MeshEngine()
            n.configure(net_key_hex=self.nk, app_key_hex=self.ak, iv_index=0x12345678, unicast_address=addr)
            pdu = n.build_network_pdus_for_access(0x0001, OP_GEN_ONOFF_STATUS + b"\x01")[0]
            ev = self.gw.ingest_adv_mesh_pdu(pdu)[0]
            ev["adv_mac"] = "AA:BB:CC:00:00:40"
            rdev, _props, _ = self.gw.resolve_decoded_event(ev, now=500.0)
            self.assertIs(rdev, sw)
        # Auto-aligned pri_address down to 0x0040 covering 0x0040..0x0042!
        self.assertEqual(sw.pri_address, 0x0040)
        self.assertEqual(sw.ele_num, 3)

        # 2. Auxiliary MIoT LED/mode report (siid=8, piid=2) MUST NOT poison SIG gangs 1 & 2!
        n0 = MeshEngine()
        n0.configure(net_key_hex=self.nk, app_key_hex=self.ak, iv_index=0x12345678, unicast_address=0x0040, seq=10)
        aux_pdu = n0.build_network_pdus_for_access(0x0001, OP_MIOT_STATUS + bytes([8, 2, 1]))[0]
        self.gw.resolve_decoded_event(self.gw.ingest_adv_mesh_pdu(aux_pdu)[0], now=501.0)
        self.assertEqual(sw.learned_proto, "sig")

        # 3. Hybrid 3-gang switch: Gang 1 & 2 are SIG 8204, Gang 3 has NOT reported yet -> dual_fallback emits BOTH SIG + MIoT!
        sw2 = MeshDevice(did="hyb_3g", name="混合三键", pri_address=0x0050, ele_num=3, category="switch")
        self.gw.register_device(sw2)
        for addr in (0x0050, 0x0051):
            n = MeshEngine()
            n.configure(net_key_hex=self.nk, app_key_hex=self.ak, iv_index=0x12345678, unicast_address=addr)
            ev = self.gw.ingest_adv_mesh_pdu(n.build_network_pdus_for_access(0x0001, OP_GEN_ONOFF_STATUS + b"\x01")[0])[0]
            self.gw.resolve_decoded_event(ev, now=510.0)
        self.assertEqual(sw2.learned_proto, "sig")
        # Gang 3 (siid=4) is unlearned -> dual_fallback emits BOTH SIG (0x0052) and MIoT (0x0050, siid=4)!
        g3_pdus = self.gw.build_set_property_pdus("hyb_3g", 4, 1, True, dual_fallback=True)
        self.assertEqual(len(g3_pdus), 2)

        # Once Gang 3 reports via MIoT 0xC5 (siid=4, piid=1), Gang 1 stays SIG (0x0050) and Gang 3 uses MIoT C3 (0x0050)!
        nh0 = MeshEngine()
        nh0.configure(net_key_hex=self.nk, app_key_hex=self.ak, iv_index=0x12345678, unicast_address=0x0050, seq=10)
        g3_stat = nh0.build_network_pdus_for_access(0x0001, OP_MIOT_STATUS + bytes([4, 1, 1]))[0]
        self.gw.resolve_decoded_event(self.gw.ingest_adv_mesh_pdu(g3_stat)[0], now=511.0)
        self.assertEqual(self.gw.get_rule(sw2, 2, 1).notify, "8204")  # type: ignore[union-attr]
        self.assertEqual(self.gw.get_rule(sw2, 3, 1).notify, "8204")  # type: ignore[union-attr]
        self.assertEqual(self.gw.get_rule(sw2, 4, 1).notify, "C5")  # type: ignore[union-attr]

        # Non-consecutive MIoT siid=5 bool channel appears in switch_siids()
        g_extra = nh0.build_network_pdus_for_access(0x0001, OP_MIOT_STATUS + bytes([5, 1, 1]))[0]
        self.gw.resolve_decoded_event(self.gw.ingest_adv_mesh_pdu(g_extra)[0], now=512.0)
        self.assertIn(5, sw2.switch_siids())

    def test_mesh_presence_sensor_float_lux_distance_and_event(self) -> None:
        es1 = MeshDevice(did="es1_60", name="领普ES1", pri_address=0x0060, ele_num=1, category="sensor")
        self.gw.register_device(es1)
        node = MeshEngine()
        node.configure(net_key_hex=self.nk, app_key_hex=self.ak, iv_index=0x12345678, unicast_address=0x0060)

        for access in (
            OP_MIOT_STATUS + bytes([2, 1, 1]),
            OP_MIOT_STATUS + bytes([2, 3]) + struct.pack("<f", 237.0),
            OP_MIOT_STATUS + bytes([2, 4]) + struct.pack("<f", 1.85),
            OP_MIOT_EVENT + bytes([2, 1, 1]),
        ):
            pdu = node.build_network_pdus_for_access(0x0001, access)[0]
            ev = self.gw.ingest_adv_mesh_pdu(pdu)[0]
            self.gw.resolve_decoded_event(ev, now=600.0)

        self.assertIs(es1.last_values[(2, 1)], True)
        self.assertEqual(es1.last_values[(2, 3)], 237.0)
        self.assertAlmostEqual(float(es1.last_values[(2, 4)]), 1.85, places=2)  # type: ignore[arg-type]
        self.assertEqual(es1.last_event, "2:1(01)")

    def test_v080_proxy_filter_segment_ack_group_multicast_and_curtain_encoding(self) -> None:
        # 1. Proxy Set Filter Type PDU: 20 bytes, SAR Type 0x02, Proxy Nonce 0x03, CTL=1, TTL=0, DST=0x0000
        flt_pdu = self.gw.build_proxy_set_filter_type_pdu(PROXY_FILTER_BLACKLIST)
        self.assertEqual(len(flt_pdu), 20)
        self.assertEqual(flt_pdu[0], PROXY_MSG_CONFIG)
        self.assertIsNone(
            decrypt_network_pdu(
                flt_pdu[1:],
                nid=self.gw.nid,
                enc_key=self.gw.enc_key,
                priv_key=self.gw.priv_key,
                iv_index=0x12345678,
                is_proxy_config=False,
            )
        )
        dec_flt = decrypt_network_pdu(
            flt_pdu[1:],
            nid=self.gw.nid,
            enc_key=self.gw.enc_key,
            priv_key=self.gw.priv_key,
            iv_index=0x12345678,
            is_proxy_config=True,
        )
        assert dec_flt is not None
        self.assertTrue(dec_flt.ctl)
        self.assertEqual(dec_flt.ttl, 0)
        self.assertEqual(dec_flt.dst, 0x0000)
        self.assertEqual(dec_flt.transport_pdu, bytes([PROXY_CFG_SET_FILTER_TYPE, PROXY_FILTER_BLACKLIST]))

        # 2. Segment Ack PDU + auto-queue on reassembled unicast segmented PDU (not on group dst)
        ack_raw = self.gw.build_segment_ack_pdu(0x0022, 0x123, 0x07)
        dec_ack = decrypt_network_pdu(
            ack_raw,
            nid=self.gw.nid,
            enc_key=self.gw.enc_key,
            priv_key=self.gw.priv_key,
            iv_index=0x12345678,
        )
        assert dec_ack is not None
        self.assertTrue(dec_ack.ctl)
        self.assertEqual(dec_ack.dst, 0x0022)
        self.assertEqual(dec_ack.transport_pdu, b"\x00" + struct.pack(">HI", 0x123 << 2, 0x07))

        node = MeshEngine()
        node.configure(net_key_hex=self.nk, app_key_hex=self.ak, iv_index=0x12345678, unicast_address=0x0022)
        long_access = OP_MIOT_STATUS + bytes([2, 9]) + bytes(range(16))
        self.gw.pop_pending_segment_acks()
        seg_pdus = node.build_network_pdus_for_access(0x0001, long_access)
        self.assertGreaterEqual(len(seg_pdus), 2)
        for sp in seg_pdus:
            self.gw.ingest_adv_mesh_pdu(sp)
        queued = self.gw.pop_pending_segment_acks()
        self.assertEqual(len(queued), 1)
        self.assertEqual(self.gw.pop_pending_segment_acks(), [])
        dec_q = decrypt_network_pdu(
            queued[0],
            nid=self.gw.nid,
            enc_key=self.gw.enc_key,
            priv_key=self.gw.priv_key,
            iv_index=0x12345678,
        )
        assert dec_q is not None
        self.assertEqual(dec_q.dst, 0x0022)
        self.assertEqual(struct.unpack_from(">I", dec_q.transport_pdu, 3)[0], (1 << len(seg_pdus)) - 1)

        # Segmented multicast to group address MUST NOT queue a Segment Ack
        grp_segs = node.build_network_pdus_for_access(0xC001, long_access)
        for sp in grp_segs:
            self.gw.ingest_adv_mesh_pdu(sp)
        self.assertEqual(self.gw.pop_pending_segment_acks(), [])

        # 3. is_group_address boundaries & build_group_command_pdus (forced AppKey + unack opcodes)
        for addr, expected in (
            (0x0000, False),
            (0x0001, False),
            (0x7FFF, False),
            (0xBFFF, False),
            (0xC000, True),
            (0xC001, True),
            (0xFEFF, True),
            (0xFF00, False),
            (0xFFFF, False),
        ):
            self.assertEqual(is_group_address(addr), expected)

        self.assertEqual(self.gw.build_group_command_pdus(0x0010, onoff=True), [])

        def _decrypt_app_access(pdu: bytes) -> tuple[int, int, bytes]:
            d = decrypt_network_pdu(
                pdu,
                nid=self.gw.nid,
                enc_key=self.gw.enc_key,
                priv_key=self.gw.priv_key,
                iv_index=0x12345678,
            )
            assert d is not None
            akf = (d.transport_pdu[0] >> 6) & 1
            aid = d.transport_pdu[0] & 0x3F
            self.assertEqual(akf, 1)
            self.assertEqual(aid, self.gw.aid)
            acc = decrypt_access_payload(
                app_key=self.gw.app_key,
                iv_index=0x12345678,
                seq=d.seq,
                src=d.src,
                dst=d.dst,
                enc_access=d.transport_pdu[1:],
            )
            assert acc is not None
            return d.dst, akf, acc

        p_on = self.gw.build_group_command_pdus(0xC001, onoff=True)
        dst, _akf, acc = _decrypt_app_access(p_on[0])
        self.assertEqual(dst, 0xC001)
        self.assertTrue(acc.startswith(OP_GEN_ONOFF_SET_UNACK + b"\x01"))

        p_bri = self.gw.build_group_command_pdus(0xC001, brightness_pct=50)
        self.assertTrue(_decrypt_app_access(p_bri[0])[2].startswith(OP_LIGHTNESS_SET_UNACK))

        p_ct = self.gw.build_group_command_pdus(0xC001, color_temp_k=4000)
        self.assertTrue(_decrypt_app_access(p_ct[0])[2].startswith(OP_CTL_TEMP_SET_UNACK))

        p_ctl = self.gw.build_group_command_pdus(0xC001, brightness_pct=80, color_temp_k=4500)
        self.assertTrue(_decrypt_app_access(p_ctl[0])[2].startswith(OP_CTL_SET_UNACK))

        p_miot = self.gw.build_group_command_pdus(0xC001, siid=2, piid=2, value=50)
        self.assertTrue(_decrypt_app_access(p_miot[0])[2].startswith(OP_MIOT_SET_UNACK + bytes([2, 2, 50])))

        # Group MeshDevice: build_set_property_pdus forces unack, build_get_property_pdus returns []
        grp_dev = MeshDevice(did="grp_c001", name="Living Group", pri_address=0xC001, category="light")
        self.assertTrue(grp_dev.is_group)
        self.gw.register_device(grp_dev)
        self.assertEqual(self.gw.build_get_property_pdus("grp_c001", 2, 1), [])
        grp_set = self.gw.build_set_property_pdus("grp_c001", 2, 1, True, ack=True, dual_fallback=True)
        self.assertEqual(len(grp_set), 2)
        ops = [_decrypt_app_access(p)[2] for p in grp_set]
        self.assertTrue(any(a.startswith(OP_GEN_ONOFF_SET_UNACK) for a in ops))
        self.assertTrue(any(a.startswith(OP_MIOT_SET_UNACK) for a in ops))

        # 4. Curtain motor-control (siid=2, piid=1) close=2 MUST encode as uint8(2), never bool(2)->1
        curt_spec = build_device_spec(
            {
                "s": [
                    {
                        "i": 2,
                        "t": "curtain",
                        "p": [
                            {"i": 1, "t": "motor-control", "f": "uint8", "a": "w", "vl": [[0, "Pause"], [1, "Open"], [2, "Close"]]},
                            {"i": 2, "t": "target-position", "f": "uint8", "a": "rwn", "vr": [0, 100, 1]},
                            {"i": 3, "t": "current-position", "f": "uint8", "a": "rn", "vr": [0, 100, 1]},
                        ],
                    }
                ]
            },
            urn="urn:miot-spec-v2:device:curtain:0000A00C:demo-c1:1",
            model="demo.curtain.c1",
        )
        curt = MeshDevice(
            did="curt_miot",
            name="Curtain",
            pri_address=0x0070,
            category="curtain",
            proto="miot",
            spec=curt_spec,
        )
        self.gw.register_device(curt)
        close_pdus = self.gw.build_set_property_pdus("curt_miot", 2, 1, 2, ack=True, dual_fallback=True)
        self.assertEqual(len(close_pdus), 1)
        _dst, _akf, close_acc = _decrypt_app_access(close_pdus[0])
        self.assertTrue(close_acc.startswith(OP_MIOT_SET + bytes([2, 1, 2])))

        # Even without spec, learned_proto='miot' curtain encodes close=2 as uint8(2), never bool
        curt_nospec = MeshDevice(did="curt_ns", name="Raw Curtain", pri_address=0x0071, category="curtain", proto="auto")
        self.gw.register_device(curt_nospec)
        cnode = MeshEngine()
        cnode.configure(net_key_hex=self.nk, app_key_hex=self.ak, iv_index=0x12345678, unicast_address=0x0071)
        st_pdu = cnode.build_network_pdus_for_access(0x0001, OP_MIOT_STATUS + bytes([2, 1, 1]))[0]
        self.gw.resolve_decoded_event(self.gw.ingest_adv_mesh_pdu(st_pdu)[0], now=700.0)
        self.assertEqual(curt_nospec.learned_rules[(2, 1)].fmt, "uint8")
        close_ns = self.gw.build_set_property_pdus("curt_ns", 2, 1, 2)
        self.assertTrue(_decrypt_app_access(close_ns[0])[2].startswith(OP_MIOT_SET + bytes([2, 1, 2])))

    def test_r3_sar_selective_retransmit_partial_rx_ack_and_rgb_group_rules(self) -> None:
        from xiaomi_mesh.mesh_crypto import (
            OP_MIOT_GET,
            OP_MIOT_STATUS,
            decrypt_access_payload,
            decrypt_network_pdu,
            normalize_mac,
            parse_mesh_address,
        )
        from xiaomi_mesh.miot_spec import MiotSpecRegistry

        # 1. normalize_mac & parse_mesh_address
        self.assertEqual(normalize_mac("aa-bb.cc dd:ee:ff"), "AA:BB:CC:DD:EE:FF")
        self.assertEqual(normalize_mac("not-a-mac"), "")
        self.assertEqual(parse_mesh_address("0x0015"), 0x0015)
        self.assertEqual(parse_mesh_address("0xC001", allow_group=False), 0)
        self.assertEqual(parse_mesh_address("0xC001", allow_group=True), 0xC001)

        # 2. Outbound _tx_segs + inbound CTL=1 Segment Ack selective retransmit
        long_access = OP_MIOT_SET + bytes([2, 10]) + bytes(range(14))
        tx_pdus = self.gw.build_network_pdus_for_access(0x0010, long_access)
        self.assertEqual(len(tx_pdus), 2)
        dec0 = decrypt_network_pdu(
            tx_pdus[0], nid=self.gw.nid, enc_key=self.gw.enc_key, priv_key=self.gw.priv_key, iv_index=0x12345678
        )
        assert dec0 is not None
        seq_zero = ((dec0.transport_pdu[1] << 8 | dec0.transport_pdu[2]) >> 2) & 0x1FFF
        self.assertIn((0x0010, seq_zero), self.gw._tx_segs)

        # Peer sends CTL=1 Segment Ack with bit 0 set (1) and bit 1 missing -> retransmit seg 1 only
        peer = MeshEngine()
        peer.configure(net_key_hex=self.nk, app_key_hex=self.ak, iv_index=0x12345678, unicast_address=0x0010, seq=10)
        partial_ack = peer.build_segment_ack_pdu(0x0001, seq_zero, 0b01)
        self.assertEqual(self.gw.ingest_adv_mesh_pdu(partial_ack), [])
        retrans = self.gw.pop_pending_segment_acks()
        self.assertEqual(retrans, [tx_pdus[1]])

        # Full ack clears _tx_segs entry
        full_ack = peer.build_segment_ack_pdu(0x0001, seq_zero, 0b11)
        self.gw.ingest_adv_mesh_pdu(full_ack)
        self.assertNotIn((0x0010, seq_zero), self.gw._tx_segs)

        # 3. Incomplete inbound unicast segmented RX emits one partial Segment Ack after 1.2s
        in_long = OP_MIOT_STATUS + bytes([2, 10]) + bytes(range(14))
        in_pdus = peer.build_network_pdus_for_access(0x0001, in_long)
        self.assertEqual(len(in_pdus), 2)
        self.assertEqual(self.gw.ingest_adv_mesh_pdu(in_pdus[0]), [])
        self.assertEqual(self.gw.pop_pending_segment_acks(), [])
        for buf in self.gw._segs.values():
            buf.created_at -= 1.3
        partial_rx_acks = self.gw.pop_pending_segment_acks()
        self.assertEqual(len(partial_rx_acks), 1)
        dec_rack = decrypt_network_pdu(
            partial_rx_acks[0], nid=self.gw.nid, enc_key=self.gw.enc_key, priv_key=self.gw.priv_key, iv_index=0x12345678
        )
        assert dec_rack is not None and dec_rack.ctl
        self.assertEqual(struct.unpack_from(">I", dec_rack.transport_pdu, 3)[0], 0b01)
        # Subsequent poll does not duplicate partial ack
        self.assertEqual(self.gw.pop_pending_segment_acks(), [])

        # 4. Template 68 / Template 168 get_rule + group rgb_u32
        reg = MiotSpecRegistry()
        spec68 = reg.get_cached_spec(model="090615.switch.akstft")
        spec168 = reg.get_cached_spec(model="lemesh.switch.sw2d02")
        assert spec68 is not None and spec168 is not None
        d68 = MeshDevice(did="d68", pri_address=0x0050, category=spec68.category, model="090615.switch.akstft", spec=spec68)
        d168 = MeshDevice(did="d168", pri_address=0x0060, category=spec168.category, model="lemesh.switch.sw2d02", spec=spec168)
        self.gw.register_device(d68)
        self.gw.register_device(d168)
        r68_col = self.gw.get_rule(d68, 10, 4)
        self.assertIsNotNone(r68_col)
        assert r68_col is not None
        self.assertEqual((r68_col.fmt, r68_col.notify), ("uint32", "C5"))
        r168_fan = self.gw.get_rule(d168, 17, 1)
        self.assertIsNotNone(r168_fan)
        assert r168_fan is not None
        self.assertEqual((r168_fan.fmt, r168_fan.notify), ("uint8", "C5"))

        grp_rgb_pdus = self.gw.build_group_command_pdus(0xC001, siid=10, rgb_u32=0xFF8040, color_piid=4)
        self.assertEqual(len(grp_rgb_pdus), 1)
        d_rgb = decrypt_network_pdu(
            grp_rgb_pdus[0], nid=self.gw.nid, enc_key=self.gw.enc_key, priv_key=self.gw.priv_key, iv_index=0x12345678
        )
        assert d_rgb is not None
        acc_rgb = decrypt_access_payload(
            app_key=self.gw.app_key, iv_index=0x12345678, seq=d_rgb.seq, src=d_rgb.src, dst=d_rgb.dst, enc_access=d_rgb.transport_pdu[1:]
        )
        assert acc_rgb is not None
        self.assertTrue(acc_rgb.startswith(OP_MIOT_SET_UNACK + bytes([10, 4]) + struct.pack("<I", 0xFF8040)))
        self.assertTrue(self.gw.build_get_property_pdus("d168", 16, 4)[0] != b"")
        del OP_MIOT_GET

    def test_relay_mac_dedup_and_provisioner_0001_exclusion(self) -> None:
        """Gateway/provisioner 0x0001 and relay-hop MACs must not duplicate saved devices."""
        engine = MeshEngine()
        self.assertTrue(engine.configure(net_key_hex=self.nk, app_key_hex=self.ak, iv_index=0x12345678, unicast_address=0x0002))

        saved_sw = MeshDevice(
            did="sw_cloak",
            name="Cloakroom Switch",
            mac="AA:BB:CC:11:22:33",
            pri_address=0x0015,
            ele_num=1,
            category="switch",
            saved=True,
        )
        engine.register_device(saved_sw)

        # 1. Gateway 0x0001 packet relayed with saved switch's MAC must never create mesh_0001.
        dev, _props, _ev, _meta, _rm = engine.resolve_decoded_event_with_meta(
            {"kind": "miot_status", "src": 0x0001, "siid": 2, "piid": 1, "value": False, "adv_mac": "AA:BB:CC:11:22:33"},
            100.0,
        )
        self.assertIsNone(dev)
        self.assertNotIn("mesh_0001", engine.devices_by_did)

        # 2. Unbound saved device (pri_address=0) relaying 0x0001 must never bind to 0x0001.
        pending_sw = MeshDevice(
            did="sw_pending",
            name="Pending Switch",
            mac="AA:BB:CC:11:22:44",
            pri_address=0,
            ele_num=1,
            category="switch",
            saved=True,
        )
        engine.register_device(pending_sw)
        dev2, *_ = engine.resolve_decoded_event_with_meta(
            {"kind": "gen_onoff_status", "src": 0x0001, "present_onoff": 1, "adv_mac": "AA:BB:CC:11:22:44"},
            101.0,
        )
        self.assertIsNone(dev2)
        self.assertEqual(pending_sw.pri_address, 0)

        # 3. Distant node 0x0040 relayed via AA:BB:CC:11:22:33 discovers mesh_0040 without stealing saved MAC.
        dev3, *_ = engine.resolve_decoded_event_with_meta(
            {"kind": "miot_status", "src": 0x0040, "siid": 2, "piid": 1, "value": True, "adv_mac": "AA:BB:CC:11:22:33"},
            102.0,
        )
        self.assertIsNotNone(dev3)
        assert dev3 is not None
        self.assertEqual(dev3.did, "mesh_0040")
        self.assertEqual(dev3.mac, "")
        self.assertIs(engine.devices_by_mac["AA:BB:CC:11:22:33"], saved_sw)

        # 4. Registering a saved device removes stale unsaved mesh_0001 and strips duplicate relay MACs.
        stale_0001 = MeshDevice(did="mesh_0001", name="Mesh 55:66", mac="AA:BB:CC:55:66:77", pri_address=0x0001, saved=False)
        stale_0041 = MeshDevice(did="mesh_0041", name="Mesh 55:66", mac="AA:BB:CC:55:66:77", pri_address=0x0041, saved=False)
        engine.register_device(stale_0001)
        engine.register_device(stale_0041)
        saved_new = MeshDevice(did="sw_5566", name="Hall", mac="AA:BB:CC:55:66:77", pri_address=0x0018, saved=True)
        engine.register_device(saved_new)
        self.assertNotIn("mesh_0001", engine.devices_by_did)
        self.assertEqual(stale_0041.mac, "")
        self.assertIs(engine.devices_by_mac["AA:BB:CC:55:66:77"], saved_new)

    def test_miot_vendor_set_uses_fixed_11b_wire_format_and_type(self) -> None:
        """0x038F C3/C4 must encode [siid, piid, value[4] LE, tid, type] as an 11-byte unsegmented Access PDU."""
        cases = [
            ("bool", True, b"\x01\x00\x00\x00", MIOT_TYPE_BOOL),
            ("bool", False, b"\x00\x00\x00\x00", MIOT_TYPE_BOOL),
            ("uint8", 7, struct.pack("<I", 7), MIOT_TYPE_NUMBER),
            ("int8", -5, struct.pack("<i", -5), MIOT_TYPE_NUMBER),
            ("uint16", 4000, struct.pack("<I", 4000), MIOT_TYPE_NUMBER),
            ("uint32", 0x12345678, struct.pack("<I", 0x12345678), MIOT_TYPE_NUMBER),
            ("float", 225.5, struct.pack("<f", 225.5), MIOT_TYPE_FLOAT),
        ]
        for fmt, val, expected_val4, expected_type in cases:
            rule = MeshSpecRule(siid=2, piid=1, fmt=fmt, index=0, notify="C5")
            access = encode_property_set(rule, 2, 1, val, tid=0x2A, ack=True)
            assert access is not None
            self.assertEqual(len(access), 11, f"{fmt} expected 11B Access PDU")
            self.assertEqual(access[:3], OP_MIOT_SET)
            self.assertEqual(access[3:5], bytes([2, 1]))
            self.assertEqual(access[5:9], expected_val4)
            self.assertEqual(access[9], 0x2A)
            self.assertEqual(access[10], expected_type)

        # Fits in one unsegmented 29B Mesh Network PDU on the wire
        engine = MeshEngine()
        self.assertTrue(engine.configure(net_key_hex=self.nk, app_key_hex=self.ak, iv_index=0x12345678, unicast_address=0x7E5E))
        engine.register_device(
            MeshDevice(did="plug1", name="Plug", mac="EC:4D:3E:CE:81:BF", pri_address=0x000A, category="plug", saved=True)
        )
        engine.add_rule(0, MeshSpecRule(siid=2, piid=1, fmt="bool", index=0, notify="C5"))
        net_pdus = engine.build_set_property_pdus("plug1", 2, 1, False, ack=True, dual_fallback=False)
        self.assertEqual(len(net_pdus), 1)
        self.assertLessEqual(len(net_pdus[0]), 29)

    def test_pure_miot_plug_status_indication_and_strict_firmware_validation(self) -> None:
        """Simulate a real 0x038F plug reporting 8-byte C5/CE payloads and enforcing miot_payload_t on TX."""
        ctrl = MeshEngine()
        plug = MeshEngine()
        self.assertTrue(ctrl.configure(net_key_hex=self.nk, app_key_hex=self.ak, iv_index=0x12345678, unicast_address=0x7E5E))
        self.assertTrue(plug.configure(net_key_hex=self.nk, app_key_hex=self.ak, iv_index=0x12345678, unicast_address=0x000A))

        dev = MeshDevice(
            did="rice_plug",
            name="Rice Cooker Plug",
            mac="EC:4D:3E:CE:81:BF",
            pri_address=0x000A,
            category="plug",
            proto="auto",
            saved=True,
        )
        ctrl.register_device(dev)

        # 1. Plug emits 8-byte C5 payloads ([siid, piid, value[4], tid, type]) and CE Indication
        raw_reports = [
            OP_MIOT_STATUS + bytes([2, 1]) + b"\x00\x00\x00\x00" + bytes([11, MIOT_TYPE_BOOL]),
            OP_MIOT_STATUS + bytes([3, 1]) + struct.pack("<I", 241) + bytes([12, MIOT_TYPE_NUMBER]),
            OP_MIOT_INDICATION + bytes([4, 1]) + b"\x01\x00\x00\x00" + bytes([13, MIOT_TYPE_BOOL]),
        ]
        for acc in raw_reports:
            npdu = plug.build_network_pdus_for_access(0x7E5E, acc)[0]
            for dec in ctrl.ingest_adv_mesh_pdu(npdu):
                ctrl.resolve_decoded_event(dec, 200.0)

        self.assertEqual(dev.last_values[(2, 1)], False)
        self.assertEqual(dev.last_values[(3, 1)], 241)
        self.assertEqual(dev.last_values[(4, 1)], True)
        self.assertEqual(dev.learned_proto, "miot")
        self.assertEqual(dev.learned_rules[(2, 1)].fmt, "bool")
        self.assertEqual(dev.learned_rules[(3, 1)].fmt, "uint32")

        # 0xCE Indication queues 0xCF Indication Ack back to plug
        acks = ctrl.pop_pending_segment_acks()
        self.assertEqual(len(acks), 1)
        ack_dec = plug.ingest_adv_mesh_pdu(acks[0])[0]
        self.assertEqual(ack_dec["opcode"], OP_MIOT_INDICATION_ACK.hex())
        self.assertEqual(bytes.fromhex(ack_dec["data_hex"]), bytes([4, 1]) + b"\x01\x00\x00\x00" + bytes([13, MIOT_TYPE_BOOL]))

        # 2. Strict firmware validator requires param_len in (6, 8) and type == MIOT_TYPE_BOOL for 2:1
        tx_pdus = ctrl.build_set_property_pdus("rice_plug", 2, 1, True, ack=True, dual_fallback=True)
        self.assertEqual(len(tx_pdus), 1)  # learned_proto='miot' skips SIG fallback
        fw_dec = plug.ingest_adv_mesh_pdu(tx_pdus[0])[0]
        self.assertEqual(fw_dec["opcode"], OP_MIOT_SET.hex())
        params = bytes.fromhex(fw_dec["data_hex"])
        self.assertEqual(len(params), 8)
        self.assertEqual(params[0:2], bytes([2, 1]))
        self.assertEqual(params[2:6], b"\x01\x00\x00\x00")
        self.assertEqual(params[7], MIOT_TYPE_BOOL)

    def test_v0102_mesh_values_match_and_gen_onoff_fade(self) -> None:
        # 1. mesh_values_match checks bool, brightness/Kelvin tolerances, enums & NaN/Inf
        self.assertTrue(mesh_values_match(True, True))
        self.assertTrue(mesh_values_match(0, False))
        self.assertTrue(mesh_values_match(1, True))
        self.assertFalse(mesh_values_match(True, False))
        self.assertFalse(mesh_values_match(None, False))

        self.assertTrue(mesh_values_match(99, 100, category="light", piid=2))
        self.assertFalse(mesh_values_match(95, 100, category="light", piid=2))
        self.assertTrue(mesh_values_match(4020, 4000, category="cct_light", piid=3))
        self.assertFalse(mesh_values_match(4200, 4000, category="cct_light", piid=3))
        self.assertTrue(mesh_values_match(24.05, 24.0, category="climate", piid=1))
        self.assertFalse(mesh_values_match(2, 1, category="switch", piid=1))
        self.assertFalse(mesh_values_match(float("nan"), 50.0, category="light", piid=2))
        self.assertFalse(mesh_values_match(float("inf"), 50.0, category="light", piid=2))

        # 2. 3-byte OP_GEN_ONOFF_STATUS (present=1, target=0, remaining_time=10 vs 0)
        ctrl = MeshEngine()
        node = MeshEngine()
        nk = "00112233445566778899aabbccddeeff"
        ak = "ffeeddccbbaa99887766554433221100"
        ctrl.configure(net_key_hex=nk, app_key_hex=ak, iv_index=0, unicast_address=0x0001)
        node.configure(net_key_hex=nk, app_key_hex=ak, iv_index=0, unicast_address=0x0022)
        dev = MeshDevice(did="fade_sw", name="Fade Light", pri_address=0x0022, ele_num=1, category="switch", saved=True)
        ctrl.register_device(dev)

        pdu_fading = node.build_network_pdus_for_access(0xFFFF, OP_GEN_ONOFF_STATUS + bytes([1, 0, 10]))[0]
        evt_fading = ctrl.ingest_adv_mesh_pdu(pdu_fading)[0]
        self.assertEqual(evt_fading["present_onoff"], 1)
        self.assertEqual(evt_fading["target_onoff"], 0)
        self.assertEqual(evt_fading["remaining_time"], 10)
        _, props_fading, _ = ctrl.resolve_decoded_event(evt_fading, 100.0)
        self.assertFalse(props_fading[0]["value"])
        self.assertFalse(dev.last_values[(2, 1)])

        # remaining_time == 0 means transition complete -> uses present_onoff (1 -> True)
        pdu_done = node.build_network_pdus_for_access(0xFFFF, OP_GEN_ONOFF_STATUS + bytes([1, 0, 0]))[0]
        evt_done = ctrl.ingest_adv_mesh_pdu(pdu_done)[0]
        _, props_done, _ = ctrl.resolve_decoded_event(evt_done, 101.0)
        self.assertTrue(props_done[0]["value"])
        self.assertTrue(dev.last_values[(2, 1)])

    def test_sig_light_hsl_encode_decode_and_group(self) -> None:
        from xiaomi_mesh.mesh_crypto import (
            OP_LIGHT_HSL_GET,
            OP_LIGHT_HSL_SET,
            OP_LIGHT_HSL_SET_UNACK,
            OP_LIGHT_HSL_STATUS,
            hsl16_to_rgb,
            rgb_to_hsl16,
        )

        # Pure green roundtrips accurately through 16-bit HSL
        h16, s16, l16 = rgb_to_hsl16(0, 255, 0)
        r, g, b = hsl16_to_rgb(h16, s16, l16)
        self.assertEqual((r, g, b), (0, 255, 0))

        ctrl = MeshEngine()
        node = MeshEngine()
        ctrl.configure(net_key_hex=self.nk, app_key_hex=self.ak, iv_index=0x12345678, unicast_address=0x0001)
        node.configure(net_key_hex=self.nk, app_key_hex=self.ak, iv_index=0x12345678, unicast_address=0x0030)
        dev = MeshDevice(
            did="sig_rgb",
            name="SIG RGB Strip",
            pri_address=0x0030,
            ele_num=1,
            category="rgb_light",
            proto="sig",
            saved=True,
        )
        ctrl.register_device(dev)

        get_pdus = ctrl.build_get_property_pdus("sig_rgb", 2, 4, dual_fallback=False)
        self.assertEqual(len(get_pdus), 1)
        get_dec = node.ingest_adv_mesh_pdu(get_pdus[0])[0]
        self.assertEqual(get_dec["opcode"], OP_LIGHT_HSL_GET.hex())

        set_pdus = ctrl.build_set_property_pdus("sig_rgb", 2, 4, 0xFF0000, ack=True, dual_fallback=False)
        self.assertEqual(len(set_pdus), 1)
        set_dec = node.ingest_adv_mesh_pdu(set_pdus[0])[0]
        self.assertEqual(set_dec["opcode"], OP_LIGHT_HSL_SET.hex())

        # Inbound 0x8278 Light HSL Status updates (2, 1), (2, 2), and (2, 4)
        status_params = struct.pack("<HHH", l16, h16, s16)
        status_pdu = node.build_network_pdus_for_access(0xFFFF, OP_LIGHT_HSL_STATUS + status_params)[0]
        evts = ctrl.ingest_adv_mesh_pdu(status_pdu)
        self.assertEqual(len(evts), 1)
        self.assertEqual(evts[0]["kind"], "light_hsl_status")
        _, props, _ = ctrl.resolve_decoded_event(evts[0], 500.0)
        by_piid = {p["piid"]: p["value"] for p in props}
        self.assertEqual(by_piid[2], 50)
        self.assertEqual(by_piid[4], 0x00FF00)
        self.assertEqual(dev.last_values[(2, 2)], 50)
        self.assertEqual(dev.last_values[(2, 4)], 0x00FF00)

        # Group multicast with sig_hsl=True includes 0x8277 UNACK
        grp_pdus = ctrl.build_group_command_pdus(0xC002, rgb_u32=0x0000FF, sig_hsl=True)
        self.assertGreaterEqual(len(grp_pdus), 1)
        grp_ops = [node.ingest_adv_mesh_pdu(p)[0]["opcode"] for p in grp_pdus]
        self.assertIn(OP_LIGHT_HSL_SET_UNACK.hex(), grp_ops)

    def test_v0120_node_identity_iv_recovery_and_onboarding_candidates(self) -> None:
        """Verify Node Identity matching under cryptography 50+, ADV counters, IV recovery, and onboarding clustering."""
        from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

        # 1. Node Identity (id_type == 0x01) succeeds under cryptography 50+ without ValueError
        id_key = derive_identity_key(bytes.fromhex(self.nk))
        rand8 = b"\x11\x22\x33\x44\x55\x66\x77\x88"
        plain_blk = b"\x00" * 6 + rand8 + struct.pack(">H", 0x0020)
        enc = Cipher(algorithms.AES(id_key), modes.ECB()).encryptor()
        enc_blk = enc.update(plain_blk) + enc.finalize()
        svc_node_id = b"\x01" + enc_blk[8:16] + rand8

        matched, m_addr = match_proxy_service_data(
            svc_node_id,
            self.gw.network_id,
            identity_key=id_key,
            known_addresses=[0x0010, 0x0020],
        )
        self.assertTrue(matched)
        self.assertEqual(m_addr, 0x0020)
        self.assertEqual(
            match_proxy_service_data(
                svc_node_id,
                self.gw.network_id,
                identity_key=id_key,
                known_addresses=[0x0010, 0x0030],
            ),
            (False, None),
        )
        self.gw.register_device(MeshDevice(did="node_20", pri_address=0x0020, category="switch"))
        self.assertEqual(self.gw.match_proxy_adv(svc_node_id), (True, 0x0020))

        # 2. Split ADV counters (foreign NID vs MIC failed vs decrypted) and passive IV auto-recovery
        rx_eng = MeshEngine()
        self.assertTrue(rx_eng.configure(net_key_hex=self.nk, app_key_hex=self.ak, iv_index=0, unicast_address=0x0001))
        self.assertEqual(
            (rx_eng.rx_adv_foreign_nid, rx_eng.rx_adv_mic_failed, rx_eng.rx_adv_decrypted),
            (0, 0, 0),
        )

        # Foreign NID increments rx_adv_foreign_nid only
        foreign_pdu = bytes([(rx_eng.nid ^ 0x01) & 0x7F]) + b"\xaa" * 16
        self.assertEqual(rx_eng.ingest_adv_mesh_pdu(foreign_pdu), [])
        self.assertEqual(rx_eng.rx_adv_foreign_nid, 1)
        self.assertEqual(rx_eng.rx_adv_mic_failed, 0)
        self.assertEqual(rx_eng.rx_adv_decrypted, 0)

        # Real encrypted unsegmented OP_GEN_ONOFF_STATUS at iv_index=3 triggers forward IV auto-recovery
        tx_iv3 = MeshEngine()
        self.assertTrue(tx_iv3.configure(net_key_hex=self.nk, app_key_hex=self.ak, iv_index=3, unicast_address=0x0025))
        iv3_pdu = tx_iv3.build_network_pdus_for_access(0xFFFF, OP_GEN_ONOFF_STATUS + b"\x01")[0]
        rec_evts = rx_eng.ingest_adv_mesh_pdu(iv3_pdu)
        self.assertEqual(len(rec_evts), 1)
        self.assertEqual(rec_evts[0]["kind"], "gen_onoff_status")
        self.assertEqual(rec_evts[0]["present_onoff"], 1)
        self.assertEqual(rx_eng.iv_index, 3)
        self.assertEqual(rx_eng.detected_iv_index, 3)
        self.assertIsNone(rx_eng.suggested_iv_index)
        self.assertEqual(rx_eng.rx_adv_decrypted, 1)
        self.assertEqual(rx_eng.rx_adv_mic_failed, 0)

        # Matching NID with invalid MIC increments rx_adv_mic_failed only
        bad_mic_pdu = bytes([rx_eng.nid & 0x7F]) + b"\xbb" * 16
        self.assertEqual(rx_eng.ingest_adv_mesh_pdu(bad_mic_pdu), [])
        self.assertEqual(rx_eng.rx_adv_foreign_nid, 1)
        self.assertEqual(rx_eng.rx_adv_mic_failed, 1)
        self.assertEqual(rx_eng.rx_adv_decrypted, 1)

        # Lower peer iv_index populates suggested_iv_index without lowering engine iv_index
        rx_high = MeshEngine()
        self.assertTrue(rx_high.configure(net_key_hex=self.nk, app_key_hex=self.ak, iv_index=4, unicast_address=0x0001))
        tx_iv2 = MeshEngine()
        self.assertTrue(tx_iv2.configure(net_key_hex=self.nk, app_key_hex=self.ak, iv_index=2, unicast_address=0x0026))
        iv2_pdu = tx_iv2.build_network_pdus_for_access(0xFFFF, OP_GEN_ONOFF_STATUS + b"\x00")[0]
        self.assertEqual(rx_high.ingest_adv_mesh_pdu(iv2_pdu), [])
        self.assertEqual(rx_high.iv_index, 4)
        self.assertEqual(rx_high.suggested_iv_index, 2)
        self.assertEqual(rx_high.rx_adv_mic_failed, 1)

        # 3. Onboarding clustering (multi-gang, most-recent-first) and RSSI/bearer/proxy propagation
        ob = MeshEngine()
        self.assertTrue(ob.configure(net_key_hex=self.nk, app_key_hex=self.ak, iv_index=0, unicast_address=0x0001))
        saved_dev = MeshDevice(did="saved_10", name="Saved", pri_address=0x0010, category="switch", saved=True)
        ob.register_device(saved_dev)
        ob.resolve_decoded_event(
            {
                "kind": "gen_onoff_status",
                "src": 0x0010,
                "present_onoff": 1,
                "adv_rssi": -49,
                "bearer": "adv_0x2a",
                "proxy": "192.0.2.9:6053",
            },
            now=95.0,
        )
        self.assertEqual(saved_dev.last_rssi, -49)
        self.assertEqual(saved_dev.last_bearer, "adv_0x2a")
        self.assertEqual(saved_dev.last_proxy, "192.0.2.9:6053")

        # Stale hit outside window_s is excluded
        ob.resolve_decoded_event(
            {"kind": "gen_onoff_status", "src": 0x0020, "present_onoff": 1, "adv_rssi": -70},
            now=10.0,
        )
        # Cluster 1 (older): 2-gang switch hitting 0x0031 then 0x0030
        d31, _, _ = ob.resolve_decoded_event(
            {
                "kind": "gen_onoff_status",
                "src": 0x0031,
                "present_onoff": 1,
                "adv_mac": "AA:BB:CC:00:00:30",
                "adv_rssi": -61,
                "bearer": "adv_0x2a",
                "proxy": "192.0.2.10:6053",
            },
            now=100.0,
        )
        d30, _, _ = ob.resolve_decoded_event(
            {
                "kind": "gen_onoff_status",
                "src": 0x0030,
                "present_onoff": 0,
                "adv_mac": "AA:BB:CC:00:00:30",
                "adv_rssi": -57,
                "bearer": "adv_0x2a",
                "proxy": "192.0.2.10:6053",
            },
            now=102.0,
        )
        assert d31 is not None and d30 is not None
        self.assertEqual((d30.last_rssi, d30.last_bearer, d30.last_proxy), (-57, "adv_0x2a", "192.0.2.10:6053"))

        # Cluster 2 (newer): single light at 0x0050
        d50, _, _ = ob.resolve_decoded_event(
            {
                "kind": "lightness_status",
                "src": 0x0050,
                "present_lightness": 32768,
                "adv_rssi": -44,
                "bearer": "gatt_proxy",
                "proxy": "192.0.2.11:6053",
            },
            now=115.0,
        )
        assert d50 is not None
        self.assertEqual((d50.last_rssi, d50.last_bearer, d50.last_proxy), (-44, "gatt_proxy", "192.0.2.11:6053"))

        cands = ob.recent_onboarding_candidates(now=120.0, window_s=60.0)
        self.assertEqual(len(cands), 2)
        self.assertEqual(cands[0]["pri_address"], 0x0050)
        self.assertEqual(cands[0]["category"], "light")
        self.assertEqual(cands[0]["rssi"], -44)
        self.assertEqual(cands[0]["bearer"], "gatt_proxy")
        self.assertEqual(cands[0]["proxy"], "192.0.2.11:6053")

        self.assertEqual(cands[1]["pri_address"], 0x0030)
        self.assertEqual(cands[1]["ele_num"], 2)
        self.assertEqual(cands[1]["channels_seen"], ["0x0030", "0x0031"])
        self.assertEqual(cands[1]["mac"], "AA:BB:CC:00:00:30")
        self.assertEqual(cands[1]["rssi"], -57)
        self.assertEqual(cands[1]["bearer"], "adv_0x2a")
        self.assertEqual(cands[1]["proxy"], "192.0.2.10:6053")


class TestAsyncCommandVerifier(unittest.IsolatedAsyncioTestCase):
    async def test_verifier_confirm_retry_recovery_and_mismatch(self) -> None:
        import asyncio

        from xiaomi_mesh.mesh_crypto import AsyncCommandVerifier

        verifier = AsyncCommandVerifier()
        calls: list[str] = []

        # 1. Confirm via retry
        entry = verifier.prepare("dev1", 2, 1, category="switch", target=False, max_retries=2)

        async def _send_retry(_entry, attempt: int) -> bool:
            calls.append(f"retry_{attempt}")
            if attempt == 1:
                verifier.observe_property("dev1", 2, 1, False)
            return True

        async def _send_get(_entry) -> bool:
            calls.append("get")
            return True

        verifier.activate(
            entry,
            create_task=lambda c: asyncio.create_task(c),
            ack_timeout_s=0.02,
            get_wait_s=0.02,
            send_retry=_send_retry,
            send_get=_send_get,
        )
        await asyncio.sleep(0.06)
        self.assertEqual(calls, ["retry_1"])
        self.assertEqual(verifier.stats["confirmed"], 1)
        self.assertEqual(verifier.stats["retries"], 1)
        self.assertEqual(verifier.stats["recovered"], 1)

        # 2. Mismatch callback fires when GET returns conflicting state
        calls.clear()
        mismatches: list[object] = []
        entry2 = verifier.prepare("dev1", 2, 1, category="switch", target=False, max_retries=1)

        async def _send_retry_drop(_entry, attempt: int) -> bool:
            calls.append(f"retry_{attempt}")
            return True

        async def _send_get_mismatch(_entry) -> bool:
            calls.append("get")
            verifier.observe_property("dev1", 2, 1, True)
            return True

        verifier.activate(
            entry2,
            create_task=lambda c: asyncio.create_task(c),
            ack_timeout_s=0.02,
            get_wait_s=0.02,
            send_retry=_send_retry_drop,
            send_get=_send_get_mismatch,
            on_mismatch=lambda e: mismatches.append(e.last_reported),
        )
        await asyncio.sleep(0.08)
        self.assertEqual(calls, ["retry_1", "get"])
        self.assertEqual(mismatches, [True])
        self.assertEqual(verifier.stats["mismatches"], 1)
        verifier.clear()

    def test_yeelink_light3_scale_and_subelement_ctl_temp(self) -> None:
        from xiaomi_mesh.mesh_crypto import (
            OP_CTL_TEMP_STATUS,
            OP_LIGHTNESS_SET,
            OP_MIOT_SET,
            MeshDevice,
            MeshEngine,
            MeshSpecRule,
            decrypt_access_payload,
            decrypt_network_pdu,
            mesh_values_match,
            normalize_single_light_sig_rules,
        )
        from xiaomi_mesh.miot_spec import build_device_spec

        spec = build_device_spec(
            {
                "s": [
                    {
                        "i": 2,
                        "t": "light",
                        "p": [
                            {"i": 1, "t": "on", "f": "bool", "a": "rwn"},
                            {"i": 2, "t": "brightness", "f": "uint16", "u": "percentage", "a": "rwn", "vr": [1, 65535, 1]},
                            {"i": 3, "t": "color-temperature", "f": "uint16", "u": "kelvin", "a": "rwn", "vr": [2700, 6500, 1]},
                        ],
                    }
                ]
            },
            urn="urn:miot-spec-v2:device:light:0000A001:yeelink-light3:1:0000C802",
            model="yeelink.light.light3",
        )
        assert spec is not None

        nk = "00112233445566778899aabbccddeeff"
        ak = "ffeeddccbbaa99887766554433221100"
        ctrl = MeshEngine()
        elem0 = MeshEngine()
        elem1 = MeshEngine()
        ctrl.configure(net_key_hex=nk, app_key_hex=ak, iv_index=0, unicast_address=0x0001)
        elem0.configure(net_key_hex=nk, app_key_hex=ak, iv_index=0, unicast_address=0x0050)
        elem1.configure(net_key_hex=nk, app_key_hex=ak, iv_index=0, unicast_address=0x0051)

        dev = MeshDevice(
            did="light3",
            name="Yeelight Downlight",
            pri_address=0x0050,
            ele_num=2,
            category="cct_light",
            proto="auto",
            model="yeelink.light.light3",
            spec=spec,
            saved=True,
        )
        # Simulate legacy 3:3 rule persisted prior to migration
        dev.learned_rules[(3, 3)] = MeshSpecRule(siid=3, piid=3, fmt="uint16", index=1, notify="8266", name="color_temp")
        dev.last_values[(3, 3)] = 3500
        ctrl.register_device(dev)

        # Persisted 3:3 migrates onto 2:3 with last_values preserved
        self.assertNotIn((3, 3), dev.learned_rules)
        self.assertIn((2, 3), dev.learned_rules)
        self.assertEqual(dev.last_values[(2, 3)], 3500)

        # SIG 824E uint8 active -> effective brightness scale is (1, 100)
        self.assertEqual(ctrl.effective_brightness_range(dev, 2, 2, (1, 65535)), (1, 100))

        # Dual-fallback TX at 25% emits ~16384 for SIG 824E AND proportionally scaled C5 fallback
        pdus = ctrl.build_set_property_pdus("light3", 2, 2, 25, ack=True, dual_fallback=True)
        self.assertEqual(len(pdus), 2)
        ops = []
        for p in pdus:
            d = decrypt_network_pdu(p, nid=ctrl.nid, enc_key=ctrl.enc_key, priv_key=ctrl.priv_key, iv_index=0)
            assert d is not None
            ops.append(decrypt_access_payload(app_key=ctrl.app_key, iv_index=0, seq=d.seq, src=d.src, dst=d.dst, enc_access=d.transport_pdu[1:]))
        assert ops[0] is not None and ops[1] is not None
        self.assertTrue(ops[0].startswith(OP_LIGHTNESS_SET))
        self.assertEqual(struct.unpack_from("<H", ops[0], 2)[0], 16384)
        self.assertTrue(ops[1].startswith(OP_MIOT_SET))
        self.assertEqual(struct.unpack_from("<I", ops[1], 5)[0], 15888)

        # Inbound CTL Temp Status from element 1 (0x0051) updates (2, 3), never creates 3:3
        ct_pdu = elem1.build_network_pdus_for_access(0xFFFF, OP_CTL_TEMP_STATUS + struct.pack("<HH", 4100, 0))[0]
        evt = ctrl.ingest_adv_mesh_pdu(ct_pdu)[0]
        _, props, _ = ctrl.resolve_decoded_event(evt, 100.0)
        self.assertEqual(props[0]["siid"], 2)
        self.assertEqual(props[0]["piid"], 3)
        self.assertEqual(dev.last_values[(2, 3)], 4100)
        self.assertNotIn((3, 3), dev.learned_rules)
        self.assertEqual(dev.learned_rules[(2, 3)].index, 1)

        # Subsequent Element-0 CTL Status (0x8260) preserves Element-1 CTL Temperature index=1
        from xiaomi_mesh.mesh_crypto import OP_CTL_STATUS

        ctl_pdu = elem0.build_network_pdus_for_access(0xFFFF, OP_CTL_STATUS + struct.pack("<HH", 16384, 3800))[0]
        ctl_evt = ctrl.ingest_adv_mesh_pdu(ctl_pdu)[0]
        _, ctl_props, _ = ctrl.resolve_decoded_event(ctl_evt, 101.0)
        by_piid = {p["piid"]: p["value"] for p in ctl_props}
        self.assertEqual(by_piid[2], 25)
        self.assertEqual(by_piid[3], 3800)
        self.assertEqual(dev.learned_rules[(2, 3)].index, 1)

        # Runtime switch to MIoT restores spec range (1, 65535) and relative match tolerance works
        dev.learned_rules.pop((2, 2), None)
        dev.learned_proto = "miot"
        self.assertEqual(ctrl.effective_brightness_range(dev, 2, 2, (1, 65535)), (1, 65535))
        self.assertTrue(mesh_values_match(32768, 32896, category="cct_light", piid=2))
        self.assertFalse(normalize_single_light_sig_rules(dev))

    async def test_command_verifier_unacked_and_retry_recovery_stats(self) -> None:
        """Verify AsyncCommandVerifier records `unacked` + `on_unacked` and counts GET recovery after retries."""
        import asyncio
        from typing import Any

        from xiaomi_mesh.mesh_crypto import AsyncCommandVerifier

        verifier = AsyncCommandVerifier()
        unacked: list[str] = []

        # 1. Completely silent device -> unacked increments & fires on_unacked
        entry1 = verifier.prepare("dev_silent", 2, 1, category="switch", target=True, max_retries=1)

        async def _silent_retry(_e: Any, _a: int) -> bool:
            return True

        async def _silent_get(_e: Any) -> bool:
            return True

        verifier.activate(
            entry1,
            create_task=lambda c: asyncio.create_task(c),
            ack_timeout_s=0.015,
            get_wait_s=0.015,
            send_retry=_silent_retry,
            send_get=_silent_get,
            on_unacked=lambda e: unacked.append(e.did),
        )
        await asyncio.sleep(0.08)
        self.assertEqual(unacked, ["dev_silent"])
        self.assertEqual(verifier.stats["unacked"], 1)

        # 2. Matched asynchronously during retry attempt after GET or prior retry -> recovered increments
        entry2 = verifier.prepare("dev_rec", 2, 1, category="switch", target=True, max_retries=1)

        async def _send_get_ok(_e: Any) -> bool:
            verifier.observe_property("dev_rec", 2, 1, True)
            return True

        verifier.activate(
            entry2,
            create_task=lambda c: asyncio.create_task(c),
            ack_timeout_s=0.015,
            get_wait_s=0.02,
            send_retry=_silent_retry,
            send_get=_send_get_ok,
        )
        await asyncio.sleep(0.08)
        self.assertGreaterEqual(verifier.stats["recovered"], 1)
        verifier.clear()

    def test_sig_lightness_ignores_spurious_tiny_values_after_u16(self) -> None:
        """Issue #9: spurious 0x824E values 1..100 must not overwrite higher brightness on 16-bit SIG lights."""
        from xiaomi_mesh.mesh_crypto import OP_LIGHTNESS_STATUS

        nk = "00112233445566778899aabbccddeeff"
        ak = "ffeeddccbbaa99887766554433221100"
        ctrl = MeshEngine()
        elem = MeshEngine()
        ctrl.configure(net_key_hex=nk, app_key_hex=ak, iv_index=0, unicast_address=0x7E88)
        elem.configure(net_key_hex=nk, app_key_hex=ak, iv_index=0, unicast_address=0x001D)

        dev = MeshDevice(
            did="sig_u16_spot",
            name="Standard SIG Spot",
            pri_address=0x001D,
            ele_num=1,
            category="cct_light",
            proto="sig",
            model="yeelink.light.light3",
            saved=True,
        )
        dev.learned_rules[(2, 2)] = MeshSpecRule(
            siid=2, piid=2, fmt="uint8", index=0, notify="824E", name="brightness"
        )
        ctrl.register_device(dev)

        def _recv_824e(raw_u16: int, dst: int = 0xFFFF) -> list[dict]:
            pdu = elem.build_network_pdus_for_access(dst, OP_LIGHTNESS_STATUS + struct.pack("<H", raw_u16))[0]
            evt = ctrl.ingest_adv_mesh_pdu(pdu)[0]
            _, props, _ = ctrl.resolve_decoded_event(evt, 100.0)
            return props

        # Fresh device with no prior brightness initializes from 0x0064 (100 -> 1%)
        props_init = _recv_824e(100)
        self.assertEqual(dev.last_values[(2, 2)], 1)
        self.assertEqual(props_init[0]["value"], 1)

        # Standard 16-bit reply 0xFFFF (65535 -> 100%), then spurious 0x0064 (both group & unicast)
        _recv_824e(65535)
        self.assertEqual(dev.last_values[(2, 2)], 100)
        with self.assertLogs("xiaomi_mesh.mesh_crypto", level="DEBUG") as cm:
            self.assertEqual(_recv_824e(100, dst=0xFFFF), [])
        self.assertTrue(any("Ignoring spurious tiny 0x824E/0x8260 lightness=100" in m for m in cm.output))
        self.assertEqual(_recv_824e(100, dst=0x7E88), [])
        self.assertEqual(dev.last_values[(2, 2)], 100)

        # 50% (0x8000 = 32768), then spurious 0x0001 (1)
        _recv_824e(32768)
        self.assertEqual(dev.last_values[(2, 2)], 50)
        self.assertEqual(_recv_824e(1, dst=0xFFFF), [])
        self.assertEqual(_recv_824e(1, dst=0x7E88), [])
        self.assertEqual(dev.last_values[(2, 2)], 50)

        # Cold-start state restored to 50%: unsolicited broadcast 0x0001 is ignored
        ctrl._sig_lightness_u16_seen.clear()
        self.assertEqual(_recv_824e(1, dst=0xFFFF), [])
        self.assertEqual(dev.last_values[(2, 2)], 50)

        # Legitimate 1% (0x028F = 655 > 100) and off (0x0000 = 0) apply normally
        props_1pct = _recv_824e(655)
        self.assertEqual(dev.last_values[(2, 2)], 1)
        self.assertEqual(props_1pct[0]["value"], 1)
        props_off = _recv_824e(0)
        self.assertEqual(dev.last_values[(2, 2)], 0)
        self.assertEqual(props_off[0]["value"], 0)

    def test_sig_lightness_pct_scale_models_and_auto_detect(self) -> None:
        """Issue #9 follow-up: lemesh/trzn 0..100 SIG lights send & decode 0..100 directly."""
        from xiaomi_mesh.mesh_crypto import (
            OP_CTL_STATUS,
            OP_LIGHT_HSL_SET_UNACK,
            OP_LIGHT_HSL_STATUS,
            OP_LIGHTNESS_SET,
            OP_LIGHTNESS_SET_UNACK,
            OP_LIGHTNESS_STATUS,
            decrypt_access_payload,
            decrypt_network_pdu,
        )

        nk = "00112233445566778899aabbccddeeff"
        ak = "ffeeddccbbaa99887766554433221100"
        ctrl = MeshEngine()
        elem_lemesh = MeshEngine()
        elem_custom = MeshEngine()
        elem_other = MeshEngine()
        ctrl.configure(net_key_hex=nk, app_key_hex=ak, iv_index=0, unicast_address=0x7E88)
        elem_lemesh.configure(net_key_hex=nk, app_key_hex=ak, iv_index=0, unicast_address=0x0026)
        elem_custom.configure(net_key_hex=nk, app_key_hex=ak, iv_index=0, unicast_address=0x0030)
        elem_other.configure(net_key_hex=nk, app_key_hex=ak, iv_index=0, unicast_address=0x0031)

        def _decrypt_app_access(pdu: bytes) -> tuple[int, int, bytes]:
            d = decrypt_network_pdu(pdu, nid=ctrl.nid, enc_key=ctrl.enc_key, priv_key=ctrl.priv_key, iv_index=0)
            assert d is not None
            acc = decrypt_access_payload(
                app_key=ctrl.app_key,
                iv_index=0,
                seq=d.seq,
                src=d.src,
                dst=d.dst,
                enc_access=d.transport_pdu[1:],
            )
            assert acc is not None
            return d.src, d.dst, acc

        dev_wy0c15 = MeshDevice(
            did="wy0c15_1",
            name="Chandelier 1",
            pri_address=0x0026,
            ele_num=2,
            category="cct_light",
            proto="sig",
            model="lemesh.light.wy0c15",
            saved=True,
        )
        dev_wy0c15.learned_rules[(2, 2)] = MeshSpecRule(
            siid=2, piid=2, fmt="uint8", index=0, notify="824E", name="brightness"
        )
        dev_wy0a01 = MeshDevice(
            did="wy0a01_1",
            name="Spot 1",
            pri_address=0x001D,
            ele_num=1,
            category="cct_light",
            proto="sig",
            model="trzn.light.wy0a01",
            saved=True,
        )
        dev_wy0a01.learned_rules[(2, 2)] = MeshSpecRule(
            siid=2, piid=2, fmt="uint8", index=0, notify="824E", name="brightness"
        )
        grp_pct = MeshDevice(
            did="grp_pct",
            name="All Pct Lights",
            pri_address=0xC001,
            ele_num=1,
            category="cct_light",
            proto="sig",
            member_dids=("wy0c15_1", "wy0a01_1"),
            saved=True,
        )
        dev_custom = MeshDevice(
            did="custom_1",
            name="Unknown OEM Lamp",
            pri_address=0x0030,
            ele_num=1,
            category="cct_light",
            proto="sig",
            model="vendor.light.custom01",
            saved=True,
        )
        dev_custom.learned_rules[(2, 2)] = MeshSpecRule(
            siid=2, piid=2, fmt="uint8", index=0, notify="824E", name="brightness"
        )
        dev_unverified = MeshDevice(
            did="unverified_1",
            name="Unverified RGB Lamp",
            pri_address=0x0031,
            ele_num=1,
            category="rgb_light",
            proto="sig",
            model="lemesh.light.rgba04",
            saved=True,
        )
        dev_unverified.learned_rules[(2, 2)] = MeshSpecRule(
            siid=2, piid=2, fmt="uint8", index=0, notify="824E", name="brightness"
        )
        grp_incomplete = MeshDevice(
            did="grp_incomplete",
            name="Group With Missing Member",
            pri_address=0xC002,
            ele_num=1,
            category="cct_light",
            proto="sig",
            member_dids=("wy0c15_1", "missing_member"),
            saved=True,
        )
        for d in (dev_wy0c15, dev_wy0a01, grp_pct, grp_incomplete, dev_custom, dev_unverified):
            ctrl.register_device(d)

        # 1. TX for verified wy0* models sends raw 0..100; unverified lemesh.light.rgba04 stays 0..65535
        for pct in (25, 50, 75, 100, 0):
            pdus = ctrl.build_set_property_pdus("wy0c15_1", 2, 2, pct, ack=True)
            self.assertEqual(len(pdus), 1)
            _s, _d, acc = _decrypt_app_access(pdus[0])
            self.assertTrue(acc.startswith(OP_LIGHTNESS_SET))
            self.assertEqual(struct.unpack_from("<H", acc, 2)[0], pct)

        pdus_trzn = ctrl.build_set_property_pdus("wy0a01_1", 2, 2, 50, ack=True)
        self.assertEqual(struct.unpack_from("<H", _decrypt_app_access(pdus_trzn[0])[2], 2)[0], 50)
        pdus_rgba = ctrl.build_set_property_pdus("unverified_1", 2, 2, 50, ack=True)
        self.assertEqual(struct.unpack_from("<H", _decrypt_app_access(pdus_rgba[0])[2], 2)[0], 32768)

        # 2. RX 0x824E and 0x8260 for lemesh.light.wy0c15 decodes 0..100 directly; 0x8278 HSL stays 16-bit
        for raw_pct in (10, 25, 50, 75, 100, 1, 0):
            pdu = elem_lemesh.build_network_pdus_for_access(0x7E88, OP_LIGHTNESS_STATUS + struct.pack("<H", raw_pct))[0]
            evt = ctrl.ingest_adv_mesh_pdu(pdu)[0]
            _, props, _ = ctrl.resolve_decoded_event(evt, 100.0)
            self.assertEqual(props[0]["value"], raw_pct)
            self.assertEqual(dev_wy0c15.last_values[(2, 2)], raw_pct)

        ctl_pdu = elem_lemesh.build_network_pdus_for_access(
            0xC000, OP_CTL_STATUS + struct.pack("<HHHHB", 25, 4000, 75, 3000, 5)
        )[0]
        ctl_evt = ctrl.ingest_adv_mesh_pdu(ctl_pdu)[0]
        _, ctl_props, _ = ctrl.resolve_decoded_event(ctl_evt, 101.0)
        by_piid = {p["piid"]: p["value"] for p in ctl_props}
        self.assertEqual(by_piid[2], 75)
        self.assertEqual(by_piid[3], 3000)

        hsl_pdu = elem_lemesh.build_network_pdus_for_access(
            0x7E88, OP_LIGHT_HSL_STATUS + struct.pack("<HHH", 32768, 0, 0)
        )[0]
        _, hsl_props, _ = ctrl.resolve_decoded_event(ctrl.ingest_adv_mesh_pdu(hsl_pdu)[0], 101.5)
        hsl_bri = next(p["value"] for p in hsl_props if p["piid"] == 2)
        self.assertEqual(hsl_bri, 50)
        hsl_low_pdu = elem_lemesh.build_network_pdus_for_access(
            0x7E88, OP_LIGHT_HSL_STATUS + struct.pack("<HHH", 50, 0, 0)
        )[0]
        _, hsl_low_props, _ = ctrl.resolve_decoded_event(ctrl.ingest_adv_mesh_pdu(hsl_low_pdu)[0], 101.6)
        hsl_low_bri = next(p["value"] for p in hsl_low_props if p["piid"] == 2)
        self.assertEqual(hsl_low_bri, 1)

        # 3. Group command: homogeneous pct group sends 0..100 for 0x824D, keeps 0x8277 HSL at 16-bit;
        # incomplete group (unloaded member) falls back to 16-bit.
        grp_pdus = ctrl.build_group_command_pdus(0xC001, brightness_pct=50)
        self.assertEqual(len(grp_pdus), 1)
        _gs, _gd, grp_acc = _decrypt_app_access(grp_pdus[0])
        self.assertTrue(grp_acc.startswith(OP_LIGHTNESS_SET_UNACK))
        self.assertEqual(struct.unpack_from("<H", grp_acc, 2)[0], 50)

        grp_hsl_pdus = ctrl.build_group_command_pdus(
            0xC001, brightness_pct=50, rgb_u32=0xFF0000, sig_hsl=True
        )
        hsl_accs = [_decrypt_app_access(p)[2] for p in grp_hsl_pdus]
        hsl_unack = next(a for a in hsl_accs if a.startswith(OP_LIGHT_HSL_SET_UNACK))
        self.assertEqual(struct.unpack_from("<H", hsl_unack, 2)[0], 32768)

        grp_inc_pdus = ctrl.build_group_command_pdus(0xC002, brightness_pct=50)
        self.assertEqual(struct.unpack_from("<H", _decrypt_app_access(grp_inc_pdus[0])[2], 2)[0], 32768)

        # 4. Tightened auto-detect: unicast 1..100 without echo does NOT flip unverified_1;
        # already u16-seen lamp does NOT flip either; unknown OEM lamp with echo + clamp DOES flip & persist.
        ctrl.build_set_property_pdus("unverified_1", 2, 2, 25, ack=True)
        no_echo_1 = elem_other.build_network_pdus_for_access(0x7E88, OP_LIGHTNESS_STATUS + struct.pack("<H", 1))[0]
        ctrl.resolve_decoded_event(ctrl.ingest_adv_mesh_pdu(no_echo_1)[0], 101.8)
        self.assertNotIn(("unverified_1", 2, 2), ctrl._sig_lightness_pct_seen)
        self.assertEqual(dev_unverified.sig_lightness_scale, "")

        # Once unverified_1 is in _sig_lightness_u16_seen (e.g. unsolicited 32768), even echo + 1 won't flip it
        ctrl.resolve_decoded_event(
            ctrl.ingest_adv_mesh_pdu(
                elem_other.build_network_pdus_for_access(0xFFFF, OP_LIGHTNESS_STATUS + struct.pack("<H", 32768))[0]
            )[0],
            101.85,
        )
        self.assertIn(("unverified_1", 2, 2), ctrl._sig_lightness_u16_seen)
        ctrl.build_set_property_pdus("unverified_1", 2, 2, 25, ack=True)
        ctrl.resolve_decoded_event(
            ctrl.ingest_adv_mesh_pdu(
                elem_other.build_network_pdus_for_access(0x7E88, OP_LIGHTNESS_STATUS + struct.pack("<H", 16384))[0]
            )[0],
            101.9,
        )
        ctrl.resolve_decoded_event(
            ctrl.ingest_adv_mesh_pdu(
                elem_other.build_network_pdus_for_access(0xFFFF, OP_LIGHTNESS_STATUS + struct.pack("<H", 1))[0]
            )[0],
            101.95,
        )
        self.assertNotIn(("unverified_1", 2, 2), ctrl._sig_lightness_pct_seen)
        self.assertEqual(dev_unverified.sig_lightness_scale, "")

        init_pdu = ctrl.build_set_property_pdus("custom_1", 2, 2, 25, ack=True)[0]
        self.assertEqual(struct.unpack_from("<H", _decrypt_app_access(init_pdu)[2], 2)[0], 16384)
        echo_pdu = elem_custom.build_network_pdus_for_access(0x7E88, OP_LIGHTNESS_STATUS + struct.pack("<H", 16384))[0]
        ctrl.resolve_decoded_event(ctrl.ingest_adv_mesh_pdu(echo_pdu)[0], 102.0)
        self.assertEqual(dev_custom.last_values[(2, 2)], 25)

        clamp_pdu = elem_custom.build_network_pdus_for_access(0xFFFF, OP_LIGHTNESS_STATUS + struct.pack("<H", 1))[0]
        _, clamp_props, _, meta_changed, _ = ctrl.resolve_decoded_event_with_meta(
            ctrl.ingest_adv_mesh_pdu(clamp_pdu)[0], 108.0
        )
        self.assertTrue(meta_changed)
        self.assertEqual(clamp_props[0]["value"], 1)
        self.assertEqual(dev_custom.last_values[(2, 2)], 1)
        self.assertIn(("custom_1", 2, 2), ctrl._sig_lightness_pct_seen)
        self.assertEqual(dev_custom.sig_lightness_scale, "pct")

        # Next TX to custom_1 now sends 0..100 (50) and RX decodes 50 directly
        next_pdu = ctrl.build_set_property_pdus("custom_1", 2, 2, 50, ack=True)[0]
        self.assertEqual(struct.unpack_from("<H", _decrypt_app_access(next_pdu)[2], 2)[0], 50)
        rx_50 = elem_custom.build_network_pdus_for_access(0x7E88, OP_LIGHTNESS_STATUS + struct.pack("<H", 50))[0]
        _, rx_props, _ = ctrl.resolve_decoded_event(ctrl.ingest_adv_mesh_pdu(rx_50)[0], 109.0)
        self.assertEqual(rx_props[0]["value"], 50)

        # Persisted sig_lightness_scale='pct' immediately works on a fresh MeshEngine
        fresh = MeshEngine()
        fresh.configure(net_key_hex=nk, app_key_hex=ak, iv_index=0, unicast_address=0x7E88)
        restored = MeshDevice(
            did="custom_1",
            name="Restored Lamp",
            pri_address=0x0030,
            ele_num=1,
            category="cct_light",
            proto="sig",
            model="vendor.light.custom01",
            sig_lightness_scale="pct",
            saved=True,
        )
        restored.learned_rules[(2, 2)] = MeshSpecRule(
            siid=2, piid=2, fmt="uint8", index=0, notify="824E", name="brightness"
        )
        fresh.register_device(restored)
        restored_pdu = fresh.build_set_property_pdus("custom_1", 2, 2, 75, ack=True)[0]
        self.assertEqual(struct.unpack_from("<H", _decrypt_app_access(restored_pdu)[2], 2)[0], 75)

        # Escape hatch: unsolicited >100 on an auto-detected (non-static) lamp reverts it back to 16-bit
        u16_pdu = elem_custom.build_network_pdus_for_access(0xFFFF, OP_LIGHTNESS_STATUS + struct.pack("<H", 32768))[0]
        _, rev_props, _, rev_meta_changed, _ = ctrl.resolve_decoded_event_with_meta(
            ctrl.ingest_adv_mesh_pdu(u16_pdu)[0], 125.0
        )
        self.assertTrue(rev_meta_changed)
        self.assertEqual(rev_props[0]["value"], 50)
        self.assertEqual(dev_custom.sig_lightness_scale, "")
        self.assertNotIn(("custom_1", 2, 2), ctrl._sig_lightness_pct_seen)
        self.assertIn(("custom_1", 2, 2), ctrl._sig_lightness_u16_seen)


if __name__ == "__main__":
    unittest.main()
