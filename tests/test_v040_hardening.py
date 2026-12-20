"""Comprehensive regression tests for v0.4.0 multi-domain hardening fixes."""
from __future__ import annotations

import asyncio
import http.client
import json
import os
import struct
import tempfile
import time
import unittest
from pathlib import Path

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

from xiaomi_mesh.app import BridgeApp
from xiaomi_mesh.esphome_api import (
    MSG_BLE_DEVICE_CONN_RESP,
    MSG_BLE_GATT_ERROR_RESP,
    EspHomeApiError,
    EspHomeProxyClient,
    NoiseCipherState,
    pb_field_varint,
)
from xiaomi_mesh.esphome_pool import EspHomeProxyPool, ProxyCandidate
from xiaomi_mesh.ha_mqtt import HaMqttBridge, node_id_for_did, parse_mqtt_packets
from xiaomi_mesh.key_store import KeyStore, normalize_mac, parse_import_bundle
from xiaomi_mesh.mesh_crypto import (
    OP_CTL_TEMP_SET,
    OP_GEN_ONOFF_STATUS,
    OP_MIOT_STATUS,
    PROXY_MSG_NETWORK,
    MeshDevice,
    MeshEngine,
    MeshSpecRule,
    ProxySarAssembler,
    aes_cmac,
    decrypt_network_pdu,
    encode_property_set,
    encrypt_access_payload,
    encrypt_network_pdu,
    verify_secure_network_beacon,
)


def _make_beacon(beacon_key: bytes, network_id: bytes, iv_index: int, flags: int = 0x00) -> bytes:
    body = bytes([flags & 0xFF]) + network_id + struct.pack(">I", iv_index & 0xFFFFFFFF)
    return b"\x01" + body + aes_cmac(beacon_key, body)[:8]
from xiaomi_mesh.mesh_provisioner import (
    PROV_CAPABILITIES,
    PROV_INVITE,
    PROV_PUBLIC_KEY,
    PbGattProvisioner,
    ProvisioningError,
    parse_capabilities,
)
from xiaomi_mesh.mibeacon import (
    decode_mibeacon_eid,
    decrypt_mibeacon,
    parse_mibeacon,
    parse_mibeacon_objects,
)
from xiaomi_mesh.web_ui import _INDEX_HTML, create_web_server, start_web_thread


class TestProtocolAndCryptoHardening(unittest.TestCase):
    def _make_engine(self, addr: int = 1) -> MeshEngine:
        eng = MeshEngine()
        eng.configure(
            net_key_hex="00112233445566778899aabbccddeeff",
            app_key_hex="ffeeddccbbaa99887766554433221100",
            iv_index=0,
            unicast_address=addr,
            seq=1,
        )
        return eng

    def test_mibeacon_v3_ctr_decrypt_and_dark_motion_and_mesh2_unprov(self) -> None:
        # 1. MiBeacon v3 AES-128-CTR encryption/decryption roundtrip
        mac_le = bytes.fromhex("11EEDDCCBBAA")
        pdid = 0x055B
        fc = 0x3058  # version=3 (bits 12..15 = 3), has_mac=0x10, has_object=0x40, encrypted=0x08
        cnt_low = 0x42
        ext_cnt = bytes([0x01, 0x02, 0x03])
        key12 = bytes.fromhex("0123456789abcdef01234567")
        key16 = key12[:6] + bytes([0x8D, 0x3D, 0x3C, 0x97]) + key12[6:]
        # Plaintext TLV: temperature (eid=0x1004, len=2, val=245 -> 24.5°C)
        pt = struct.pack("<HBh", 0x1004, 2, 245)
        nonce = bytes([fc & 0xFF, (fc >> 8) & 0xFF, pdid & 0xFF, (pdid >> 8) & 0xFF, cnt_low]) + ext_cnt + mac_le[:-1]
        iv = b"\x01" + nonce + b"\x00\x01"
        ct = Cipher(algorithms.AES(key16), modes.CTR(iv)).encryptor().update(pt)
        raw = struct.pack("<HHB", fc, pdid, cnt_low) + mac_le + ct + ext_cnt + b"\x00"

        frame = parse_mibeacon(raw, rssi=-60)
        self.assertIsNotNone(frame)
        assert frame is not None
        self.assertEqual(frame.version, 3)
        self.assertTrue(frame.is_encrypted)
        dec = decrypt_mibeacon(frame, key12)
        self.assertIsNotNone(dec)
        assert dec is not None
        objs = parse_mibeacon_objects(dec[0])
        self.assertEqual(len(objs), 1)
        self.assertEqual(decode_mibeacon_eid(objs[0].eid, objs[0].edata)[0][1], 24.5)

        # 2. 0x000F motion-in-dark (lux=0 and lux=256 both emit occupancy=ON + illuminance)
        for lux in (0, 256, 1234):
            decoded = decode_mibeacon_eid(0x000F, lux.to_bytes(3, "little"))
            kv = {k: v for k, v, _c, _m in decoded}
            self.assertEqual(kv["occupancy"], "ON")
            self.assertEqual(kv["illuminance"], lux)

        # 3. Xiaomi Mesh 2.0 unprovisioned flag: bits 2..3 == 0 means unprovisioned, != 0 provisioned
        fc_mesh = 0x5090  # v5, has_mac=0x10, has_mesh=0x80
        raw_unprov = struct.pack("<HHB", fc_mesh, 0x1234, 1) + mac_le + struct.pack("<H", 0x0000 | (2 << 4))
        raw_prov = struct.pack("<HHB", fc_mesh, 0x1234, 1) + mac_le + struct.pack("<H", 0x0004 | (2 << 4))
        f_unprov = parse_mibeacon(raw_unprov)
        f_prov = parse_mibeacon(raw_prov)
        assert f_unprov is not None and f_prov is not None
        self.assertTrue(f_unprov.is_mesh and f_unprov.is_unprov)
        self.assertTrue(f_prov.is_mesh and not f_prov.is_unprov)

    def test_beacon_key_len_and_ivi_zero_and_sar_timeout(self) -> None:
        eng = self._make_engine()
        beacon = _make_beacon(eng.beacon_key, eng.network_id, 5, flags=0x00)
        self.assertIsNone(verify_secure_network_beacon(beacon, eng.network_id, b"\x00" * 8))
        self.assertIsNotNone(verify_secure_network_beacon(beacon, eng.network_id, eng.beacon_key))

        # IVI=1 when iv_index==0 must be rejected instead of underflowing to 0xFFFFFFFF
        pdu = encrypt_network_pdu(
            nid=eng.nid,
            enc_key=eng.enc_key,
            priv_key=eng.priv_key,
            iv_index=0,
            ctl=False,
            ttl=5,
            seq=1,
            src=0x0010,
            dst=0x0001,
            transport_pdu=b"\x00\x01\x02\x03\x04",
        )
        # Flip IVI bit (bit 7 of byte 0)
        bad_pdu = bytes([pdu[0] ^ 0x80]) + pdu[1:]
        self.assertIsNone(
            decrypt_network_pdu(
                bad_pdu,
                nid=eng.nid,
                enc_key=eng.enc_key,
                priv_key=eng.priv_key,
                iv_index=0,
            )
        )

        # ProxySarAssembler drops stale incomplete segments after 20s timeout
        sar = ProxySarAssembler()
        self.assertIsNone(sar.feed(bytes([(0x01 << 6) | PROXY_MSG_NETWORK]) + b"\xaa\xbb"))
        sar._started_at -= 25.0  # simulate 25s stall
        self.assertIsNone(sar.feed(bytes([(0x03 << 6) | PROXY_MSG_NETWORK]) + b"\xcc\xdd"))

    def test_out_of_order_segments_tamper_replay_and_iv_update_tx(self) -> None:
        gw = self._make_engine(addr=0x0001)
        dev_eng = self._make_engine(addr=0x0020)
        gw.register_device(MeshDevice(did="sw20", name="SW", pri_address=0x0020, ele_num=1, category="switch"))

        # Build a 2-segment MIoT status message (>15B upper payload) and deliver segment 1 BEFORE segment 0
        access = OP_MIOT_STATUS + bytes([0xC5, 0x02, 0x01, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00])
        seq_base = 10
        upper = encrypt_access_payload(
            app_key=dev_eng.app_key,
            iv_index=0,
            seq=seq_base,
            src=0x0020,
            dst=0x0001,
            access_payload=access,
        )
        chunks = [upper[i : i + 12] for i in range(0, len(upper), 12)]
        self.assertEqual(len(chunks), 2)
        seq_zero = seq_base & 0x1FFF
        pdus = []
        for seg_o, seg_data in enumerate(chunks):
            hdr = (
                (1 << 31)
                | (1 << 30)
                | ((dev_eng.aid & 0x3F) << 24)
                | (0 << 23)
                | (seq_zero << 10)
                | ((seg_o & 0x1F) << 5)
                | ((len(chunks) - 1) & 0x1F)
            )
            lt = struct.pack(">I", hdr) + seg_data
            pdus.append(
                encrypt_network_pdu(
                    nid=dev_eng.nid,
                    enc_key=dev_eng.enc_key,
                    priv_key=dev_eng.priv_key,
                    iv_index=0,
                    ctl=False,
                    ttl=5,
                    seq=seq_base + seg_o,
                    src=0x0020,
                    dst=0x0001,
                    transport_pdu=lt,
                )
            )

        # Deliver seg 1 first, then seg 0 -> must reassemble and emit event!
        self.assertEqual(gw.ingest_adv_mesh_pdu(pdus[1]), [])
        evts = gw.ingest_adv_mesh_pdu(pdus[0])
        self.assertEqual(len(evts), 1)
        self.assertEqual(evts[0]["kind"], "miot_status")

        # Tampered unsegmented packet with SEQ=50 must NOT poison replay cache for valid SEQ=50
        valid_access = OP_GEN_ONOFF_STATUS + b"\x01"
        valid_upper = encrypt_access_payload(
            app_key=dev_eng.app_key,
            iv_index=0,
            seq=50,
            src=0x0020,
            dst=0x0001,
            access_payload=valid_access,
        )
        tampered_upper = bytes([valid_upper[0] ^ 0xFF]) + valid_upper[1:]
        lt_bad = bytes([0x40 | (dev_eng.aid & 0x3F)]) + tampered_upper
        lt_good = bytes([0x40 | (dev_eng.aid & 0x3F)]) + valid_upper
        pdu_bad = encrypt_network_pdu(
            nid=dev_eng.nid,
            enc_key=dev_eng.enc_key,
            priv_key=dev_eng.priv_key,
            iv_index=0,
            ctl=False,
            ttl=5,
            seq=50,
            src=0x0020,
            dst=0x0001,
            transport_pdu=lt_bad,
        )
        pdu_good = encrypt_network_pdu(
            nid=dev_eng.nid,
            enc_key=dev_eng.enc_key,
            priv_key=dev_eng.priv_key,
            iv_index=0,
            ctl=False,
            ttl=5,
            seq=50,
            src=0x0020,
            dst=0x0001,
            transport_pdu=lt_good,
        )
        self.assertEqual(gw.ingest_adv_mesh_pdu(pdu_bad), [])
        self.assertEqual(len(gw.ingest_adv_mesh_pdu(pdu_good)), 1)

        # IV Update beacon: 42-step bound, tx_iv_index == iv-1 during IV Update, seq resets on Normal transition
        gw.seq = 1234
        # Beacon with IV=100 (delta > 42) verifies CMAC but must NOT advance iv_index
        b_far = _make_beacon(gw.beacon_key, gw.network_id, 100, flags=0x00)
        self.assertIsNotNone(gw.ingest_adv_beacon(b_far))
        self.assertEqual(gw.iv_index, 0)
        # Beacon with IV=1 + IV Update flag (0x02) -> iv_index=1, tx_iv_index=0, seq preserved on old TX IV
        b_upd = _make_beacon(gw.beacon_key, gw.network_id, 1, flags=0x02)
        self.assertIsNotNone(gw.ingest_adv_beacon(b_upd))
        self.assertEqual(gw.iv_index, 1)
        self.assertTrue(gw.iv_update_in_progress)
        self.assertEqual(gw.tx_iv_index, 0)
        self.assertEqual(gw.seq, 1234)
        # Transition IV Update -> Normal (flags=0x00) switches tx_iv_index=1 and resets seq=1
        b_norm = _make_beacon(gw.beacon_key, gw.network_id, 1, flags=0x00)
        self.assertIsNotNone(gw.ingest_adv_beacon(b_norm))
        self.assertFalse(gw.iv_update_in_progress)
        self.assertEqual(gw.tx_iv_index, 1)
        self.assertEqual(gw.seq, 1)

        # configure() resets seq when unicast_address changes
        gw.seq = 999
        gw.configure(
            net_key_hex="00112233445566778899aabbccddeeff",
            app_key_hex="ffeeddccbbaa99887766554433221100",
            iv_index=1,
            unicast_address=0x7E88,
            seq=1,
        )
        self.assertEqual(gw.seq, 1)

    def test_ctl_temp_opcode_bool_parsing_and_light_dual_fallback(self) -> None:
        eng = self._make_engine()
        eng.register_device(MeshDevice(did="cct1", name="Lamp", pri_address=0x0030, category="cct_light"))
        # Bool string "false" must encode 0, not 1!
        r_onoff = MeshSpecRule(siid=2, piid=1, notify="8204", fmt="bool")
        sig_off = encode_property_set(r_onoff, 2, 1, "false", tid=1, ack=True)
        self.assertIsNotNone(sig_off)
        assert sig_off is not None
        self.assertEqual(sig_off[2], 0)
        # Color temp (8260) uses OP_CTL_TEMP_SET (0x8264), never OP_CTL_SET with 0xFFFF brightness
        r_ct = MeshSpecRule(siid=2, piid=3, notify="8260", fmt="uint16")
        sig_ct = encode_property_set(r_ct, 2, 3, 4000, tid=2, ack=True)
        self.assertIsNotNone(sig_ct)
        assert sig_ct is not None
        self.assertTrue(sig_ct.startswith(OP_CTL_TEMP_SET))
        # Dual fallback for cct_light produces both SIG and MIoT PDUs when proto='auto' & unlearned
        pdus = eng.build_set_property_pdus("cct1", 2, 1, True, ack=True, dual_fallback=True)
        self.assertEqual(len(pdus), 2)


class TestProvisionerHardening(unittest.IsolatedAsyncioTestCase):
    async def test_capabilities_zero_elements_and_pubkey_reflection_rejected(self) -> None:
        with self.assertRaises(ProvisioningError):
            parse_capabilities(bytes([PROV_CAPABILITIES, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0]))

        # Mock device reflecting provisioner's own public key back (CVE-2020-26557)
        prov = PbGattProvisioner(
            net_key=os.urandom(16),
            iv_index=0,
            pri_address=0x0010,
            step_timeout=2.0,
        )
        inbox: asyncio.Queue[bytes] = asyncio.Queue()

        async def _send(pdu: bytes) -> None:
            ptype = pdu[0] & 0x3F
            if ptype == PROV_INVITE:
                await inbox.put(bytes([PROV_CAPABILITIES, 1, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0]))
            elif ptype == PROV_PUBLIC_KEY:
                # Reflect provisioner's own public key back!
                await inbox.put(pdu)

        async def _recv(tmo: float) -> bytes:
            return await asyncio.wait_for(inbox.get(), timeout=tmo)

        with self.assertRaises(ProvisioningError):
            await prov.run(_send, _recv)


class TestEspHomeApiAndPoolHardening(unittest.IsolatedAsyncioTestCase):
    async def test_noise_nonce_limit_negative_int32_and_disconnect_fails_pending(self) -> None:
        cs = NoiseCipherState(os.urandom(32))
        cs.n = (1 << 64) - 1
        with self.assertRaises(ValueError):
            cs.encrypt_with_ad(b"", b"hi")

        client = EspHomeProxyClient("127.0.0.1", 6053)
        loop = asyncio.get_running_loop()
        addr = 0x112233445566
        fut_write: asyncio.Future[None] = loop.create_future()
        client._pending_write[(addr, 14)] = fut_write
        # Negative int32 (-1) encoded as 64-bit protobuf varint
        err_pb = pb_field_varint(1, addr) + pb_field_varint(2, 14) + pb_field_varint(3, -1)
        client._dispatch_packet(MSG_BLE_GATT_ERROR_RESP, err_pb)
        self.assertTrue(fut_write.done())
        with self.assertRaises(EspHomeApiError) as cm:
            fut_write.result()
        self.assertIn("-1", str(cm.exception))

        # MSG_BLE_DEVICE_CONN_RESP(conn=False) fails pending GATT service discovery immediately
        fut_svc: asyncio.Future = loop.create_future()
        client._pending_services[addr] = ([], fut_svc)
        disc_pb = pb_field_varint(1, addr) + pb_field_varint(2, 0) + pb_field_varint(4, -5)
        client._dispatch_packet(MSG_BLE_DEVICE_CONN_RESP, disc_pb)
        self.assertTrue(fut_svc.done())
        with self.assertRaises(EspHomeApiError) as cm2:
            fut_svc.result()
        self.assertIn("-5", str(cm2.exception))

    async def test_pool_backoff_skips_failing_high_rssi_candidate(self) -> None:
        eng = MeshEngine()
        pool = EspHomeProxyPool(eng)

        class _StubClient:
            connected = True
            connections_free = 2

        pool._clients["p1:6053"] = _StubClient()  # type: ignore[assignment]
        now = time.monotonic()
        pool._candidates[("p1:6053", "AA:AA:AA:AA:AA:01")] = ProxyCandidate("p1:6053", "AA:AA:AA:AA:AA:01", 0, -45, now)
        pool._candidates[("p1:6053", "AA:AA:AA:AA:AA:02")] = ProxyCandidate("p1:6053", "AA:AA:AA:AA:AA:02", 0, -70, now)
        self.assertEqual(pool.select_best_candidate(now).ble_mac, "AA:AA:AA:AA:AA:01")  # type: ignore[union-attr]
        pool._record_cand_failure("p1:6053", "AA:AA:AA:AA:AA:01")
        # Now backoff skips -45 dBm bad node and selects -70 dBm healthy node!
        self.assertEqual(pool.select_best_candidate(now).ble_mac, "AA:AA:AA:AA:AA:02")  # type: ignore[union-attr]


class TestKeyStoreAndMqttHardening(unittest.TestCase):
    def test_strict_mac_redacted_reimport_and_corrupt_backup(self) -> None:
        self.assertEqual(normalize_mac("aa-bb-cc-dd-ee-ff"), "AA:BB:CC:DD:EE:FF")
        self.assertEqual(normalize_mac("AA:BB:CC:DD:EE:FF extra"), "")
        self.assertEqual(normalize_mac("ZZ112233445566"), "")

        with tempfile.TemporaryDirectory() as td:
            cfg_path = Path(td) / "config.json"
            ks = KeyStore(cfg_path)
            with self.assertRaises(ValueError):
                ks.upsert_mesh_device({"name": "Bad", "mac": "AA:BB:CC:DD:EE:FF junk", "pri_address": 0x0010})

            ks.upsert_mesh_device(
                {
                    "did": "d1",
                    "name": "Triple",
                    "mac": "11:22:33:44:55:66",
                    "pri_address": 0x0020,
                    "ele_num": 3,
                    "dev_key": "aa" * 16,
                }
            )
            ks.upsert_mesh_device({"name": "MacOnly", "mac": "11:22:33:44:55:77", "pri_address": 0})
            ks.upsert_mibeacon_device("AA:BB:CC:DD:EE:99", name="ES3", beaconkey="bb" * 16)

            # Updating without ele_num must preserve ele_num=3!
            updated = ks.upsert_mesh_device({"did": "d1", "name": "Triple Renamed", "pri_address": 0x0020})
            self.assertEqual(updated["ele_num"], 3)
            self.assertEqual(updated["dev_key"], "aa" * 16)

            # Redacted export -> re-import preserves dev_key, beaconkey, AND MAC-only device
            redacted = ks.export_bundle(include_secrets=False)
            parsed = parse_import_bundle(redacted)
            self.assertEqual(len(parsed["mesh"]["devices"]), 2)
            ks.import_bundle(redacted)
            dev_map = {d["did"]: d for d in ks.config["mesh"]["devices"]}
            self.assertEqual(dev_map["d1"]["dev_key"], "aa" * 16)
            self.assertEqual(ks.mibeacon_keys_by_mac()["AA:BB:CC:DD:EE:99"]["beaconkey"], "bb" * 16)

            # Corrupt JSON triggers backup file instead of silent wipe
            cfg_path.write_text("{broken json", encoding="utf-8")
            ks2 = KeyStore(cfg_path)
            self.assertEqual(ks2.config["mesh"]["devices"], [])
            backups = list(Path(td).glob("config.json.corrupt.*"))
            self.assertEqual(len(backups), 1)

    def test_mqtt_parse_errors_unregister_and_light_color_mode(self) -> None:
        with self.assertRaises(ValueError):
            parse_mqtt_packets(bytearray(b"\x30\xff\xff\xff\xff\x01"))
        with self.assertRaises(ValueError):
            parse_mqtt_packets(bytearray(b"\x30\x80\x80\x05\x00"))

        bridge = HaMqttBridge({"enabled": True, "host": "127.0.0.1", "discovery_prefix": "ha", "topic_prefix": "exm"})
        unsaved = MeshDevice(did="tmp1", name="Neighbor", pri_address=0x0050, saved=False)
        bridge.register_mesh_device(unsaved)
        self.assertEqual(len(bridge._pending_discovery), 0)

        dev = MeshDevice(did="sw1", name="Switch", pri_address=0x0010, ele_num=2, category="switch", saved=True)
        bridge.register_mesh_device(dev, force=True)
        node = node_id_for_did("sw1")
        self.assertIn(f"ha/switch/{node}/switch_2/config", bridge._pending_discovery)
        self.assertIn(f"ha/switch/{node}/switch_3/config", bridge._pending_discovery)

        # Retype to cct_light with force=True clears old switch discovery topics with b""
        dev.category = "cct_light"
        bridge.register_mesh_device(dev, force=True)
        self.assertEqual(bridge._pending_discovery[f"ha/switch/{node}/switch_2/config"], b"")
        self.assertEqual(bridge._pending_discovery[f"ha/switch/{node}/switch_3/config"], b"")
        self.assertIn(f"ha/light/{node}/light/config", bridge._pending_discovery)

        # Light state includes color_mode
        dev.last_values[(2, 1)] = True
        dev.last_values[(2, 3)] = 3800
        bridge.publish_mesh_state(dev, 2, 1, True)
        state_topic, state_raw, retain = bridge._queue[-1]
        self.assertEqual(state_topic, f"exm/mesh/{node}/state")
        self.assertTrue(retain)
        state_obj = json.loads(state_raw.decode("utf-8"))
        self.assertEqual(state_obj["color_mode"], "color_temp")
        self.assertEqual(state_obj["color_temp"], 3800)

        # Unregister clears discovery topic with empty retained payload
        bridge.unregister_mesh_device("sw1")
        self.assertEqual(bridge._pending_discovery[f"ha/light/{node}/light/config"], b"")


class TestWebUiSecurityAndIngress(unittest.IsolatedAsyncioTestCase):
    async def test_csrf_content_type_chunked_and_ingress_paths(self) -> None:
        # Ensure frontend HTML uses relative api('api/...') paths for HAOS Ingress
        self.assertNotIn("api('/api/", _INDEX_HTML)
        self.assertIn("api('api/status')", _INDEX_HTML)

        with tempfile.TemporaryDirectory() as td:
            app = BridgeApp(Path(td) / "config.json")
            loop = asyncio.get_running_loop()
            server = create_web_server(app, loop, "127.0.0.1", 0)
            port = server.server_address[1]
            start_web_thread(server)

            def raw_req(method: str, path: str, headers: dict[str, str], body: bytes = b"") -> tuple[int, str]:
                conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5.0)
                try:
                    conn.request(method, path, body=body, headers=headers)
                    resp = conn.getresponse()
                    return resp.status, resp.read().decode("utf-8")
                finally:
                    conn.close()

            try:
                # 1. Missing/non-JSON Content-Type -> 415
                code, _ = await asyncio.to_thread(
                    raw_req, "POST", "/api/mesh/generate", {"Content-Type": "text/plain"}, b"{}"
                )
                self.assertEqual(code, 415)

                # 2. Cross-origin Origin header -> 403
                code, _ = await asyncio.to_thread(
                    raw_req,
                    "POST",
                    "/api/mesh/generate",
                    {"Content-Type": "application/json", "Origin": "https://evil.example"},
                    b"{}",
                )
                self.assertEqual(code, 403)

                # 3. Cross-site Sec-Fetch-Site -> 403
                code, _ = await asyncio.to_thread(
                    raw_req,
                    "POST",
                    "/api/mesh/generate",
                    {"Content-Type": "application/json", "Sec-Fetch-Site": "cross-site"},
                    b"{}",
                )
                self.assertEqual(code, 403)

                # 4. Chunked Transfer-Encoding JSON POST works (with auth)
                chunk_payload = b'{"duration_s":15}'
                chunked_body = f"{len(chunk_payload):x}\r\n".encode() + chunk_payload + b"\r\n0\r\n\r\n"
                code, txt = await asyncio.to_thread(
                    raw_req,
                    "POST",
                    "/api/mesh/learn/start",
                    {
                        "Content-Type": "application/json",
                        "Transfer-Encoding": "chunked",
                        "Authorization": f"Bearer {server.auth_token}",
                    },
                    chunked_body,
                )
                self.assertEqual(code, 200)
                self.assertTrue(json.loads(txt)["learn"]["active"])

                # 5. Reverse-proxied Ingress prefix path resolves cleanly (with auth)
                code, st_txt = await asyncio.to_thread(
                    raw_req,
                    "GET",
                    "/api/hassio_ingress/tok123/api/status",
                    {"Authorization": f"Bearer {server.auth_token}"},
                )
                self.assertEqual(code, 200)
                self.assertIn("mesh", json.loads(st_txt))
            finally:
                await asyncio.to_thread(server.shutdown)
                server.server_close()
                await app.stop()

    async def test_v0126_replay_mac_unlink_keystore_fsync_and_counter_isolation(self) -> None:
        from pathlib import Path
        import tempfile
        from unittest.mock import patch
        from xiaomi_mesh.key_store import KeyStore
        from xiaomi_mesh.mesh_crypto import MeshDevice, MeshEngine
        from xiaomi_mesh.mibeacon import MiBeaconCounterTracker

        # 1. Old authentic IV Update beacon must NOT flip Normal(N) -> IV_Update(N) or reset SEQ
        gw = MeshEngine()
        gw.configure(
            net_key_hex="00112233445566778899aabbccddeeff",
            app_key_hex="ffeeddccbbaa99887766554433221100",
            iv_index=5,
            unicast_address=0x0001,
            seq=250,
        )
        old_upd = _make_beacon(gw.beacon_key, gw.network_id, 5, flags=0x02)
        self.assertIsNotNone(gw.ingest_adv_beacon(old_upd))
        self.assertFalse(gw.iv_update_in_progress)
        self.assertEqual(gw.seq, 250)

        # 2. Runtime bind_node_identity_mac + remove_device must unlink devices_by_mac completely
        dev = MeshDevice(did="sw_bind", name="Bind", pri_address=0x0022, saved=True)
        gw.register_device(dev)
        self.assertTrue(gw.bind_node_identity_mac(0x0022, "aa:bb:cc:dd:ee:99"))
        self.assertIn("AA:BB:CC:DD:EE:99", gw.devices_by_mac)
        self.assertTrue(gw.remove_device("sw_bind"))
        self.assertNotIn("AA:BB:CC:DD:EE:99", gw.devices_by_mac)

        # 3. MiBeaconCounterTracker passive flooding must NOT evict strict_v4 authenticated replay state
        tr = MiBeaconCounterTracker(max_entries=16, silence_s=600.0)
        self.assertTrue(tr.commit("11:22:33:44:55:66", 42, 100.0, strict_v4=True, payload=b"a"))
        for i in range(40):
            tr.accept_passive(f"FE:ED:00:00:00:{i:02X}", i, 101.0)
        self.assertFalse(tr.should_decrypt("11:22:33:44:55:66", 10, 102.0, strict_v4=True, payload=b"a"))

        # 4. KeyStore.save(fsync=True) must still fsync after identical bytes saved with fsync=False
        with tempfile.TemporaryDirectory() as tmp:
            ks = KeyStore(Path(tmp) / "config.json")
            ks.save(fsync=False)
            ks.config["mesh"]["seq"] = 77
            ks.save(fsync=False)
            with patch("xiaomi_mesh.key_store.os.fsync") as mock_fsync:
                ks.save(fsync=True)
                self.assertGreaterEqual(mock_fsync.call_count, 1)


if __name__ == "__main__":
    unittest.main()
