"""End-to-end verification suite for the All-in Rust core + Wave 1 audit guarantees."""
from __future__ import annotations

import asyncio
import builtins
import gzip
import importlib
import json
import struct
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path
from typing import Any

from cryptography.hazmat.primitives.ciphers.aead import AESCCM

from tests.test_hacs_integration import _FakeHass, _install_ha_stubs, _restore_modules
from xiaomi_mesh import mesh_crypto, mi_cloud, mibeacon, miot_spec, protocol_core, proximity_room
from xiaomi_mesh._native_loader import load_native

_REPO_ROOT = Path(__file__).resolve().parents[1]
_GOLDEN = json.loads((_REPO_ROOT / "tests" / "fixtures" / "golden_vectors.json").read_text("utf-8"))


def _build_mibeacon_v4(
    counter: int,
    key16: bytes,
    mac_le: bytes = bytes.fromhex("FFEEDDCCBBAA"),
    *,
    temp_raw: int | None = None,
    action: bool = False,
) -> bytes:
    ext = (counter >> 8).to_bytes(3, "little")
    nonce = mac_le + struct.pack("<HB", 0x055B, counter & 0xFF) + ext
    if action:
        obj = struct.pack("<HBBBB", 0x1001, 3, 1, 0, 1)
    else:
        t = (230 + (counter % 10)) if temp_raw is None else temp_raw
        obj = struct.pack("<HBhH", 0x100D, 4, t, 550)
    ct = AESCCM(key16, tag_length=4).encrypt(nonce, obj, b"\x11")
    return struct.pack("<HHB", 0x5058, 0x055B, counter & 0xFF) + mac_le + ct[:-4] + ext + ct[-4:]


class TestRustCoreEndToEnd(unittest.IsolatedAsyncioTestCase):
    def test_golden_vectors_full_parity(self) -> None:
        """100% parity against Step 0 Golden Vectors through Python -> Rust adapters."""
        mesh_g = _GOLDEN["mesh"]
        nk = bytes.fromhex(mesh_g["net_key"])
        ak = bytes.fromhex(mesh_g["app_key"])
        iv = int(mesh_g["iv_index"])

        nid, enc_k, priv_k = mesh_crypto.k2(nk, b"\x00")
        self.assertEqual(nid, mesh_g["nid"])
        self.assertEqual(enc_k.hex(), mesh_g["enc_key"])
        self.assertEqual(priv_k.hex(), mesh_g["priv_key"])
        self.assertEqual(mesh_crypto.k3(nk).hex(), mesh_g["network_id"])
        self.assertEqual(mesh_crypto.k4(ak), mesh_g["aid"])
        self.assertEqual(mesh_crypto.derive_identity_key(nk).hex(), mesh_g["identity_key"])
        self.assertEqual(mesh_crypto.derive_beacon_key(nk).hex(), mesh_g["beacon_key"])
        self.assertEqual(mesh_crypto.s1(b"test").hex(), mesh_g["s1_test"])

        for r, g, b, exp_hsl in mesh_g["hsl_triples"]:
            self.assertEqual(list(mesh_crypto.rgb_to_hsl16(r, g, b)), exp_hsl)

        eng = mesh_crypto.MeshEngine()
        eng.configure(net_key_hex=nk.hex(), app_key_hex=ak.hex(), iv_index=iv, unicast_address=0x7E88, seq=1)
        for case in mesh_g["access_cases"]:
            net_dec = mesh_crypto.decrypt_network_pdu(
                bytes.fromhex(case["net_pdu_hex"]),
                nid=nid,
                enc_key=enc_k,
                priv_key=priv_k,
                iv_index=iv,
            )
            self.assertIsNotNone(net_dec, case["name"])
            assert net_dec is not None
            self.assertEqual(net_dec.src, case["src"])
            self.assertEqual(net_dec.dst, case["dst"])
            self.assertEqual(net_dec.seq, case["seq"])

        sar = mesh_g["sar_pair"]
        eng.ingest_adv_mesh_pdu(bytes.fromhex(sar["pdu0"]))
        evts = eng.ingest_adv_mesh_pdu(bytes.fromhex(sar["pdu1"]))
        self.assertEqual(len(evts), 1)
        self.assertEqual(evts[0]["kind"], "miot_status")
        self.assertEqual(evts[0]["siid"], 2)
        self.assertEqual(evts[0]["piid"], 1)

        mb_g = _GOLDEN["mibeacon"]
        self.assertEqual(
            protocol_core.expand_legacy_beaconkey(bytes.fromhex(mb_g["bkey12"])).hex(),
            mb_g["expanded12"],
        )
        fr = mibeacon.parse_mibeacon(bytes.fromhex(mb_g["v5_raw_hex"]), fallback_mac=mb_g["mac"])
        self.assertIsNotNone(fr)
        assert fr is not None
        dec_mb = mibeacon.decrypt_mibeacon(fr, bytes.fromhex(mb_g["bkey16"]))
        self.assertEqual(dec_mb, (bytes.fromhex(mb_g["v5_plain_hex"]), mb_g["v5_full_cnt"]))
        for ev in mb_g["eid_vectors"]:
            decoded = mibeacon.decode_mibeacon_eid(ev["eid"], bytes.fromhex(ev["data_hex"]), model=ev["model"])
            self.assertEqual([[k, v, c] for k, v, c, _m in decoded], ev["items"], ev["label"])

        cl_g = _GOLDEN["cloud"]
        self.assertEqual(mi_cloud.sign_nonce(cl_g["ssecurity"], cl_g["nonce"]), cl_g["signed_nonce"])
        self.assertEqual(
            mi_cloud.signature("POST", "/v2/blemesh/ctl_info", cl_g["signed_nonce"], {"data": "{}"}),
            cl_g["signature_empty"],
        )
        wire, sn = mi_cloud.encrypt_params("POST", "/v2/blemesh/ctl_info", cl_g["ssecurity"], cl_g["nonce"], {"data": '{"did":"1"}'})
        self.assertEqual(wire, cl_g["encrypt_params"])
        self.assertEqual(sn, cl_g["signed_nonce"])

        # Catalog zero-I/O & 4498/337 parity + room routing parity
        cat_g = _GOLDEN["catalog"]
        reg = miot_spec.MiotSpecRegistry()
        self.assertEqual(reg.catalog_model_count, cat_g["total_models"])
        self.assertEqual(reg.bundled_spec_count, cat_g["bundled_specs"])
        for model_s, urn_s in cat_g["urn_samples"][:25]:
            self.assertEqual(reg.resolve_urn(model=model_s), urn_s)
        for sample in cat_g["samples"][:25]:
            sp = reg.get_cached_spec(model=sample["model"])
            self.assertIsNotNone(sp)
            assert sp is not None
            self.assertEqual(sp.urn, sample["urn"])
            self.assertEqual(sp.switch_siids, tuple(sample["switch_siids"]))

        res_room = proximity_room.infer_nearest_room(
            target_key="dev_1",
            proxy_scores={"esp-living": -52.0, "esp-bedroom": -65.0},
            proxy_rooms={"esp-living": "客厅", "esp-bedroom": "卧室"},
        )
        self.assertIsNotNone(res_room)
        assert res_room is not None
        self.assertEqual(list(res_room), _GOLDEN["room"]["nearest"])

    def test_p0_1_multi_proxy_storm_counters_dedup_collision_and_hysteresis(self) -> None:
        native = load_native()
        mac = "AA:BB:CC:DD:EE:FF"
        key16 = bytes(range(16))

        # 1. 10,000 sequential 32-bit counters (crossing 255->256 & 65535->65536)
        rt = native.MeshRuntime(2048)
        rt.register_mibeacon_key(mac, key16, model="miaomiaoce.sensor_ht.t2")
        for c in range(1, 10_001):
            rt.ingest_ble_adv("p0", mac, -55, 0xFE95, _build_mibeacon_v4(c, key16), c * 1000)
        snap = rt.diagnostics_snapshot()
        self.assertEqual(snap["mibeacon_decoded"], 10_000)
        self.assertEqual(snap["ble_engine_duplicates"], 0)

        for start in (254, 65534):
            rt_b = native.MeshRuntime()
            rt_b.register_mibeacon_key(mac, key16, model="miaomiaoce.sensor_ht.t2")
            for idx, cnt in enumerate(range(start, start + 4), start=1):
                rt_b.ingest_ble_adv("p0", mac, -55, 0xFE95, _build_mibeacon_v4(cnt, key16), idx * 1000)
            self.assertEqual(rt_b.diagnostics_snapshot()["mibeacon_decoded"], 4)

        # 2. 6-proxy MiBeacon burst -> 1 decode, 5 dedups, 6 proxy RSSI entries + 5 dB hysteresis
        rt_mp = native.MeshRuntime()
        rt_mp.register_mibeacon_key(mac, key16, model="miaomiaoce.sensor_ht.t2")
        frame42 = _build_mibeacon_v4(42, key16)
        rssis = (-54, -62, -68, -71, -74, -77)
        for p_idx, rv in enumerate(rssis):
            rt_mp.ingest_ble_adv(f"room_{p_idx}", mac, rv, 0xFE95, frame42, 1000 + p_idx * 15)
        snap_mp = rt_mp.diagnostics_snapshot()
        self.assertEqual(snap_mp["mibeacon_decoded"], 1)
        self.assertEqual(snap_mp["ble_engine_duplicates"], 5)
        self.assertEqual(len(rt_mp.proxy_rssi_map(mac)), 6)
        self.assertEqual(rt_mp.resolve_nearest_proxy(mac, None, 5), "room_0")
        # Feed room_1 with -52 (< 5 dB better than room_0 -54): hysteresis keeps room_0
        rt_mp.ingest_ble_adv("room_1", mac, -50, 0xFE95, _build_mibeacon_v4(43, key16), 2000)
        self.assertEqual(rt_mp.resolve_nearest_proxy(mac, "room_0", 5), "room_0")
        # Push room_1 repeatedly at -40 (> 5 dB delta after EMA): switches cleanly to room_1
        for k in range(44, 48):
            rt_mp.ingest_ble_adv("room_1", mac, -35, 0xFE95, _build_mibeacon_v4(k, key16), 3000 + k * 20)
        self.assertEqual(rt_mp.resolve_nearest_proxy(mac, "room_0", 5), "room_1")

        # 3. Pre-registration isolation + repeated actions + short-digest collision immunity
        rt_pre = native.MeshRuntime()
        raw_11 = _build_mibeacon_v4(11, key16)
        rt_pre.ingest_ble_adv("p0", mac, -55, 0xFE95, raw_11, 1)
        rt_pre.register_mibeacon_key(mac, key16, model="linptech.switch.sw1")
        self.assertGreaterEqual(len(rt_pre.ingest_ble_adv("p0", mac, -55, 0xFE95, raw_11, 2)), 1)

        rt_ev = native.MeshRuntime()
        rt_ev.register_mibeacon_key(mac, key16, model="linptech.switch.sw1")
        self.assertGreaterEqual(len(rt_ev.ingest_ble_adv("p0", mac, -55, 0xFE95, _build_mibeacon_v4(1, key16, action=True), 1000)), 1)
        self.assertGreaterEqual(len(rt_ev.ingest_ble_adv("p0", mac, -55, 0xFE95, _build_mibeacon_v4(2, key16, action=True), 2000)), 1)

        rt_col = native.MeshRuntime()
        rt_col.register_mibeacon_key(mac, key16, model="miaomiaoce.sensor_ht.t2")
        rt_col.ingest_ble_adv("p0", mac, -55, 0xFE95, _build_mibeacon_v4(10, key16), 1000)
        rt_col.ingest_ble_adv("p0", mac, -55, 0xFE95, _build_mibeacon_v4(266, key16), 1100)
        self.assertEqual(rt_col.diagnostics_snapshot()["mibeacon_decoded"], 2)

        # 4. Batched ingest + fused ESPHome raw adv protobuf batch + catalog_has_template
        rt_bat = native.MeshRuntime()
        rt_bat.register_mibeacon_key(mac, key16, model="miaomiaoce.sensor_ht.t2")
        bat_muts = rt_bat.ingest_ble_adv_batch([
            ("p0", mac, -55, 0xFE95, _build_mibeacon_v4(1, key16, temp_raw=231), 1000),
            ("p1", mac, -62, 0xFE95, _build_mibeacon_v4(1, key16, temp_raw=231), 1010),
            ("p0", mac, -55, 0xFE95, _build_mibeacon_v4(2, key16, temp_raw=232), 2000),
        ])
        self.assertEqual(len(bat_muts), 3)  # frame 1 emits temp+hum, frame 2 emits temp (hum filtered)
        self.assertIn("value", bat_muts[0])
        self.assertNotIn("value_json", bat_muts[0])
        self.assertEqual(rt_bat.diagnostics_snapshot()["ble_engine_duplicates"], 1)

        def _varint(v: int) -> bytes:
            out = bytearray()
            while True:
                b = v & 0x7F
                v >>= 7
                if v:
                    out.append(b | 0x80)
                else:
                    out.append(b)
                    break
            return bytes(out)

        fe95_payload = _build_mibeacon_v4(1, key16, temp_raw=241)
        ad_ltv = bytes([len(fe95_payload) + 3, 0x16, 0x95, 0xFE]) + fe95_payload
        addr_int = int(mac.replace(":", ""), 16)
        rssi_zz = ((-54 << 1) ^ (-54 >> 31)) & 0xFFFFFFFF
        raw_adv_item = (
            _varint(1 << 3) + _varint(addr_int)
            + _varint(2 << 3) + _varint(rssi_zz)
            + _varint((4 << 3) | 2) + _varint(len(ad_ltv)) + ad_ltv
        )
        proto_msg = _varint((1 << 3) | 2) + _varint(len(raw_adv_item)) + raw_adv_item
        rt_esp = native.MeshRuntime()
        rt_esp.register_mibeacon_key(mac, key16, model="miaomiaoce.sensor_ht.t2")
        esp_muts = rt_esp.ingest_esphome_raw_adv_batch("esp_raw_0", proto_msg, 1000)
        self.assertEqual(len(esp_muts), 2)
        c2_urn = native.catalog_lookup_model_urn("linp.curtain.c2")
        self.assertIsNotNone(c2_urn)
        self.assertTrue(native.catalog_has_template(c2_urn))
        self.assertFalse(native.catalog_has_template("urn:miot-spec-v2:device:nonexistent:0000:1"))

    def test_p0_2_seq_watermark_coalescing_sar_and_routing(self) -> None:
        native = load_native()
        nk = bytes.fromhex(_GOLDEN["mesh"]["net_key"])
        ak = bytes.fromhex(_GOLDEN["mesh"]["app_key"])

        # 1. Fail-closed near 0xFFFFFF & atomic multi-segment refusal
        rt_max = native.MeshRuntime()
        rt_max.configure(nk, ak, iv_index=0, unicast_address=0x7E88, seq=0xFFFFFE, committed_watermark=0xFFFFFF)
        with self.assertRaises(RuntimeError):
            rt_max.prepare_commands(42, {"op": "miot_prop", "siid": 2, "piid": 1, "fmt": "string", "val": "x" * 80})
        self.assertEqual(rt_max.diagnostics_snapshot()["seq_current"], 0xFFFFFE)

        # 2. Reserve + commit durable watermark + 40 ms coalescing + GATT vs 0x2A routing + SAR
        rt = native.MeshRuntime()
        rt.configure(nk, ak, iv_index=0, unicast_address=0x7E88, seq=100)
        with self.assertRaises(RuntimeError):
            rt.prepare_commands(0x0020, {"op": "miot_get"})
        cur, ceil = rt.reserve_seq_block(128)
        self.assertEqual((cur, ceil), (100, 228))
        self.assertEqual(rt.commit_seq_watermark(ceil), 228)

        rt.register_mesh_device("sw_20", 0x0020, mac="11:22:33:44:55:66", model="linp.switch.q33")
        rt.set_proxy_gatt_state("esp-a", False, True)
        rt.set_proxy_gatt_state("esp-b", True, False)

        # Coalesced window merges two writes on same (addr, siid, piid)
        p1 = rt.prepare_commands(0x0020, {"op": "miot_set", "siid": 2, "piid": 1, "fmt": "bool", "value": False}, now_ms=1000, force_flush=False)
        self.assertTrue(p1["coalesced_pending"])
        rt.prepare_commands(0x0020, {"op": "miot_set", "siid": 2, "piid": 1, "fmt": "bool", "value": True}, now_ms=1015, force_flush=False)
        flushed = rt.flush_coalesced(1050, repeat=2, interval_ms=100)
        self.assertEqual(len(flushed), 1)
        self.assertEqual(flushed[0]["route_kind"], "gatt_proxy")
        self.assertEqual(flushed[0]["route_proxies"], ["esp-b"])
        self.assertEqual(len(flushed[0]["pdus"]), 1)

        # Offline GATT falls back to 0x2A TX-capable proxy + SAR multi-segment on long string
        rt.set_proxy_gatt_state("esp-b", False, False)
        seg_batch = rt.prepare_commands(
            0x0020,
            {"op": "miot_set", "siid": 2, "piid": 1, "fmt": "string", "val": "hello-mesh-payload-" * 3},
            now_ms=2000,
            force_flush=True,
        )
        self.assertEqual(seg_batch["route_kind"], "adv_0x2a")
        self.assertEqual(seg_batch["route_proxies"], ["esp-a"])
        self.assertGreater(len(seg_batch["pdus"]), 1)

    def test_p1_4_subprocess_panic_unwind_and_build_info(self) -> None:
        native = load_native()
        ver = native.native_version()
        info = native.native_build_info()
        self.assertNotIn(ver, ("", "0.1.0"))
        self.assertNotIn(info["core_rev"], ("", "0.1.0", "unknown"))
        self.assertEqual(info["catalog_format"], "UHCB-v2")
        self.assertEqual(info["abi"], "abi3-py312")

        so_path = str(next((_REPO_ROOT / "custom_components" / "esphome_xiaomi_mesh" / "_native").glob("*.abi3.so")))
        code = (
            "import importlib.util, sys; "
            "s = importlib.util.spec_from_file_location('xiaomi_mesh_native', sys.argv[1]); "
            "m = importlib.util.module_from_spec(s); s.loader.exec_module(m); "
            "rt = m.MeshRuntime(); "
            "caught = []\n"
            "for fn in (lambda: rt.configure(b'bad', b'bad'), lambda: rt.register_mibeacon_key('badmac', b'1234')):\n"
            "  try: fn()\n"
            "  except ValueError as exc: caught.append(type(exc).__name__)\n"
            "assert len(caught) == 2"
        )
        proc = subprocess.run([sys.executable, "-I", "-c", code, so_path], capture_output=True, text=True, check=False)
        self.assertEqual(proc.returncode, 0, proc.stderr)

    async def test_legacy_v01211_config_entry_zero_io_and_redacted_diagnostics(self) -> None:
        saved, _store_backend = _install_ha_stubs()
        try:
            cc = importlib.import_module("custom_components.esphome_xiaomi_mesh")
            const = importlib.import_module("custom_components.esphome_xiaomi_mesh.const")
            diag_mod = importlib.import_module("custom_components.esphome_xiaomi_mesh.diagnostics")
            sw_mod = importlib.import_module("custom_components.esphome_xiaomi_mesh.switch")
            ha_ce = sys.modules["homeassistant.config_entries"]

            # Measure zero disk I/O while mounting catalog specs via MiotSpecRegistry
            io_reads = 0
            orig_open = builtins.open
            orig_gz = gzip.open
            orig_rb = Path.read_bytes

            def _c_open(*a: Any, **kw: Any):
                nonlocal io_reads
                io_reads += 1
                return orig_open(*a, **kw)

            def _c_gz(*a: Any, **kw: Any):
                nonlocal io_reads
                io_reads += 1
                return orig_gz(*a, **kw)

            def _c_rb(self_p: Path, *a: Any, **kw: Any) -> bytes:
                nonlocal io_reads
                io_reads += 1
                return orig_rb(self_p, *a, **kw)

            builtins.open = _c_open  # type: ignore[assignment]
            gzip.open = _c_gz  # type: ignore[assignment]
            Path.read_bytes = _c_rb  # type: ignore[method-assign]
            try:
                reg = miot_spec.MiotSpecRegistry()
                sp = reg.get_cached_spec(model="090615.switch.09dh2")
                self.assertIsNotNone(sp)
            finally:
                builtins.open = orig_open
                gzip.open = orig_gz
                Path.read_bytes = orig_rb
            self.assertEqual(io_reads, 0)

            net_key = _GOLDEN["mesh"]["net_key"]
            app_key = _GOLDEN["mesh"]["app_key"]
            dev_key = _GOLDEN["mesh"]["dev_key"]
            bkey16 = _GOLDEN["mibeacon"]["bkey16"]

            hass = _FakeHass(asyncio.get_running_loop())
            legacy_entry = ha_ce.ConfigEntry(
                "entry_v01211_legacy",
                {
                    const.CONF_NET_KEY: net_key,
                    const.CONF_APP_KEY: app_key,
                    const.CONF_IV_INDEX: 5,
                    const.CONF_UNICAST_ADDRESS: 0x7E88,
                    const.CONF_DEVICES: [
                        {
                            "did": "legacy_sw_1",
                            "name": "Legacy 2-Gang",
                            "mac": "AA:BB:CC:11:22:33",
                            "pri_address": 0x0010,
                            "ele_num": 2,
                            "model": "090615.switch.09dh2",
                            "category": "switch",
                            "dev_key": dev_key,
                        }
                    ],
                    const.CONF_MIBEACON_DEVICES: [
                        {"mac": _GOLDEN["mibeacon"]["mac"], "name": "Legacy HT", "model": "miaomiaoce.sensor_ht.t2", "beaconkey": bkey16}
                    ],
                },
            )
            legacy_entry.version = 1
            legacy_entry.title = "Legacy Entry"
            hass.register_entry(legacy_entry)
            self.assertTrue(await cc.async_setup_entry(hass, legacy_entry))
            coord = legacy_entry.runtime_data

            switches: list[Any] = []
            await sw_mod.async_setup_entry(hass, legacy_entry, switches.extend)
            self.assertGreaterEqual(len(switches), 2)

            # Control PDU generation works seamlessly after legacy upgrade
            pdus = coord.mesh.build_network_pdus_for_access(0x0010, b"\xc3\x8f\x03\x02\x01\x01\x01")
            self.assertEqual(len(pdus), 1)

            diag = await diag_mod.async_get_config_entry_diagnostics(hass, legacy_entry)
            self.assertIn("rust_runtime", diag["runtime"])
            self.assertIn("native_build", diag["runtime"])
            dumped = json.dumps(diag)
            for secret in (net_key, app_key, dev_key, bkey16, "AA:BB:CC:11:22:33"):
                self.assertNotIn(secret.lower(), dumped.lower())

            await cc.async_unload_entry(hass, legacy_entry)
        finally:
            _restore_modules(saved)

    async def test_wave2b_concurrency_strict_parsing_and_sig_light(self) -> None:
        import concurrent.futures

        native = load_native()
        nk = bytes.fromhex(_GOLDEN["mesh"]["net_key"])
        ak = bytes.fromhex(_GOLDEN["mesh"]["app_key"])

        # 1. Multi-threaded large-payload ingest vs diagnostics_snapshot never raises Already borrowed
        rt = native.MeshRuntime(256)
        rt.configure(nk, ak, iv_index=0, unicast_address=0x7E88, seq=10, committed_watermark=100)
        large_blob = b"\x00" * 8192
        with concurrent.futures.ThreadPoolExecutor(max_workers=4) as pool:
            futs = []
            for i in range(40):
                futs.append(pool.submit(rt.ingest_ble_adv, "p0", "AA:BB:CC:DD:EE:FF", -60, 0x002A, large_blob, i + 1))
                futs.append(pool.submit(rt.diagnostics_snapshot))
            for f in futs:
                f.result()

        # 2. Strict prepare_commands parsing & ValueError on oversized payloads
        with self.assertRaises(ValueError):
            rt.prepare_commands(0x0020, {"op": "unknown_op"})
        with self.assertRaises(TypeError):
            rt.prepare_commands(0x0020, {"op": "onoff", "on": "not_bool"})
        with self.assertRaises(ValueError):
            native.encrypt_network_pdu(0, nk, ak, 0, False, 7, 1, 1, 2, b"\x00" * 70000, False)
        with self.assertRaises(ValueError):
            native.encrypt_access_payload(ak, 0, 1, 1, 2, b"\x00" * 70000, 0, False)

        # 3. Dual-import native loader shares sys.modules["xiaomi_mesh_native"] & SigLight applies without re-decryption
        saved, _store_backend = _install_ha_stubs()
        try:
            cc_loader = importlib.import_module("custom_components.esphome_xiaomi_mesh.core._native_loader")
            self.assertIs(native, cc_loader.load_native())
            self.assertIs(sys.modules.get("xiaomi_mesh_native"), native)

            cc = importlib.import_module("custom_components.esphome_xiaomi_mesh")
            const = importlib.import_module("custom_components.esphome_xiaomi_mesh.const")
            ha_ce = sys.modules["homeassistant.config_entries"]
            hass = _FakeHass(asyncio.get_running_loop())
            entry = ha_ce.ConfigEntry(
                "entry_sig_light_w2b",
                {
                    const.CONF_NET_KEY: nk.hex(),
                    const.CONF_APP_KEY: ak.hex(),
                    const.CONF_IV_INDEX: 0,
                    const.CONF_UNICAST_ADDRESS: 0x7E88,
                    const.CONF_DEVICES: [
                        {
                            "did": "sig_cct_1",
                            "name": "SIG CCT Light",
                            "mac": "AA:BB:CC:22:33:44",
                            "pri_address": 0x0030,
                            "ele_num": 1,
                            "category": "cct_light",
                            "proto": "sig",
                        }
                    ],
                },
            )
            entry.version = 1
            hass.register_entry(entry)
            self.assertTrue(await cc.async_setup_entry(hass, entry))
            coord = entry.runtime_data
            changed: dict[str, bool] = {}
            ok = coord._apply_runtime_mesh_mutations(
                [
                    {
                        "source": "mesh",
                        "did": "sig_cct_1",
                        "mac": "AA:BB:CC:22:33:44",
                        "kind": "ctl_status",
                        "siid": 2,
                        "piid": 2,
                        "eiid": None,
                        "key": "8260",
                        "value": {"lightness": 32768, "temp_k": 4200},
                        "component": "sig",
                        "rssi": -55,
                        "proxy_id": "esp-living",
                        "nearest_proxy": "esp-living",
                    }
                ],
                123.0,
                changed,
            )
            self.assertTrue(ok)
            self.assertIn("sig_cct_1", changed)
            dev = coord.mesh.devices_by_did["sig_cct_1"]
            self.assertEqual(dev.last_values.get((2, 3)), 4200)
            await cc.async_unload_entry(hass, entry)
        finally:
            _restore_modules(saved)

    def test_audit_findings_and_new_runtime_apis(self) -> None:
        """Regression tests for smarthome-core c46cd54 audit fixes & py-bridge APIs."""
        native = load_native()
        nk = bytes.fromhex(_GOLDEN["mesh"]["net_key"])
        ak = bytes.fromhex(_GOLDEN["mesh"]["app_key"])
        mac = "AA:BB:CC:DD:EE:FF"
        key16 = bytes(range(16))

        # 1. MiBeacon: repeat registration with same key keeps replay protection; unregister works
        rt_mb = native.MeshRuntime()
        rt_mb.register_mibeacon_key(mac, key16, model="miaomiaoce.sensor_ht.t2")
        for cnt in range(258, 261):
            rt_mb.ingest_ble_adv("p0", mac, -55, 0xFE95, _build_mibeacon_v4(cnt, key16), cnt * 1000)
        self.assertEqual(rt_mb.ingest_ble_adv("p0", mac, -55, 0xFE95, _build_mibeacon_v4(260, key16), 260_001), ())
        # Re-registering identical bindkey must NOT clear replay window
        rt_mb.register_mibeacon_key(mac, key16, model="miaomiaoce.sensor_ht.t2")
        self.assertEqual(rt_mb.ingest_ble_adv("p0", mac, -55, 0xFE95, _build_mibeacon_v4(260, key16), 260_002), ())
        self.assertEqual(rt_mb.diagnostics_snapshot()["registered_mibeacon_devices"], 1)
        self.assertTrue(rt_mb.unregister_mibeacon_key(mac))
        self.assertFalse(rt_mb.unregister_mibeacon_key(mac))
        self.assertEqual(rt_mb.diagnostics_snapshot()["registered_mibeacon_devices"], 0)

        # 2. Reconfigure on same scope preserves seq; scope change increments network_generation & clears coalesce
        rt = native.MeshRuntime()
        self.assertEqual(rt.network_generation(), 0)
        rt.configure(nk, ak, iv_index=2, unicast_address=0x7E88, seq=100, committed_watermark=228)
        b1 = rt.prepare_commands(42, {"op": "miot_get"})
        self.assertEqual(b1["seq_start"], 100)
        rt.configure(nk, ak, iv_index=2, unicast_address=0x7E88, seq=100, committed_watermark=228)
        b2 = rt.prepare_commands(42, {"op": "miot_get"})
        self.assertEqual(b2["seq_start"], 101)
        self.assertEqual(rt.network_generation(), 0)

        rt.prepare_commands(42, {"op": "onoff", "on": True}, now_ms=1, force_flush=False)
        self.assertEqual(rt.diagnostics_snapshot()["coalesce_queue_len"], 1)
        nk2 = bytes([nk[0] ^ 0xFF]) + nk[1:]
        rt.configure(nk2, ak, iv_index=2, unicast_address=0x7E88, seq=500, committed_watermark=628)
        self.assertEqual(rt.network_generation(), 1)
        self.assertEqual(rt.diagnostics_snapshot()["network_generation"], 1)
        self.assertEqual(rt.diagnostics_snapshot()["coalesce_queue_len"], 0)
        self.assertEqual(rt.flush_coalesced(1000), [])

        # Exhaustion at 0xFFFFFF
        rt_max = native.MeshRuntime()
        rt_max.configure(nk, ak, iv_index=2, unicast_address=0x7E88, seq=0xFFFFFF, committed_watermark=0x1000000)
        rt_max.prepare_commands(42, {"op": "miot_get"})
        with self.assertRaises(RuntimeError):
            rt_max.prepare_commands(42, {"op": "miot_get"})

        # 3. Offline proxy yields route_kind='none' & set_proxy_state / remove_proxy work cleanly
        rt.set_proxy_gatt_state("retired", False, False)
        b_none = rt.prepare_commands(42, {"op": "miot_get"})
        self.assertEqual(b_none["route_kind"], "none")
        self.assertEqual(b_none["route_proxies"], [])

        rt.set_proxy_state("p_active", True, False, True)
        b_tx = rt.prepare_commands(42, {"op": "miot_get"})
        self.assertEqual(b_tx["route_kind"], "adv_0x2a")
        self.assertEqual(b_tx["route_proxies"], ["p_active"])
        self.assertIn("p_active", rt.diagnostics_snapshot()["proxies"])
        self.assertTrue(rt.remove_proxy("p_active"))
        self.assertFalse(rt.remove_proxy("p_active"))
        self.assertNotIn("p_active", rt.diagnostics_snapshot()["proxies"])

        # 4. Same DID address move keeps 1 row; unregister_mesh_device removes it; CatalogStats fields present
        rt.register_mesh_device("first", 42, mac="AA:BB:CC:DD:EE:01")
        rt.register_mesh_device("first", 43, mac="AA:BB:CC:DD:EE:01")
        self.assertEqual(rt.diagnostics_snapshot()["registered_mesh_devices"], 1)
        self.assertTrue(rt.unregister_mesh_device("first"))
        self.assertFalse(rt.unregister_mesh_device("first"))
        self.assertEqual(rt.diagnostics_snapshot()["registered_mesh_devices"], 0)

        native.catalog_lookup_template_for_model("linp.curtain.c2")
        snap = rt.diagnostics_snapshot()
        for key_name in (
            "network_generation",
            "catalog_entry_cached_bytes",
            "catalog_block_cached_bytes",
            "catalog_block_allocated_bytes",
            "catalog_block_cached_entries",
        ):
            self.assertIn(key_name, snap)
            self.assertIsInstance(snap[key_name], int)

    async def test_incremental_sync_rust_runtime(self) -> None:
        """Coordinator _sync_rust_runtime diffs net cfg, mesh devices, MiBeacon keys, and proxies."""
        from unittest.mock import MagicMock

        saved, _store_backend = _install_ha_stubs()
        try:
            cc_mod = importlib.import_module("custom_components.esphome_xiaomi_mesh.core.coordinator")
            mesh_mod = importlib.import_module("custom_components.esphome_xiaomi_mesh.mesh._mesh_crypto")
            const = importlib.import_module("custom_components.esphome_xiaomi_mesh.const")
            ha_ce = sys.modules["homeassistant.config_entries"]

            nk_hex = _GOLDEN["mesh"]["net_key"]
            ak_hex = _GOLDEN["mesh"]["app_key"]
            bkey16 = _GOLDEN["mibeacon"]["bkey16"]
            mb_mac = _GOLDEN["mibeacon"]["mac"].upper()

            hass = _FakeHass(asyncio.get_running_loop())
            entry = ha_ce.ConfigEntry(
                "entry_inc_sync",
                {
                    const.CONF_NET_KEY: nk_hex,
                    const.CONF_APP_KEY: ak_hex,
                    const.CONF_IV_INDEX: 2,
                    const.CONF_UNICAST_ADDRESS: 0x7E88,
                    const.CONF_SEQ: 50,
                    const.CONF_DEVICES: [
                        {
                            "did": "d1",
                            "name": "Switch 1",
                            "mac": "AA:BB:CC:11:22:01",
                            "pri_address": 0x0010,
                            "ele_num": 1,
                            "model": "090615.switch.09dh2",
                            "category": "switch",
                        }
                    ],
                    const.CONF_MIBEACON_DEVICES: [
                        {"mac": mb_mac, "name": "HT", "model": "miaomiaoce.sensor_ht.t2", "beaconkey": bkey16}
                    ],
                },
            )
            coord = cc_mod.XiaomiMeshCoordinator(hass, entry)

            # Wrap coordinator.runtime with a spy that forwards to real MeshRuntime
            real_rt = coord.runtime
            spy_rt = MagicMock(wraps=real_rt)
            coord.runtime = spy_rt

            # Initial sync registers everything once
            coord._rust_synced_net_cfg = None
            coord._rust_synced_seq_ceiling = 0
            coord._rust_synced_mesh_devs.clear()
            coord._rust_synced_mb_keys.clear()
            coord._sync_rust_runtime()

            self.assertEqual(spy_rt.configure.call_count, 1)
            self.assertEqual(spy_rt.register_mesh_device.call_count, 1)
            self.assertEqual(spy_rt.register_mibeacon_key.call_count, 1)
            self.assertEqual(spy_rt.unregister_mesh_device.call_count, 0)
            self.assertEqual(spy_rt.unregister_mibeacon_key.call_count, 0)

            # No-op repeat sync performs zero calls
            spy_rt.reset_mock()
            coord._sync_rust_runtime()
            self.assertEqual(spy_rt.configure.call_count, 0)
            self.assertEqual(spy_rt.register_mesh_device.call_count, 0)
            self.assertEqual(spy_rt.register_mibeacon_key.call_count, 0)
            self.assertEqual(spy_rt.unregister_mesh_device.call_count, 0)
            self.assertEqual(spy_rt.unregister_mibeacon_key.call_count, 0)

            # Increasing mesh.seq / ceiling calls configure only (no device re-registration)
            coord.mesh.seq = 200
            spy_rt.reset_mock()
            coord._sync_rust_runtime()
            self.assertEqual(spy_rt.configure.call_count, 1)
            self.assertEqual(spy_rt.configure.call_args.kwargs["committed_watermark"], 200)
            self.assertEqual(spy_rt.register_mesh_device.call_count, 0)
            self.assertEqual(spy_rt.register_mibeacon_key.call_count, 0)

            # Adding d2 and removing d1, removing mb_mac
            coord.mesh.devices_by_did.pop("d1")
            d2 = mesh_mod.MeshDevice(
                did="d2",
                name="Switch 2",
                mac="AA:BB:CC:11:22:02",
                pri_address=0x0011,
                model="090615.switch.09dh2",
                category="switch",
            )
            coord.mesh.register_device(d2)
            coord._mibeacon_key_bytes.pop(mb_mac, None)
            spy_rt.reset_mock()
            coord._sync_rust_runtime()
            spy_rt.unregister_mesh_device.assert_called_once_with("d1")
            spy_rt.register_mesh_device.assert_called_once()
            self.assertEqual(spy_rt.register_mesh_device.call_args.args[0], "d2")
            spy_rt.unregister_mibeacon_key.assert_called_once_with(mb_mac)
            self.assertEqual(spy_rt.register_mibeacon_key.call_count, 0)

            # Changing iv_index clears _rust_synced_mesh_devs and re-registers d2
            coord.mesh.iv_index = 3
            spy_rt.reset_mock()
            coord._sync_rust_runtime()
            self.assertEqual(spy_rt.configure.call_count, 1)
            self.assertEqual(spy_rt.register_mesh_device.call_count, 1)
            self.assertEqual(spy_rt.register_mesh_device.call_args.args[0], "d2")
            self.assertEqual(real_rt.network_generation(), 1)
        finally:
            _restore_modules(saved)


if __name__ == "__main__":
    unittest.main()
