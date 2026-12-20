"""Regression, fuzz, and hardening tests covering PR #5/#6 fixes and multi-wave upgrades."""
from __future__ import annotations

import asyncio
import io
import json
import os
import pathlib
import struct
import sys
import tempfile
import time
import unittest
import urllib.error
import urllib.request
import zipfile
from types import SimpleNamespace

from xiaomi_mesh.app import BridgeApp
from xiaomi_mesh.ble_proxy_server import (
    build_hci_filter,
    build_hci_le_adv_commands,
    build_hci_le_ext_adv_commands,
    parse_hci_le_adv_event,
)
from xiaomi_mesh.deploy_gen import (
    _EMBEDDED_CPP,
    _EMBEDDED_HEADER_H,
    _EMBEDDED_INIT_PY,
    _yaml_scalar,
    generate_docker_proxy_compose,
    generate_esphome_adv_yaml,
)
from xiaomi_mesh.ha_mqtt.wire import build_mqtt_publish, parse_mqtt_packets
from xiaomi_mesh.key_store import KeyStore
from xiaomi_mesh.mesh_crypto import MeshDevice, MeshEngine, normalize_mac
from xiaomi_mesh.mesh_self_heal import MeshSelfHealCoordinator, maybe_update_restore_prefs
from xiaomi_mesh.mibeacon import ParsedBleAdv, decode_multi_brand_passive_adv, parse_mesh_raw_ad, parse_mibeacon
from xiaomi_mesh.miot_spec import MiotSpecRegistry, is_sleepy_mesh_device
from xiaomi_mesh.proximity_room import PeerRoomSample, infer_proxy_room_from_peers
from xiaomi_mesh.web_ui import _INDEX_HTML, create_web_server, start_web_thread


class TestSwarmHardening(unittest.IsolatedAsyncioTestCase):
    def test_pr5_deploy_gen_github_source_and_yaml_hardening(self) -> None:
        # PR #5: github source omits invalid path: esphome/components while local keeps path: my_components
        res_gh = generate_esphome_adv_yaml(source_mode="github")
        self.assertTrue(res_gh["ok"])
        self.assertIn("source: github://elvin-li/esphome-xiaomi-mesh@main", res_gh["yaml"])
        self.assertIn("components: [xiaomi_mesh_adv]", res_gh["yaml"])
        self.assertNotIn("path: esphome/components", res_gh["yaml"])

        res_local = generate_esphome_adv_yaml(source_mode="local", tx_duration_ms=999, repeat_count=2)
        self.assertIn("type: local\n      path: my_components", res_local["yaml"])
        self.assertIn("tx_duration_ms: 500", res_local["yaml"])

        # Control chars and '$' escaping in _yaml_scalar
        escaped = _yaml_scalar("My$Pass\n\t\"1", escape_esphome_dollar=True)
        self.assertEqual(escaped, '"My$$Pass\\n\\t\\"1"')

        # !secret reference preserved safely while injection attempts fail
        res_sec = generate_esphome_adv_yaml(
            wifi_ssid="!secret wifi_ssid",
            wifi_password="!secret wifi_pass",
            ota_password="!secret ota_pass",
            api_key="!secret api_key",
        )
        self.assertIn("ssid: !secret wifi_ssid", res_sec["yaml"])
        res_bad = generate_esphome_adv_yaml(
            wifi_ssid="!secret bad\nreboot: true",
            api_key="!secret\nevil_key",
        )
        self.assertNotIn("\nreboot:", res_bad["yaml"])
        self.assertIn('"\\n'.join(['"!secret bad', 'reboot: true"']).replace('"\\n', '\\n') if False else '"!secret bad\\nreboot: true"', res_bad["yaml"])
        self.assertNotIn("evil_key", res_bad["yaml"])

        # Docker compose validation & slugged container_name
        dk = generate_docker_proxy_compose(proxy_name="Living Hall #1")
        self.assertIn("container_name: xiaomi-mesh-ble-proxy-living-hall-1", dk["yaml"])
        dk_bad = generate_docker_proxy_compose(image="bad\nprivileged: true", psk="not-base64")
        self.assertIn("image: ghcr.io/elvin-li/esphome-xiaomi-mesh:ble", dk_bad["yaml"])
        self.assertNotIn("privileged:", dk_bad["yaml"])
        self.assertNotIn("not-base64", dk_bad["yaml"])
        self.assertEqual(len(dk_bad["psk"]), 44)

        # Embedded component strings match C++ source files
        root = pathlib.Path(__file__).resolve().parent.parent / "esphome" / "components" / "xiaomi_mesh_adv"
        self.assertEqual(_EMBEDDED_INIT_PY, (root / "__init__.py").read_text())
        self.assertEqual(_EMBEDDED_HEADER_H, (root / "xiaomi_mesh_adv.h").read_text())
        self.assertEqual(_EMBEDDED_CPP, (root / "xiaomi_mesh_adv.cpp").read_text())

    def test_pr6_hci_filter_and_ext_adv_rx_tx_and_fuzz(self) -> None:
        # PR #6: 16-byte Linux struct hci_filter (<IIIH2x) with 2-byte tail padding
        flt = build_hci_filter(0x00000010, 0x00004000, 0x20000000, 0x0000)
        self.assertEqual(len(flt), 16)
        self.assertEqual(struct.unpack("<IIIH2x", flt), (0x10, 0x4000, 0x20000000, 0))

        # Ext-Adv TX command headers (0x2036 params, 0x2037 data, 0x2039 enable)
        net_pdu = bytes(range(14, 34))
        p_ext, d_ext, on_ext, off_ext = build_hci_le_ext_adv_commands(net_pdu)
        self.assertEqual(struct.unpack_from("<H", p_ext, 1)[0], 0x2036)
        self.assertEqual(struct.unpack_from("<H", d_ext, 1)[0], 0x2037)
        self.assertEqual(struct.unpack_from("<H", on_ext, 1)[0], 0x2039)
        self.assertEqual(struct.unpack_from("<H", off_ext, 1)[0], 0x2039)

        # Legacy ADV TX command headers
        p_leg, d_leg, on_leg, off_leg = build_hci_le_adv_commands(net_pdu)
        self.assertEqual(struct.unpack_from("<H", p_leg, 1)[0], 0x2006)
        self.assertEqual(struct.unpack_from("<H", d_leg, 1)[0], 0x2008)
        self.assertEqual(struct.unpack_from("<H", on_leg, 1)[0], 0x200A)
        self.assertEqual(struct.unpack_from("<H", off_leg, 1)[0], 0x200A)

        # Parse BLE 5.0 Extended Advertising Report (subevent 0x0D)
        ad = bytes((1 + len(net_pdu), 0x2A)) + net_pdu
        mac_le = bytes.fromhex("665544332211")
        # 24-byte ExtAdv header + AD payload
        ext_report = bytearray(24)
        ext_report[2] = 0x01  # random address
        ext_report[3:9] = mac_le
        ext_report[13] = 200  # -56 dBm signed
        ext_report[23] = len(ad)
        body = bytes((0x0D, 1)) + bytes(ext_report) + ad
        hci_evt = bytes((0x04, 0x3E, len(body))) + body
        parsed = parse_hci_le_adv_event(hci_evt)
        self.assertEqual(len(parsed), 1)
        self.assertEqual(parsed[0][0], "11:22:33:44:55:66")
        self.assertEqual(parsed[0][1], 1)
        self.assertEqual(parsed[0][2], -56)
        self.assertEqual(parsed[0][3], ad)

        # Anonymous 0xFF and invalid RSSI=127 filtered cleanly; malformed bytes never crash
        anon_rep = bytearray(ext_report)
        anon_rep[2] = 0xFF
        anon_body = bytes((0x0D, 1)) + bytes(anon_rep) + ad
        self.assertEqual(parse_hci_le_adv_event(bytes((0x04, 0x3E, len(anon_body))) + anon_body), [])
        for bad in (b"", b"\x04\x3e\xff\x0d\x05", b"\x04\x3e\x04\x02\x02\x00", os.urandom(64)):
            res = parse_hci_le_adv_event(bad)
            self.assertIsInstance(res, list)

    def test_packet_fuzz_mibeacon_mesh_and_mqtt_wire(self) -> None:
        # Deterministic fuzz corpus across MiBeacon, Mesh AD, multi-brand BLE, and MQTT wire parser
        for size in (0, 1, 2, 5, 11, 18, 31, 64):
            blob = bytes((i * 37 + size) & 0xFF for i in range(size))
            _ = parse_mibeacon(blob, rssi=-60, fallback_mac="AA:BB:CC:DD:EE:FF")
            pdus, beacons = parse_mesh_raw_ad(blob)
            self.assertIsInstance(pdus, list)
            self.assertIsInstance(beacons, list)
            _ = decode_multi_brand_passive_adv(
                ParsedBleAdv(
                    mac="AA:BB:CC:DD:EE:FF",
                    rssi=-60,
                    service_data_16={0x181D: blob},
                    manufacturer_data={0x0969: blob},
                )
            )

        # Multi-frame MQTT wire parsing with offset deletion
        batch = b"".join(build_mqtt_publish(f"t/{i}", f"v{i}".encode()) for i in range(30))
        buf = bytearray(batch + b"\x30\x05\x00\x01a")  # trailing partial frame
        frames = parse_mqtt_packets(buf)
        self.assertEqual(len(frames), 30)
        self.assertEqual(bytes(buf), b"\x30\x05\x00\x01a")

    def test_self_heal_backoff_schedule_pb_cap_and_registered_guard(self) -> None:
        sh = MeshSelfHealCoordinator()
        mac = "AA:BB:CC:11:22:33"
        t0 = 1000.0
        self.assertTrue(sh.can_attempt_mac(mac, kind="pb", now=t0))

        # Escalating cooldowns: 60s, 120s, 300s, 900s, 1800s; PB cap at 5 attempts
        expected_steps = (60.0, 120.0, 300.0, 900.0, 1800.0)
        cur = t0
        for idx, wait_s in enumerate(expected_steps):
            sh.record_mac_attempt(mac, kind="pb", now=cur)
            self.assertFalse(sh.can_attempt_mac(mac, kind="gw", now=cur + wait_s - 1.0))
            self.assertTrue(sh.can_attempt_mac(mac, kind="gw", now=cur + wait_s + 0.1))
            if idx < 4:
                self.assertTrue(sh.can_attempt_mac(mac, kind="pb", now=cur + wait_s + 0.1))
            cur += wait_s + 1.0
        # After 5 PB attempts, PB-GATT capped unless forced or reset
        self.assertFalse(sh.can_attempt_mac(mac, kind="pb", now=cur + 5000.0))
        self.assertTrue(sh.can_attempt_mac(mac, kind="pb", force=True, now=cur))
        sh.reset_mac_backoff(mac)
        self.assertTrue(sh.can_attempt_mac(mac, kind="pb", now=cur))

        # maybe_update_restore_prefs updates when healthy, ignores pending restore
        reg = MiotSpecRegistry()
        dev = MeshDevice(
            did="d1",
            name="Sw",
            mac=mac,
            pri_address=0x0010,
            model="lemesh.switch.sw0a02",
            spec=reg.get_cached_spec(model="lemesh.switch.sw0a02"),
            saved=True,
        )
        dev.last_values = {(3, 5): 1, (3, 2): 2}
        self.assertTrue(maybe_update_restore_prefs(dev, sh))
        self.assertTrue(dev.restore_prefs.get("flex_enabled"))
        sh.freeze_device_prefs("d1", dev.restore_prefs)
        dev.last_values[(3, 5)] = 0
        self.assertFalse(maybe_update_restore_prefs(dev, sh))

        # Registered-beacon freshness suppresses stale unprovisioned reset false positives
        eng = MeshEngine()
        eng.note_registered_seen(mac, now=200.0)
        eng.note_unprovisioned_seen(mac, now=190.0)
        self.assertTrue(eng.has_fresh_registered(mac, now=210.0))
        eng.note_unprovisioned_seen(mac, now=220.0)
        self.assertFalse(eng.has_fresh_registered(mac, now=225.0))

    def test_sleepy_device_helper_and_reverse_proxy_room_triangulation(self) -> None:
        self.assertTrue(is_sleepy_mesh_device("linp.switch.es3", "sensor", ""))
        self.assertTrue(is_sleepy_mesh_device("", "sensor", "urn:miot-spec-v2:device:motion-sensor:0000A014:linp:1"))
        self.assertFalse(is_sleepy_mesh_device("linp.switch.q33", "switch", ""))

        peers = [
            PeerRoomSample(key="s1", room="客厅", proxy_rssi={"esphome_hall_gw": -44.0, "esphome_bed_gw": -80.0}),
            PeerRoomSample(key="s2", room="客厅", proxy_rssi={"esphome_hall_gw": -49.0, "esphome_bed_gw": -82.0}),
        ]
        inferred = infer_proxy_room_from_peers(["esphome_hall_gw"], peers, known_rooms=["客厅", "卧室"])
        self.assertIsNotNone(inferred)
        assert inferred is not None
        self.assertEqual(inferred[0], "客厅")

    async def test_keystore_member_dids_app_group_aggregation_and_local_bleak_pb_gatt(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            cfg_path = pathlib.Path(td) / "config.json"
            ks = KeyStore(cfg_path)
            ks.generate_offline_mesh(force=True)
            ks.upsert_mesh_device(
                {"did": "sw_1", "name": "Sw 1", "mac": "AA:BB:CC:00:00:01", "pri_address": 0x0010, "category": "switch"}
            )
            ks.upsert_mesh_device(
                {"did": "sw_2", "name": "Sw 2", "mac": "AA:BB:CC:00:00:02", "pri_address": 0x0011, "category": "switch"}
            )
            ks.upsert_mesh_device(
                {
                    "did": "grp_1",
                    "name": "All Lights",
                    "pri_address": 0xC000,
                    "category": "light",
                    "members": ["sw_1", "sw_2"],
                }
            )
            self.assertTrue(ks._last_saved_fsynced)
            # Reload verifies member_dids persisted to disk
            ks2 = KeyStore(cfg_path)
            by_did = {d.did: d for d in ks2.mesh_devices()}
            self.assertEqual(by_did["grp_1"].member_dids, ("sw_1", "sw_2"))
            # Default redacted_config includes devices, while include_devices=False omits them
            self.assertIn("devices", ks2.redacted_config()["mesh"])
            self.assertNotIn("devices", ks2.redacted_config(include_devices=False)["mesh"])

            app = BridgeApp(cfg_path)
            # Member state event aggregates onto group (2, 1) on-state
            app._sync_group_state_from_member("sw_1", 10.0)
            self.assertFalse(app.mesh.devices_by_did["grp_1"].last_values.get((2, 1)))
            app.mesh.devices_by_did["sw_1"].last_values[(2, 1)] = True
            app._sync_group_state_from_member("sw_1", 11.0)
            self.assertTrue(app.mesh.devices_by_did["grp_1"].last_values.get((2, 1)))

            # status_snapshot preserves mibeacon keys while keeping config lean
            app.store.upsert_mibeacon_device("11:22:33:44:55:66", name="Env", beaconkey="")
            snap = app.status_snapshot()
            self.assertEqual(len(snap["mibeacon"]), 1)
            self.assertNotIn("devices", snap["config"]["mesh"])

            # Sleepy device skips query_device_state
            app.store.upsert_mesh_device(
                {"did": "pir_1", "name": "Door", "model": "xiaomi.sensor_magnet.m1", "pri_address": 0x0015, "category": "sensor"}
            )
            app.reload_mesh_config()
            self.assertFalse(await app.query_device_state("pir_1"))

            # LocalBleakBackend PB-GATT fallback invoked when no pool proxy is connected
            fake_local = SimpleNamespace(
                _running=True,
                running=True,
                connected=False,
                _nearby_proxies={},
                _nearby_unprov_sig={},
                _nearby_unprov_xiaomi={},
                _nearby_mibeacon={},
                candidate_count=0,
                get_nearby_mesh_proxies=lambda: [],
                get_nearby_unprovisioned=lambda: [],
                get_nearby_unprovisioned_xiaomi=lambda: [],
                get_nearby_mibeacon=lambda: [],
            )

            async def _fake_prov(mac: str, **kw: object) -> SimpleNamespace:
                self.assertEqual(normalize_mac(mac), "AA:BB:CC:77:88:99")
                self.assertGreaterEqual(int(kw["pri_address"]), 2)  # type: ignore[arg-type]
                return SimpleNamespace(
                    pri_address=int(kw["pri_address"]),  # type: ignore[arg-type]
                    ele_num=2,
                    device_key=bytes.fromhex("12" * 16),
                    steps=["local_ble_pb_gatt"],
                )

            fake_local.provision_pb_gatt = _fake_prov
            app.local_ble = fake_local  # type: ignore[assignment]
            res = await app.provision_sig_device("AA:BB:CC:77:88:99", auto_configure=False)
            self.assertTrue(res["ok"])
            self.assertEqual(res["device"]["ele_num"], 2)
            self.assertIn("local_ble_pb_gatt", res["steps"])

    async def test_hacs_climate_off_gating_and_esphome_ident_room_mapping(self) -> None:
        from tests.test_hacs_integration import _FakeHass, _install_ha_stubs, _restore_modules

        saved_mods, _store = _install_ha_stubs()
        try:
            import importlib

            cc = importlib.import_module("custom_components.esphome_xiaomi_mesh")
            const = importlib.import_module("custom_components.esphome_xiaomi_mesh.const")
            cl_mod = importlib.import_module("custom_components.esphome_xiaomi_mesh.climate")
            ha_ce = sys.modules["homeassistant.config_entries"]
            ha_dr = sys.modules["homeassistant.helpers.device_registry"]
            ha_ar = sys.modules["homeassistant.helpers.area_registry"]

            hass = _FakeHass(asyncio.get_running_loop())
            entry = ha_ce.ConfigEntry(
                "e_hardening",
                {
                    const.CONF_NET_KEY: "00112233445566778899aabbccddeeff",
                    const.CONF_APP_KEY: "ffeeddccbbaa99887766554433221100",
                    const.CONF_IV_INDEX: 0,
                    const.CONF_UNICAST_ADDRESS: 0x7E88,
                    const.CONF_DEVICES: [
                        {
                            "did": "cl_no_off",
                            "name": "Heater Thermostat",
                            "pri_address": 0x0040,
                            "category": "climate",
                        },
                        {
                            "did": "grp_ha",
                            "name": "Group Switch",
                            "pri_address": 0xC001,
                            "category": "switch",
                            "members": ["sw_ha_1"],
                        },
                        {
                            "did": "sw_ha_1",
                            "name": "Hall Sw",
                            "mac": "AA:BB:CC:11:11:01",
                            "pri_address": 0x0041,
                            "category": "switch",
                        },
                    ],
                },
            )
            hass.register_entry(entry)
            self.assertTrue(await cc.async_setup_entry(hass, entry))
            coord = entry.runtime_data
            try:
                # 1. climate.py gates HVACMode.OFF & TURN_ON/TURN_OFF when on_piid is None and "off" absent
                from custom_components.esphome_xiaomi_mesh.mesh._miot_spec import MiotClimateSpec

                no_off_spec = MiotClimateSpec(
                    siid=2,
                    on_piid=None,
                    mode_piid=2,
                    target_temp_piid=3,
                    hvac_modes=((1, "heat"), (2, "cool")),
                )
                dev_cl = coord.mesh.devices_by_did["cl_no_off"]
                ent_cl = cl_mod.XiaomiMeshClimate(coord, dev_cl, clspec=no_off_spec)
                self.assertEqual(ent_cl._attr_hvac_modes, [cl_mod.HVACMode.HEAT, cl_mod.HVACMode.COOL])
                self.assertEqual(ent_cl._attr_supported_features & cl_mod.ClimateEntityFeature.TURN_ON, 0)
                self.assertEqual(ent_cl._attr_supported_features & cl_mod.ClimateEntityFeature.TURN_OFF, 0)

                # 2. Group member_dids aggregation on coordinator
                coord.mesh.devices_by_did["sw_ha_1"].last_values[(2, 1)] = True
                coord._sync_group_state_from_member("sw_ha_1", time.monotonic())
                self.assertTrue(coord.mesh.devices_by_did["grp_ha"].last_values.get((2, 1)))

                # 3. Official ("esphome", hex_mac) DeviceRegistry identifier room resolution + ambiguity guard
                area_reg = ha_ar.async_get(hass)
                area_reg.areas["a_bed"] = SimpleNamespace(id="a_bed", name="主卧")
                area_reg.areas["a_bath"] = SimpleNamespace(id="a_bath", name="次卫")
                dev_reg = ha_dr.async_get(hass)
                dev_reg.devices["esp_bed"] = SimpleNamespace(
                    id="esp_bed",
                    area_id="a_bed",
                    connections=set(),
                    identifiers={("esphome", "aabbccddeeff")},
                    name="esp_proxy_bed",
                    name_by_user=None,
                )
                dev_reg.devices["esp_amb1"] = SimpleNamespace(
                    id="esp_amb1",
                    area_id="a_bed",
                    connections=set(),
                    identifiers={("esphome", "shared_name")},
                    name="Duplicate",
                    name_by_user=None,
                )
                dev_reg.devices["esp_amb2"] = SimpleNamespace(
                    id="esp_amb2",
                    area_id="a_bath",
                    connections=set(),
                    identifiers={("esphome", "shared_name")},
                    name="Duplicate",
                    name_by_user=None,
                )
                coord._ha_source_rssi["AA:BB:CC:DD:EE:FF"] = {"AA:BB:CC:DD:EE:FF": -45.0}
                ctx = coord._collect_room_context()
                self.assertEqual(ctx[0].get("AA:BB:CC:DD:EE:FF"), "主卧")
                pred = coord._predict_with_ctx(ctx, did="x", mac="11:22:33:44:55:66", fallback_proxy="AA:BB:CC:DD:EE:FF", fallback_rssi=-45)
                self.assertIsNotNone(pred)
                assert pred is not None
                self.assertEqual(pred[0], "主卧")
            finally:
                await cc.async_unload_entry(hass, entry)
        finally:
            _restore_modules(saved_mods)

    def test_proxy_room_aliases_casefold_and_tie_guard(self) -> None:
        peers = [
            PeerRoomSample(key="s1", room="living room", proxy_rssi={"esp_hall": -44.0}),
        ]
        inferred = infer_proxy_room_from_peers("esp_hall", peers, known_rooms=["Living Room", "Bedroom"])
        self.assertIsNotNone(inferred)
        assert inferred is not None
        self.assertEqual(inferred[0], "Living Room")

        tied_peers = [
            PeerRoomSample(key="s1", room="Living Room", proxy_rssi={"esp_hall": -45.0}),
            PeerRoomSample(key="s2", room="Bedroom", proxy_rssi={"esp_hall": -45.0}),
        ]
        self.assertIsNone(infer_proxy_room_from_peers(["esp_hall"], tied_peers))

    async def test_bundle_members_roundtrip_local_ble_waiter_and_post_zip(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            cfg_path = pathlib.Path(td) / "config.json"
            ks = KeyStore(cfg_path)
            ks.generate_offline_mesh(force=True)
            ks.upsert_mesh_device({"did": "sw_a", "name": "Sw A", "pri_address": 0x0010, "category": "switch"})
            ks.upsert_mesh_device({"did": "sw_b", "name": "Sw B", "pri_address": 0x0011, "category": "switch"})
            ks.upsert_mesh_device(
                {"did": "grp_rt", "name": "Group RT", "pri_address": 0xC002, "category": "light", "members": ["sw_a", "sw_b"]}
            )
            # Null members on partial upsert preserves existing members
            ks.upsert_mesh_device({"did": "grp_rt", "name": "Group RT 2", "pri_address": 0xC002, "members": None})
            by_did = {d.did: d for d in ks.mesh_devices()}
            self.assertEqual(by_did["grp_rt"].member_dids, ("sw_a", "sw_b"))

            bundle = ks.export_bundle()
            grp_items = [d for d in bundle["mesh"]["devices"] if d["did"] == "grp_rt"]
            self.assertEqual(grp_items[0]["members"], ["sw_a", "sw_b"])
            ks2 = KeyStore(pathlib.Path(td) / "config2.json")
            ks2.import_bundle(bundle)
            self.assertEqual({d.did: d for d in ks2.mesh_devices()}["grp_rt"].member_dids, ("sw_a", "sw_b"))

            # local_ble cfg_* event wakes app.pool.wait_mesh_event
            app = BridgeApp(cfg_path)
            loop = asyncio.get_running_loop()
            waiter_task = asyncio.create_task(app.pool.wait_mesh_event("cfg_appkey_status", src=0x0010, timeout=2.0))
            await asyncio.sleep(0)
            app._on_mesh_event({"kind": "cfg_appkey_status", "src": 0x0010, "status": 0, "proxy": "local_ble"})
            evt = await waiter_task
            self.assertIsNotNone(evt)
            assert evt is not None
            self.assertEqual(evt["status"], 0)

            # POST /api/deploy/xiaomi_mesh_adv.zip includes secrets securely, GET omits them, invalid ints -> 400
            server = create_web_server(app, loop, "127.0.0.1", 0)
            port = server.server_address[1]
            start_web_thread(server)
            base = f"http://127.0.0.1:{port}"
            try:
                def _post(path: str, payload: dict) -> tuple[int, bytes]:
                    req = urllib.request.Request(
                        base + path,
                        data=json.dumps(payload).encode("utf-8"),
                        method="POST",
                        headers={
                            "Content-Type": "application/json",
                            "Authorization": f"Bearer {server.auth_token}",
                        },
                    )
                    with urllib.request.urlopen(req, timeout=5.0) as resp:
                        return resp.status, resp.read()

                def _get(path: str) -> bytes:
                    req = urllib.request.Request(
                        base + path,
                        headers={"Authorization": f"Bearer {server.auth_token}"},
                    )
                    with urllib.request.urlopen(req, timeout=5.0) as resp:
                        return resp.read()

                code, post_zip = await asyncio.to_thread(
                    _post,
                    "/api/deploy/xiaomi_mesh_adv.zip",
                    {
                        "node_name": "hall-adv",
                        "wifi_ssid": "MyWiFi",
                        "wifi_password": "pw$1",
                        "api_key": "k$y",
                        "ota_password": "ota$p",
                    },
                )
                self.assertEqual(code, 200)
                with zipfile.ZipFile(io.BytesIO(post_zip)) as zf:
                    yaml_txt = zf.read("hall-adv.yaml").decode("utf-8")
                    self.assertIn("MyWiFi", yaml_txt)
                    self.assertIn("pw$$1", yaml_txt)
                    self.assertIn("ota$$p", yaml_txt)

                get_zip = await asyncio.to_thread(
                    _get,
                    "/api/deploy/xiaomi_mesh_adv.zip?include_yaml=1&node_name=hall-adv&wifi_password=leak&api_key=leak&ota_password=leak",
                )
                with zipfile.ZipFile(io.BytesIO(get_zip)) as zf:
                    yaml_get = zf.read("hall-adv.yaml").decode("utf-8")
                    self.assertNotIn("leak", yaml_get)

                with self.assertRaises(urllib.error.HTTPError) as ctx_err:
                    await asyncio.to_thread(_post, "/api/proxies", {"host": "127.0.0.1", "port": "not-an-int"})
                self.assertEqual(ctx_err.exception.code, 400)

                # UI template renders batchBanner inside 'devices' tab and keeps secrets out of zipEl.href
                dev_block = _INDEX_HTML.split("if(tabKey === 'devices'){", 1)[1].split("if(tabKey ===", 1)[0]
                self.assertIn("batchSaveBanner", dev_block)
                zip_js = _INDEX_HTML.split("const zipEl = $('btnDownloadAdvZip');", 1)[1].split("zipEl.href", 1)[1][:120]
                self.assertNotIn("wifi_password", zip_js)
                self.assertNotIn("ota_password", zip_js)
                self.assertNotIn("api_key", zip_js)
            finally:
                server.shutdown()
                server.server_close()


if __name__ == "__main__":
    unittest.main()
