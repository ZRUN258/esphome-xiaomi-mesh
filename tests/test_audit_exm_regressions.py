"""Focused regression tests for Round 2 ESPHome Xiaomi Mesh audit findings (EXM-01..08)."""
from __future__ import annotations

import asyncio
import base64
import http.client
import importlib
import json
import socket
import sys
import tempfile
import time
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock, patch

from tests.test_hacs_integration import _FakeHass, _install_ha_stubs, _restore_modules
from xiaomi_mesh.app import BridgeApp
from xiaomi_mesh.ble_proxy_server import EspHomeProxyServer
from xiaomi_mesh.key_store import KeyStore
from xiaomi_mesh.mesh_crypto import MeshDevice, MeshEngine, find_device_routing_conflicts
from xiaomi_mesh.web_ui import create_web_server, start_web_thread

_REPO_ROOT = Path(__file__).resolve().parent.parent


class _DummyProxyBackend:
    adapter_mac = "AA:BB:CC:DD:EE:FF"
    supports_adv_tx = False
    connections_limit = 3

    @property
    def allocated_addresses(self) -> list[int]:
        return []

    async def start(self, **_kw) -> None:
        return None

    async def stop(self) -> None:
        return None


class TestAuditExmStandAlone(unittest.IsolatedAsyncioTestCase):
    """Tests for EXM-01, EXM-02, EXM-03, and EXM-06 (MeshEngine)."""

    async def test_exm01_web_ui_default_loopback_and_mandatory_auth(self) -> None:
        # Add-on defaults and KeyStore defaults
        addon_cfg = (_REPO_ROOT / "addon" / "config.yaml").read_text(encoding="utf-8")
        self.assertNotIn('webui:', addon_cfg)
        self.assertIn("allow_lan_access: false", addon_cfg)
        addon_run = (_REPO_ROOT / "addon" / "run.sh").read_text(encoding="utf-8")
        self.assertIn('WEB_HOST="0.0.0.0"', addon_run)
        self.assertIn("EXM_WEB_ALLOW_LAN", addon_run)
        self.assertIn("EXM_WEB_TOKEN", addon_run)

        with tempfile.TemporaryDirectory() as td:
            ks = KeyStore(Path(td) / "config.json")
            self.assertEqual(ks.config["web"]["host"], "127.0.0.1")
            ks.config["web"]["auth_token"] = "super-secret-token"
            red = ks.redacted_config()
            self.assertNotIn("auth_token", red["web"])
            self.assertTrue(red["web"]["has_auth_token"])

            app = BridgeApp(Path(td) / "app.json")
            loop = asyncio.get_running_loop()
            server = create_web_server(app, loop, "127.0.0.1", 0, auth_token="tok-exm01")
            port = int(server.server_address[1])
            start_web_thread(server)

            def _raw(method: str, path: str, headers: dict[str, str] | None = None, body: bytes | None = None):
                conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5.0)
                try:
                    conn.request(method, path, body=body, headers=headers or {})
                    resp = conn.getresponse()
                    return resp.status, {k.lower(): v for k, v in resp.getheaders()}, resp.read()
                finally:
                    conn.close()

            try:
                # Requests without Origin/Sec-Fetch-Site and without auth MUST be denied (401)
                for method, path, hdrs, body in (
                    ("GET", "/api/status", {}, None),
                    ("GET", "/api/events", {}, None),
                    ("GET", "/api/export?include_secrets=true", {}, None),
                    ("GET", "/api/discover/esphome", {}, None),
                    ("POST", "/api/export", {"Content-Type": "application/json"}, b'{"include_secrets":true}'),
                    ("POST", "/api/mesh/generate", {"Content-Type": "application/json"}, b"{}"),
                    ("DELETE", "/api/proxies", {"Content-Type": "application/json"}, b'{"host":"1.2.3.4"}'),
                ):
                    code, _rh, _rb = await asyncio.to_thread(_raw, method, path, hdrs, body)
                    self.assertEqual(code, 401, f"{method} {path} unexpectedly returned {code}")

                # Wrong bearer token -> 401
                code, _rh, _rb = await asyncio.to_thread(
                    _raw, "GET", "/api/status", {"Authorization": "Bearer wrong-token"}
                )
                self.assertEqual(code, 401)

                # Authenticated GET /api/export is disabled (405)
                code, _rh, _rb = await asyncio.to_thread(
                    _raw,
                    "GET",
                    "/api/export?include_secrets=true",
                    {"Authorization": "Bearer tok-exm01"},
                )
                self.assertEqual(code, 405)

                # Session exchange sets HttpOnly; SameSite=Strict cookie and unlocks /api/status
                code, rh, _rb = await asyncio.to_thread(
                    _raw,
                    "POST",
                    "/api/auth/session",
                    {"Content-Type": "application/json"},
                    b'{"token":"tok-exm01"}',
                )
                self.assertEqual(code, 200)
                set_cookie = rh.get("set-cookie", "")
                self.assertIn("HttpOnly", set_cookie)
                self.assertIn("SameSite=Strict", set_cookie)
                cookie_pair = set_cookie.split(";", 1)[0]
                code, _rh, _rb = await asyncio.to_thread(_raw, "GET", "/api/status", {"Cookie": cookie_pair})
                self.assertEqual(code, 200)

                # Authenticated POST /api/export succeeds
                code, _rh, rb = await asyncio.to_thread(
                    _raw,
                    "POST",
                    "/api/export",
                    {"Content-Type": "application/json", "Authorization": "Bearer tok-exm01"},
                    b'{"include_secrets":false}',
                )
                self.assertEqual(code, 200)
                self.assertTrue(json.loads(rb.decode("utf-8"))["ok"])
            finally:
                await asyncio.to_thread(server.shutdown)
                server.server_close()

    async def test_exm02_proxy_only_refuses_non_loopback_without_psk_and_limits_clients(self) -> None:
        compose = (_REPO_ROOT / "docker-compose.proxy.yml").read_text(encoding="utf-8")
        self.assertIn("EXM_PROXY_PSK=${EXM_PROXY_PSK:?", compose)

        backend = _DummyProxyBackend()
        with self.assertRaises(ValueError):
            EspHomeProxyServer(backend, host="0.0.0.0", port=0, noise_psk="", advertise_mdns=False)

        # Explicit auto-generation produces a valid 32-byte Base64 Noise PSK
        srv_auto = EspHomeProxyServer(
            backend,
            host="0.0.0.0",
            port=0,
            noise_psk="",
            auto_generate_psk=True,
            advertise_mdns=False,
        )
        self.assertTrue(srv_auto.auto_generated_psk)
        self.assertEqual(len(base64.b64decode(srv_auto.noise_psk)), 32)
        self.assertIsNotNone(srv_auto._noise_psk_bytes)

        # Loopback works without PSK and enforces per-client limits
        srv = EspHomeProxyServer(
            backend,
            host="127.0.0.1",
            port=0,
            noise_psk="",
            advertise_mdns=False,
            max_clients=4,
            max_clients_per_ip=2,
        )
        port = await srv.start()
        conns: list[tuple[asyncio.StreamReader, asyncio.StreamWriter]] = []
        try:
            for _ in range(2):
                conns.append(await asyncio.open_connection("127.0.0.1", port))
            await asyncio.sleep(0.05)
            self.assertEqual(len(srv._sessions), 2)

            r3, w3 = await asyncio.open_connection("127.0.0.1", port)
            data = await asyncio.wait_for(r3.read(16), timeout=2.0)
            self.assertEqual(data, b"")
            self.assertGreaterEqual(srv.rejected_clients, 1)
            w3.close()
            await w3.wait_closed()
        finally:
            for _r, w in conns:
                w.close()
                await w.wait_closed()
            await srv.stop()

    async def test_exm03_web_ui_bounded_pool_per_peer_cap_and_slow_client_timeout(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            app = BridgeApp(Path(td) / "config.json")
            loop = asyncio.get_running_loop()
            server = create_web_server(
                app,
                loop,
                "127.0.0.1",
                0,
                auth_token="tok-exm03",
                max_workers=4,
                max_per_peer=2,
                request_timeout=0.35,
                request_deadline=0.5,
            )
            self.assertEqual(server._executor._max_workers, 4)
            port = int(server.server_address[1])
            start_web_thread(server)

            def _slow_header_client() -> bytes:
                with socket.create_connection(("127.0.0.1", port), timeout=3.0) as s:
                    s.sendall(b"GET /api/status HTTP/1.1\r\nHost: 127.0.0.1\r\n")
                    return s.recv(512)

            def _slow_chunk_client() -> bytes:
                with socket.create_connection(("127.0.0.1", port), timeout=3.0) as s:
                    s.sendall(
                        b"POST /api/mesh/generate HTTP/1.1\r\n"
                        b"Host: 127.0.0.1\r\n"
                        b"Authorization: Bearer tok-exm03\r\n"
                        b"Content-Type: application/json\r\n"
                        b"Transfer-Encoding: chunked\r\n\r\n"
                        b"10\r\n"
                    )
                    return s.recv(512)

            try:
                # Stalled header & chunked reads time out promptly instead of pinning threads forever
                t0 = time.monotonic()
                hdr_resp = await asyncio.to_thread(_slow_header_client)
                self.assertLess(time.monotonic() - t0, 1.5)
                self.assertTrue(hdr_resp == b"" or b"408" in hdr_resp)
                t1 = time.monotonic()
                chk_resp = await asyncio.to_thread(_slow_chunk_client)
                self.assertLess(time.monotonic() - t1, 1.5)
                self.assertIn(b"408", chk_resp)

                # Per-peer cap rejects 3rd concurrent connection with 503
                s1 = socket.create_connection(("127.0.0.1", port), timeout=3.0)
                s2 = socket.create_connection(("127.0.0.1", port), timeout=3.0)
                try:
                    await asyncio.sleep(0.05)
                    with socket.create_connection(("127.0.0.1", port), timeout=2.0) as s3:
                        resp3 = await asyncio.to_thread(s3.recv, 512)
                    self.assertIn(b"503", resp3)
                    self.assertGreaterEqual(server.rejected_connections, 1)
                finally:
                    s1.close()
                    s2.close()
            finally:
                await asyncio.to_thread(server.shutdown)
                server.server_close()

    async def test_exm06_mesh_engine_rejects_overlapping_saved_spans(self) -> None:
        eng = MeshEngine()
        d1 = MeshDevice(did="dev_a", name="A", mac="AA:BB:CC:00:00:01", pri_address=0x0010, ele_num=2, saved=True)
        d2 = MeshDevice(did="dev_b", name="B", mac="AA:BB:CC:00:00:02", pri_address=0x0011, ele_num=1, saved=True)
        eng.register_device(d1)
        with self.assertRaises(ValueError):
            eng.register_device(d2)
        # Original mapping for 0x0011 remains intact (not silently overwritten)
        self.assertIs(eng.addr_to_dev[0x0011][0], d1)
        conflicts = find_device_routing_conflicts([d1, d2])
        self.assertTrue(any("0x0011" in c for c in conflicts))


class TestAuditExmHacs(unittest.IsolatedAsyncioTestCase):
    """Tests for EXM-04, EXM-05, EXM-06 (bundle/coordinator), EXM-07, and EXM-08."""

    def setUp(self) -> None:
        self._saved_mods, self._ir_issues = _install_ha_stubs()

    def tearDown(self) -> None:
        _restore_modules(self._saved_mods)

    async def test_exm04_duplicate_controller_entry_rejected(self) -> None:
        cf_mod = importlib.import_module("custom_components.esphome_xiaomi_mesh.config_flow")
        coord_mod = importlib.import_module("custom_components.esphome_xiaomi_mesh.core.coordinator")
        const = importlib.import_module("custom_components.esphome_xiaomi_mesh.const")
        ha_ce = sys.modules["homeassistant.config_entries"]
        ha_exc = sys.modules["homeassistant.exceptions"]

        nk = "11" * 16
        ak = "22" * 16
        hass = _FakeHass(asyncio.get_running_loop())
        existing = ha_ce.ConfigEntry(
            "entry_existing",
            {
                const.CONF_NET_KEY: nk,
                const.CONF_APP_KEY: ak,
                const.CONF_UNICAST_ADDRESS: 0x7E88,
            },
        )
        hass._entries[existing.entry_id] = existing

        # Setup flow aborts on duplicate (network_id, controller_address)
        flow = cf_mod.EspHomeXiaomiMeshConfigFlow()
        flow.hass = hass
        res = await flow.async_step_user(
            {
                const.CONF_NET_KEY: nk,
                const.CONF_APP_KEY: ak,
                const.CONF_UNICAST_ADDRESS: "0x7E88",
            }
        )
        self.assertEqual(res["type"], "abort")
        self.assertEqual(res["reason"], "already_configured")

        # QR import flow aborts on duplicate
        qr_flow = cf_mod.EspHomeXiaomiMeshConfigFlow()
        qr_flow.hass = hass
        with patch.object(
            cf_mod,
            "_handle_qr_step",
            new=AsyncMock(
                return_value=(
                    {"net_key": nk, "app_key": ak, "unicast_address": 0x7E88, "devices": [], "mibeacon": []},
                    "",
                    "cn",
                    None,
                    {},
                    "",
                    {},
                )
            ),
        ):
            qr_res = await qr_flow.async_step_cloud_qr({"rescan": False})
        self.assertEqual(qr_res["type"], "abort")
        self.assertEqual(qr_res["reason"], "already_configured")

        # Duplicate entry fails reconfigure abort
        dup = ha_ce.ConfigEntry(
            "entry_dup",
            {
                const.CONF_NET_KEY: nk,
                const.CONF_APP_KEY: ak,
                const.CONF_UNICAST_ADDRESS: 0x7E88,
            },
        )
        hass._entries[dup.entry_id] = dup
        reconf = cf_mod.EspHomeXiaomiMeshConfigFlow()
        reconf.hass = hass
        reconf._get_reconfigure_entry = lambda: dup  # type: ignore[method-assign]
        rec_res = await reconf.async_step_reconfigure(None)
        self.assertEqual(rec_res["type"], "abort")
        self.assertEqual(rec_res["reason"], "already_configured")

        # update_keys rejects switching to another entry's (network_id, controller_address)
        other = ha_ce.ConfigEntry(
            "entry_other",
            {
                const.CONF_NET_KEY: nk,
                const.CONF_APP_KEY: ak,
                const.CONF_UNICAST_ADDRESS: 0x7E89,
            },
        )
        hass._entries[other.entry_id] = other
        opt = cf_mod.EspHomeXiaomiMeshConfigFlow.async_get_options_flow(other)
        opt.hass = hass
        opt.handler = other.entry_id
        upd_res = await opt.async_step_update_keys({const.CONF_UNICAST_ADDRESS: "0x7E88"})
        self.assertEqual(upd_res["type"], "form")
        self.assertEqual(upd_res["errors"]["base"], "address_conflict")

        # Coordinator async_start raises ConfigEntryError before startup
        coord = coord_mod.XiaomiMeshCoordinator(hass, dup)
        with self.assertRaises(ha_exc.ConfigEntryError):
            await coord.async_start()

    async def test_exm05_provisional_device_and_dev_key_persisted_before_config(self) -> None:
        coord_mod = importlib.import_module("custom_components.esphome_xiaomi_mesh.core.coordinator")
        prov_mod = importlib.import_module("custom_components.esphome_xiaomi_mesh.mesh._mesh_provisioner")
        const = importlib.import_module("custom_components.esphome_xiaomi_mesh.const")
        ha_ce = sys.modules["homeassistant.config_entries"]

        hass = _FakeHass(asyncio.get_running_loop())
        entry = ha_ce.ConfigEntry(
            "entry_exm05",
            {
                const.CONF_NET_KEY: "00" * 16,
                const.CONF_APP_KEY: "11" * 16,
                const.CONF_UNICAST_ADDRESS: 0x7E88,
                const.CONF_DEVICES: [],
            },
        )
        coord = coord_mod.XiaomiMeshCoordinator(hass, entry)
        coord.pool._running = True  # type: ignore[attr-defined]
        dkey_bytes = bytes.fromhex("aabbccddeeff00112233445566778899")
        fake_res = prov_mod.ProvisioningResult(
            pri_address=0x0025,
            ele_num=2,
            device_key=dkey_bytes,
        )
        saved_fsync: list[bool] = []

        async def _fake_save_runtime(*, fsync: bool = False) -> None:
            saved_fsync.append(fsync)

        coord.pool.provision_pb_gatt = AsyncMock(return_value=fake_res)  # type: ignore[method-assign]
        coord.async_save_runtime_state = _fake_save_runtime  # type: ignore[method-assign]

        # Phase 1: GATT reconnect after Provisioning Complete fails -> DeviceKey MUST already be persisted!
        coord.async_ensure_gatt_connected = AsyncMock(return_value=False)  # type: ignore[method-assign]
        res1 = await coord.async_provision_sig_device(
            "AA:BB:CC:11:22:33",
            pri_address=0x0025,
            category="switch",
            name="Hall Dimmer",
        )
        self.assertFalse(res1["configured"])
        self.assertTrue(saved_fsync and saved_fsync[0] is True)
        devs1 = entry.data[const.CONF_DEVICES]
        self.assertEqual(len(devs1), 1)
        self.assertEqual(devs1[0]["dev_key"], dkey_bytes.hex())
        self.assertEqual(devs1[0]["name"], "Hall Dimmer")
        self.assertTrue(devs1[0].get("provisioning_pending"))

        # Phase 2: Model configuration succeeds -> recovery marker cleared
        coord.async_ensure_gatt_connected = AsyncMock(return_value=True)  # type: ignore[method-assign]
        with patch.object(
            coord_mod,
            "configure_provisioned_node",
            new=AsyncMock(return_value={"configured": True, "inferred_category": "light", "ele_num": 1}),
        ):
            res2 = await coord.async_provision_sig_device(
                "AA:BB:CC:11:22:33",
                pri_address=0x0025,
                category="switch",
                name="Hall Dimmer",
            )
        self.assertTrue(res2["configured"])
        devs2 = entry.data[const.CONF_DEVICES]
        self.assertEqual(len(devs2), 1)
        self.assertEqual(devs2[0]["category"], "light")
        self.assertNotIn("provisioning_pending", devs2[0])

    async def test_exm06_bundle_and_coordinator_reject_conflicts_with_repair_issue(self) -> None:
        bundle_mod = importlib.import_module("custom_components.esphome_xiaomi_mesh.core._bundle")
        coord_mod = importlib.import_module("custom_components.esphome_xiaomi_mesh.core.coordinator")
        const = importlib.import_module("custom_components.esphome_xiaomi_mesh.const")
        ha_ce = sys.modules["homeassistant.config_entries"]
        ha_exc = sys.modules["homeassistant.exceptions"]
        ha_ir = sys.modules["homeassistant.helpers.issue_registry"]

        # Overlapping unicast span in bundle rejected
        with self.assertRaises(ValueError):
            bundle_mod.parse_bundle_dict(
                {
                    "devices": [
                        {"did": "d1", "pri_address": 0x0010, "ele_num": 2},
                        {"did": "d2", "pri_address": 0x0011, "ele_num": 1},
                    ]
                }
            )
        # Duplicate DID rejected
        with self.assertRaises(ValueError):
            bundle_mod.parse_bundle_dict(
                {
                    "devices": [
                        {"did": "same", "pri_address": 0x0010, "ele_num": 1},
                        {"did": "same", "pri_address": 0x0020, "ele_num": 1},
                    ]
                }
            )
        # Duplicate MAC rejected
        with self.assertRaises(ValueError):
            bundle_mod.parse_bundle_dict(
                {
                    "devices": [
                        {"did": "d1", "mac": "aa:bb:cc:11:22:33", "pri_address": 0x0010},
                        {"did": "d2", "mac": "AA:BB:CC:11:22:33", "pri_address": 0x0020},
                    ]
                }
            )

        # Coordinator fails setup and registers a repair issue
        hass = _FakeHass(asyncio.get_running_loop())
        entry = ha_ce.ConfigEntry(
            "entry_conflict",
            {
                const.CONF_NET_KEY: "00" * 16,
                const.CONF_APP_KEY: "11" * 16,
                const.CONF_DEVICES: [
                    {"did": "d1", "pri_address": 0x0010, "ele_num": 2},
                    {"did": "d2", "pri_address": 0x0011, "ele_num": 1},
                ],
            },
        )
        with self.assertRaises(ha_exc.ConfigEntryError):
            coord_mod.XiaomiMeshCoordinator(hass, entry)
        self.assertIn((const.DOMAIN, f"routing_conflict_{entry.entry_id}"), ha_ir._issues)

    async def test_exm07_mibeacon_button_device_trigger_uses_real_entity_capabilities(self) -> None:
        ev_mod = importlib.import_module("custom_components.esphome_xiaomi_mesh.event")
        dt_mod = importlib.import_module("custom_components.esphome_xiaomi_mesh.device_trigger")
        const = importlib.import_module("custom_components.esphome_xiaomi_mesh.const")
        ha_er = sys.modules["homeassistant.helpers.entity_registry"]
        ha_hev = sys.modules["homeassistant.helpers.event"]

        hass = _FakeHass(asyncio.get_running_loop())
        fake_coord = SimpleNamespace(mibeacon_keys={"AA:BB:CC:44:55:66": {"room": ""}})
        real_entity = ev_mod.XiaomiMiBeaconButtonEventEntity(
            fake_coord,
            "AA:BB:CC:44:55:66",
            "Mi Wireless Switch",
        )
        reg = ha_er.async_get(hass)
        reg.entries.append(
            SimpleNamespace(
                id="mb_btn_uuid",
                entity_id="event.mi_wireless_switch_button",
                device_id="mb_dev_1",
                domain="event",
                platform=const.DOMAIN,
                device_class="button",
                original_device_class="button",
                capabilities={"event_types": list(real_entity._attr_event_types)},
            )
        )

        triggers = await dt_mod.async_get_triggers(hass, "mb_dev_1")
        trigger_types = [t["type"] for t in triggers]
        self.assertEqual(trigger_types, ["event_triggered", "single", "double", "long"])

        # Both native ("single") and alias ("click") triggers fire on actual "single" event
        for trig_type, ev_slug in (("single", "single"), ("click", "single"), ("double_click", "double"), ("long_press", "long")):
            fired: list[dict] = []
            unsub = await dt_mod.async_attach_trigger(
                hass,
                {
                    "platform": "device",
                    "domain": const.DOMAIN,
                    "device_id": "mb_dev_1",
                    "entity_id": "mb_btn_uuid",
                    "type": trig_type,
                },
                lambda data, _ctx=None: fired.append(data),
                {"trigger_data": {"id": trig_type}},
            )
            cb = ha_hev._listeners["event.mi_wireless_switch_button"][-1]
            cb(
                SimpleNamespace(
                    data={
                        "entity_id": "event.mi_wireless_switch_button",
                        "old_state": SimpleNamespace(state="2026-01-01T00:00:00", attributes={}),
                        "new_state": SimpleNamespace(state="2026-01-01T00:00:01", attributes={"event_type": ev_slug}),
                    },
                    context=None,
                )
            )
            self.assertEqual(len(fired), 1, f"Trigger {trig_type!r} did not fire for event {ev_slug!r}")
            unsub()

    async def test_exm08_no_spurious_occupancy_and_no_global_2_1_reservation(self) -> None:
        bs_mod = importlib.import_module("custom_components.esphome_xiaomi_mesh.binary_sensor")
        sn_mod = importlib.import_module("custom_components.esphome_xiaomi_mesh.sensor")
        coord_mod = importlib.import_module("custom_components.esphome_xiaomi_mesh.core.coordinator")
        const = importlib.import_module("custom_components.esphome_xiaomi_mesh.const")
        ha_ce = sys.modules["homeassistant.config_entries"]

        hass = _FakeHass(asyncio.get_running_loop())
        entry = ha_ce.ConfigEntry(
            "entry_exm08",
            {
                const.CONF_NET_KEY: "00" * 16,
                const.CONF_APP_KEY: "11" * 16,
                const.CONF_DEVICES: [
                    {
                        "did": "temp_unknown",
                        "name": "Mystery Env Sensor",
                        "pri_address": 0x0040,
                        "category": "sensor",
                        "urn": "urn:miot-spec-v2:device:temperature-humidity-sensor:0000A00A:test-th:1",
                    },
                    {
                        "did": "occ_real",
                        "name": "Hall Presence",
                        "pri_address": 0x0041,
                        "category": "sensor",
                        "model": "linp.sensor_occupy.es1",
                    },
                ],
            },
        )
        coord = coord_mod.XiaomiMeshCoordinator(hass, entry)
        entry.runtime_data = coord
        coord.mesh.devices_by_did["temp_unknown"].last_values[(2, 1)] = 23.5
        coord.mesh.devices_by_did["occ_real"].last_values[(2, 1)] = True

        bs_entities: list = []
        await bs_mod.async_setup_entry(hass, entry, bs_entities.extend)
        occ_dids = [e._did for e in bs_entities if isinstance(e, bs_mod.XiaomiMeshOccupancyBinarySensor)]
        self.assertEqual(occ_dids, ["occ_real"])

        sn_entities: list = []
        await sn_mod.async_setup_entry(hass, entry, sn_entities.extend)
        prop_2_1_dids = [
            e._did
            for e in sn_entities
            if isinstance(e, sn_mod.XiaomiMeshPropertySensor) and (e._siid, e._piid) == (2, 1)
        ]
        self.assertIn("temp_unknown", prop_2_1_dids)
        self.assertNotIn("occ_real", prop_2_1_dids)


if __name__ == "__main__":
    unittest.main()
