"""Regression tests for v1.1.9 audit fixes (EXM-01..05)."""
from __future__ import annotations

import asyncio
import http.client
import importlib
import json
import os
import stat
import struct
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from tests.test_hacs_integration import _FakeHass, _install_ha_stubs, _restore_modules
from xiaomi_mesh import mesh_crypto as rt_mc
from xiaomi_mesh import mibeacon as rt_mb
from xiaomi_mesh.app import BridgeApp
from xiaomi_mesh.key_store import KeyStore
from xiaomi_mesh.web_ui import _INDEX_HTML, create_web_server, start_web_thread

_REPO_ROOT = Path(__file__).resolve().parent.parent


class TestExm01WebAuthBootstrap(unittest.IsolatedAsyncioTestCase):
    """EXM-01: Persistent 0600 token file, verified HA Ingress trust, and UI login dialog."""

    async def test_persisted_token_file_0600_and_restart_reuse(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            cfg_path = Path(td) / "config.json"
            app = BridgeApp(cfg_path)
            loop = asyncio.get_running_loop()
            with patch.dict(os.environ, {}, clear=False):
                os.environ.pop("EXM_WEB_TOKEN", None)
                os.environ.pop("EXM_WEB_TOKEN_FILE", None)
                srv1 = create_web_server(app, loop, "127.0.0.1", 0)
                try:
                    tok_path = srv1.auth_token_path
                    self.assertIsNotNone(tok_path)
                    assert tok_path is not None
                    self.assertTrue(tok_path.exists())
                    self.assertEqual(stat.S_IMODE(os.stat(tok_path).st_mode), 0o600)
                    tok1 = srv1.auth_token
                    self.assertEqual(tok_path.read_text(encoding="utf-8").strip(), tok1)
                    # Persisted in dedicated file, not silently stuffed into unpersisted config dict
                    self.assertEqual(app.store.config["web"].get("auth_token", ""), "")
                finally:
                    srv1.server_close()

                # Restarting reuses the persisted token
                srv2 = create_web_server(app, loop, "127.0.0.1", 0)
                try:
                    self.assertEqual(srv2.auth_token, tok1)
                finally:
                    srv2.server_close()

    async def test_ingress_trust_rejects_spoofed_header_and_accepts_trusted_proxy(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            app = BridgeApp(Path(td) / "config.json")
            loop = asyncio.get_running_loop()
            srv = create_web_server(app, loop, "127.0.0.1", 0, auth_token="secret-tok")
            port = int(srv.server_address[1])
            start_web_thread(srv)

            def _get(path: str, headers: dict[str, str]) -> int:
                conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5.0)
                try:
                    conn.request("GET", path, headers=headers)
                    resp = conn.getresponse()
                    resp.read()
                    return resp.status
                finally:
                    conn.close()

            try:
                # Default trusted proxy is 172.30.32.2 only (never 127.0.0.1)
                self.assertTrue(srv.is_trusted_ingress_request("172.30.32.2", "/api/hassio_ingress/abc"))
                self.assertTrue(srv.is_trusted_ingress_request("::ffff:172.30.32.2", "/api/hassio_ingress/abc"))
                self.assertFalse(srv.is_trusted_ingress_request("172.30.32.2", ""))
                self.assertFalse(srv.is_trusted_ingress_request("172.30.32.2", "relative/path"))
                self.assertFalse(srv.is_trusted_ingress_request("127.0.0.1", "/api/hassio_ingress/abc"))
                self.assertFalse(srv.is_trusted_ingress_request("10.0.0.5", "/api/hassio_ingress/abc"))

                # Real HTTP request from 127.0.0.1 spoofing X-Ingress-Path MUST get 401
                code = await asyncio.to_thread(
                    _get, "/api/status", {"X-Ingress-Path": "/api/hassio_ingress/spoof"}
                )
                self.assertEqual(code, 401)
            finally:
                await asyncio.to_thread(srv.shutdown)
                srv.server_close()

            # Explicit trusted proxy list accepts matching peer WITH X-Ingress-Path, rejects without
            srv_tp = create_web_server(
                app,
                loop,
                "127.0.0.1",
                0,
                auth_token="secret-tok",
                trusted_proxies=["127.0.0.1"],
            )
            port_tp = int(srv_tp.server_address[1])
            start_web_thread(srv_tp)

            def _get_tp(path: str, headers: dict[str, str]) -> int:
                conn = http.client.HTTPConnection("127.0.0.1", port_tp, timeout=5.0)
                try:
                    conn.request("GET", path, headers=headers)
                    resp = conn.getresponse()
                    resp.read()
                    return resp.status
                finally:
                    conn.close()

            try:
                self.assertEqual(await asyncio.to_thread(_get_tp, "/api/status", {}), 401)
                self.assertEqual(
                    await asyncio.to_thread(
                        _get_tp, "/api/status", {"X-Ingress-Path": "/api/hassio_ingress/ok"}
                    ),
                    200,
                )
            finally:
                await asyncio.to_thread(srv_tp.shutdown)
                srv_tp.server_close()

    def test_template_and_addon_bootstrap_markers(self) -> None:
        self.assertIn('id="authDialog"', _INDEX_HTML)
        self.assertIn("api/auth/session", _INDEX_HTML)
        self.assertIn("credentials: 'same-origin'", _INDEX_HTML)
        self.assertIn("_authRetried", _INDEX_HTML)
        addon_run = (_REPO_ROOT / "addon" / "run.sh").read_text(encoding="utf-8")
        self.assertIn("/data/.web_auth_token", addon_run)
        self.assertIn("0o600", addon_run)
        self.assertIn("EXM_WEB_TOKEN_FILE", addon_run)
        self.assertIn("EXM_WEB_ALLOW_LAN", addon_run)
        self.assertIn("EXM_TRUSTED_PROXIES", addon_run)

    async def test_allow_lan_false_allows_loopback_and_trusted_proxy_rejects_lan_peer(self) -> None:
        import socket

        with tempfile.TemporaryDirectory() as td:
            app = BridgeApp(Path(td) / "config.json")
            loop = asyncio.get_running_loop()

            # Environment variable toggles allow_lan
            with patch.dict(os.environ, {"EXM_WEB_ALLOW_LAN": "0"}, clear=False):
                srv_env0 = create_web_server(app, loop, "127.0.0.1", 0, auth_token="secret-tok")
                try:
                    self.assertFalse(srv_env0.allow_lan)
                finally:
                    srv_env0.server_close()

            with patch.dict(os.environ, {"EXM_WEB_ALLOW_LAN": "1"}, clear=False):
                srv_env1 = create_web_server(app, loop, "127.0.0.1", 0, auth_token="secret-tok")
                try:
                    self.assertTrue(srv_env1.allow_lan)
                finally:
                    srv_env1.server_close()

            srv = create_web_server(
                app,
                loop,
                "127.0.0.1",
                0,
                auth_token="secret-tok",
                allow_lan=False,
            )
            port = int(srv.server_address[1])
            start_web_thread(srv)

            def _get(path: str) -> int:
                conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5.0)
                try:
                    conn.request("GET", path)
                    resp = conn.getresponse()
                    resp.read()
                    return resp.status
                finally:
                    conn.close()

            try:
                self.assertTrue(srv.is_allowed_peer("127.0.0.1"))
                self.assertTrue(srv.is_allowed_peer("::1"))
                self.assertTrue(srv.is_allowed_peer("172.30.32.2"))
                self.assertTrue(srv.is_allowed_peer("::ffff:172.30.32.2"))
                self.assertFalse(srv.is_allowed_peer("192.168.1.50"))
                self.assertFalse(srv.is_allowed_peer("10.0.0.5"))
                self.assertFalse(srv.is_allowed_peer(""))

                # Loopback still works (200 HTML, 401 unauthenticated API)
                self.assertEqual(await asyncio.to_thread(_get, "/"), 200)
                self.assertEqual(await asyncio.to_thread(_get, "/api/status"), 401)

                # Non-loopback, non-trusted peer rejected with HTTP 403 at process_request
                s_srv, s_cli = socket.socketpair()
                try:
                    s_cli.settimeout(5.0)
                    s_cli.sendall(b"GET / HTTP/1.1\r\nHost: 192.168.1.10:18090\r\n\r\n")
                    srv.process_request(s_srv, ("192.168.1.50", 54321))
                    raw = b""
                    while True:
                        chunk = s_cli.recv(4096)
                        if not chunk:
                            break
                        raw += chunk
                    text = raw.decode("utf-8", errors="replace")
                    self.assertIn("403 Forbidden", text)
                    self.assertIn("LAN access disabled", text)
                    self.assertNotIn("<html", text.lower())
                finally:
                    s_cli.close()
            finally:
                await asyncio.to_thread(srv.shutdown)
                srv.server_close()


class TestExm02ReservedSpanValidation(unittest.IsolatedAsyncioTestCase):
    """EXM-02: Unified device element-span validation across runtime and HACS."""

    def setUp(self) -> None:
        self._saved_mods, self._ir_issues = _install_ha_stubs()

    def tearDown(self) -> None:
        _restore_modules(self._saved_mods)

    def test_runtime_span_validation_and_key_store(self) -> None:
        # Allowed
        self.assertIsNone(rt_mc.validate_device_unicast_span(0, 1, controller_addr=0x7E88))
        self.assertIsNone(rt_mc.validate_device_unicast_span(0xC000, 1, controller_addr=0x7E88))
        self.assertIsNone(rt_mc.validate_device_unicast_span(0x0010, 4, controller_addr=0x7E88))
        self.assertIsNone(rt_mc.validate_device_unicast_span(0x7EFE, 2, controller_addr=0x7E88))

        # Rejected
        for pri, ele, ctrl in (
            (0x0001, 1, 0x7E88),
            (0x7F00, 1, 0x7E88),
            (0x7EFF, 2, 0x7E88),
            (0x7F50, 1, 0x7E88),
            (0x8000, 1, 0x7E88),
            (0x7E87, 2, 0x7E88),
            (0x0010, 1, 0x0010),
        ):
            self.assertIsNotNone(
                rt_mc.validate_device_unicast_span(pri, ele, controller_addr=ctrl),
                f"Expected rejection for pri=0x{pri:04X} ele={ele} ctrl=0x{ctrl:04X}",
            )

        eng = rt_mc.MeshEngine()
        eng.configure(net_key_hex="00" * 16, app_key_hex="11" * 16, unicast_address=0x7E88)
        for bad_pri, bad_ele in ((0x0001, 1), (0x7F00, 1), (0x7EFF, 2), (0x7E88, 1)):
            with self.assertRaises(ValueError):
                eng.register_device(
                    rt_mc.MeshDevice(did=f"bad_{bad_pri:04x}", name="Bad", pri_address=bad_pri, ele_num=bad_ele, saved=True)
                )

        with tempfile.TemporaryDirectory() as td:
            ks = KeyStore(Path(td) / "config.json")
            ks.generate_offline_mesh()
            with self.assertRaises(ValueError):
                ks.upsert_mesh_device({"name": "Reserved", "pri_address": 0x7F00})
            with self.assertRaises(ValueError):
                ks.upsert_mesh_device({"name": "CrossesReserved", "pri_address": 0x7EFF, "ele_num": 2})
            with self.assertRaises(ValueError):
                ks.import_bundle({"devices": [{"did": "d_res", "pri_address": 0x7F01, "ele_num": 1}]})

    async def test_hacs_bundle_coordinator_and_config_flow_reject_reserved_spans(self) -> None:
        bundle_mod = importlib.import_module("custom_components.esphome_xiaomi_mesh.core._bundle")
        coord_mod = importlib.import_module("custom_components.esphome_xiaomi_mesh.core.coordinator")
        cf_mod = importlib.import_module("custom_components.esphome_xiaomi_mesh.config_flow")
        const = importlib.import_module("custom_components.esphome_xiaomi_mesh.const")
        ha_ce = sys.modules["homeassistant.config_entries"]
        ha_exc = sys.modules["homeassistant.exceptions"]

        for bad_dev in (
            {"did": "d_0001", "pri_address": 0x0001, "ele_num": 1},
            {"did": "d_7f00", "pri_address": 0x7F00, "ele_num": 1},
            {"did": "d_cross", "pri_address": 0x7EFF, "ele_num": 2},
            {"did": "d_ctrl", "pri_address": 0x7E87, "ele_num": 2},
        ):
            with self.assertRaises(ValueError):
                bundle_mod.parse_bundle_dict({"unicast_address": 0x7E88, "devices": [bad_dev]})

        cur = {const.CONF_UNICAST_ADDRESS: 0x7E88, const.CONF_DEVICES: []}
        self.assertTrue(bundle_mod.has_addr_conflict(cur, 0x0001, 1))
        self.assertTrue(bundle_mod.has_addr_conflict(cur, 0x7F00, 1))
        self.assertTrue(bundle_mod.has_addr_conflict(cur, 0x7EFF, 2))
        self.assertTrue(bundle_mod.has_addr_conflict(cur, 0x7E87, 2))
        self.assertFalse(bundle_mod.has_addr_conflict(cur, 0x0010, 2))

        hass = _FakeHass(asyncio.get_running_loop())
        entry_bad = ha_ce.ConfigEntry(
            "entry_bad_span",
            {
                const.CONF_NET_KEY: "00" * 16,
                const.CONF_APP_KEY: "11" * 16,
                const.CONF_UNICAST_ADDRESS: 0x7E88,
                const.CONF_DEVICES: [{"did": "d_bad", "pri_address": 0x7EFF, "ele_num": 2}],
            },
        )
        with self.assertRaises(ha_exc.ConfigEntryError):
            coord_mod.XiaomiMeshCoordinator(hass, entry_bad)

        entry_ok = ha_ce.ConfigEntry(
            "entry_ok_span",
            {
                const.CONF_NET_KEY: "00" * 16,
                const.CONF_APP_KEY: "11" * 16,
                const.CONF_UNICAST_ADDRESS: 0x7E88,
                const.CONF_DEVICES: [{"did": "d_ok", "pri_address": 0x0010, "ele_num": 1}],
            },
        )
        coord = coord_mod.XiaomiMeshCoordinator(hass, entry_ok)
        self.assertFalse(await coord.async_update_mesh_device("d_ok", {"pri_address": 0x7F00}))
        self.assertFalse(await coord.async_update_mesh_device("d_ok", {"pri_address": 0x7EFF, "ele_num": 2}))
        self.assertFalse(await coord.async_update_mesh_device("d_ok", {"pri_address": 0x0001}))

        flow = cf_mod.EspHomeXiaomiMeshConfigFlow()
        flow.hass = hass
        res = await flow.async_step_user(
            {
                const.CONF_NET_KEY: "11" * 16,
                const.CONF_APP_KEY: "22" * 16,
                const.CONF_UNICAST_ADDRESS: "0x7E88",
                const.CONF_IMPORT_JSON: json.dumps(
                    {"devices": [{"did": "d_bad", "pri_address": 0x7F00, "ele_num": 1}]}
                ),
            }
        )
        self.assertEqual(res["type"], "form")
        self.assertEqual(res["errors"]["base"], "invalid_keys")


class TestExm03ScopedUniqueIds(unittest.IsolatedAsyncioTestCase):
    """EXM-03: Entry-scoped entity unique_ids prevent cross-entry collisions and migrate in place."""

    def setUp(self) -> None:
        self._saved_mods, self._ir_issues = _install_ha_stubs()

    def tearDown(self) -> None:
        _restore_modules(self._saved_mods)

    async def test_two_entries_same_did_and_mac_have_disjoint_unique_ids(self) -> None:
        const = importlib.import_module("custom_components.esphome_xiaomi_mesh.const")
        coord_mod = importlib.import_module("custom_components.esphome_xiaomi_mesh.core.coordinator")
        light_mod = importlib.import_module("custom_components.esphome_xiaomi_mesh.light")
        sw_mod = importlib.import_module("custom_components.esphome_xiaomi_mesh.switch")
        ev_mod = importlib.import_module("custom_components.esphome_xiaomi_mesh.event")
        bs_mod = importlib.import_module("custom_components.esphome_xiaomi_mesh.binary_sensor")
        sn_mod = importlib.import_module("custom_components.esphome_xiaomi_mesh.sensor")
        ha_ce = sys.modules["homeassistant.config_entries"]

        hass = _FakeHass(asyncio.get_running_loop())
        common_data = {
            const.CONF_NET_KEY: "00" * 16,
            const.CONF_APP_KEY: "11" * 16,
            const.CONF_DEVICES: [
                {"did": "mesh_0010", "name": "Light", "pri_address": 0x0010, "category": "light"},
                {"did": "mesh_0011", "name": "Switch", "pri_address": 0x0011, "category": "switch"},
                {
                    "did": "mesh_0012",
                    "name": "Occ",
                    "pri_address": 0x0012,
                    "category": "sensor",
                    "model": "linp.sensor_occupy.es1",
                },
            ],
            const.CONF_MIBEACON_DEVICES: [
                {"mac": "AA:BB:CC:11:22:33", "name": "Btn", "beaconkey": ""},
            ],
        }
        e1 = ha_ce.ConfigEntry("entry_a", {**common_data, const.CONF_UNICAST_ADDRESS: 0x7E88})
        e2 = ha_ce.ConfigEntry("entry_b", {**common_data, const.CONF_UNICAST_ADDRESS: 0x7E89})
        c1 = coord_mod.XiaomiMeshCoordinator(hass, e1)
        c2 = coord_mod.XiaomiMeshCoordinator(hass, e2)
        e1.runtime_data = c1
        e2.runtime_data = c2

        def _collect_for(entry, coord):
            uids: set[str] = set()
            uids.add(light_mod.XiaomiMeshLight(coord, coord.mesh.devices_by_did["mesh_0010"])._attr_unique_id)
            uids.add(sw_mod.XiaomiMeshSwitch(coord, coord.mesh.devices_by_did["mesh_0011"], 0)._attr_unique_id)
            uids.add(
                bs_mod.XiaomiMeshOccupancyBinarySensor(coord, coord.mesh.devices_by_did["mesh_0012"])._attr_unique_id
            )
            uids.add(ev_mod.XiaomiMiBeaconButtonEventEntity(coord, "AA:BB:CC:11:22:33", "Btn")._attr_unique_id)
            uids.add(sn_mod.XiaomiMeshEventSensor(coord, coord.mesh.devices_by_did["mesh_0012"])._attr_unique_id)
            return uids

        u1 = _collect_for(e1, c1)
        u2 = _collect_for(e2, c2)
        self.assertTrue(u1.isdisjoint(u2))
        self.assertTrue(all(f"_{e1.entry_id}_" in u for u in u1))
        self.assertTrue(all(f"_{e2.entry_id}_" in u for u in u2))

    async def test_legacy_entity_registry_migration_in_place(self) -> None:
        cc = importlib.import_module("custom_components.esphome_xiaomi_mesh")
        const = importlib.import_module("custom_components.esphome_xiaomi_mesh.const")
        ha_ce = sys.modules["homeassistant.config_entries"]
        ha_er = sys.modules["homeassistant.helpers.entity_registry"]

        hass = _FakeHass(asyncio.get_running_loop())
        ent_reg = ha_er.async_get(hass)
        ent_reg.entries.clear()
        eid = "entry_mig_1"
        ent_reg.entries.extend(
            [
                SimpleNamespace(
                    entity_id="light.mesh_0010",
                    domain="light",
                    platform=const.DOMAIN,
                    unique_id=f"{const.DOMAIN}_mesh_0010_light",
                    config_entry_id=eid,
                ),
                SimpleNamespace(
                    entity_id="event.mb_btn",
                    domain="event",
                    platform=const.DOMAIN,
                    unique_id=f"{const.DOMAIN}_mb_aabbcc112233_button",
                    config_entry_id=eid,
                ),
                SimpleNamespace(
                    entity_id="sensor.active_proxy",
                    domain="sensor",
                    platform=const.DOMAIN,
                    unique_id=f"{const.DOMAIN}_{eid}_active_proxy",
                    config_entry_id=eid,
                ),
            ]
        )
        entry = ha_ce.ConfigEntry(
            eid,
            {
                const.CONF_NET_KEY: "00" * 16,
                const.CONF_APP_KEY: "11" * 16,
                const.CONF_UNICAST_ADDRESS: 0x7E88,
            },
        )
        self.assertTrue(await cc.async_setup_entry(hass, entry))
        by_eid = {e.entity_id: e.unique_id for e in ent_reg.entries}
        self.assertEqual(by_eid["light.mesh_0010"], f"{const.DOMAIN}_{eid}_mesh_0010_light")
        self.assertEqual(by_eid["event.mb_btn"], f"{const.DOMAIN}_{eid}_mb_aabbcc112233_button")
        self.assertEqual(by_eid["sensor.active_proxy"], f"{const.DOMAIN}_{eid}_active_proxy")
        self.assertEqual(len(ent_reg.entries), 3)


class TestExm04AtomicEntryUniqueIdUpdate(unittest.IsolatedAsyncioTestCase):
    """EXM-04: Options flow atomically updates entry.unique_id when NetKey or controller addr changes."""

    def setUp(self) -> None:
        self._saved_mods, self._ir_issues = _install_ha_stubs()

    def tearDown(self) -> None:
        _restore_modules(self._saved_mods)

    async def test_rotate_addr_and_update_keys_update_entry_unique_id(self) -> None:
        cf_mod = importlib.import_module("custom_components.esphome_xiaomi_mesh.config_flow")
        bundle_mod = importlib.import_module("custom_components.esphome_xiaomi_mesh.core._bundle")
        const = importlib.import_module("custom_components.esphome_xiaomi_mesh.const")
        ha_ce = sys.modules["homeassistant.config_entries"]

        hass = _FakeHass(asyncio.get_running_loop())
        nk1 = "11" * 16
        nk2 = "33" * 16
        ak = "22" * 16
        old_uid = bundle_mod.compute_controller_unique_id(nk1, 0x7E88)
        entry = ha_ce.ConfigEntry(
            "entry_1",
            {
                const.CONF_NET_KEY: nk1,
                const.CONF_APP_KEY: ak,
                const.CONF_UNICAST_ADDRESS: 0x7E88,
            },
            unique_id=old_uid,
        )
        hass.register_entry(entry)

        # Rotate controller address updates entry.unique_id
        opt = cf_mod.EspHomeXiaomiMeshConfigFlow.async_get_options_flow(entry)
        opt.hass = hass
        opt.handler = entry.entry_id
        res_rot = await opt.async_step_rotate_controller_address({const.CONF_UNICAST_ADDRESS: "0x7E89"})
        self.assertEqual(res_rot["type"], "create_entry")
        uid_after_rot = bundle_mod.compute_controller_unique_id(nk1, 0x7E89)
        self.assertEqual(entry.unique_id, uid_after_rot)

        # Update NetKey updates entry.unique_id atomically
        opt2 = cf_mod.EspHomeXiaomiMeshConfigFlow.async_get_options_flow(entry)
        opt2.hass = hass
        opt2.handler = entry.entry_id
        res_key = await opt2.async_step_update_keys({const.CONF_NET_KEY: nk2})
        self.assertEqual(res_key["type"], "create_entry")
        uid_after_key = bundle_mod.compute_controller_unique_id(nk2, 0x7E89)
        self.assertEqual(entry.unique_id, uid_after_key)

        # Conflicting update against another entry is rejected without mutating unique_id
        other = ha_ce.ConfigEntry(
            "entry_2",
            {
                const.CONF_NET_KEY: nk1,
                const.CONF_APP_KEY: ak,
                const.CONF_UNICAST_ADDRESS: 0x7E90,
            },
            unique_id=bundle_mod.compute_controller_unique_id(nk1, 0x7E90),
        )
        hass.register_entry(other)
        opt3 = cf_mod.EspHomeXiaomiMeshConfigFlow.async_get_options_flow(entry)
        opt3.hass = hass
        opt3.handler = entry.entry_id
        res_conflict = await opt3.async_step_update_keys(
            {const.CONF_NET_KEY: nk1, const.CONF_UNICAST_ADDRESS: "0x7E90"}
        )
        self.assertEqual(res_conflict["type"], "form")
        self.assertEqual(res_conflict["errors"]["base"], "address_conflict")
        self.assertEqual(entry.unique_id, uid_after_key)

        # Old identity (nk1, 0x7E88) is now free to configure!
        flow = cf_mod.EspHomeXiaomiMeshConfigFlow()
        flow.hass = hass
        res_new = await flow.async_step_user(
            {
                const.CONF_NET_KEY: nk1,
                const.CONF_APP_KEY: ak,
                const.CONF_UNICAST_ADDRESS: "0x7E88",
            }
        )
        self.assertEqual(res_new["type"], "create_entry")


class TestExm05BthomeFixes(unittest.TestCase):
    """EXM-05: BTHome 0x3A 0x81 hold_release and 0x44 uint16 skip size across runtime & HACS."""

    def setUp(self) -> None:
        self._saved_mods, _ = _install_ha_stubs()

    def tearDown(self) -> None:
        _restore_modules(self._saved_mods)

    def test_bthome_hold_release_and_speed_skip_both_copies(self) -> None:
        hacs_mb = importlib.import_module("custom_components.esphome_xiaomi_mesh.mesh._mibeacon")
        # BTHome v2 unencrypted header = 0x40
        # 0x3A 0x81 -> button hold_release
        # 0x44 <uint16 LE speed> -> skip 2 bytes
        # 0x02 <int16 LE 2345> -> temperature 23.45 C
        # 0x01 <uint8 87> -> battery 87%
        bthome_payload = (
            bytes([0x40, 0x3A, 0x81, 0x44])
            + struct.pack("<H", 1234)
            + bytes([0x02])
            + struct.pack("<h", 2345)
            + bytes([0x01, 87])
        )

        for label, mod in (("runtime", rt_mb), ("hacs", hacs_mb)):
            self.assertEqual(mod._BTHOME_BUTTON_NAMES[0x81], "hold_release", label)
            self.assertEqual(mod._BTHOME_SKIP_SIZES[0x44], 2, label)
            adv = mod.ParsedBleAdv(
                mac="AA:BB:CC:DD:EE:01",
                address_type=0,
                rssi=-55,
                local_name="BTHomeBtn",
                service_data_16={0xFCD2: bthome_payload},
                manufacturer_data={},
            )
            res = mod.decode_multi_brand_passive_adv(adv)
            self.assertIsNotNone(res, label)
            assert res is not None
            kv = {k: v for k, v, _dom, _meta in res.items}
            self.assertEqual(kv.get("action"), "hold_release", label)
            self.assertEqual(kv.get("temperature"), 23.45, label)
            self.assertEqual(kv.get("battery"), 87, label)


if __name__ == "__main__":
    unittest.main()
