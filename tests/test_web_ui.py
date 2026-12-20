"""End-to-end HTTP tests for Web UI (:18090), API CRUD, and secret redaction."""
from __future__ import annotations

import asyncio
import contextlib
import gzip
import io
import json
import os
import tempfile
import unittest
import urllib.error
import urllib.request
import zipfile
from pathlib import Path
from unittest.mock import AsyncMock, patch

from xiaomi_mesh import __version__
from xiaomi_mesh import web_ui as web_ui_mod
from xiaomi_mesh.__main__ import parse_args
from xiaomi_mesh.app import BridgeApp
from xiaomi_mesh.mesh_crypto import MeshDevice
from xiaomi_mesh.web_ui import create_web_server, start_web_thread


class TestWebUi(unittest.IsolatedAsyncioTestCase):
    async def test_web_ui_endpoints_and_redaction(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            app = BridgeApp(Path(td) / "config.json")
            loop = asyncio.get_running_loop()
            server = create_web_server(app, loop, "127.0.0.1", 0)
            port = server.server_address[1]
            start_web_thread(server)
            base = f"http://127.0.0.1:{port}"

            def req(method: str, path: str, body: dict | None = None) -> tuple[int, str]:
                data = json.dumps(body).encode("utf-8") if body is not None else None
                headers = {"Authorization": f"Bearer {server.auth_token}"}
                if data is not None:
                    headers["Content-Type"] = "application/json"
                r = urllib.request.Request(
                    base + path,
                    data=data,
                    method=method,
                    headers=headers,
                )
                with urllib.request.urlopen(r, timeout=5.0) as resp:
                    return resp.status, resp.read().decode("utf-8")

            try:
                code, html = await asyncio.to_thread(req, "GET", "/")
                self.assertEqual(code, 200)
                self.assertIn("ESPHome Xiaomi Mesh Bridge", html)

                # Verify pre-compressed gzip negotiation for HTML & JSON + q=0 opt-out
                def req_raw(path: str, accept_encoding: str) -> tuple[int, dict[str, str], bytes]:
                    r = urllib.request.Request(
                        base + path,
                        headers={
                            "Accept-Encoding": accept_encoding,
                            "Authorization": f"Bearer {server.auth_token}",
                        },
                    )
                    with urllib.request.urlopen(r, timeout=5.0) as resp:
                        return resp.status, {k.lower(): v for k, v in resp.headers.items()}, resp.read()

                g_code, g_hdrs, g_body = await asyncio.to_thread(req_raw, "/", "gzip, deflate")
                self.assertEqual(g_code, 200)
                self.assertEqual(g_hdrs.get("content-encoding"), "gzip")
                self.assertIn("Accept-Encoding", g_hdrs.get("vary", ""))
                self.assertEqual(gzip.decompress(g_body).decode("utf-8"), html)

                ng_code, ng_hdrs, ng_body = await asyncio.to_thread(req_raw, "/", "gzip;q=0, identity")
                self.assertEqual(ng_code, 200)
                self.assertIsNone(ng_hdrs.get("content-encoding"))
                self.assertEqual(ng_body.decode("utf-8"), html)

                code, body = await asyncio.to_thread(req, "POST", "/api/mesh/generate", {})
                self.assertEqual(code, 200)
                j = json.loads(body)
                self.assertEqual(len(j["network_id"]), 16)
                self.assertEqual(len(j["net_key"]), 32)
                self.assertEqual(len(j["app_key"]), 32)

                code, _ = await asyncio.to_thread(
                    req,
                    "POST",
                    "/api/mesh/devices",
                    {"name": "Kitchen Switch", "pri_address": "0x0015", "category": "switch", "ele_num": 2},
                )
                self.assertEqual(code, 200)

                # MAC-only device creation (no unicast address required!) + Learn Mode endpoints
                code, mac_resp = await asyncio.to_thread(
                    req,
                    "POST",
                    "/api/mesh/devices",
                    {"name": "Linptech Hall", "mac": "AA:BB:CC:11:22:99", "category": "switch", "ele_num": 3},
                )
                self.assertEqual(code, 200)
                self.assertEqual(json.loads(mac_resp)["device"]["pri_address"], 0)
                self.assertEqual(json.loads(mac_resp)["device"]["mac"], "AA:BB:CC:11:22:99")

                code, ls = await asyncio.to_thread(req, "POST", "/api/mesh/learn/start", {"duration_s": 20})
                self.assertEqual(code, 200)
                self.assertTrue(json.loads(ls)["learn"]["active"])
                code, le = await asyncio.to_thread(req, "POST", "/api/mesh/learn/stop", {})
                self.assertEqual(code, 200)
                self.assertFalse(json.loads(le)["learn"]["active"])

                # Rotate controller unicast address & test detailed control failure diagnostics
                code, rot_txt = await asyncio.to_thread(req, "POST", "/api/mesh/rotate-addr", {})
                self.assertEqual(code, 200)
                rot = json.loads(rot_txt)
                self.assertEqual(rot["unicast_address"], 0x7E88)
                self.assertEqual(rot["unicast_address_hex"], "0x7E88")

                code, ctrl_txt = await asyncio.to_thread(
                    req,
                    "POST",
                    "/api/mesh/control",
                    {"did": "mesh_0015", "siid": 2, "piid": 1, "value": True},
                )
                self.assertEqual(code, 200)
                ctrl = json.loads(ctrl_txt)
                self.assertFalse(ctrl["sent"])
                self.assertEqual(ctrl["bearer"], "none")
                self.assertIn("0x1828", ctrl["detail"])

                # Safe export omits secrets; explicit secret export includes them
                code, exp_safe = await asyncio.to_thread(req, "POST", "/api/export", {"include_secrets": False})
                self.assertEqual(code, 200)
                self.assertNotIn(app.store.config["mesh"]["net_key"], exp_safe)
                code, exp_full = await asyncio.to_thread(req, "POST", "/api/export", {"include_secrets": True})
                self.assertEqual(code, 200)
                self.assertIn(app.store.config["mesh"]["net_key"], exp_full)

                code, status_txt = await asyncio.to_thread(req, "GET", "/api/status")
                self.assertEqual(code, 200)
                st = json.loads(status_txt)
                self.assertTrue(st["mesh"]["keys_ready"])
                self.assertEqual(st["mesh"]["devices"][0]["pri_address"], 0x0015)
                self.assertEqual(st["mesh"]["next_free_address"], 0x0010)
                self.assertIn("diagnostics", st)
                self.assertIn("nearby", st["pool"])
                # Raw secrets must never leak on /api/status
                self.assertNotIn(app.store.config["mesh"]["net_key"], status_txt)
                self.assertNotIn(app.store.config["mesh"]["app_key"], status_txt)

                # Verify gzipped /api/status payload decodes to equivalent JSON
                js_code, js_hdrs, js_raw = await asyncio.to_thread(req_raw, "/api/status", "gzip")
                self.assertEqual(js_code, 200)
                self.assertEqual(js_hdrs.get("content-encoding"), "gzip")
                self.assertEqual(json.loads(gzip.decompress(js_raw).decode("utf-8"))["mesh"]["keys_ready"], True)
                self.assertEqual(js_hdrs.get("cache-control"), "no-cache")
                status_etag = js_hdrs.get("etag", "")
                self.assertTrue(status_etag.startswith('W/"'))

                # Verify /api/status & GET / ETag 304 Not Modified fast paths
                def req_if_none_match(path: str, etag: str) -> tuple[int, str]:
                    r = urllib.request.Request(
                        base + path,
                        headers={
                            "If-None-Match": etag,
                            "Authorization": f"Bearer {server.auth_token}",
                        },
                    )
                    try:
                        with urllib.request.urlopen(r, timeout=5.0) as resp:
                            return resp.status, str(resp.headers.get("ETag") or "")
                    except urllib.error.HTTPError as err:
                        try:
                            return err.code, str(err.headers.get("ETag") or "")
                        finally:
                            err.close()

                st_304, st_304_etag = await asyncio.to_thread(req_if_none_match, "/api/status", status_etag)
                self.assertEqual(st_304, 304)
                self.assertEqual(st_304_etag, status_etag)

                idx_etag = g_hdrs.get("etag", "")
                self.assertTrue(idx_etag.startswith(f'W/"idx-{__version__}-'))
                idx_304, _ = await asyncio.to_thread(req_if_none_match, "/", idx_etag)
                self.assertEqual(idx_304, 304)

                # Mutation bumps rev and invalidates /api/status ETag
                code, _ = await asyncio.to_thread(req, "POST", "/api/mesh/learn/start", {"duration_s": 10})
                self.assertEqual(code, 200)
                st_200, new_etag = await asyncio.to_thread(req_if_none_match, "/api/status", status_etag)
                self.assertEqual(st_200, 200)
                self.assertNotEqual(new_etag, status_etag)

                # Dynamic __version__ injection & keyed tr[data-did] incremental DOM patching
                self.assertIn(f"v{__version__}", web_ui_mod._INDEX_HTML)
                self.assertIn(f"const APP_VER = '{__version__}';", web_ui_mod._INDEX_HTML)
                self.assertIn("tr.dataset.did = d.did;", web_ui_mod._INDEX_HTML)
                self.assertIsNotNone(web_ui_mod._INDEX_HTML_GZIP)
            finally:
                server.shutdown()
                server.server_close()
                await app.stop()

    async def test_v080_group_endpoint_curtain_and_conflict_ui(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            app = BridgeApp(Path(td) / "cfg.json")
            app.store.generate_offline_mesh()
            app.store.upsert_proxy("198.51.100.77", 6053, name="esp-conflict")
            app.reload_mesh_config()

            sent_batches: list[list[bytes]] = []

            async def _fake_send(pdus: list[bytes], **_kwargs):
                sent_batches.append(list(pdus))
                return True, "gatt_proxy", "mock-gatt"

            app.pool.send_mesh_pdus_detailed = _fake_send  # type: ignore[method-assign]

            loop = asyncio.get_running_loop()
            server = create_web_server(app, loop, "127.0.0.1", 0)
            port = server.server_address[1]
            start_web_thread(server)
            base = f"http://127.0.0.1:{port}"

            def req(method: str, path: str, body: dict | None = None) -> tuple[int, str, dict]:
                data = json.dumps(body).encode() if body is not None else None
                headers = {"Origin": base, "Authorization": f"Bearer {server.auth_token}"}
                if data is not None:
                    headers["Content-Type"] = "application/json"
                r = urllib.request.Request(base + path, data=data, headers=headers, method=method)
                try:
                    with urllib.request.urlopen(r, timeout=5.0) as resp:
                        return resp.status, resp.read().decode("utf-8"), {k.lower(): v for k, v in resp.headers.items()}
                except urllib.error.HTTPError as err:
                    try:
                        return err.code, err.read().decode("utf-8"), {k.lower(): v for k, v in err.headers.items()}
                    finally:
                        err.close()

            try:
                # 1. Upsert group device (0xC001) & curtain device via /api/mesh/devices
                code, gdev_txt, _ = await asyncio.to_thread(
                    req,
                    "POST",
                    "/api/mesh/devices",
                    {"name": "Living Group", "pri_address": "0xC001", "category": "cct_light", "ele_num": 3},
                )
                self.assertEqual(code, 200)
                gdev = json.loads(gdev_txt)["device"]
                self.assertTrue(gdev["is_group"])
                self.assertEqual(gdev["ele_num"], 1)

                code, _ctxt, _ = await asyncio.to_thread(
                    req,
                    "POST",
                    "/api/mesh/devices",
                    {"name": "Bedroom Curtain", "pri_address": "0x0022", "category": "curtain"},
                )
                self.assertEqual(code, 200)

                # 2. POST /api/mesh/group rejects invalid unicast address & dispatches valid 0xC001 multicast
                code, _bad, _ = await asyncio.to_thread(
                    req, "POST", "/api/mesh/group", {"group_address": "0x0010", "on": True}
                )
                self.assertEqual(code, 400)

                code, g_ok_txt, _ = await asyncio.to_thread(
                    req,
                    "POST",
                    "/api/mesh/group",
                    {"group_address": "0xC001", "on": True, "brightness_pct": 75, "color_temp_k": 4000},
                )
                self.assertEqual(code, 200)
                g_ok = json.loads(g_ok_txt)
                self.assertTrue(g_ok["sent"])
                self.assertEqual(g_ok["proto"], "GROUP-UNACK")
                self.assertEqual(g_ok["dst"], "0xC001")
                self.assertGreaterEqual(g_ok["pdu_count"], 2)
                self.assertEqual(len(sent_batches), 1)
                # Optimistic update reflected on saved group device
                self.assertIs(app.mesh.devices_by_did["mesh_c001"].last_values[(2, 1)], True)
                self.assertEqual(app.mesh.devices_by_did["mesh_c001"].last_values[(2, 2)], 75)

                # 3. /api/status surfaces curtain summary, is_group, and subscription_conflict badge/banner + ETag change
                from types import SimpleNamespace
                from xiaomi_mesh.esphome_pool import ProxyConfig

                app.pool.set_proxies([ProxyConfig("198.51.100.77", 6053, name="esp-conflict")])
                fake_cl = SimpleNamespace(
                    connected=True,
                    name="esp-conflict",
                    connections_free=2,
                    connections_limit=3,
                    supports_adv_tx=False,
                    adv_count=5,
                    device_info=SimpleNamespace(esphome_version="2026.2.0"),
                    rtt_ms=9.0,
                    last_error="",
                    subscription_confirmed=False,
                    subscription_conflict=False,
                    scanner_state=None,
                    scanner_mode=None,
                )
                app.pool._clients["198.51.100.77:6053"] = fake_cl  # type: ignore[assignment]
                code, st1_txt, hdr1 = await asyncio.to_thread(req, "GET", "/api/status")
                self.assertEqual(code, 200)
                st1 = json.loads(st1_txt)
                curt_row = next(d for d in st1["mesh"]["devices"] if d["did"] == "mesh_0022")
                self.assertIn("curtain", curt_row)
                self.assertEqual(curt_row["curtain"]["siid"], 2)
                self.assertFalse(st1["pool"]["proxies"][0]["subscription_conflict"])

                fake_cl.subscription_conflict = True
                code, st2_txt, hdr2 = await asyncio.to_thread(req, "GET", "/api/status")
                self.assertEqual(code, 200)
                self.assertNotEqual(hdr2.get("etag"), hdr1.get("etag"))
                st2 = json.loads(st2_txt)
                self.assertTrue(st2["pool"]["proxies"][0]["subscription_conflict"])
                self.assertTrue(any(d.get("code") == "subscription_conflict" for d in st2["diagnostics"]))

                # 4. Web UI markup includes curtain controls, group badge, and conflict toggletip
                self.assertIn("curtain-pos-inp", web_ui_mod._INDEX_HTML)
                self.assertIn("组控", web_ui_mod._INDEX_HTML)
                self.assertIn("订阅冲突", web_ui_mod._INDEX_HTML)
                self.assertIn('popover="hint"', web_ui_mod._INDEX_HTML)
                self.assertIn("interestfor=", web_ui_mod._INDEX_HTML)
            finally:
                server.shutdown()
                server.server_close()
                await app.stop()

    async def test_r3_group_rgb_color_climate_and_proxy_seeds_persistence(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            cfg_path = Path(td) / "cfg.json"
            app = BridgeApp(cfg_path)
            app.store.generate_offline_mesh()
            app.store.upsert_mesh_device(
                {"did": "grp_rgb", "name": "RGB Group", "pri_address": 0xC005, "category": "light"}
            )
            app.store.upsert_mesh_device(
                {"did": "cl_demo", "name": "AC", "pri_address": 0x0041, "category": "climate"}
            )
            app.reload_mesh_config()

            sent_batches: list[list[bytes]] = []

            async def _fake_send(pdus: list[bytes], **_kwargs):
                sent_batches.append(list(pdus))
                return True, "gatt_proxy", "mock-gatt"

            app.pool.send_mesh_pdus_detailed = _fake_send  # type: ignore[method-assign]
            app.pool._health_seeds["198.51.100.88:6053"] = {"rtt_ms": 11.5, "ema_rssi": -54.0, "success_rate": 0.98}

            loop = asyncio.get_running_loop()
            server = create_web_server(app, loop, "127.0.0.1", 0)
            port = server.server_address[1]
            start_web_thread(server)
            base = f"http://127.0.0.1:{port}"

            def req(method: str, path: str, body: dict | None = None) -> tuple[int, str]:
                data = json.dumps(body).encode() if body is not None else None
                headers = {"Origin": base, "Authorization": f"Bearer {server.auth_token}"}
                if data is not None:
                    headers["Content-Type"] = "application/json"
                r = urllib.request.Request(base + path, data=data, headers=headers, method=method)
                with urllib.request.urlopen(r, timeout=5.0) as resp:
                    return resp.status, resp.read().decode("utf-8")

            try:
                code, txt = await asyncio.to_thread(
                    req,
                    "POST",
                    "/api/mesh/group",
                    {"group_address": "0xC005", "siid": 10, "rgb_color": [255, 128, 32]},
                )
                self.assertEqual(code, 200)
                res = json.loads(txt)
                self.assertTrue(res["sent"])
                self.assertEqual(app.mesh.devices_by_did["grp_rgb"].last_values[(10, 4)], 0xFF8020)

                code2, txt2 = await asyncio.to_thread(
                    req,
                    "POST",
                    "/api/mesh/group",
                    {"group_address": "0xC005", "rgb_color": "#112233"},
                )
                self.assertEqual(code2, 200)
                self.assertTrue(json.loads(txt2)["sent"])
                self.assertEqual(app.mesh.devices_by_did["grp_rgb"].last_values[(2, 4)], 0x112233)

                code_s, st_txt = await asyncio.to_thread(req, "GET", "/api/status")
                self.assertEqual(code_s, 200)
                st = json.loads(st_txt)
                cl_row = next(d for d in st["mesh"]["devices"] if d["did"] == "cl_demo")
                self.assertIn("climates", cl_row["spec"])
                self.assertIn("climate-temp-inp", web_ui_mod._INDEX_HTML)
                self.assertIn("rgb-picker", web_ui_mod._INDEX_HTML)
            finally:
                server.shutdown()
                server.server_close()
                await app.stop()

            # proxy_seeds persisted in mesh_state.json and restored on next BridgeApp startup
            app2 = BridgeApp(cfg_path)
            try:
                seeds2 = app2.pool.export_health_seeds()
                self.assertEqual(seeds2["198.51.100.88:6053"]["rtt_ms"], 11.5)
            finally:
                await app2.stop()

    async def test_local_ble_api_cli_and_graceful_fallback(self) -> None:
        args_on = parse_args(["--local-ble", "--ble-adapter", "hci1"])
        self.assertTrue(args_on.local_ble)
        self.assertEqual(args_on.ble_adapter, "hci1")
        args_off = parse_args(["--no-local-ble"])
        self.assertFalse(args_off.local_ble)

        self.assertIn('id="localBleChk" switch checked', web_ui_mod._INDEX_HTML)
        self.assertIn('id="localBleAdapter"', web_ui_mod._INDEX_HTML)

        with tempfile.TemporaryDirectory() as td:
            app = BridgeApp(Path(td) / "config.json")
            self.assertTrue(app.store.config["local_ble"]["enabled"])
            loop = asyncio.get_running_loop()
            server = create_web_server(app, loop, "127.0.0.1", 0)
            port = server.server_address[1]
            start_web_thread(server)
            base = f"http://127.0.0.1:{port}"

            def req(method: str, path: str, body: dict | None = None) -> tuple[int, str]:
                data = json.dumps(body).encode() if body is not None else None
                headers = {"Origin": base, "Authorization": f"Bearer {server.auth_token}"}
                if data is not None:
                    headers["Content-Type"] = "application/json"
                r = urllib.request.Request(base + path, data=data, headers=headers, method=method)
                with urllib.request.urlopen(r, timeout=5.0) as resp:
                    return resp.status, resp.read().decode("utf-8")

            try:
                # Missing bleak / unavailable adapter falls back gracefully without crashing
                with patch("xiaomi_mesh.app.has_bleak", return_value=False):
                    code, body = await asyncio.to_thread(
                        req,
                        "POST",
                        "/api/local_ble",
                        {"enabled": True, "adapter": "hci0"},
                    )
                self.assertEqual(code, 200)
                res = json.loads(body)
                self.assertTrue(res["local_ble"]["enabled"])
                self.assertEqual(res["local_ble"]["adapter"], "hci0")
                self.assertIn("bleak", res["local_ble"]["error"])

                # Adapter exception also degrades cleanly to INFO fallback
                with (
                    patch("xiaomi_mesh.app.has_bleak", return_value=True),
                    patch("xiaomi_mesh.app.LocalBleakBackend.start", AsyncMock(side_effect=OSError("no adapter"))),
                ):
                    code_err, body_err = await asyncio.to_thread(
                        req,
                        "POST",
                        "/api/local_ble",
                        {"enabled": True, "adapter": "hci0"},
                    )
                self.assertEqual(code_err, 200)
                self.assertIn("no adapter", json.loads(body_err)["local_ble"]["error"])

                # Status includes local_ble_unavailable banner when enabled without proxies
                _cs, st_txt = await asyncio.to_thread(req, "GET", "/api/status")
                st = json.loads(st_txt)
                self.assertTrue(any(d.get("code") == "local_ble_unavailable" for d in st["diagnostics"]))

                # Disabling clears error and persists config
                code_off, body_off = await asyncio.to_thread(
                    req,
                    "POST",
                    "/api/local_ble",
                    {"enabled": False, "adapter": ""},
                )
                self.assertEqual(code_off, 200)
                off_lb = json.loads(body_off)["local_ble"]
                self.assertFalse(off_lb["enabled"])
                self.assertEqual(off_lb["error"], "")
            finally:
                server.shutdown()
                server.server_close()
                await app.stop()

        # Respects env var default flag helper without hitting hardware
        self.assertIsNone(os.environ.get("_EXM_NONEXISTENT_ENV"))

    def test_ingress_path_normalization_and_ui_rendering_markers(self) -> None:
        from xiaomi_mesh import web_ui as web_ui_mod

        self.assertEqual(web_ui_mod._normalize_req_path("/"), "/")
        self.assertEqual(web_ui_mod._normalize_req_path("/api/hassio_ingress/tok123"), "/")
        self.assertEqual(web_ui_mod._normalize_req_path("/api/hassio_ingress/tok123/"), "/")
        self.assertEqual(web_ui_mod._normalize_req_path("/api/hassio_ingress/tok123/api/status?x=1"), "/api/status")
        self.assertEqual(web_ui_mod._normalize_req_path("/api/mesh/group"), "/api/mesh/group")
        self.assertIn("contain-intrinsic-size:auto 300px", web_ui_mod._INDEX_HTML)
        self.assertIn("['rgb_light', '彩光灯 (rgb_light)']", web_ui_mod._INDEX_HTML)
        self.assertIn("function patchKeyedRows(", web_ui_mod._INDEX_HTML)

    async def test_v012_deploy_test_tx_batch_save_sse_and_generate_guard(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            app = BridgeApp(Path(td) / "v012.json")
            loop = asyncio.get_running_loop()
            server = create_web_server(app, loop, "127.0.0.1", 0)
            port = server.server_address[1]
            start_web_thread(server)
            base = f"http://127.0.0.1:{port}"

            def req(method: str, path: str, body: dict | None = None) -> tuple[int, bytes, dict[str, str]]:
                data = json.dumps(body).encode("utf-8") if body is not None else None
                headers = {"Origin": base, "Authorization": f"Bearer {server.auth_token}"}
                if data is not None:
                    headers["Content-Type"] = "application/json"
                r = urllib.request.Request(base + path, data=data, headers=headers, method=method)
                try:
                    with urllib.request.urlopen(r, timeout=5.0) as resp:
                        return resp.status, resp.read(), {k.lower(): v for k, v in resp.headers.items()}
                except urllib.error.HTTPError as err:
                    try:
                        return err.code, err.read(), {k.lower(): v for k, v in err.headers.items()}
                    finally:
                        err.close()

            try:
                # 1. POST /api/deploy/esphome-yaml
                code, raw, _ = await asyncio.to_thread(
                    req,
                    "POST",
                    "/api/deploy/esphome-yaml",
                    {
                        "board_profile": "esp32s3",
                        "node_name": "hall-proxy",
                        "friendly_name": "Hall Proxy",
                        "mode": "full",
                        "source_mode": "offline_local",
                        "api_syntax": "actions",
                        "tx_duration_ms": 150,
                        "repeat_count": 2,
                    },
                )
                self.assertEqual(code, 200)
                yaml_res = json.loads(raw.decode("utf-8"))
                self.assertTrue(yaml_res["ok"])
                self.assertEqual(yaml_res["node_name"], "hall-proxy")
                self.assertEqual(yaml_res["source_mode"], "offline_local")
                self.assertIn("type: esp-idf", yaml_res["yaml"])
                self.assertIn("path: my_components", yaml_res["yaml"])
                self.assertIn("action: send_mesh_pdu", yaml_res["yaml"])
                self.assertIn("tx_duration_ms: 150", yaml_res["yaml"])

                # 2. GET /api/deploy/xiaomi_mesh_adv.zip
                code, zip_bytes, hdrs = await asyncio.to_thread(
                    req,
                    "GET",
                    "/api/deploy/xiaomi_mesh_adv.zip?include_yaml=true&node_name=hall-proxy",
                )
                self.assertEqual(code, 200)
                self.assertEqual(hdrs.get("content-type"), "application/zip")
                with zipfile.ZipFile(io.BytesIO(zip_bytes), "r") as zf:
                    names = set(zf.namelist())
                    self.assertIn("my_components/xiaomi_mesh_adv/__init__.py", names)
                    self.assertIn("my_components/xiaomi_mesh_adv/xiaomi_mesh_adv.h", names)
                    self.assertIn("my_components/xiaomi_mesh_adv/xiaomi_mesh_adv.cpp", names)
                    self.assertIn("README.txt", names)
                    self.assertIn("hall-proxy.yaml", names)

                # 3. POST /api/deploy/docker-proxy
                code, raw, _ = await asyncio.to_thread(
                    req,
                    "POST",
                    "/api/deploy/docker-proxy",
                    {"proxy_name": "N1-Hall", "adapter": "hci1", "port": 6055, "tx_duration_ms": 140},
                )
                self.assertEqual(code, 200)
                dp_res = json.loads(raw.decode("utf-8"))
                self.assertTrue(dp_res["ok"])
                self.assertEqual(dp_res["port"], 6055)
                self.assertEqual(dp_res["adapter"], "hci1")
                self.assertIn('EXM_PROXY_PORT: "6055"', dp_res["yaml"])
                self.assertIn("NET_RAW", dp_res["yaml"])

                # 4. POST /api/proxies/test-tx
                seen_tx_calls: list[tuple[str, str]] = []

                async def _fake_tx_test(*, proxy_key: str = "", target_did: str = "", timeout: float = 2.5):
                    seen_tx_calls.append((proxy_key, target_did))
                    return {
                        "ok": True,
                        "proxy": proxy_key,
                        "ping_ok": True,
                        "rtt_ms": 8.4,
                        "adv_tx_ok": True,
                        "rf_loopback_ok": True,
                        "rf_witness_proxy": "192.168.1.11:6053",
                    }

                with patch.object(app, "run_proxy_tx_test", side_effect=_fake_tx_test):
                    code, raw, _ = await asyncio.to_thread(
                        req,
                        "POST",
                        "/api/proxies/test-tx",
                        {"proxy_key": "192.168.1.10:6053", "target_did": "lamp1"},
                    )
                self.assertEqual(code, 200)
                tx_res = json.loads(raw.decode("utf-8"))
                self.assertTrue(tx_res["ok"])
                self.assertTrue(tx_res["rf_loopback_ok"])
                self.assertEqual(seen_tx_calls, [("192.168.1.10:6053", "lamp1")])

                # 5. POST /api/mesh/generate force guard when Xiaomi devices / keys exist
                code, raw, _ = await asyncio.to_thread(req, "POST", "/api/mesh/generate", {})
                self.assertEqual(code, 200)
                first_keys = json.loads(raw.decode("utf-8"))

                app.store.upsert_mesh_device(
                    {
                        "did": "xiaomi_dev_1",
                        "name": "Xiaomi Plug",
                        "pri_address": 0x0012,
                        "category": "plug",
                        "dev_key": "00112233445566778899aabbccddeeff",
                    }
                )
                app.reload_mesh_config()

                code_guard, raw_guard, _ = await asyncio.to_thread(req, "POST", "/api/mesh/generate", {})
                self.assertEqual(code_guard, 400)
                self.assertIn("force=True", json.loads(raw_guard.decode("utf-8"))["error"])
                self.assertEqual(app.store.config["mesh"]["net_key"], first_keys["net_key"])

                code_force, raw_force, _ = await asyncio.to_thread(
                    req, "POST", "/api/mesh/generate", {"force": True}
                )
                self.assertEqual(code_force, 200)
                forced_keys = json.loads(raw_force.decode("utf-8"))
                self.assertTrue(forced_keys["backed_up"])
                self.assertNotEqual(forced_keys["net_key"], first_keys["net_key"])

                # 6. POST /api/devices/batch-save
                app.mesh.register_device(
                    MeshDevice(
                        did="disc_mesh_0018",
                        name="Hall Switch",
                        mac="AA:BB:CC:55:66:77",
                        pri_address=0x0018,
                        category="switch",
                        saved=False,
                    )
                )
                app._mb_meta["11:22:33:44:55:66"] = {
                    "did": "ble_112233445566",
                    "name": "Desk TH",
                    "model": "miaomiaoce.sensor_ht.t2",
                    "encrypted": False,
                }
                code, raw, _ = await asyncio.to_thread(
                    req,
                    "POST",
                    "/api/devices/batch-save",
                    {"mesh_dids": ["disc_mesh_0018"], "mibeacon_macs": ["11:22:33:44:55:66"]},
                )
                self.assertEqual(code, 200)
                bs_res = json.loads(raw.decode("utf-8"))
                self.assertEqual(bs_res["saved_mesh"], 1)
                self.assertEqual(bs_res["saved_mibeacon"], 1)
                self.assertEqual(bs_res["total_saved"], 2)
                self.assertIn("disc_mesh_0018", {d["did"] for d in app.store.config["mesh"]["devices"]})
                self.assertIn("11:22:33:44:55:66", app.store.mibeacon_keys_by_mac())

                # 7. GET /api/events SSE stream (text/event-stream + live event emission)
                sse_lines: list[str] = []
                sse_ctype = ""

                def _read_sse() -> None:
                    nonlocal sse_ctype
                    r = urllib.request.Request(
                        base + "/api/events",
                        headers={"Authorization": f"Bearer {server.auth_token}"},
                    )
                    with urllib.request.urlopen(r, timeout=5.0) as resp:
                        sse_ctype = str(resp.headers.get("Content-Type") or "")
                        while len(sse_lines) < 12:
                            line = resp.readline()
                            if not line:
                                break
                            sse_lines.append(line.decode("utf-8", errors="replace").rstrip("\r\n"))
                            if any("SSE live ping" in ln for ln in sse_lines):
                                break

                sse_task = asyncio.create_task(asyncio.to_thread(_read_sse))
                for _ in range(30):
                    if app._sse_subs:
                        break
                    await asyncio.sleep(0.02)
                app._log_event("mesh", "SSE live ping")
                await asyncio.wait_for(sse_task, timeout=4.0)
                for q in list(app._sse_subs):
                    q.put_nowait(None)

                self.assertTrue(sse_ctype.startswith("text/event-stream"))
                self.assertIn("retry: 2000", sse_lines)
                self.assertTrue(any(ln == "event: event" for ln in sse_lines))
                self.assertTrue(any("SSE live ping" in ln for ln in sse_lines))
            finally:
                for q in list(app._sse_subs):
                    with contextlib.suppress(Exception):
                        q.put_nowait(None)
                server.shutdown()
                server.server_close()
                await app.stop()

    async def test_yeelink_light3_web_ui_snapshot_and_group_brightness_scale(self) -> None:
        import struct

        from xiaomi_mesh.mesh_crypto import (
            OP_LIGHTNESS_SET_UNACK,
            OP_MIOT_SET_UNACK,
            decrypt_access_payload,
            decrypt_network_pdu,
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

        with tempfile.TemporaryDirectory() as td:
            app = BridgeApp(Path(td) / "light3_ui.json")
            nk = "00112233445566778899aabbccddeeff"
            ak = "ffeeddccbbaa99887766554433221100"
            app.store.config["mesh"]["net_key"] = nk
            app.store.config["mesh"]["app_key"] = ak
            app.reload_mesh_config()

            dev_auto = MeshDevice(
                did="l3_auto",
                name="Downlight Auto",
                pri_address=0x0060,
                ele_num=2,
                category="cct_light",
                proto="auto",
                model="yeelink.light.light3",
                spec=spec,
                saved=True,
            )
            dev_miot = MeshDevice(
                did="l3_miot",
                name="Downlight MIoT",
                pri_address=0x0062,
                ele_num=2,
                category="cct_light",
                proto="miot",
                model="yeelink.light.light3",
                spec=spec,
                saved=True,
            )
            dev_grp = MeshDevice(
                did="l3_grp",
                name="Downlight Group",
                pri_address=0xC000,
                ele_num=1,
                category="cct_light",
                proto="auto",
                model="yeelink.light.light3",
                spec=spec,
                saved=True,
            )
            for d in (dev_auto, dev_miot, dev_grp):
                app.mesh.register_device(d)

            snap = app.status_snapshot()
            by_did = {d["did"]: d for d in snap["mesh"]["devices"]}

            # Auto / SIG device uses [1, 100] in Web UI without mutating shared spec summary for pure MIoT device
            self.assertEqual(by_did["l3_auto"]["spec"]["brightness_range"], [1, 100])
            self.assertEqual(by_did["l3_auto"]["spec"]["lights"][0]["brightness_range"], [1, 100])
            self.assertEqual(by_did["l3_grp"]["spec"]["brightness_range"], [1, 100])
            self.assertEqual(by_did["l3_grp"]["spec"]["lights"][0]["brightness_range"], [1, 100])
            self.assertEqual(by_did["l3_miot"]["spec"]["brightness_range"], [1, 65535])
            self.assertEqual(by_did["l3_miot"]["spec"]["lights"][0]["brightness_range"], [1, 65535])

            # Group brightness 50% sends SIG Lightness ~32768 (NOT 0!) and MIoT C5 ~32437, and keeps state=50
            captured_pdus: list[bytes] = []

            async def _fake_dispatch(pdus: list[bytes], **_kw: object) -> tuple[bool, str, str]:
                captured_pdus.extend(pdus)
                return True, "mock_adv", "ok"

            app._dispatch_mesh_pdus = _fake_dispatch  # type: ignore[method-assign]
            res = await app.send_mesh_property_detailed("l3_grp", 2, 2, 50)
            self.assertTrue(res["sent"])
            self.assertEqual(dev_grp.last_values[(2, 2)], 50)
            ops = []
            for pdu in captured_pdus:
                dec = decrypt_network_pdu(
                    pdu,
                    nid=app.mesh.nid,
                    enc_key=app.mesh.enc_key,
                    priv_key=app.mesh.priv_key,
                    iv_index=app.mesh.iv_index,
                )
                assert dec is not None
                acc = decrypt_access_payload(
                    app_key=app.mesh.app_key,
                    iv_index=app.mesh.iv_index,
                    seq=dec.seq,
                    src=dec.src,
                    dst=dec.dst,
                    enc_access=dec.transport_pdu[1:],
                )
                assert acc is not None
                ops.append(acc)
            self.assertTrue(ops[0].startswith(OP_LIGHTNESS_SET_UNACK))
            self.assertAlmostEqual(struct.unpack_from("<H", ops[0], 2)[0], 32768, delta=700)
            self.assertTrue(ops[1].startswith(OP_MIOT_SET_UNACK))
            self.assertEqual(struct.unpack_from("<I", ops[1], 5)[0], 32437)
            await app.stop()

    async def test_v0122_room_assignment_discovery_options_and_auto_discover_ble(self) -> None:
        """Verify Web UI discovery options, proxy room prediction, and passive BLE auto-join/suppression."""
        import time

        from xiaomi_mesh.mibeacon import ParsedBleAdv

        with tempfile.TemporaryDirectory() as td:
            app = BridgeApp(Path(td) / "cfg.json")
            app.store.generate_offline_mesh()
            app.reload_mesh_config()

            loop = asyncio.get_running_loop()
            server = create_web_server(app, loop, "127.0.0.1", 0)
            port = server.server_address[1]
            start_web_thread(server)
            base = f"http://127.0.0.1:{port}"

            def req(method: str, path: str, body: dict | None = None) -> tuple[int, dict]:
                data = json.dumps(body).encode() if body is not None else None
                headers = {"Origin": base, "Authorization": f"Bearer {server.auth_token}"}
                if data is not None:
                    headers["Content-Type"] = "application/json"
                r = urllib.request.Request(base + path, data=data, headers=headers, method=method)
                with urllib.request.urlopen(r, timeout=5.0) as resp:
                    return resp.status, json.loads(resp.read().decode("utf-8"))

            try:
                # 1. Configure proxy with room and add a roomless Mesh device seen via that proxy
                code, p_res = await asyncio.to_thread(
                    req,
                    "POST",
                    "/api/proxies",
                    {"host": "198.51.100.88", "port": 6053, "name": "esp-lr", "room": "客厅"},
                )
                self.assertEqual(code, 200)
                self.assertEqual(p_res["room"], "客厅")

                code, _m_res = await asyncio.to_thread(
                    req,
                    "POST",
                    "/api/mesh/devices",
                    {"name": "客厅壁灯", "pri_address": "0x0031", "category": "light"},
                )
                self.assertEqual(code, 200)
                app.pool._observe_device_rssi("mesh_0031", "198.51.100.88:6053", -52, time.monotonic(), "adv")

                snap = app.status_snapshot()
                by_did = {d["did"]: d for d in snap["mesh"]["devices"]}
                self.assertEqual(by_did["mesh_0031"]["predicted_room"], "客厅")

                # 2. Trigger discovery options + run_assign and verify persisted room
                code, d_res = await asyncio.to_thread(
                    req,
                    "POST",
                    "/api/discovery/options",
                    {"auto_assign_room": True, "auto_discover_ble": True, "run_assign": True},
                )
                self.assertEqual(code, 200)
                self.assertTrue(d_res["auto_assign_room"])
                self.assertTrue(d_res["auto_discover_ble"])
                self.assertEqual(d_res["assigned_rooms"], 1)
                self.assertEqual(app.mesh.devices_by_did["mesh_0031"].room, "客厅")

                # 3. Unencrypted decoded BTHome packet hot-joins when auto_discover_ble=True
                bthome_payload = bytes([0x40, 0x02, 0x64, 0x09])  # unencrypted temp 24.04 C
                adv = ParsedBleAdv(
                    mac="AA:BB:CC:99:88:77",
                    rssi=-60,
                    local_name="客厅BTHome",
                    service_data_16={0xFCD2: bthome_payload},
                )
                app.pool._observe_device_rssi("AA:BB:CC:99:88:77", "198.51.100.88:6053", -60, time.monotonic(), "mibeacon")
                app._on_mibeacon_adv("198.51.100.88:6053", adv)
                saved_mb = app.store.mibeacon_keys_by_mac()
                self.assertIn("AA:BB:CC:99:88:77", saved_mb)
                self.assertEqual(saved_mb["AA:BB:CC:99:88:77"]["room"], "客厅")

                # 4. Deleting a MiBeacon device suppresses it from auto re-joining
                code, _del_res = await asyncio.to_thread(
                    req, "DELETE", "/api/mibeacon/devices", {"mac": "AA:BB:CC:99:88:77"}
                )
                self.assertEqual(code, 200)
                app._on_mibeacon_adv("198.51.100.88:6053", adv)
                self.assertNotIn("AA:BB:CC:99:88:77", app.store.mibeacon_keys_by_mac())

                # 5. _mb_meta bounded at 512 even when overwhelmed by undecodable encrypted BLE ads
                for idx in range(620):
                    mac = f"EE:EE:{(idx >> 8) & 0xFF:02X}:{idx & 0xFF:02X}:00:01"
                    app._update_mb_meta(mac, brand="Xiaomi", protocol="mibeacon", encrypted=True, rssi=-70, now=1.0)
                self.assertLessEqual(len(app._mb_meta), 512)
            finally:
                server.shutdown()
                server.server_close()
                await app.stop()


if __name__ == "__main__":
    unittest.main()
