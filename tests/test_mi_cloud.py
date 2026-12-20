"""Offline loopback tests for zero-gateway Mi Home QR login & BLE Mesh/MiBeacon extraction."""
from __future__ import annotations

import asyncio
import base64
import http.client
import importlib
import json
import sys
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from unittest.mock import patch
from urllib.parse import parse_qs

from tests.test_hacs_integration import _FakeHass, _install_ha_stubs, _restore_modules
from xiaomi_mesh.app import BridgeApp
from xiaomi_mesh.mi_cloud import (
    _rc4_stream,
    decrypt_response,
    encrypt_params,
    signature,
    sign_nonce,
)
from xiaomi_mesh.web_ui import create_web_server, start_web_thread

_FAKE_PNG = base64.b64decode(
    "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mNk+A8AAQUBAScY42YAAAAASUVORK5CYII="
)


def _make_fake_mi_cloud_server(state: dict[str, Any]) -> tuple[ThreadingHTTPServer, str]:
    ssecurity_b64 = base64.b64encode(b"0123456789abcdef").decode("ascii")
    net_key = "00112233445566778899aabbccddeeff"
    app_key = "ffeeddccbbaa99887766554433221100"

    class _Handler(BaseHTTPRequestHandler):
        def log_message(self, _fmt: str, *_args: Any) -> None:
            return

        def do_GET(self) -> None:
            base_url = f"http://127.0.0.1:{self.server.server_port}"
            if self.path.startswith("/longPolling/loginUrl"):
                body = {
                    "code": 0,
                    "qr": f"{base_url}/qr.png",
                    "loginUrl": f"{base_url}/confirm",
                    "lp": f"{base_url}/lp/poll1",
                }
                raw = ("&&&START&&&" + json.dumps(body)).encode("utf-8")
                self.send_response(200)
                self.end_headers()
                self.wfile.write(raw)
                return
            if self.path == "/qr.png":
                self.send_response(200)
                self.send_header("Content-Type", "image/png")
                self.end_headers()
                self.wfile.write(_FAKE_PNG)
                return
            if self.path.startswith("/lp/"):
                state["lp_calls"] = state.get("lp_calls", 0) + 1
                if state.get("mode") == "notification":
                    raw = (
                        "&&&START&&&"
                        + json.dumps({"code": 0, "notificationUrl": f"{base_url}/verify-2fa"})
                    ).encode("utf-8")
                    self.send_response(200)
                    self.end_headers()
                    self.wfile.write(raw)
                    return
                ev = state.get("confirm_event")
                if ev is not None:
                    # Simulate real Xiaomi long-poll holding connection until confirmed or server timeout
                    if not ev.wait(timeout=0.35):
                        raw = b'&&&START&&&{"code":0}'
                        self.send_response(200)
                        self.end_headers()
                        self.wfile.write(raw)
                        return
                elif state["lp_calls"] < state.get("confirm_on_call", 2):
                    raw = b'&&&START&&&{"code":0}'
                    self.send_response(200)
                    self.end_headers()
                    self.wfile.write(raw)
                    return
                body = {
                    "code": 0,
                    "userId": 100012345,
                    "ssecurity": ssecurity_b64,
                    "location": f"{base_url}/sts?ticket=ok",
                }
                raw = ("&&&START&&&" + json.dumps(body)).encode("utf-8")
                self.send_response(200)
                self.end_headers()
                self.wfile.write(raw)
                return
            if self.path.startswith("/sts?"):
                self.send_response(302)
                self.send_header("Set-Cookie", "serviceToken=st_mock_token_xyz; Path=/")
                self.send_header("Location", f"{base_url}/sts-done")
                self.end_headers()
                return
            if self.path == "/sts-done":
                self.send_response(200)
                self.end_headers()
                self.wfile.write(b"ok")
                return
            self.send_response(404)
            self.end_headers()

        def do_POST(self) -> None:
            length = int(self.headers.get("Content-Length") or 0)
            form = parse_qs(self.rfile.read(length).decode("utf-8"))
            nonce = form["_nonce"][0]
            ssec = form["ssecurity"][0]
            sn = sign_nonce(ssec, nonce)
            enc_data = form["data"][0]
            req_data = json.loads(_rc4_stream(sn).crypt(base64.b64decode(enc_data)).decode("utf-8"))
            api_path = self.path[len("/app") :] if self.path.startswith("/app") else self.path

            if api_path == "/v2/blemesh/ctl_info":
                if state.get("omit_ctl_keys"):
                    resp_obj = {"code": 0, "result": {}}
                else:
                    resp_obj = {
                        "code": 0,
                        "result": {
                            "iv_index": "00000005",
                            "primary_netkey": {"id": "00", "key": net_key},
                            "ctl_appkey": {"id": "0000000000000000", "bind_id": "00", "key": app_key},
                        },
                    }
            elif api_path == "/v2/blemesh/ctl_netkey_get":
                if state.get("omit_ctl_keys"):
                    resp_obj = {"code": 0, "result": {"netkey_list": []}}
                else:
                    nk_list = [{"id": "00", "key": net_key}]
                    if state.get("secondary_net_key"):
                        nk_list.append({"id": "01", "key": state["secondary_net_key"]})
                    resp_obj = {"code": 0, "result": {"netkey_list": nk_list}}
            elif api_path == "/v2/blemesh/ctl_appkey_get":
                if state.get("omit_ctl_keys"):
                    resp_obj = {"code": 0, "result": {"appkey_list": []}}
                else:
                    ak_list = [{"id": "0000000000000000", "bind_id": "00", "key": app_key}]
                    if state.get("secondary_app_key"):
                        ak_list.append({"id": "0000000000000001", "bind_id": "01", "key": state["secondary_app_key"]})
                    resp_obj = {"code": 0, "result": {"appkey_list": ak_list}}
            elif api_path == "/home/device_list":
                dev_items = (
                    []
                    if state.get("shared_home_only")
                    else [
                        {
                            "did": "900001",
                            "name": "客厅三键领普开关",
                            "model": "linp.switch.sw3b1",
                            "mac": "aa:bb:cc:11:22:33",
                            "pid": 16,
                            "pdid": 4567,
                            "spec_type": "urn:miot-spec-v2:device:switch:0000A003:linp-sw3b1:1:0000C802",
                        },
                        {"did": "900001.s2", "name": "中键", "model": "linp.switch.sw3b1", "pid": 16},
                        {"did": "900001.s3", "name": "右键", "model": "linp.switch.sw3b1", "pid": 16},
                        {
                            "did": "blt.3.es3test",
                            "name": "卧室 ES3 人在",
                            "model": "linp.sensor_occupy.es3",
                            "mac": "11:22:33:44:55:66",
                            "pid": 6,
                            "pdid": 19999,
                        },
                        *(
                            [
                                {
                                    "did": "blt.3.lockd100",
                                    "name": "门锁",
                                    "model": "lumi.lock.bacn01",
                                    "mac": "f6:19:6f:8c:61:db",
                                    "pid": 6,
                                    "pdid": 1890,
                                }
                            ]
                            if state.get("include_lock")
                            else []
                        ),
                        {
                            "did": "123456",
                            "name": "WiFi Router",
                            "model": "xiaomi.router.be6500",
                            "localip": "192.0.2.1",
                            "pid": 0,
                        },
                        *(state.get("extra_dev_items") or []),
                    ]
                )
                resp_obj = {"code": 0, "result": {"list": dev_items}}
            elif api_path == "/v2/homeroom/gethome":
                if state.get("custom_homelist") is not None:
                    hl = list(state["custom_homelist"])
                elif state.get("shared_home_only"):
                    hl = [{"id": "889900", "uid": 200099999, "name": "他人共享家庭"}]
                elif state.get("extra_home_device"):
                    hl = [{"id": "778899", "uid": 100012345}]
                else:
                    hl = []
                resp_obj = {"code": 0, "result": {"homelist": hl}}
            elif api_path == "/v2/home/home_device_list":
                if state.get("shared_home_only") or state.get("extra_home_device"):
                    hlist = [
                        {
                            "did": "900099",
                            "name": "共享家庭开关",
                            "model": "linp.switch.q33",
                            "mac": "aa:bb:cc:44:55:66",
                            "pid": 16,
                            "pdid": 4567,
                            "spec_type": "urn:miot-spec-v2:device:switch:0000A003:linp-q33:2:0000C810",
                        }
                    ]
                else:
                    hlist = []
                resp_obj = {"code": 0, "result": {"list": hlist}}
            elif api_path == "/v2/blemesh/query_dev":
                qd_res: dict[str, Any] = {
                    "did": req_data.get("did"),
                    "mac": "AA:BB:CC:11:22:33",
                    "pdid": 4567,
                }
                if state.get("secondary_net_key"):
                    qd_res["appkey_id_list"] = [{"net_id": "01", "app_id": "0000000000000001"}]
                resp_obj = {"code": 0, "result": qd_res}
            elif api_path == "/v2/device/blt_get_beaconkey":
                did_req = req_data.get("did")
                pdid_req = int(req_data.get("pdid") or 1)
                bk_val = "0123456789abcdef0123456789abcdef"
                if did_req == "blt.3.lockd100":
                    if state.get("lock_retry_real_pdid") and pdid_req == 1890:
                        bk_val = "fedcba9876543210fedcba9876543210"
                    else:
                        bk_val = "ffffffffffffffffffffffffffffffff"
                resp_obj = {
                    "code": 0,
                    "result": {
                        "did": did_req,
                        "beaconkey": bk_val,
                    },
                }
            else:
                resp_obj = {"code": -1, "message": f"unknown {api_path}"}

            enc_resp = base64.b64encode(_rc4_stream(sn).crypt(json.dumps(resp_obj).encode("utf-8")))
            self.send_response(200)
            self.end_headers()
            self.wfile.write(enc_resp)

    srv = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    srv.daemon_threads = True
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv, f"http://127.0.0.1:{srv.server_port}"


class TestMiCloudQrExtractor(unittest.IsolatedAsyncioTestCase):
    def test_rc4_param_signing_and_response_roundtrip(self) -> None:
        ssec = base64.b64encode(b"secret16byteskey").decode("ascii")
        nonce = "MTIzNDU2NzgAAADk"
        wire, sn = encrypt_params("POST", "/v2/blemesh/ctl_info", ssec, nonce, {"data": "{}"})
        self.assertIn("rc4_hash__", wire)
        self.assertIn("signature", wire)
        expected_sig = signature(
            "POST",
            "/v2/blemesh/ctl_info",
            sn,
            {"data": wire["data"], "rc4_hash__": wire["rc4_hash__"]},
        )
        self.assertEqual(wire["signature"], expected_sig)

        plain_b64 = base64.b64encode(_rc4_stream(sn).crypt(b'{"code":0,"result":{"ok":true}}'))
        self.assertEqual(decrypt_response(sn, plain_b64)["result"]["ok"], True)

    async def test_loopback_qr_extraction_web_ui_and_hacs_flows(self) -> None:
        state: dict[str, Any] = {"confirm_on_call": 2}
        srv, base = _make_fake_mi_cloud_server(state)
        try:
            # 1. Web UI / BridgeApp QR start + pending poll + confirmed poll + import + merge preserve pri_address
            with tempfile.TemporaryDirectory() as td:
                cfg_path = Path(td) / "config.json"
                app = BridgeApp(cfg_path)
                # Pre-save the 3-gang switch with already learned pri_address=0x0040 so cloud merge preserves it
                app.store.upsert_mesh_device(
                    {
                        "did": "900001",
                        "name": "客厅三键领普开关",
                        "mac": "AA:BB:CC:11:22:33",
                        "pri_address": 0x0040,
                        "ele_num": 3,
                        "category": "switch",
                    }
                )
                loop = asyncio.get_running_loop()
                web_srv = create_web_server(app, loop, "127.0.0.1", 0)
                port = web_srv.server_address[1]
                start_web_thread(web_srv)
                try:
                    def _post(path: str, payload: dict[str, Any]) -> dict[str, Any]:
                        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5.0)
                        try:
                            conn.request(
                                "POST",
                                path,
                                body=json.dumps(payload).encode("utf-8"),
                                headers={
                                    "Content-Type": "application/json",
                                    "Authorization": f"Bearer {web_srv.auth_token}",
                                },
                            )
                            resp = conn.getresponse()
                            self.assertEqual(resp.status, 200)
                            return json.loads(resp.read().decode("utf-8"))
                        finally:
                            conn.close()

                    orig_for_region = app.cloud_qr.start_session
                    with patch.object(
                        app.cloud_qr,
                        "start_session",
                        side_effect=lambda region="cn", **_kw: orig_for_region(
                            region, account_base=base, api_base=f"{base}/app", auto_poll=False
                        ),
                    ):
                        r_start = await asyncio.to_thread(_post, "/api/cloud/qr/start", {"region": "cn"})
                    self.assertTrue(r_start["qr_data_uri"].startswith("data:image/png;base64,"))
                    fid = r_start["flow_id"]

                    r_pending = await asyncio.to_thread(_post, "/api/cloud/qr/poll", {"flow_id": fid})
                    self.assertEqual(r_pending["state"], "pending")

                    r_done = await asyncio.to_thread(_post, "/api/cloud/qr/poll", {"flow_id": fid})
                    self.assertEqual(r_done["state"], "done")
                    self.assertTrue(r_done["summary"]["has_mesh_keys"])
                    self.assertEqual(r_done["summary"]["mesh_devices"], 1)
                    self.assertEqual(r_done["summary"]["mibeacon_devices"], 1)

                    # Verify Mesh keys loaded, anti-replay 0x7E88 assigned, and pri_address=0x0040 preserved
                    self.assertTrue(app.mesh.keys_ready)
                    self.assertEqual(app.mesh.unicast_address, 0x7E88)
                    dev_900001 = app.mesh.devices_by_did["900001"]
                    self.assertEqual(dev_900001.pri_address, 0x0040)
                    self.assertEqual(dev_900001.ele_num, 3)
                    self.assertIn("11:22:33:44:55:66", app.store.mibeacon_keys_by_mac())
                    # Ensure transient QR session wiped from memory
                    self.assertIsNone(app.cloud_qr.get_session(fid))
                finally:
                    await asyncio.to_thread(web_srv.shutdown)
                    web_srv.server_close()
                    await app.stop()

            # 2. HACS ConfigFlow (background LP polling + HTTPS QR URL + multi-home + error detail surfacing)
            saved_mods, _backend = _install_ha_stubs()
            try:
                cf_mod = importlib.import_module("custom_components.esphome_xiaomi_mesh.config_flow")
                const = importlib.import_module("custom_components.esphome_xiaomi_mesh.const")
                ha_ce = sys.modules["homeassistant.config_entries"]
                confirm_ev = threading.Event()
                state["lp_calls"] = 0
                state["confirm_event"] = confirm_ev
                state["extra_home_device"] = True

                orig_start = cf_mod._QR_MANAGER.start_session
                with patch.object(
                    cf_mod._QR_MANAGER,
                    "start_session",
                    side_effect=lambda region="cn", **_kw: orig_start(
                        region, account_base=base, api_base=f"{base}/app", auto_poll=True
                    ),
                ):
                    flow = cf_mod.EspHomeXiaomiMeshConfigFlow()
                    flow.hass = _FakeHass(asyncio.get_running_loop())
                    step_qr = await flow.async_step_user(
                        {"qr_cloud_sync": True, "cloud_region": "cn", "esphome_proxy": "192.0.2.50"}
                    )
                    self.assertEqual(step_qr["type"], "form")
                    self.assertEqual(step_qr["step_id"], "cloud_qr")
                    # HACS Markdown uses the direct QR image URL (never data: URI which HA strips)
                    self.assertIn(f"{base}/qr.png", step_qr["description_placeholders"]["qr_markdown"])
                    self.assertNotIn("data:image/png;base64,", step_qr["description_placeholders"]["qr_markdown"])

                    # Background LP thread catches phone confirmation BEFORE user even clicks Submit!
                    confirm_ev.set()
                    created = await flow.async_step_cloud_qr({})
                    self.assertEqual(created["type"], "create_entry")
                    self.assertEqual(created["data"][const.CONF_NET_KEY], "00112233445566778899aabbccddeeff")
                    self.assertEqual(created["data"][const.CONF_IV_INDEX], 5)
                    # Both /home/device_list (900001) and /v2/home/home_device_list (900099) are merged!
                    dids = {d["did"] for d in created["data"][const.CONF_DEVICES]}
                    self.assertEqual(dids, {"900001", "900099"})
                    self.assertEqual(created["data"][const.CONF_MIBEACON_DEVICES][0]["mac"], "11:22:33:44:55:66")
                    self.assertEqual(created["data"][const.CONF_PROXIES][0]["host"], "192.0.2.50")

                    # Verify notificationUrl security check surfaces exact detail in HACS instead of looping pending
                    state["confirm_event"] = None
                    state["mode"] = "notification"
                    flow_err = cf_mod.EspHomeXiaomiMeshConfigFlow()
                    flow_err.hass = flow.hass
                    await flow_err.async_step_user({"qr_cloud_sync": True, "cloud_region": "cn"})
                    err_step = await flow_err.async_step_cloud_qr({})
                    self.assertEqual(err_step["errors"]["base"], "cloud_sync_failed")
                    self.assertIn("/verify-2fa", err_step["description_placeholders"]["qr_markdown"])

                    # OptionsFlow cloud_qr_sync also works end-to-end
                    state["mode"] = ""
                    state["extra_home_device"] = False
                    state["lp_calls"] = 0
                    state["confirm_on_call"] = 1
                    entry = ha_ce.ConfigEntry("e_qr", created["data"])
                    flow.hass.register_entry(entry)
                    opt = cf_mod.EspHomeXiaomiMeshConfigFlow.async_get_options_flow(entry)
                    opt.hass = flow.hass
                    opt.handler = entry.entry_id
                    opt_qr = await opt.async_step_cloud_qr_sync(None)
                    self.assertEqual(opt_qr["step_id"], "cloud_qr_sync")
                    opt_done = await opt.async_step_cloud_qr_sync({"cloud_region": "cn"})
                    self.assertEqual(opt_done["type"], "create_entry")
                    self.assertEqual(len(opt_done["data"][const.CONF_DEVICES]), 2)

                    # Secondary NetKey/AppKey selection via query_dev appkey_id_list + netkey_get/appkey_get
                    sec_nk = "abcdef0123456789abcdef0123456789"
                    sec_ak = "9876543210fedcba9876543210fedcba"
                    state["secondary_net_key"] = sec_nk
                    state["secondary_app_key"] = sec_ak
                    state["lp_calls"] = 0
                    state["confirm_on_call"] = 1
                    flow_sec = cf_mod.EspHomeXiaomiMeshConfigFlow()
                    flow_sec.hass = flow.hass
                    await flow_sec.async_step_user({"qr_cloud_sync": True, "cloud_region": "cn"})
                    created_sec = await flow_sec.async_step_cloud_qr({})
                    self.assertEqual(created_sec["type"], "create_entry")
                    self.assertEqual(created_sec["data"][const.CONF_NET_KEY], sec_nk)
                    self.assertEqual(created_sec["data"][const.CONF_APP_KEY], sec_ak)
                    state.pop("secondary_net_key", None)
                    state.pop("secondary_app_key", None)

                    state["shared_home_only"] = True
                    state["omit_ctl_keys"] = False
                    state["lp_calls"] = 0
                    state["confirm_on_call"] = 1
                    sess_sh = cf_mod._QR_MANAGER.start_session("cn")
                    res_sh = await asyncio.to_thread(cf_mod._QR_MANAGER.poll_and_extract, sess_sh.flow_id, poll_timeout=4.0)
                    self.assertEqual(res_sh["state"], "done")
                    self.assertEqual(res_sh["summary"]["shared_mesh_devices"], 1)
                    self.assertEqual(res_sh["summary"]["own_mesh_devices"], 0)
                    self.assertEqual(len(res_sh["summary"]["network_id"]), 16)
                    self.assertIn("共享家庭", res_sh["summary"]["warning"])

                    # Missing NetKey rejection (never silently generate fake random keys!)
                    state["omit_ctl_keys"] = True
                    state["lp_calls"] = 0
                    state["confirm_on_call"] = 1
                    flow_shared = cf_mod.EspHomeXiaomiMeshConfigFlow()
                    flow_shared.hass = flow.hass
                    await flow_shared.async_step_user({"qr_cloud_sync": True, "cloud_region": "cn"})
                    err_shared = await flow_shared.async_step_cloud_qr({})
                    self.assertEqual(err_shared["type"], "form")
                    self.assertEqual(err_shared["errors"]["base"], "cloud_sync_failed")
                    self.assertIn("共享家庭", err_shared["description_placeholders"]["qr_markdown"])
                    state.pop("shared_home_only", None)
                    state.pop("omit_ctl_keys", None)

                    # Placeholder all-f beaconkey retry with row pdid + fallback clearing & warning
                    state["include_lock"] = True
                    state["lp_calls"] = 0
                    state["confirm_on_call"] = 1
                    sess_lock = cf_mod._QR_MANAGER.start_session("cn")
                    res_lock = await asyncio.to_thread(cf_mod._QR_MANAGER.poll_and_extract, sess_lock.flow_id, poll_timeout=4.0)
                    self.assertEqual(res_lock["state"], "done")
                    lock_entry = next(
                        d for d in res_lock["bundle"]["mibeacon"]["devices"] if d["mac"] == "F6:19:6F:8C:61:DB"
                    )
                    self.assertEqual(lock_entry["beaconkey"], "")
                    self.assertEqual(res_lock["summary"]["placeholder_beaconkey_devices"], ["门锁 (lumi.lock.bacn01)"])
                    self.assertIn("全 f 占位符", res_lock["summary"]["warning"])

                    # Retry with real row pdid=1890 recovers non-placeholder key when cloud returns it
                    state["lock_retry_real_pdid"] = True
                    state["lp_calls"] = 0
                    state["confirm_on_call"] = 1
                    sess_lock2 = cf_mod._QR_MANAGER.start_session("cn")
                    res_lock2 = await asyncio.to_thread(cf_mod._QR_MANAGER.poll_and_extract, sess_lock2.flow_id, poll_timeout=4.0)
                    lock_entry2 = next(
                        d for d in res_lock2["bundle"]["mibeacon"]["devices"] if d["mac"] == "F6:19:6F:8C:61:DB"
                    )
                    self.assertEqual(lock_entry2["beaconkey"], "fedcba9876543210fedcba9876543210")
                    self.assertNotIn("placeholder_beaconkey_devices", res_lock2["summary"])
                    state.pop("include_lock", None)
                    state.pop("lock_retry_real_pdid", None)
                cf_mod._QR_MANAGER.clear()
            finally:
                _restore_modules(saved_mods)
        finally:
            srv.shutdown()
            srv.server_close()

    def test_multi_brand_mesh_classification_and_manufacturer(self) -> None:
        from xiaomi_mesh.mi_cloud import _infer_ele_num, _infer_mesh_category, _is_mesh_device
        from xiaomi_mesh.miot_spec import infer_brand_manufacturer

        self.assertEqual(_infer_mesh_category("yeelink.light.strip6", ""), "cct_light")
        self.assertEqual(_infer_mesh_category("yeelink.light.mono1", ""), "light")
        self.assertEqual(_infer_mesh_category("linp.switch.sw3", ""), "switch")
        self.assertEqual(_infer_mesh_category("dooya.curtain.m1", ""), "curtain")
        self.assertEqual(_infer_mesh_category("midea.aircondition.v1", ""), "climate")
        self.assertEqual(_infer_ele_num("lemesh.switch.sw3b", split_count=0, model_ele_count=0), 3)
        self.assertTrue(_is_mesh_device({"did": "123456", "model": "090615.switch.akstft", "pid": "16"}))
        self.assertFalse(
            _is_mesh_device({"did": "789012", "model": "linp.switch.q33", "localip": "192.168.1.2"})
        )
        self.assertEqual(infer_brand_manufacturer("linp.switch.q33"), "Linptech")
        self.assertEqual(infer_brand_manufacturer("yeelink.light.color1"), "Yeelight")
        self.assertEqual(infer_brand_manufacturer("lumi.switch.b2na"), "Aqara")
        self.assertEqual(infer_brand_manufacturer("", protocol="bthome_v2"), "BTHome")

    async def test_v0120_classification_split_names_and_cancel_session(self) -> None:
        """Verify Wi-Fi/BLE device classification, split_names folding, and QR cancel_session()."""
        from xiaomi_mesh.mi_cloud import (
            MiCloudQrManager,
            _classify_skipped_kind,
            _is_mesh_device,
            _is_mibeacon_device,
        )

        # 1. Direct classification predicates for edge-case Wi-Fi and numeric BLE devices
        bar2_row = {"did": "2001", "name": "ScreenBar", "model": "xiaomi.light.bar2", "pid": "16"}
        speaker_row = {"did": "2002", "name": "XiaoAI", "model": "xiaomi.wifispeaker.lx06"}
        offline_wifi_row = {"did": "2003", "name": "Purifier", "model": "zhimi.airpurifier.mb3", "pid": "0"}
        numeric_ble_row = {
            "did": "3004",
            "name": "BLE Thermometer",
            "model": "miaomiaoce.sensor_ht.t2",
            "mac": "AA:BB:CC:77:88:99",
            "pid": "6",
            "pdid": 1234,
        }
        for wifi_row in (bar2_row, speaker_row, offline_wifi_row):
            self.assertFalse(_is_mesh_device(wifi_row))
            self.assertFalse(_is_mibeacon_device(wifi_row))
            self.assertEqual(_classify_skipped_kind(wifi_row), "wifi")

        self.assertFalse(_is_mesh_device(numeric_ble_row))
        self.assertTrue(_is_mibeacon_device(numeric_ble_row))

        # 2. End-to-end cloud extraction: Wi-Fi skipped with counts/examples, pid="6" routed to BLE, split_names folded
        state: dict[str, Any] = {
            "confirm_on_call": 1,
            "extra_dev_items": [
                bar2_row,
                speaker_row,
                offline_wifi_row,
                numeric_ble_row,
                {"did": "900001.s4", "name": "第四键", "model": "linp.switch.sw3b1", "pid": 16},
            ],
        }
        srv, base = _make_fake_mi_cloud_server(state)
        try:
            mgr = MiCloudQrManager()
            sess = mgr.start_session("cn", account_base=base, api_base=f"{base}/app", auto_poll=False)
            res = await asyncio.to_thread(mgr.poll_and_extract, sess.flow_id, poll_timeout=4.0)
            self.assertEqual(res["state"], "done")

            mesh_devs = res["bundle"]["mesh"]["devices"]
            mesh_dids = {d["did"] for d in mesh_devs}
            self.assertEqual(mesh_dids, {"900001"})
            self.assertNotIn("2001", mesh_dids)
            self.assertNotIn("2002", mesh_dids)
            self.assertNotIn("2003", mesh_dids)
            self.assertNotIn("3004", mesh_dids)

            # split_names folds child .s2/.s3/.s4 gang names sorted numerically by siid
            dev_900001 = mesh_devs[0]
            self.assertEqual(
                list(dev_900001["split_names"].items()),
                [("2", "中键"), ("3", "右键"), ("4", "第四键")],
            )

            # pid="6" numeric DID routes to MiBeacon/BLE devices
            mb_macs = {d["mac"] for d in res["bundle"]["mibeacon"]["devices"]}
            self.assertIn("AA:BB:CC:77:88:99", mb_macs)

            # classification.skipped_non_ble reports accurate Wi-Fi counts, models, and examples
            clf = res["summary"]["classification"]
            self.assertEqual(clf["imported_mesh"], 1)
            self.assertEqual(clf["imported_ble"], 2)
            skipped = clf["skipped_non_ble"]
            self.assertEqual(skipped["count"], 4)  # router + bar2 + lx06 + pid=0 purifier
            self.assertEqual(skipped["by_kind"]["wifi"], 4)
            self.assertIn("xiaomi.light.bar2", skipped["models"])
            self.assertIn("xiaomi.wifispeaker.lx06", skipped["models"])
            self.assertIn("zhimi.airpurifier.mb3", skipped["models"])
            ex_dids = {e["did"] for e in skipped["examples"]}
            self.assertTrue({"123456", "2001", "2002", "2003"}.issubset(ex_dids))

            # 3. cancel_session() cancels active polling and wipes session state
            ev_hold = threading.Event()
            state["confirm_event"] = ev_hold
            sess2 = mgr.start_session("cn", account_base=base, api_base=f"{base}/app", auto_poll=True)
            fid2 = sess2.flow_id
            self.assertIsNotNone(mgr.get_session(fid2))
            mgr.cancel_session(fid2)
            self.assertIsNone(mgr.get_session(fid2))
            self.assertTrue(sess2.stop_event.is_set())
            self.assertTrue(sess2.ready_event.is_set())
            self.assertEqual(sess2.qr_data_uri, "")
            self.assertIsNone(sess2.done_result)
            mgr.cancel_session("")
            mgr.cancel_session("missing_flow_id")
            ev_hold.set()
            mgr.clear()
        finally:
            srv.shutdown()
            srv.server_close()

    async def test_v0122_cloud_roomlist_and_keystore_room_persistence(self) -> None:
        """Verify roomlist extraction from /v2/homeroom/gethome and KeyStore room/discovery fields."""
        import tempfile
        from pathlib import Path

        from xiaomi_mesh.key_store import KeyStore
        from xiaomi_mesh.mi_cloud import MiCloudQrManager

        state: dict[str, Any] = {
            "confirm_on_call": 1,
            "custom_homelist": [
                {
                    "id": "778899",
                    "uid": 100012345,
                    "roomlist": [
                        {"name": "客厅", "dids": ["900001", "900001.s2"]},
                        {"name": "卧室", "dids": ["blt.3.es3test"]},
                    ],
                }
            ],
        }
        srv, base = _make_fake_mi_cloud_server(state)
        try:
            mgr = MiCloudQrManager()
            sess = mgr.start_session("cn", account_base=base, api_base=f"{base}/app", auto_poll=False)
            res = await asyncio.to_thread(mgr.poll_and_extract, sess.flow_id, poll_timeout=4.0)
            self.assertEqual(res["state"], "done")
            self.assertEqual(res["bundle"]["rooms"], ["客厅", "卧室"])
            self.assertEqual(res["summary"]["rooms_count"], 2)
            mesh_by_did = {d["did"]: d for d in res["bundle"]["mesh"]["devices"]}
            mb_by_mac = {d["mac"]: d for d in res["bundle"]["mibeacon"]["devices"]}
            self.assertEqual(mesh_by_did["900001"]["room"], "客厅")
            self.assertEqual(mb_by_mac["11:22:33:44:55:66"]["room"], "卧室")

            with tempfile.TemporaryDirectory() as td:
                ks = KeyStore(Path(td) / "cfg.json")
                ks.import_bundle(res["bundle"])
                self.assertEqual({d.did: d.room for d in ks.mesh_devices()}["900001"], "客厅")
                self.assertEqual(ks.mibeacon_keys_by_mac()["11:22:33:44:55:66"]["room"], "卧室")
                opts = ks.set_discovery_options(auto_assign_room=False, auto_discover_ble=True)
                self.assertEqual(opts, {"auto_assign_room": False, "auto_discover_ble": True})
                ks.suppress_mibeacon_mac("11:22:33:44:55:66")
                self.assertIn("11:22:33:44:55:66", ks.config["mibeacon"]["suppressed_macs"])
                ks.upsert_proxy("198.51.100.12", 6053, name="esp-lr", room="客厅")
                self.assertEqual(ks.config["proxies"][0]["room"], "客厅")
        finally:
            srv.shutdown()
            srv.server_close()

    async def test_qr_sharded_hosts_sts_cookies_transient_lp_and_nested_keys(self) -> None:
        """Verify SSRF host checks, STS cookie ranking, cUserId, LP disconnect survival, nested keys & cancel."""
        import http.cookiejar
        import ssl

        from xiaomi_mesh.mi_cloud import (
            CloudRegionEndpoints,
            MiCloudError,
            MiCloudQrManager,
            _collect_key_map,
            _extract_ctl_key,
            _same_key_id,
            _unwrap_qdev,
            validate_cloud_url,
        )

        # 1. Sharded Xiaomi domains allowed; untrusted/credentials/non-HTTPS/IPs blocked
        for ok in (
            "https://account.xiaomi.com/pass/qr/login",
            "https://lp.account.xiaomi.com/lp/s",
            "https://c3.lp.account.xiaomi.com/lp/s?id=1",
            "https://ak.lp.account.xiaomi.com/lp/s?id=2",
            "https://c3.account.xiaomi.com/longPolling/login",
            "https://de.sts.api.io.mi.com/sts",
            "https://cnbj1.fds.api.xiaomi.com/qr.png",
            "https://c.id.mi.com/auth",
        ):
            with self.subTest(ok=ok):
                self.assertTrue(validate_cloud_url(ok).startswith("https://"))

        for bad in (
            "http://account.xiaomi.com/longPolling/loginUrl",
            "https://evil.example/steal",
            "https://evilaccount.xiaomi.com/x",
            "https://account.xiaomi.com.evil.com/x",
            "https://.account.xiaomi.com/x",
            "https://c3..account.xiaomi.com/x",
            "https://-c3.lp.account.xiaomi.com/x",
            "https://account.xiaomi.com./x",
            "https://c3.lp.account.xiaomi.com:8443/lp",
            "https://127.0.0.1/ssrf",
            "https://user:pass@account.xiaomi.com/x",
        ):
            with self.subTest(bad=bad):
                with self.assertRaises(MiCloudError):
                    validate_cloud_url(bad)

        # 2. Nested/flat Mesh key helpers & decimal vs hex key IDs
        self.assertTrue(_same_key_id("16", "0x10"))
        self.assertFalse(_same_key_id("16", "0x16"))
        nk = "aa" * 16
        ak = "bb" * 16
        dk = "cc" * 16
        self.assertEqual(
            _extract_ctl_key({"primary_netkey": nk}, "primary_netkey", ("net_key",), ("net_keys",)),
            nk,
        )
        self.assertEqual(
            _extract_ctl_key({"net_key": {"netkey": nk}}, "primary_netkey", ("net_key",), ("net_keys",)),
            nk,
        )
        self.assertEqual(
            _extract_ctl_key({"netkey_list": [{"net_key": nk}]}, "primary_netkey", ("net_key",), ("netkey_list",)),
            nk,
        )
        km = _collect_key_map([{"netkey_id": 16, "net_key": nk}], bind_field="bind_id")
        self.assertEqual(km["16"][0], nk)
        self.assertEqual(
            _unwrap_qdev({"list": [{"did": "1", "dev_key": {"key": dk}}, {"did": "2", "dev_key": ak}]}, "1")["dev_key"],
            {"key": dk},
        )
        self.assertEqual(_unwrap_qdev({"dev_info": {"dev_key": dk}}, "1")["dev_key"], dk)

        # 3. Real HTTP server testing STS EXPIRED/yetAnotherServiceToken + api.io preference,
        # cUserId-only cookie, >5 transient LP errors, untrusted redirect blocking, and /api/cloud/qr/cancel
        ssecurity_b64 = base64.b64encode(b"0123456789abcdef").decode("ascii")
        recorded_cookies: list[str] = []
        lp_attempts = 0
        sts_mode = "prefer_yast"

        class _HardeningHandler(BaseHTTPRequestHandler):
            def log_message(self, _fmt: str, *_args: Any) -> None:
                return

            def do_GET(self) -> None:
                nonlocal lp_attempts
                base_url = f"http://127.0.0.1:{self.server.server_port}"
                if self.path.startswith("/longPolling/loginUrl"):
                    body = {
                        "code": 0,
                        "qr": f"{base_url}/qr.png",
                        "loginUrl": f"{base_url}/confirm",
                        "lp": f"{base_url}/lp/poll",
                    }
                    self.send_response(200)
                    self.end_headers()
                    self.wfile.write(("&&&START&&&" + json.dumps(body)).encode("utf-8"))
                    return
                if self.path == "/qr.png":
                    self.send_response(200)
                    self.send_header("Content-Type", "image/png")
                    self.end_headers()
                    self.wfile.write(_FAKE_PNG)
                    return
                if self.path.startswith("/lp/"):
                    lp_attempts += 1
                    if lp_attempts <= 3:
                        # Close socket immediately -> RemoteDisconnected in urllib!
                        self.connection.close()
                        return
                    if lp_attempts <= 5:
                        self.send_response(504)
                        self.end_headers()
                        return
                    if lp_attempts == 6:
                        self.send_response(408)
                        self.end_headers()
                        return
                    body = {
                        "code": 0,
                        "cUserId": "cuid_only_99",
                        "ssecurity": ssecurity_b64,
                        "location": f"{base_url}/sts?mode={sts_mode}",
                    }
                    self.send_response(200)
                    self.end_headers()
                    self.wfile.write(("&&&START&&&" + json.dumps(body)).encode("utf-8"))
                    return
                if self.path.startswith("/sts"):
                    if "mode=evil" in self.path:
                        self.send_response(302)
                        self.send_header("Set-Cookie", "serviceToken=leaked_tok; Path=/")
                        self.send_header("Location", "https://evil.example/steal")
                        self.end_headers()
                        return
                    self.send_response(302)
                    self.send_header("Set-Cookie", "serviceToken=EXPIRED; Path=/")
                    self.send_header("Set-Cookie", "yetAnotherServiceToken=yast_good_token; Path=/")
                    self.send_header("Location", f"{base_url}/sts-done")
                    self.end_headers()
                    return
                if self.path == "/sts-done":
                    self.send_response(200)
                    self.end_headers()
                    self.wfile.write(b"ok")
                    return
                self.send_response(404)
                self.end_headers()

            def do_POST(self) -> None:
                recorded_cookies.append(str(self.headers.get("Cookie") or ""))
                length = int(self.headers.get("Content-Length") or 0)
                form = parse_qs(self.rfile.read(length).decode("utf-8"))
                sn = sign_nonce(form["ssecurity"][0], form["_nonce"][0])
                api_path = self.path[len("/app") :] if self.path.startswith("/app") else self.path
                if api_path == "/v2/blemesh/ctl_info":
                    resp_obj: dict[str, Any] = {
                        "code": 0,
                        "result": {
                            "iv_index": "00000002",
                            "primary_netkey": nk,
                            "ctl_appkey": {"app_key": ak, "id": "0"},
                        },
                    }
                elif api_path == "/home/device_list":
                    resp_obj = {
                        "code": 0,
                        "result": {
                            "list": [
                                {
                                    "did": "910001",
                                    "name": "Nested Key Switch",
                                    "model": "linp.switch.sw1",
                                    "mac": "AA:BB:CC:DD:EE:01",
                                    "pid": "21",
                                }
                            ]
                        },
                    }
                elif api_path == "/v2/homeroom/gethome":
                    resp_obj = {"code": 0, "result": {"homelist": []}}
                elif api_path == "/v2/blemesh/query_dev":
                    resp_obj = {"code": 0, "result": {"dev_info": {"pri_address": 32, "dev_key": {"key": dk}}}}
                else:
                    resp_obj = {"code": 0, "result": {}}
                enc = base64.b64encode(_rc4_stream(sn).crypt(json.dumps(resp_obj).encode("utf-8")))
                self.send_response(200)
                self.end_headers()
                self.wfile.write(enc)

        srv = ThreadingHTTPServer(("127.0.0.1", 0), _HardeningHandler)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        base = f"http://127.0.0.1:{srv.server_address[1]}"
        try:
            mgr = MiCloudQrManager()
            sess = mgr.start_session("cn", account_base=base, api_base=f"{base}/app", auto_poll=True)
            res: dict[str, Any] = {"state": "pending"}
            for _ in range(30):
                res = await asyncio.to_thread(mgr.poll_and_extract, sess.flow_id, poll_timeout=1.0)
                if res.get("state") != "pending":
                    break
            self.assertEqual(res["state"], "done")
            self.assertGreaterEqual(lp_attempts, 7)
            self.assertEqual(res["bundle"]["mesh"]["net_key"], nk)
            self.assertEqual(res["bundle"]["mesh"]["app_key"], ak)
            self.assertEqual(res["bundle"]["mesh"]["devices"][0]["dev_key"], dk)
            # Cookie carries yetAnotherServiceToken + cUserId (never userId=cuid_only_99)
            self.assertTrue(any("yetAnotherServiceToken=yast_good_token" in c for c in recorded_cookies))
            self.assertTrue(any("cUserId=cuid_only_99" in c and "userId=" not in c for c in recorded_cookies))

            # STS untrusted redirect rejected
            sts_mode = "evil"
            with self.assertRaises(MiCloudError):
                mgr._finish_sts(
                    f"{base}/sts?mode=evil",
                    "ua",
                    allowed_origins=frozenset({("http", "127.0.0.1", srv.server_address[1])}),
                )

            # Cookie jar domain preference: api.io.mi.com overrides stale account.xiaomi.com cookie
            cj = http.cookiejar.CookieJar()
            for dom, val in ((".account.xiaomi.com", "stale_account_st"), (".api.io.mi.com", "fresh_api_st")):
                cj.set_cookie(
                    http.cookiejar.Cookie(
                        version=0, name="serviceToken", value=val, port=None, port_specified=False,
                        domain=dom, domain_specified=True, domain_initial_dot=True,
                        path="/", path_specified=True, secure=True, expires=None,
                        discard=True, comment=None, comment_url=None, rest={},
                    )
                )
            from xiaomi_mesh.mi_cloud import _pick_best_service_token
            self.assertEqual(_pick_best_service_token(cj, [], ("api.io.mi.com",)), "fresh_api_st")

            # _is_timeout_exc recognizes ssl.SSLError('The read operation timed out')
            from xiaomi_mesh.mi_cloud import _is_timeout_exc
            self.assertTrue(_is_timeout_exc(ssl.SSLError("The read operation timed out")))

            # Web UI /api/cloud/qr/cancel endpoint cancels flow
            with tempfile.TemporaryDirectory() as td:
                app = BridgeApp(Path(td) / "config.json")
                orig_s = app.cloud_qr.start_session
                app.cloud_qr.start_session = lambda region="cn", **_kw: orig_s(  # type: ignore[method-assign]
                    region, account_base=base, api_base=f"{base}/app", auto_poll=False
                )
                loop = asyncio.get_running_loop()
                web_srv = create_web_server(app, loop, "127.0.0.1", 0)
                wport = web_srv.server_address[1]
                start_web_thread(web_srv)
                try:
                    def _wpost(path: str, payload: dict[str, Any]) -> dict[str, Any]:
                        conn = http.client.HTTPConnection("127.0.0.1", wport, timeout=5.0)
                        try:
                            conn.request(
                                "POST",
                                path,
                                body=json.dumps(payload).encode("utf-8"),
                                headers={
                                    "Content-Type": "application/json",
                                    "Authorization": f"Bearer {web_srv.auth_token}",
                                },
                            )
                            r = conn.getresponse()
                            self.assertEqual(r.status, 200)
                            return json.loads(r.read().decode("utf-8"))
                        finally:
                            conn.close()

                    started = await asyncio.to_thread(_wpost, "/api/cloud/qr/start", {"region": "cn"})
                    cfid = started["flow_id"]
                    self.assertIsNotNone(app.cloud_qr.get_session(cfid))
                    cancelled = await asyncio.to_thread(_wpost, "/api/cloud/qr/cancel", {"flow_id": cfid})
                    self.assertTrue(cancelled["ok"])
                    self.assertIsNone(app.cloud_qr.get_session(cfid))
                finally:
                    await asyncio.to_thread(web_srv.shutdown)
                    web_srv.server_close()
                    await app.stop()

            # Ensure CloudRegionEndpoints helper reference stays intact
            self.assertEqual(CloudRegionEndpoints.for_region("cn").api_base, "https://api.io.mi.com/app")
            mgr.clear()
        finally:
            srv.shutdown()
            srv.server_close()


if __name__ == "__main__":
    unittest.main()
