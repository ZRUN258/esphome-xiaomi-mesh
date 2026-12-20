"""Comprehensive unit and integration tests for BLE Mesh switch factory-reset self-healing."""
from __future__ import annotations

import asyncio
import contextlib
import hashlib
import http.client
import importlib
import json
import socket
import struct
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from types import SimpleNamespace
from typing import Any
from unittest.mock import AsyncMock

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

from xiaomi_mesh.app import BridgeApp
from xiaomi_mesh.key_store import KeyStore
from xiaomi_mesh.mesh_crypto import (
    OP_GEN_ONOFF_STATUS,
    MeshDevice,
    MeshEngine,
)
from xiaomi_mesh.mesh_self_heal import (
    GATEWAY_BAD_TTL_S,
    HEAL_MAC_COOLDOWN_S,
    MeshSelfHealCoordinator,
    MiioRpcError,
    build_restore_writes,
    find_default_power_on_prop,
    find_switch_flex_prop,
    is_ble_mesh_gateway_model,
    is_valid_gateway_ip,
    is_valid_miio_token,
    merge_gateway_lists,
    redact_gateway_list,
    send_miio_rpc,
    update_device_restore_prefs,
)
from xiaomi_mesh.mibeacon import ParsedBleAdv
from xiaomi_mesh.miot_spec import MiotSpecRegistry
from xiaomi_mesh.web_ui import create_web_server, start_web_thread


class _LoopbackMiioGateway:
    """In-process UDP mock Xiaomi BLE Mesh gateway speaking real miIO v2 crypto."""

    def __init__(self, token_hex: str, *, dev_id: bytes = b"\x01\x02\x03\x04") -> None:
        self.token = bytes.fromhex(token_hex)
        self.dev_id = dev_id
        self.key = hashlib.md5(self.token).digest()
        self.iv = hashlib.md5(self.key + self.token).digest()
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.bind(("127.0.0.1", 0))
        self.sock.settimeout(0.2)
        self.port = int(self.sock.getsockname()[1])
        self._stop = threading.Event()
        self.requests: list[tuple[str, Any]] = []
        self.quirky_double_comma = False
        self.corrupt_checksum = False
        self._thread = threading.Thread(target=self._serve, daemon=True)
        self._thread.start()

    def _decrypt(self, body: bytes) -> dict[str, Any]:
        dec = Cipher(algorithms.AES(self.key), modes.CBC(self.iv)).decryptor()
        plain = dec.update(body) + dec.finalize()
        pad = plain[-1]
        plain = plain[:-pad].rstrip(b"\x00")
        return json.loads(plain.decode("utf-8"))

    def _encrypt(self, raw_bytes: bytes) -> bytes:
        pad = 16 - (len(raw_bytes) % 16)
        enc = Cipher(algorithms.AES(self.key), modes.CBC(self.iv)).encryptor()
        return enc.update(raw_bytes + bytes([pad]) * pad) + enc.finalize()

    def _serve(self) -> None:
        while not self._stop.is_set():
            try:
                data, addr = self.sock.recvfrom(65535)
            except TimeoutError:
                continue
            except OSError:
                break
            if len(data) == 32 and data[4:32] == b"\xff" * 28:
                hello_reply = struct.pack(">HH4s4sI", 0x2131, 32, b"\x00\x00\x00\x00", self.dev_id, 100) + b"\x00" * 16
                self.sock.sendto(hello_reply, addr)
                continue
            if len(data) < 32:
                continue
            req = self._decrypt(data[32:])
            method = str(req.get("method") or "")
            params = req.get("params")
            self.requests.append((method, params))
            if method == "miIO.miot_scan_device":
                resp_obj = {
                    "id": req["id"],
                    "result": [{"did": "blt.4.reset01", "pdid": 3200, "mac": "a4:c1:38:aa:bb:cc", "rssi": -49}],
                }
            elif method == "miIO.miot_bind_device":
                resp_obj = {"id": req["id"], "result": {"unknown_dev": []}}
            else:
                resp_obj = {"id": req["id"], "error": {"code": -32601, "message": "Method not found"}}
            raw_json = json.dumps(resp_obj, ensure_ascii=False)
            if self.quirky_double_comma:
                raw_json = raw_json.replace('{"id":', '{"id":', 1).replace(',"result":', ',,"result":', 1)
            ct = self._encrypt(raw_json.encode("utf-8") + b"\x00")
            hdr = struct.pack(">HH4s4sI", 0x2131, 32 + len(ct), b"\x00\x00\x00\x00", self.dev_id, 101)
            chk = hashlib.md5(hdr + self.token + ct).digest()
            if self.corrupt_checksum:
                chk = b"\xaa" * 16
            self.sock.sendto(hdr + chk + ct, addr)

    def close(self) -> None:
        self._stop.set()
        with contextlib.suppress(OSError):
            self.sock.close()
        self._thread.join(timeout=2.0)


def _unprov_fe95(mac: str, pdid: int = 0x0C80) -> bytes:
    """Build an unprovisioned Xiaomi 0xFE95 v5 Mesh beacon (`is_mesh=True`, `is_unprov=True`)."""
    fctrl = 0x5090  # Version 5 + Mesh bit (0x0080) + MAC present (0x0010)
    mac_le = bytes.fromhex(mac.replace(":", ""))[::-1]
    mesh_info = 0x0010  # pb_type=0, mesh_state=0 (unprovisioned), mesh_ver=1
    return struct.pack("<HHB", fctrl, pdid, 0x01) + mac_le + struct.pack("<H", mesh_info)


class TestMeshSelfHealCore(unittest.IsolatedAsyncioTestCase):
    def test_miio_loopback_udp_rpc_and_security(self) -> None:
        token = "0123456789abcdef0123456789abcdef"
        gw = _LoopbackMiioGateway(token)
        try:
            res = send_miio_rpc(
                "127.0.0.1",
                token,
                "miIO.miot_scan_device",
                {"connect_type": 16},
                port=gw.port,
                timeout=2.0,
            )
            self.assertEqual(res["result"][0]["did"], "blt.4.reset01")

            gw.quirky_double_comma = True
            bind_res = send_miio_rpc(
                "127.0.0.1",
                token,
                "miIO.miot_bind_device",
                {"connect_type": 16, "list": [{"did": "blt.4.reset01", "mac": "a4:c1:38:aa:bb:cc", "pdid": 3200}]},
                port=gw.port,
                timeout=2.0,
            )
            self.assertEqual(bind_res["result"], {"unknown_dev": []})

            gw.corrupt_checksum = True
            with self.assertRaises(MiioRpcError) as ctx:
                send_miio_rpc("127.0.0.1", token, "miIO.miot_scan_device", {}, port=gw.port, timeout=2.0)
            self.assertNotIn(token, str(ctx.exception))
        finally:
            gw.close()

        self.assertFalse(is_valid_gateway_ip("8.8.8.8"))
        self.assertTrue(is_valid_gateway_ip("192.168.31.1"))
        self.assertTrue(is_valid_miio_token(token))
        self.assertFalse(is_valid_miio_token("0" * 32))
        self.assertFalse(is_valid_miio_token("f" * 32))
        self.assertTrue(is_ble_mesh_gateway_model("xiaomi.router.be6500"))
        self.assertTrue(is_ble_mesh_gateway_model("lumi.gateway.mgl03"))
        self.assertFalse(is_ble_mesh_gateway_model("lemesh.switch.sw0a02"))
        redacted = redact_gateway_list([{"did": "g1", "name": "Router", "ip": "192.168.1.1", "token": token}])
        self.assertEqual(len(redacted), 1)
        self.assertTrue(redacted[0]["has_token"])
        self.assertNotIn("token", redacted[0])
        merged = merge_gateway_lists(
            [{"did": "g1", "name": "Router", "ip": "192.168.1.1", "token": token}],
            [{"did": "g1", "name": "Router", "ip": "192.168.1.2", "token": token}],
        )
        self.assertEqual([g["ip"] for g in merged], ["192.168.1.2"])

    async def test_coordinator_strongest_rssi_cache_and_cooldown(self) -> None:
        tok_a = "11" * 16
        tok_b = "22" * 16
        tok_bad = "33" * 16
        calls: list[tuple[str, str]] = []

        async def _fake_rpc(ip: str, token: str, method: str, params: Any, _tmo: float) -> dict[str, Any]:
            calls.append((ip, method))
            if ip == "192.168.1.99":
                return {"id": 1, "error": {"code": -32601, "message": "Method not found"}}
            if method == "miIO.miot_scan_device":
                rssi = -76 if ip == "192.168.1.10" else -46
                return {
                    "id": 1,
                    "result": [{"did": "blt.4.reset01", "pdid": 3200, "mac": "a4:c1:38:11:22:33", "rssi": rssi}],
                }
            if method == "miIO.miot_bind_device":
                self.assertEqual(ip, "192.168.1.11")
                self.assertEqual(token, tok_b)
                return {"id": 2, "result": {"unknown_dev": []}}
            raise AssertionError(method)

        coord = MeshSelfHealCoordinator(rpc_fn=_fake_rpc, rescan_delay_s=0.0, max_rescans=0)
        gws = [
            {"did": "gw_bad", "name": "Unsupported", "ip": "192.168.1.99", "token": tok_bad},
            {"did": "gw_weak", "name": "Weak", "ip": "192.168.1.10", "token": tok_a},
            {"did": "gw_near", "name": "Strong", "ip": "192.168.1.11", "token": tok_b},
        ]
        known = {"A4:C1:38:11:22:33": SimpleNamespace(did="900001")}
        res = await coord.async_scan_and_bind(gws, known)
        self.assertEqual(len(res["bound"]), 1)
        self.assertEqual(res["bound"][0]["gateway_ip"], "192.168.1.11")
        self.assertIn("192.168.1.99", coord._bad_gateways)

        # Unsupported gateway and 60s MAC cooldown suppress redundant RPCs on next non-forced tick
        calls.clear()
        res2 = await coord.async_scan_and_bind(gws, known)
        self.assertEqual(res2["bound"], [])
        self.assertNotIn(("192.168.1.99", "miIO.miot_scan_device"), calls)
        self.assertGreater(GATEWAY_BAD_TTL_S, 3000)
        self.assertGreater(HEAL_MAC_COOLDOWN_S, 30)

        # force=True bypasses negative cache & cooldown
        calls.clear()
        res3 = await coord.async_scan_and_bind(gws, known, force=True)
        self.assertEqual(len(res3["bound"]), 1)
        self.assertIn(("192.168.1.99", "miIO.miot_scan_device"), calls)

    def test_flex_snapshot_and_frozen_invariant(self) -> None:
        reg = MiotSpecRegistry()
        spec = reg.get_cached_spec(model="lemesh.switch.sw0a02")
        self.assertIsNotNone(spec)
        flex = find_switch_flex_prop(spec, "lemesh.switch.sw0a02")
        pon = find_default_power_on_prop(spec)
        self.assertEqual(flex, (3, 5, 1))
        self.assertEqual(pon, (3, 2))

        prefs = update_device_restore_prefs(
            spec,
            {(2, 1): True, (3, 5): 1, (3, 2): 2},
            model="lemesh.switch.sw0a02",
        )
        self.assertTrue(prefs["flex_enabled"])
        self.assertEqual(prefs["power_on_val"], 2)

        # Post-reset default telemetry (flex=0) must never erase frozen snapshot
        frozen_prefs = update_device_restore_prefs(
            spec,
            {(2, 1): True, (3, 5): 0, (3, 2): 1},
            model="lemesh.switch.sw0a02",
            prev_prefs=prefs,
            frozen=True,
        )
        self.assertTrue(frozen_prefs["flex_enabled"])
        self.assertEqual(frozen_prefs["power_on_val"], 2)
        self.assertEqual(build_restore_writes(frozen_prefs, spec, "lemesh.switch.sw0a02"), [(3, 5, 1), (3, 2, 2)])

    def test_mesh_engine_reset_replay_purge_and_inplace_rebind(self) -> None:
        net_key = "00112233445566778899aabbccddeeff"
        app_key = "ffeeddccbbaa99887766554433221100"
        gw = MeshEngine()
        gw.configure(net_key_hex=net_key, app_key_hex=app_key, iv_index=0, unicast_address=0x0001)
        mac = "A4:C1:38:AA:BB:CC"
        dev = MeshDevice(
            did="900001",
            name="Hall Switch",
            mac=mac,
            pri_address=0x0015,
            ele_num=1,
            category="switch",
            room="客厅",
            saved=True,
        )
        gw.register_device(dev)

        # Establish high pre-reset SEQ=500 replay floor
        node_old = MeshEngine()
        node_old.configure(net_key_hex=net_key, app_key_hex=app_key, iv_index=0, unicast_address=0x0015, seq=500)
        high_pdu = node_old.build_network_pdus_for_access(0x0001, OP_GEN_ONOFF_STATUS + b"\x01")[0]
        self.assertEqual(len(gw.ingest_adv_mesh_pdu(high_pdu)), 1)

        # After reset without purge, seq=1 would be blocked; mark_device_factory_reset clears replay window
        marked_dev, newly = gw.mark_device_factory_reset(mac)
        self.assertIs(marked_dev, dev)
        self.assertTrue(newly)
        self.assertTrue(dev.factory_reset_pending)

        # Simulate gateway re-binding switch to a NEW unicast address 0x0028 with seq=1
        node_new = MeshEngine()
        node_new.configure(net_key_hex=net_key, app_key_hex=app_key, iv_index=0, unicast_address=0x0028, seq=1)
        new_pdu = node_new.build_network_pdus_for_access(0x0001, OP_GEN_ONOFF_STATUS + b"\x00")[0]
        decoded = gw.ingest_adv_mesh_pdu(new_pdu)
        self.assertEqual(len(decoded), 1)
        decoded[0]["adv_mac"] = mac
        resolved, props, _ev, meta_changed, orphans = gw.resolve_decoded_event_with_meta(decoded[0], time.monotonic())

        self.assertIs(resolved, dev)
        self.assertTrue(meta_changed)
        self.assertEqual(orphans, ())
        self.assertEqual(dev.pri_address, 0x0028)
        self.assertFalse(dev.factory_reset_pending)
        self.assertEqual(dev.room, "客厅")
        self.assertNotIn("mesh_0028", gw.devices_by_did)
        self.assertEqual(props[0]["value"], False)
        first_rebinds = gw.pop_pending_rebinds()
        self.assertEqual(len(first_rebinds), 1)
        self.assertEqual((first_rebinds[0]["old_pri"], first_rebinds[0]["new_pri"]), (0x0015, 0x0028))

        # Test Node Identity 0x1828 detection path as well when marked reset and moved to 0x0032
        gw.mark_device_factory_reset(mac)
        rand8 = b"\x01\x02\x03\x04\x05\x06\x07\x08"
        plain_blk = b"\x00" * 6 + rand8 + struct.pack(">H", 0x0032)
        ni_enc = Cipher(algorithms.AES(gw.identity_key), modes.ECB()).encryptor()
        hash8 = (ni_enc.update(plain_blk) + ni_enc.finalize())[8:16]
        svc_data = b"\x01" + hash8 + rand8
        matched, matched_addr = gw.match_proxy_adv(svc_data, adv_mac=mac)
        self.assertTrue(matched)
        self.assertEqual(matched_addr, 0x0032)
        self.assertEqual(dev.pri_address, 0x0032)
        self.assertFalse(dev.factory_reset_pending)
        rebinds = gw.pop_pending_rebinds()
        self.assertEqual(len(rebinds), 1)
        self.assertEqual((rebinds[0]["old_pri"], rebinds[0]["new_pri"]), (0x0028, 0x0032))

    async def test_cloud_qr_gateway_extraction_and_keystore_redaction(self) -> None:
        from tests.test_mi_cloud import _make_fake_mi_cloud_server
        from xiaomi_mesh.mi_cloud import MiCloudQrManager

        gw_tok = "ab" * 16
        state = {
            "confirm_on_call": 1,
            "extra_dev_items": [
                {
                    "did": "gw_router_1",
                    "name": "Xiaomi BE6500",
                    "model": "xiaomi.router.be6500",
                    "localip": "192.168.31.1",
                    "token": gw_tok,
                    "pid": "0",
                }
            ],
        }
        srv, base = _make_fake_mi_cloud_server(state)
        try:
            mgr = MiCloudQrManager()
            sess = mgr.start_session("cn", account_base=base, api_base=f"{base}/app", auto_poll=False)
            res = await asyncio.to_thread(mgr.poll_and_extract, sess.flow_id, poll_timeout=4.0)
            self.assertEqual(res["state"], "done")
            self.assertEqual(res["summary"]["mesh_gateways_count"], 1)
            self.assertEqual(res["bundle"]["mesh_gateways"][0]["ip"], "192.168.31.1")

            with tempfile.TemporaryDirectory() as td:
                ks = KeyStore(Path(td) / "cfg.json")
                ks.import_bundle(res["bundle"])
                red = ks.redacted_config()
                self.assertTrue(red["mesh"]["auto_self_heal"])
                self.assertEqual(len(red["mesh_gateways"]), 1)
                self.assertTrue(red["mesh_gateways"][0]["has_token"])
                self.assertNotIn("token", red["mesh_gateways"][0])
                safe_exp = ks.export_bundle(include_secrets=False)
                self.assertNotIn("token", safe_exp["mesh_gateways"][0])
                sec_exp = ks.export_bundle(include_secrets=True)
                self.assertEqual(sec_exp["mesh_gateways"][0]["token"], gw_tok)
                self.assertTrue(ks.remove_mesh_gateway("192.168.31.1"))
                self.assertEqual(ks.redacted_config()["mesh_gateways"], [])
        finally:
            srv.shutdown()
            srv.server_close()

    async def test_bridge_app_and_web_ui_end_to_end_self_heal(self) -> None:
        net_key = "00112233445566778899aabbccddeeff"
        app_key = "ffeeddccbbaa99887766554433221100"
        mac_fe95 = "A4:C1:38:AA:BB:CC"
        mac_1827 = "A4:C1:38:AA:BB:DD"
        mac_2b = "A4:C1:38:AA:BB:EE"
        gw_tok = "cd" * 16

        with tempfile.TemporaryDirectory() as td:
            app = BridgeApp(Path(td) / "cfg.json")
            app.store.set_mesh_keys(net_key, app_key, unicast_address=0x7E88)
            app.store.upsert_mesh_device(
                {
                    "did": "sw_fe95",
                    "name": "客厅凌动开关",
                    "mac": mac_fe95,
                    "model": "lemesh.switch.sw0a02",
                    "pri_address": 0x0015,
                    "ele_num": 1,
                    "category": "switch",
                    "room": "客厅",
                    "restore_prefs": {
                        "flex_siid": 3,
                        "flex_piid": 5,
                        "flex_enable_val": 1,
                        "flex_enabled": True,
                        "power_on_siid": 3,
                        "power_on_piid": 2,
                        "power_on_val": 2,
                    },
                }
            )
            app.store.upsert_mesh_device(
                {
                    "did": "sw_1827",
                    "name": "次卧 PB-GATT 开关",
                    "mac": mac_1827,
                    "pri_address": 0x0016,
                    "ele_num": 1,
                    "category": "switch",
                }
            )
            app.store.upsert_mesh_device(
                {
                    "did": "sw_2b",
                    "name": "书房 AD2B 开关",
                    "mac": mac_2b,
                    "pri_address": 0x0017,
                    "ele_num": 1,
                    "category": "switch",
                }
            )
            app.reload_mesh_config()

            loop = asyncio.get_running_loop()
            srv = create_web_server(app, loop, "127.0.0.1", 0)
            thread = start_web_thread(srv)
            port = int(srv.server_address[1])
            try:
                app._loop = loop
                sent_cmds: list[tuple[str, int, int, Any]] = []

                async def _fake_send(did: str, siid: int, piid: int, val: Any) -> dict[str, Any]:
                    sent_cmds.append((did, siid, piid, val))
                    return {"sent": True}

                app.send_mesh_property_detailed = _fake_send  # type: ignore[method-assign]

                async def _fake_gw_rpc(ip: str, token: str, method: str, params: Any, _tmo: float) -> dict[str, Any]:
                    self.assertEqual(token, gw_tok)
                    if method == "miIO.miot_scan_device":
                        return {
                            "id": 1,
                            "result": [{"did": "blt.4.r1", "pdid": 3200, "mac": mac_fe95.lower(), "rssi": -44}],
                        }
                    if method == "miIO.miot_bind_device":
                        return {"id": 2, "result": {"unknown_dev": []}}
                    raise AssertionError(method)

                app.self_healer = MeshSelfHealCoordinator(rpc_fn=_fake_gw_rpc, rescan_delay_s=0.0, max_rescans=0)

                def _http_req(method: str, path: str, body: dict | None = None) -> tuple[int, dict[str, Any]]:
                    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5.0)
                    headers = {
                        "Origin": f"http://127.0.0.1:{port}",
                        "Host": f"127.0.0.1:{port}",
                        "Authorization": f"Bearer {srv.auth_token}",
                    }
                    raw = b""
                    if body is not None:
                        raw = json.dumps(body).encode("utf-8")
                        headers["Content-Type"] = "application/json"
                    conn.request(method, path, body=raw, headers=headers)
                    resp = conn.getresponse()
                    data = json.loads(resp.read().decode("utf-8"))
                    conn.close()
                    return resp.status, data

                # Web UI: add gateway, update options, and verify token redaction in /api/status
                st, gw_resp = await asyncio.to_thread(
                    _http_req, "POST", "/api/mesh/gateways", {"ip": "192.168.31.1", "token": gw_tok, "name": "客厅路由"}
                )
                self.assertEqual(st, 200)
                self.assertTrue(gw_resp["gateway"]["has_token"])
                self.assertNotIn("token", gw_resp["gateway"])

                st_opt, opt_resp = await asyncio.to_thread(
                    _http_req, "POST", "/api/discovery/options", {"auto_self_heal": False}
                )
                self.assertEqual(st_opt, 200)
                self.assertFalse(opt_resp["auto_self_heal"])

                # Detect all 3 unprovisioned reset beacons (0xFE95, 0x1827, AD 0x2B)
                app._on_mibeacon_adv(
                    "px1",
                    ParsedBleAdv(
                        mac=mac_fe95,
                        rssi=-50,
                        service_data_16={0xFE95: _unprov_fe95(mac_fe95)},
                    ),
                )
                app._on_mesh_event({"kind": "unprov_sig", "mac": mac_1827, "pb_gatt": True, "proxy": "px1"})
                app._on_mesh_event({"kind": "unprov_sig", "mac": mac_2b, "pb_gatt": False, "proxy": "px1"})
                self.assertTrue(app.mesh.devices_by_did["sw_fe95"].factory_reset_pending)
                self.assertTrue(app.mesh.devices_by_did["sw_1827"].factory_reset_pending)
                self.assertTrue(app.mesh.devices_by_did["sw_2b"].factory_reset_pending)

                # Post-reset status diagnostics warns and /api/status never exposes gateway token
                st_get, status_snap = await asyncio.to_thread(_http_req, "GET", "/api/status", None)
                self.assertEqual(st_get, 200)
                self.assertIn("sw_fe95", status_snap["self_heal"]["pending_dids"])
                self.assertNotIn(gw_tok, json.dumps(status_snap))
                self.assertIn("factory_reset_detected", {d["code"] for d in status_snap["diagnostics"]})

                # Re-enable auto_self_heal and trigger on-demand self-heal via Web API
                await asyncio.to_thread(_http_req, "POST", "/api/discovery/options", {"auto_self_heal": True})
                st_heal, heal_resp = await asyncio.to_thread(_http_req, "POST", "/api/mesh/self-heal", {})
                self.assertEqual(st_heal, 200)
                self.assertEqual(len(heal_resp["gateway_bound"]), 1)
                self.assertEqual(heal_resp["gateway_bound"][0]["mac"], mac_fe95)

                # Switch comes online from new unicast 0x0028 after gateway bind
                node_new = MeshEngine()
                node_new.configure(net_key_hex=net_key, app_key_hex=app_key, iv_index=0, unicast_address=0x0028, seq=1)
                pdu = node_new.build_network_pdus_for_access(0x7E88, OP_GEN_ONOFF_STATUS + b"\x00")[0]
                for evt in app.mesh.ingest_adv_mesh_pdu(pdu):
                    evt["adv_mac"] = mac_fe95
                    app._on_mesh_event(evt)
                await asyncio.sleep(0.95)

                healed_dev = app.mesh.devices_by_did["sw_fe95"]
                self.assertEqual(healed_dev.pri_address, 0x0028)
                self.assertFalse(healed_dev.factory_reset_pending)
                # Saved Flex Mode (3, 5)=1 and Default Power-On State (3, 2)=2 were both restored
                self.assertIn(("sw_fe95", 3, 5, 1), sent_cmds)
                self.assertIn(("sw_fe95", 3, 2, 2), sent_cmds)

                # Delete gateway via Web API
                st_del, del_resp = await asyncio.to_thread(
                    _http_req, "DELETE", "/api/mesh/gateways", {"ip": "192.168.31.1"}
                )
                self.assertEqual(st_del, 200)
                self.assertTrue(del_resp["removed"])
            finally:
                await app.stop()
                srv.shutdown()
                srv.server_close()
                thread.join(timeout=2.0)

    async def test_hacs_coordinator_config_flow_and_diagnostics_self_heal(self) -> None:
        from tests.test_hacs_integration import _FakeHass, _install_ha_stubs, _restore_modules

        saved_mods, _store_backend = _install_ha_stubs()
        try:
            cc = importlib.import_module("custom_components.esphome_xiaomi_mesh")
            cf_mod = importlib.import_module("custom_components.esphome_xiaomi_mesh.config_flow")
            const = importlib.import_module("custom_components.esphome_xiaomi_mesh.const")
            diag_mod = importlib.import_module("custom_components.esphome_xiaomi_mesh.diagnostics")
            ha_ce = sys.modules["homeassistant.config_entries"]

            net_key = "00112233445566778899aabbccddeeff"
            app_key = "ffeeddccbbaa99887766554433221100"
            mac_sw = "A4:C1:38:AA:BB:CC"
            gw_tok = "ef" * 16

            hass = _FakeHass(asyncio.get_running_loop())
            entry = ha_ce.ConfigEntry(
                entry_id="entry_heal_test",
                data={
                    const.CONF_NET_KEY: net_key,
                    const.CONF_APP_KEY: app_key,
                    const.CONF_IV_INDEX: 0,
                    const.CONF_UNICAST_ADDRESS: 0x7E88,
                    const.CONF_AUTO_SELF_HEAL: True,
                    const.CONF_MESH_GATEWAYS: [
                        {"did": "gw1", "name": "Router", "model": "xiaomi.router.be6500", "ip": "192.168.31.1", "token": gw_tok}
                    ],
                    const.CONF_DEVICES: [
                        {
                            "did": "900001",
                            "name": "Living Flex Switch",
                            "mac": mac_sw,
                            "model": "lemesh.switch.sw0a02",
                            "pri_address": 0x0015,
                            "ele_num": 1,
                            "category": "switch",
                            "room": "客厅",
                            "restore_prefs": {
                                "flex_siid": 3,
                                "flex_piid": 5,
                                "flex_enable_val": 1,
                                "flex_enabled": True,
                                "power_on_siid": 3,
                                "power_on_piid": 2,
                                "power_on_val": 3,
                            },
                        }
                    ],
                    const.CONF_MIBEACON_DEVICES: [],
                    const.CONF_PROXIES: [],
                },
                options={},
            )
            entry.version = 1
            entry.title = "ESPHome Xiaomi BLE Mesh"
            hass.register_entry(entry)
            self.assertTrue(await cc.async_setup_entry(hass, entry))
            coord = entry.runtime_data

            try:
                ha_writes: list[tuple[str, int, int, Any]] = []
                coord.async_set_property_detailed = AsyncMock(  # type: ignore[method-assign]
                    side_effect=lambda did, s, p, v: ha_writes.append((did, s, p, v)) or (True, "ok")
                )

                async def _fake_ha_rpc(ip: str, token: str, method: str, _params: Any, _tmo: float) -> dict[str, Any]:
                    self.assertEqual(token, gw_tok)
                    if method == "miIO.miot_scan_device":
                        return {"id": 1, "result": [{"did": "blt.4.r1", "pdid": 3200, "mac": mac_sw, "rssi": -42}]}
                    if method == "miIO.miot_bind_device":
                        return {"id": 2, "result": {"unknown_dev": []}}
                    raise AssertionError(method)

                coord.self_healer = MeshSelfHealCoordinator(rpc_fn=_fake_ha_rpc, rescan_delay_s=0.0, max_rescans=0)

                # Observe 0xFE95 reset frame via HA service_info path
                svc_info = SimpleNamespace(
                    address=mac_sw,
                    rssi=-51,
                    name="",
                    service_data={"0000fe95-0000-1000-8000-00805f9b34fb": _unprov_fe95(mac_sw)},
                    service_uuids=[],
                    manufacturer_data={},
                    connectable=False,
                    device=None,
                    source="esp_hall",
                )
                coord._ingest_ha_service_info(svc_info, include_raw=False)
                self.assertTrue(coord.mesh.devices_by_did["900001"].factory_reset_pending)

                res = await coord.async_run_self_heal(target_mac=mac_sw, force=True)
                self.assertEqual(len(res["gateway_bound"]), 1)

                # Switch rejoins on new unicast address 0x002A with seq=1 -> keeps did='900001'
                node_new = MeshEngine()
                node_new.configure(net_key_hex=net_key, app_key_hex=app_key, iv_index=0, unicast_address=0x002A, seq=1)
                pdu = node_new.build_network_pdus_for_access(0x7E88, OP_GEN_ONOFF_STATUS + b"\x00")[0]
                for evt in coord.mesh.ingest_adv_mesh_pdu(pdu):
                    evt["adv_mac"] = mac_sw
                    coord._apply_resolved_event_did_info(evt, time.monotonic())
                await asyncio.sleep(0.95)

                dev = coord.mesh.devices_by_did["900001"]
                self.assertEqual(dev.pri_address, 0x002A)
                self.assertFalse(dev.factory_reset_pending)
                self.assertNotIn("mesh_002a", coord.mesh.devices_by_did)
                entry_dev = next(d for d in entry.data[const.CONF_DEVICES] if d["did"] == "900001")
                self.assertEqual(entry_dev["pri_address"], 0x002A)
                self.assertIn(("900001", 3, 5, 1), ha_writes)
                self.assertIn(("900001", 3, 2, 3), ha_writes)

                # Diagnostics strictly redact gateway token
                diag_out = await diag_mod.async_get_config_entry_diagnostics(hass, entry)
                self.assertNotIn(gw_tok, json.dumps(diag_out))
                self.assertTrue(diag_out["runtime"]["mesh_gateways"][0]["has_token"])

                # OptionsFlow manage_proxies supports auto_self_heal & gateway add/remove
                opt_flow = cf_mod.EspHomeXiaomiMeshOptionsFlow()
                opt_flow.hass = hass
                opt_flow.handler = entry.entry_id
                add_gw = await opt_flow.async_step_manage_proxies(
                    {
                        const.CONF_AUTO_DISCOVER: True,
                        const.CONF_AUTO_SELF_HEAL: False,
                        "gateway_ip": "192.168.31.2",
                        "gateway_token": "ab" * 16,
                    }
                )
                self.assertEqual(add_gw["type"], "create_entry")
                self.assertFalse(add_gw["data"][const.CONF_AUTO_SELF_HEAL])
                self.assertEqual(len(add_gw["data"][const.CONF_MESH_GATEWAYS]), 2)
            finally:
                await cc.async_unload_entry(hass, entry)
        finally:
            _restore_modules(saved_mods)

    async def test_unihome_self_heal_hardening_miio_id_state_and_forget(self) -> None:
        """Verify `.router.`, `-10000`/`-4004`, monotonic miIO ID + `-9999` retry, `forget_device`, and state export/import."""
        import json as _json
        import struct as _struct
        from unittest.mock import patch

        from cryptography.hazmat.primitives import padding as _padding
        from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

        import xiaomi_mesh.mesh_self_heal as sh_mod
        from xiaomi_mesh.mesh_self_heal import is_unsupported_miio_error

        self.assertTrue(is_ble_mesh_gateway_model("xiaomi.router.ax3000"))
        self.assertTrue(is_unsupported_miio_error({"error": {"code": -10000}}))
        self.assertTrue(is_unsupported_miio_error({"error": {"code": -4004}}))

        healer = MeshSelfHealCoordinator()
        healer.freeze_device_prefs("d_1", {"flex_enabled": True})
        healer._cooldown_by_mac["AA:BB:CC:DD:EE:FF"] = 123.0
        healer.record_recovery(did="d_1", mac="AA:BB:CC:DD:EE:FF", name="Sw1", path="pb_gatt", old_pri=0x0010, new_pri=0x0012)
        exported = healer.export_state()

        healer2 = MeshSelfHealCoordinator()
        healer2.import_state(exported)
        self.assertEqual(healer2.peek_frozen_prefs("d_1"), {"flex_enabled": True})
        self.assertEqual(len(healer2.history), 1)
        self.assertEqual(healer2.history[0]["did"], "d_1")

        healer.forget_device(did="d_1", mac="aa-bb-cc-dd-ee-ff")
        self.assertIsNone(healer.peek_frozen_prefs("d_1"))
        self.assertNotIn("AA:BB:CC:DD:EE:FF", healer._cooldown_by_mac)

        # Monotonic miIO UDP ID + single retry on -9999 error
        tok_hex = "0123456789abcdef0123456789abcdef"
        tok_bytes = bytes.fromhex(tok_hex)
        key = __import__("hashlib").md5(tok_bytes).digest()
        iv = __import__("hashlib").md5(key + tok_bytes).digest()
        seen_ids: list[int] = []
        step = 0

        class _FakeSock:
            def __init__(self, *_a: Any) -> None:
                self._pending_resp = b""

            def settimeout(self, _t: float) -> None:
                pass

            def connect(self, _addr: Any) -> None:
                pass

            def send(self, pkt: bytes) -> int:
                nonlocal step
                step += 1
                if step in (1, 3):  # HELLO
                    self._pending_resp = b"\x21\x31\x00\x20" + b"\x00" * 4 + _struct.pack(">II", 0x1234, 100) + tok_bytes
                    return len(pkt)
                dec = Cipher(algorithms.AES(key), modes.CBC(iv)).decryptor()
                unp = _padding.PKCS7(128).unpadder()
                plain = unp.update(dec.update(pkt[32:]) + dec.finalize()) + unp.finalize()
                req = _json.loads(plain.rstrip(b"\x00").decode("utf-8"))
                seen_ids.append(req["id"])
                body = (
                    {"id": req["id"], "error": {"code": -9999}}
                    if step == 2
                    else {"id": req["id"], "result": {"ok": 1}}
                )
                raw = _json.dumps(body).encode("utf-8") + b"\x00"
                padder = _padding.PKCS7(128).padder()
                enc = Cipher(algorithms.AES(key), modes.CBC(iv)).encryptor()
                ct = enc.update(padder.update(raw) + padder.finalize()) + enc.finalize()
                hdr = _struct.pack(">HH4sII", 0x2131, 32 + len(ct), b"\x00" * 4, 0x1234, 101)
                chk = __import__("hashlib").md5(hdr + tok_bytes + ct).digest()
                self._pending_resp = hdr + chk + ct
                return len(pkt)

            def recv(self, _n: int) -> bytes:
                return self._pending_resp

            def __enter__(self) -> "_FakeSock":
                return self

            def __exit__(self, *_a: Any) -> None:
                pass

        with patch.object(sh_mod.socket, "socket", _FakeSock):
            res = sh_mod.send_miio_rpc("192.168.31.1", tok_hex, "miIO.info", {})
        self.assertEqual(res["result"], {"ok": 1})
        self.assertEqual(len(seen_ids), 2)
        self.assertGreaterEqual(seen_ids[1] - seen_ids[0], 100)


if __name__ == "__main__":
    unittest.main()
