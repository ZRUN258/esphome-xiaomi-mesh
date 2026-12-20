"""Unit and end-to-end tests for MIoT-Spec v2 catalog, dynamic resolver, HACS, MQTT, and Web UI."""
from __future__ import annotations

import asyncio
import importlib
import json
import sys
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urlparse
from urllib.request import Request, urlopen

from tests.test_hacs_integration import _FakeHass, _install_ha_stubs, _restore_modules
from xiaomi_mesh.app import BridgeApp
from xiaomi_mesh.ha_mqtt import HaMqttBridge, node_id_for_did
from xiaomi_mesh.mesh_crypto import (
    OP_MIOT_EVENT,
    OP_MIOT_SET,
    OP_MIOT_STATUS,
    MeshDevice,
    MeshEngine,
)
from xiaomi_mesh.miot_spec import (
    _CLASS_UNITS,
    MiotCurtainSpec,
    MiotSpecRegistry,
    build_device_spec,
    clean_float,
    compact_raw_spec,
    default_query_props,
    infer_category,
)
from xiaomi_mesh.web_ui import create_web_server, start_web_thread


class TestMiotSpecCatalogAndEngine(unittest.TestCase):
    def test_bundled_catalog_covers_linptech_xiaomi_zimi_models(self) -> None:
        reg = MiotSpecRegistry()
        self.assertGreaterEqual(reg.catalog_model_count, 4400)
        self.assertGreaterEqual(reg.bundled_spec_count, 330)

        q33 = reg.get_cached_spec(model="linp.switch.q33")
        self.assertIsNotNone(q33)
        assert q33 is not None
        self.assertEqual(q33.switch_siids, (2, 3, 4))
        ind = q33.get_property(5, 1)
        self.assertIsNotNone(ind)
        assert ind is not None
        self.assertEqual(ind.entity_kind, "switch")
        self.assertTrue(ind.is_config)
        mode_l = q33.get_property(2, 3)
        self.assertIsNotNone(mode_l)
        assert mode_l is not None
        self.assertEqual(mode_l.entity_kind, "select")
        self.assertEqual(mode_l.value_for_label("无线开关"), 1)
        self.assertEqual(mode_l.label_for_value(0), "有线和无线开关")
        ind_br = q33.get_property(5, 3)
        self.assertIsNotNone(ind_br)
        assert ind_br is not None
        self.assertEqual(ind_br.entity_kind, "number")
        self.assertEqual(ind_br.value_range, (1.0, 100.0, 1.0))

        qh1 = reg.get_cached_spec(model="linp.switch.qh1db3")
        self.assertIsNotNone(qh1)
        assert qh1 is not None
        self.assertEqual(qh1.switch_siids, (2, 3, 4))
        ev_click = qh1.get_event(9, 1)
        self.assertIsNotNone(ev_click)
        assert ev_click is not None
        self.assertEqual(ev_click.slug, "click")
        self.assertEqual(len(qh1.event_groups), 4)

        e2 = reg.get_cached_spec(model="linp.switch.e2db3")
        self.assertIsNotNone(e2)
        assert e2 is not None
        occ = e2.get_property(10, 13)
        self.assertIsNotNone(occ)
        assert occ is not None
        self.assertEqual(occ.entity_kind, "binary_sensor")

        zimi = reg.get_cached_spec(model="zimi.switch.dhkg02")
        self.assertIsNotNone(zimi)
        assert zimi is not None
        self.assertEqual(zimi.switch_siids, (2, 3))
        z_ind = zimi.get_property(10, 1)
        self.assertIsNotNone(z_ind)
        assert z_ind is not None
        self.assertEqual(z_ind.entity_kind, "switch")

        hb01 = reg.get_cached_spec(model="linp.sensor_occupy.hb01")
        self.assertIsNotNone(hb01)
        assert hb01 is not None
        self.assertEqual(hb01.switch_siids, ())
        lux = hb01.get_property(2, 5)
        self.assertIsNotNone(lux)
        assert lux is not None
        self.assertEqual(lux.entity_kind, "sensor")
        self.assertEqual(lux.fmt, "float")

    def test_mesh_engine_uses_spec_for_channels_tx_rx_and_events(self) -> None:
        reg = MiotSpecRegistry()
        spec = reg.get_cached_spec(model="linp.switch.qh1db3")
        assert spec is not None

        net_key = "00112233445566778899aabbccddeeff"
        app_key = "ffeeddccbbaa99887766554433221100"
        ctrl = MeshEngine()
        ctrl.configure(net_key_hex=net_key, app_key_hex=app_key, iv_index=0, unicast_address=0x7E01, seq=10)
        dev = MeshDevice(
            did="qh1_1",
            name="Living QH1",
            mac="AA:BB:CC:DD:EE:10",
            pri_address=0x0020,
            ele_num=1,
            model="linp.switch.qh1db3",
            category="switch",
            proto="auto",
            spec=spec,
        )
        ctrl.register_device(dev)

        # switch_siids uses spec (2, 3, 4) and excludes indicator-light (5, 1)
        self.assertEqual(dev.switch_siids(), [2, 3, 4])

        # Extended spec property TX uses ONLY Xiaomi 0x038F C3 (no SIG fallback)
        node = MeshEngine()
        node.configure(net_key_hex=net_key, app_key_hex=app_key, iv_index=0, unicast_address=0x0020, seq=1)
        pdus = ctrl.build_set_property_pdus("qh1_1", 2, 3, 1, ack=True, dual_fallback=True)
        self.assertEqual(len(pdus), 1)
        dec_evts = node.ingest_adv_mesh_pdu(pdus[0])
        self.assertEqual(len(dec_evts), 1)
        self.assertEqual(dec_evts[0]["kind"], "miot_vendor")
        self.assertEqual(dec_evts[0]["opcode"], OP_MIOT_SET.hex())
        # siid(2) + piid(3) + uint8(1) + tid
        self.assertTrue(dec_evts[0]["data_hex"].startswith("020301"))

        # Extended spec property RX decodes exact fmt without poisoning learned_proto
        status_access = OP_MIOT_STATUS + bytes([7, 7, 30])  # Led Time (7,7) uint8 = 30
        status_pdu = node.build_network_pdus_for_access(0x7E01, status_access)[0]
        rx_evts = ctrl.ingest_adv_mesh_pdu(status_pdu)
        self.assertEqual(len(rx_evts), 1)
        res_dev, props_out, ev_out = ctrl.resolve_decoded_event(rx_evts[0], 100.0)
        self.assertIs(res_dev, dev)
        self.assertIsNone(ev_out)
        self.assertEqual(props_out, [{"did": "qh1_1", "siid": 7, "piid": 7, "value": 30, "src": 0x0020}])
        self.assertEqual(dev.last_values[(7, 7)], 30)
        self.assertEqual(dev.learned_proto, "")

        # Incoming MIoT event 0xC8 resolves named button slug & event_name
        ev_access = OP_MIOT_EVENT + bytes([9, 2])  # First Switch Sensor: double-click
        ev_pdu = node.build_network_pdus_for_access(0xFFFF, ev_access)[0]
        ev_msgs = ctrl.ingest_adv_mesh_pdu(ev_pdu)
        self.assertEqual(len(ev_msgs), 1)
        res_dev2, props_out2, ev_out2 = ctrl.resolve_decoded_event(ev_msgs[0], 101.0)
        self.assertIs(res_dev2, dev)
        self.assertEqual(props_out2, [])
        self.assertIsNotNone(ev_out2)
        assert ev_out2 is not None
        self.assertEqual(ev_out2["event_slug"], "double_click")
        self.assertIn("First Switch Sensor", ev_out2["event_name"])
        self.assertIn("double-click", dev.last_event)

        # to_dict includes UI spec summary
        d_dict = dev.to_dict()
        self.assertEqual(d_dict["model"], "linp.switch.qh1db3")
        self.assertIsNotNone(d_dict["spec"])
        self.assertGreaterEqual(len(d_dict["spec"]["props"]), 10)
        self.assertEqual(len(d_dict["spec"]["events"]), 4)

    def test_loopback_http_fetch_and_disk_cache_persistence(self) -> None:
        custom_urn = "urn:miot-spec-v2:device:switch:0000A003:demo-sw1:1:0000C808"
        raw_instance = {
            "type": custom_urn,
            "description": "Demo Switch",
            "services": [
                {
                    "iid": 2,
                    "type": "urn:miot-spec-v2:service:switch:0000780C:demo-sw1:1",
                    "description": "Switch",
                    "properties": [
                        {
                            "iid": 1,
                            "type": "urn:miot-spec-v2:property:on:00000006:demo-sw1:1",
                            "description": "Switch Status",
                            "format": "bool",
                            "access": ["read", "write", "notify"],
                        },
                        {
                            "iid": 2,
                            "type": "urn:miot-spec-v2:property:mode:00000008:demo-sw1:1",
                            "description": "Switch Mode",
                            "format": "uint8",
                            "access": ["read", "write", "notify"],
                            "value-list": [
                                {"value": 0, "description": "Wired"},
                                {"value": 1, "description": "Wireless"},
                            ],
                        },
                    ],
                },
                {
                    "iid": 3,
                    "type": "urn:miot-spec-v2:service:indicator-light:00007803:demo-sw1:1",
                    "description": "Indicator Light",
                    "properties": [
                        {
                            "iid": 1,
                            "type": "urn:miot-spec-v2:property:on:00000006:demo-sw1:1",
                            "description": "Indicator Light",
                            "format": "bool",
                            "access": ["read", "write", "notify"],
                        }
                    ],
                },
                {
                    "iid": 4,
                    "type": "urn:miot-spec-v2:service:switch-sensor:00007828:demo-sw1:1",
                    "description": "Switch Sensor",
                    "events": [
                        {
                            "iid": 1,
                            "type": "urn:miot-spec-v2:event:click:00005007:demo-sw1:1",
                            "description": "Click",
                        }
                    ],
                },
            ],
        }
        hits: list[str] = []

        class _Handler(BaseHTTPRequestHandler):
            def log_message(self, fmt: str, *args: Any) -> None:
                return

            def do_GET(self) -> None:
                parsed = urlparse(self.path)
                hits.append(parsed.path)
                if parsed.path == "/instances":
                    body = json.dumps({"instances": [{"model": "demo.switch.sw1", "type": custom_urn}]}).encode()
                elif parsed.path == "/instance":
                    qs = parse_qs(parsed.query)
                    if qs.get("type") == [custom_urn]:
                        body = json.dumps(raw_instance).encode()
                    else:
                        self.send_response(404)
                        self.end_headers()
                        return
                else:
                    self.send_response(404)
                    self.end_headers()
                    return
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        srv = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
        port = srv.server_address[1]
        th = threading.Thread(target=srv.serve_forever, daemon=True)
        th.start()
        try:
            with tempfile.TemporaryDirectory() as tmp:
                cache_file = Path(tmp) / "miot_specs_cache.json"
                reg = MiotSpecRegistry(base_url=f"http://127.0.0.1:{port}")
                self.assertIsNone(reg.get_cached_spec(model="demo.switch.sw1"))
                sp = reg.fetch_spec(model="demo.switch.sw1", timeout=3.0)
                self.assertIsNotNone(sp)
                assert sp is not None
                self.assertEqual(sp.urn, custom_urn)
                self.assertEqual(sp.switch_siids, (2,))
                self.assertIsNotNone(sp.get_property(2, 2))
                self.assertIsNotNone(sp.get_property(3, 1))
                self.assertIsNotNone(sp.get_event(4, 1))
                reg.save_cache_file(cache_file)
                self.assertTrue(cache_file.exists())

                # Second registry instance loads directly from disk cache with zero HTTP hits
                hits.clear()
                reg2 = MiotSpecRegistry(base_url=f"http://127.0.0.1:{port}")
                reg2.load_cache_file(cache_file)
                sp2 = reg2.get_cached_spec(model="demo.switch.sw1")
                self.assertIsNotNone(sp2)
                assert sp2 is not None
                self.assertEqual(sp2.urn, custom_urn)
                self.assertEqual(hits, [])

                # compact_raw_spec + build_device_spec direct roundtrip check
                compact = compact_raw_spec(raw_instance)
                built = build_device_spec(compact, urn=custom_urn, model="demo.switch.sw1")
                self.assertEqual(built.switch_siids, (2,))
        finally:
            srv.shutdown()
            srv.server_close()

    def test_catalog_4498_models_337_specs_ha_compliance_and_helpers(self) -> None:
        reg = MiotSpecRegistry()
        reg.preload_catalog()
        self.assertEqual(reg.catalog_model_count, 4498)
        self.assertEqual(reg.bundled_spec_count, 337)

        # Verify lossless v2 compact catalog expansion across all 4,498 models
        for model, urn in reg._models_to_urn.items():
            self.assertTrue(urn.startswith("urn:miot-spec-v2:device:"), f"unexpanded URN for {model}: {urn}")
            self.assertNotIn(":~:", urn, f"unexpanded vendor token for {model}: {urn}")

        # Verify all 337 bundled specs have 0 DEVICE_CLASS_UNITS violations, proper energy & enum semantics
        energy_count = 0
        enum_count = 0
        for urn in reg._bundled_urn_tpl:
            spec = reg.get_cached_spec(urn=urn)
            self.assertIsNotNone(spec)
            assert spec is not None
            for p in spec.extended_properties:
                if p.entity_kind == "sensor" and p.value_list:
                    enum_count += 1
                    self.assertEqual(p.device_class, "enum", f"{urn} {p.siid}:{p.piid}")
                    self.assertEqual(p.unit, "", f"{urn} {p.siid}:{p.piid}")
                    self.assertEqual(p.state_class, "", f"{urn} {p.siid}:{p.piid}")
                    labels = p.option_labels()
                    self.assertEqual(len(labels), len(set(labels)), f"duplicate enum labels in {urn}")
                elif p.entity_kind in ("sensor", "number") and p.device_class:
                    if p.device_class in _CLASS_UNITS:
                        self.assertIn(p.unit, _CLASS_UNITS[p.device_class], f"{urn} {p.siid}:{p.piid} {p.device_class}/{p.unit}")
                    if p.entity_kind == "sensor" and p.device_class == "energy":
                        energy_count += 1
                        self.assertEqual(p.state_class, "total_increasing", f"{urn} {p.siid}:{p.piid}")
        self.assertGreaterEqual(energy_count, 20)
        self.assertGreaterEqual(enum_count, 80)

        # Disambiguated duplicate enum labels, clamp_value, clean_float, and light ranges
        spec = build_device_spec(
            {
                "s": [
                    {
                        "i": 2,
                        "t": "light",
                        "p": [
                            {"i": 1, "t": "on", "f": "bool", "a": "rwn"},
                            {"i": 2, "t": "brightness", "f": "uint16", "a": "rwn", "vr": [1, 65535, 1]},
                            {"i": 3, "t": "color-temperature", "f": "uint16", "a": "rwn", "u": "kelvin", "vr": [1700, 6500, 1]},
                        ],
                    },
                    {
                        "i": 3,
                        "t": "vendor",
                        "p": [
                            {"i": 1, "t": "mode", "f": "uint8", "a": "rwn", "vl": [[0, "Auto"], [1, "Auto"], [2, "Manual"]]},
                            {"i": 2, "t": "delay-time", "f": "uint16", "a": "rwn", "u": "s", "vr": [60, 10, 5]},
                            {"i": 3, "t": "power-consumption", "f": "float", "a": "rn", "u": "kWh", "vr": [0, 9999, 0.01]},
                        ],
                    },
                ]
            },
            urn="urn:miot-spec-v2:device:light:0000A001:test-l:1",
            model="test.light.l1",
        )
        self.assertEqual(spec.light_brightness_range(), (1, 65535))
        self.assertEqual(spec.light_color_temp_range(), (1700, 6500))

        p_mode = spec.get_property(3, 1)
        assert p_mode is not None
        self.assertEqual(p_mode.option_labels(), ["Auto", "Auto (1)", "Manual"])
        self.assertEqual(p_mode.value_for_label("Auto (1)"), 1)
        self.assertEqual(p_mode.label_for_value(1), "Auto (1)")

        p_delay = spec.get_property(3, 2)
        assert p_delay is not None
        self.assertEqual(p_delay.clamp_value(100), 60)
        self.assertEqual(p_delay.clamp_value(2), 10)
        self.assertEqual(p_delay.clamp_value(13), 15)  # snapped to step=5
        with self.assertRaises(ValueError):
            p_delay.clamp_value(float("nan"))

        p_energy = spec.get_property(3, 3)
        assert p_energy is not None
        self.assertEqual(p_energy.state_class, "total_increasing")
        self.assertEqual(clean_float(24.700001), 24.7)
        self.assertEqual(clean_float(1.23456, precision=0, device_class="energy"), 1.23)

    def test_v080_curtain_spec_outlet_and_query_props(self) -> None:
        reg = MiotSpecRegistry()
        reg.preload_catalog()
        # 1. Verify bundled catalog curtain & window-opener specs normalize cleanly & exclude primary props
        curtain_models = [
            m for m in reg._models_to_urn if ".curtain." in m or "wopener" in m or ".motor." in m
        ]
        self.assertGreater(len(curtain_models), 0)
        checked = 0
        for m in curtain_models:
            sp = reg.get_cached_spec(model=m)
            if sp is None:
                continue
            cs = sp.curtain_spec()
            if cs is None:
                continue
            checked += 1
            self.assertIsInstance(cs, MiotCurtainSpec)
            self.assertEqual(sp.infer_category(), "curtain")
            ext_keys = {(p.siid, p.piid) for p in sp.extended_properties}
            for piid in (cs.motor_control_piid, cs.target_position_piid, cs.current_position_piid, cs.status_piid):
                if piid is not None:
                    self.assertNotIn((cs.siid, piid), ext_keys)
        self.assertGreaterEqual(checked, 4)

        c2 = reg.get_cached_spec(model="linp.curtain.c2")
        assert c2 is not None and c2.curtain_spec() is not None
        self.assertEqual(c2.curtain_spec().device_class, "curtain")  # type: ignore[union-attr]
        wd1 = reg.get_cached_spec(model="linp.wopener.wd1lb")
        assert wd1 is not None and wd1.curtain_spec() is not None
        self.assertEqual(wd1.curtain_spec().device_class, "window")  # type: ignore[union-attr]
        self.assertEqual(wd1.curtain_spec().target_position_piid, 3)  # type: ignore[union-attr]
        self.assertEqual(wd1.curtain_spec().current_position_piid, 2)  # type: ignore[union-attr]

        # 2. Custom curtain & window-opener value_list resolution (skipping combo toggle labels)
        win_spec = build_device_spec(
            {
                "s": [
                    {
                        "i": 2,
                        "t": "window-opener",
                        "p": [
                            {
                                "i": 1,
                                "t": "motor-control",
                                "f": "uint8",
                                "a": "w",
                                "vl": [[0, "开窗/关窗/停"], [1, "Pause"], [2, "Open"], [3, "Close"]],
                            },
                            {"i": 2, "t": "target-position", "f": "uint8", "a": "rwn", "vr": [0, 100, 1]},
                            {"i": 3, "t": "current-position", "f": "uint8", "a": "rn", "vr": [0, 100, 1]},
                            {
                                "i": 4,
                                "t": "status",
                                "f": "uint8",
                                "a": "rn",
                                "vl": [[0, "Idle"], [1, "Opening"], [2, "Closing"]],
                            },
                            {"i": 5, "t": "motor-reverse", "f": "bool", "a": "rwn"},
                        ],
                    }
                ]
            },
            urn="urn:miot-spec-v2:device:window-opener:0000A0A1:demo-w1:1",
            model="demo.wopener.w1",
        )
        cs = win_spec.curtain_spec()
        assert cs is not None
        self.assertEqual(cs.device_class, "window")
        self.assertEqual((cs.open_val, cs.close_val, cs.stop_val), (2, 3, 1))
        self.assertEqual((cs.opening_val, cs.closing_val, cs.stopped_val), (1, 2, 0))
        self.assertEqual(win_spec.infer_category(), "curtain")
        self.assertEqual(infer_category(model="demo.wopener.w1", urn=win_spec.urn, spec=win_spec), "curtain")
        self.assertEqual(default_query_props("curtain", spec=win_spec)[:3], [(2, 3), (2, 2), (2, 4)])
        self.assertEqual(default_query_props("curtain"), [(2, 3), (2, 2)])
        ext_pairs = {(p.siid, p.piid) for p in win_spec.extended_properties}
        self.assertEqual(ext_pairs, {(2, 5)})
        self.assertEqual(win_spec.to_ui_summary({})["curtain"]["device_class"], "window")

        # 3. Outlet detection via URN or lowest primary service
        outlet_spec = build_device_spec(
            {"s": [{"i": 2, "t": "outlet", "p": [{"i": 1, "t": "on", "f": "bool", "a": "rwn"}]}]},
            urn="urn:miot-spec-v2:device:outlet:0000A002:demo-p1:1",
            model="demo.plug.p1",
        )
        self.assertTrue(outlet_spec.is_outlet)
        self.assertEqual(outlet_spec.infer_category(), "plug")
        switch_spec = build_device_spec(
            {"s": [{"i": 2, "t": "switch", "p": [{"i": 1, "t": "on", "f": "bool", "a": "rwn"}]}]},
            urn="urn:miot-spec-v2:device:switch:0000A003:demo-s1:1",
            model="demo.switch.s1",
        )
        self.assertFalse(switch_spec.is_outlet)
        self.assertEqual(switch_spec.infer_category(), "switch")

    def test_v0120_ui_scale_clean_label_lazy_mapping_trim_and_negative_cache(self) -> None:
        """Verify scaled to_ui_dict, clean_spec_label noise stripping, lazy Mapping, trim_idle_caches, and negative cache."""
        from collections.abc import Mapping

        from xiaomi_mesh.miot_spec import clean_spec_label

        # 1. MiotSpecProperty.to_ui_dict applies apply_scale
        plug_spec = build_device_spec(
            {
                "s": [
                    {
                        "i": 3,
                        "t": "power-consumption",
                        "p": [
                            {
                                "i": 1,
                                "t": "electric-power",
                                "f": "uint32",
                                "a": "rn",
                                "u": "watt",
                                "vr": [0, 350000, 1],
                                "k": 0.01,
                            }
                        ],
                    }
                ]
            },
            urn="urn:miot-spec-v2:device:outlet:0000A002:demo-scale:1",
            model="demo.plug.scale1",
        )
        p_watt = plug_spec.get_property(3, 1)
        assert p_watt is not None
        self.assertEqual(p_watt.to_ui_dict(465)["value"], 4.65)
        self.assertIsNone(p_watt.to_ui_dict()["value"])

        # 2. clean_spec_label strips engineering and bitmask noise while keeping clean labels
        self.assertEqual(clean_spec_label("P1a. 开关状态，bit0-左键，bit1-右键"), "开关状态")
        self.assertEqual(clean_spec_label("电功率（单位为0.01w，即上报值为实际功率的100倍）"), "电功率")
        self.assertEqual(clean_spec_label("模式 (bit0)"), "模式")
        self.assertEqual(clean_spec_label("故障状态：0:无故障，1-10:故障码"), "故障状态")
        self.assertEqual(clean_spec_label("遥控cmd"), "遥控指令")
        self.assertEqual(clean_spec_label("短标签 (左键)"), "短标签 (左键)")

        # 3. _models_to_urn lazy Mapping preserves .items() and trim_idle_caches preserves get_cached_spec
        reg = MiotSpecRegistry()
        reg.preload_catalog()
        self.assertIsInstance(reg._models_to_urn, Mapping)
        items_dict = dict(reg._models_to_urn.items())
        self.assertEqual(len(items_dict), reg.catalog_model_count)
        self.assertEqual(items_dict["linp.switch.q33"], reg._models_to_urn["linp.switch.q33"])
        reg._models_to_urn["custom.test.extra"] = "urn:miot-spec-v2:device:switch:0000A003:custom-extra:1"
        self.assertIn(("custom.test.extra", "urn:miot-spec-v2:device:switch:0000A003:custom-extra:1"), reg._models_to_urn.items())

        q33 = reg.get_cached_spec(model="linp.switch.q33")
        self.assertIsNotNone(q33)
        self.assertGreater(len(reg._compiled), 0)
        reg.trim_idle_caches()
        self.assertEqual(len(reg._template_lru), 0)
        self.assertEqual(len(reg._compiled), 0)
        q33_after = reg.get_cached_spec(model="linp.switch.q33")
        self.assertIsNotNone(q33_after)

        # 4. Negative missing-model caching prevents repeat remote lookups without breaking get_cached_spec
        hits: list[str] = []

        class _MissHandler(BaseHTTPRequestHandler):
            def log_message(self, _fmt: str, *_args: Any) -> None:
                return

            def do_GET(self) -> None:
                parsed = urlparse(self.path)
                hits.append(parsed.path)
                if parsed.path == "/instances":
                    body = json.dumps({"instances": []}).encode("utf-8")
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                    return
                self.send_response(404)
                self.end_headers()

        srv = ThreadingHTTPServer(("127.0.0.1", 0), _MissHandler)
        port = srv.server_address[1]
        th = threading.Thread(target=srv.serve_forever, daemon=True)
        th.start()
        try:
            reg_miss = MiotSpecRegistry(base_url=f"http://127.0.0.1:{port}")
            self.assertIsNone(reg_miss.fetch_spec(model="unknown.missing.dev1", timeout=2.0))
            self.assertEqual(hits, ["/instances"])
            self.assertIn("unknown.missing.dev1", reg_miss._missing_models)
            # Second fetch returns None immediately from negative cache
            self.assertIsNone(reg_miss.fetch_spec(model="unknown.missing.dev1", timeout=2.0))
            self.assertEqual(hits, ["/instances"])
            # Bundled lookup continues working normally
            self.assertIsNotNone(reg_miss.get_cached_spec(model="linp.switch.q33"))
        finally:
            srv.shutdown()
            srv.server_close()


class TestMiotSpecHacsEndToEnd(unittest.IsolatedAsyncioTestCase):
    def setUp(self) -> None:
        self._saved_mods, self._store_backend = _install_ha_stubs()

    def tearDown(self) -> None:
        _restore_modules(self._saved_mods)

    async def test_hacs_spec_entities_control_events_and_store_cache(self) -> None:
        cc = importlib.import_module("custom_components.esphome_xiaomi_mesh")
        const = importlib.import_module("custom_components.esphome_xiaomi_mesh.const")
        crypto = importlib.import_module("custom_components.esphome_xiaomi_mesh.mesh._mesh_crypto")
        pool_mod = importlib.import_module("custom_components.esphome_xiaomi_mesh.esphome._esphome_pool")
        sw_mod = importlib.import_module("custom_components.esphome_xiaomi_mesh.switch")
        sel_mod = importlib.import_module("custom_components.esphome_xiaomi_mesh.select")
        num_mod = importlib.import_module("custom_components.esphome_xiaomi_mesh.number")
        ev_mod = importlib.import_module("custom_components.esphome_xiaomi_mesh.event")
        sn_mod = importlib.import_module("custom_components.esphome_xiaomi_mesh.sensor")
        bs_mod = importlib.import_module("custom_components.esphome_xiaomi_mesh.binary_sensor")
        ha_ce = sys.modules["homeassistant.config_entries"]
        ha_const = sys.modules["homeassistant.const"]
        ha_ev = sys.modules["homeassistant.components.event"]
        ha_bs = sys.modules["homeassistant.components.binary_sensor"]

        net_key = "00112233445566778899aabbccddeeff"
        app_key = "ffeeddccbbaa99887766554433221100"
        hass = _FakeHass(asyncio.get_running_loop())
        entry = ha_ce.ConfigEntry(
            "entry_spec",
            {
                const.CONF_NET_KEY: net_key,
                const.CONF_APP_KEY: app_key,
                const.CONF_IV_INDEX: 0,
                const.CONF_UNICAST_ADDRESS: 0x7E20,
                const.CONF_DEVICES: [
                    {
                        "did": "qh1_sw",
                        "name": "客厅开关",
                        "mac": "AA:BB:CC:11:22:01",
                        "pri_address": 0x0010,
                        "ele_num": 3,
                        "model": "linp.switch.qh1db3",
                        "category": "switch",
                    },
                    {
                        "did": "e2_sw",
                        "name": "卧室屏显",
                        "mac": "AA:BB:CC:11:22:02",
                        "pri_address": 0x0018,
                        "ele_num": 3,
                        "model": "linp.switch.e2db3",
                        "category": "switch",
                    },
                    {
                        "did": "hb01_occ",
                        "name": "玄关人在",
                        "mac": "AA:BB:CC:11:22:03",
                        "pri_address": 0x0024,
                        "ele_num": 1,
                        "model": "linp.sensor_occupy.hb01",
                        "category": "sensor",
                    },
                ],
                const.CONF_MIBEACON_DEVICES: [],
            },
        )
        self.assertTrue(await cc.async_setup_entry(hass, entry))
        self.assertEqual(
            hass.forwarded,
            ["light", "switch", "cover", "climate", "sensor", "binary_sensor", "select", "number", "event"],
        )
        coord = entry.runtime_data
        # Bundled MIoT catalog must be preloaded via HA executor thread, never blocking __init__
        self.assertIn(coord.spec_registry.preload_catalog, hass.executor_jobs)
        self.assertIsNotNone(coord.mesh.devices_by_did["qh1_sw"].spec)

        # Verify constructing a fresh coordinator performs zero disk reads on the event loop
        coord_mod = importlib.import_module("custom_components.esphome_xiaomi_mesh.core.coordinator")
        fresh_coord = coord_mod.XiaomiMeshCoordinator(hass, entry)
        self.assertFalse(fresh_coord.spec_registry._catalog_loaded)
        self.assertIsNone(fresh_coord.mesh.devices_by_did["qh1_sw"].spec)

        # Attach a fake connected direct proxy to capture outgoing GATT Proxy PDUs
        written_pdus: list[bytes] = []

        class _FakeClient:
            connected = True
            supports_adv_tx = False

            async def ble_write_gatt(self, _addr: int, _handle: int, data: bytes, response: bool = False) -> None:
                written_pdus.append(bytes(data))

        coord.pool._running = True
        coord.pool._clients = {"198.51.100.10:6053": _FakeClient()}
        coord.pool._session = pool_mod.ActiveGattSession(
            proxy_key="198.51.100.10:6053",
            ble_mac="AA:BB:CC:DD:EE:FF",
            ble_addr_int=0xAABBCCDDEEFF,
            mtu=69,
            handle_data_in=11,
            handle_data_out=12,
            connected_at=0.0,
        )

        # 1. Switch platform: 3 relays for qh1 + 3 relays for e2 + spec boolean switches (indicator light, night mode, etc.)
        sw_entities: list[Any] = []
        await sw_mod.async_setup_entry(hass, entry, sw_entities.extend)
        qh1_relays = [e for e in sw_entities if isinstance(e, sw_mod.XiaomiMeshSwitch) and e._did == "qh1_sw"]
        self.assertEqual([e._siid for e in qh1_relays], [2, 3, 4])
        qh1_ind = next(
            e for e in sw_entities if isinstance(e, sw_mod.XiaomiMeshSpecSwitch) and e._did == "qh1_sw" and (e._prop.siid, e._prop.piid) == (5, 1)
        )
        self.assertEqual(qh1_ind._attr_entity_category, ha_const.EntityCategory.CONFIG)
        await qh1_ind.async_turn_off()
        self.assertFalse(qh1_ind.is_on)
        self.assertGreaterEqual(len(written_pdus), 1)

        # 2. Select platform: Left Switch Mode -> 无线开关 (1)
        sel_entities: list[Any] = []
        await sel_mod.async_setup_entry(hass, entry, sel_entities.extend)
        left_mode = next(
            e for e in sel_entities if e._did == "qh1_sw" and (e._prop.siid, e._prop.piid) == (2, 3)
        )
        self.assertEqual(left_mode._attr_options, ["有线和无线开关", "无线开关"])
        await left_mode.async_select_option("无线开关")
        self.assertEqual(left_mode.current_option, "无线开关")
        self.assertEqual(coord.mesh.devices_by_did["qh1_sw"].last_values[(2, 3)], 1)

        # 3. Number platform: Led Time (7, 7) -> 30
        num_entities: list[Any] = []
        await num_mod.async_setup_entry(hass, entry, num_entities.extend)
        led_time = next(
            e for e in num_entities if e._did == "qh1_sw" and (e._prop.siid, e._prop.piid) == (7, 7)
        )
        self.assertEqual(led_time._attr_native_min_value, 15.0)
        self.assertEqual(led_time._attr_native_max_value, 60.0)
        await led_time.async_set_native_value(30)
        self.assertEqual(led_time.native_value, 30.0)

        # 4. Event platform + HA event bus + Event sensor
        ev_entities: list[Any] = []
        await ev_mod.async_setup_entry(hass, entry, ev_entities.extend)
        for ent in ev_entities:
            await ent.async_added_to_hass()
        first_btn = next(e for e in ev_entities if e._did == "qh1_sw" and e._group.siid == 9)
        self.assertEqual(first_btn._attr_device_class, ha_ev.EventDeviceClass.BUTTON)
        self.assertEqual(first_btn._attr_event_types, ["click", "double_click", "long_press"])

        sn_entities: list[Any] = []
        await sn_mod.async_setup_entry(hass, entry, sn_entities.extend)
        qh1_ev_sensor = next(
            e for e in sn_entities if isinstance(e, sn_mod.XiaomiMeshEventSensor) and e._did == "qh1_sw"
        )
        # hb01 spec sensor must not duplicate generic Prop 2:2..3:1 entities
        hb01_generic_props = [
            e for e in sn_entities if isinstance(e, sn_mod.XiaomiMeshPropertySensor) and e._did == "hb01_occ"
        ]
        self.assertEqual(hb01_generic_props, [])
        hb01_lux = next(
            e for e in sn_entities if isinstance(e, sn_mod.XiaomiMeshSpecSensor) and e._did == "hb01_occ" and (e._prop.siid, e._prop.piid) == (2, 5)
        )
        self.assertEqual(hb01_lux._attr_native_unit_of_measurement, "lx")

        # Simulate incoming Mesh 0x038F C8 button click (siid=9, eiid=1) from qh1_sw
        node = crypto.MeshEngine()
        node.configure(net_key_hex=net_key, app_key_hex=app_key, iv_index=0, unicast_address=0x0010, seq=1)
        click_pdu = node.build_network_pdus_for_access(0xFFFF, crypto.OP_MIOT_EVENT + bytes([9, 1]))[0]
        click_evts = coord.mesh.ingest_adv_mesh_pdu(click_pdu)
        self.assertEqual(len(click_evts), 1)
        coord._apply_resolved_event(click_evts[0], 0.0)
        self.assertEqual(len(first_btn.triggered_events), 1)
        self.assertEqual(first_btn.triggered_events[0][0], "click")
        self.assertTrue(
            any(
                ev_type == f"{const.DOMAIN}_event" and ev_data["did"] == "qh1_sw" and ev_data["event"] == "click"
                for ev_type, ev_data in hass.fired_events
            )
        )
        self.assertIn("click", str(qh1_ev_sensor.native_value))

        # 5. Binary sensor platform: e2db3 proximity/occupy exposed with OCCUPANCY class
        bs_entities: list[Any] = []
        await bs_mod.async_setup_entry(hass, entry, bs_entities.extend)
        e2_occ = next(
            e for e in bs_entities if isinstance(e, bs_mod.XiaomiMeshSpecBinarySensor) and e._did == "e2_sw" and (e._prop.siid, e._prop.piid) == (10, 13)
        )
        self.assertEqual(e2_occ._attr_device_class, ha_bs.BinarySensorDeviceClass.OCCUPANCY)

        # 6. Dynamic cache entry persists through Store across unload/reload
        demo_urn = "urn:miot-spec-v2:device:switch:0000A003:demo-x:1:0000C808"
        coord.spec_registry.load_cache_dict(
            {
                "models": {"demo.switch.x": demo_urn},
                "specs": {
                    demo_urn: {
                        "s": [
                            {
                                "i": 2,
                                "t": "switch",
                                "d": "Switch",
                                "p": [{"i": 1, "t": "on", "d": "On", "f": "bool", "a": ["r", "w", "n"]}],
                            }
                        ]
                    }
                },
            }
        )
        coord.pool._running = False
        coord.pool._clients.clear()
        coord.pool._session = None
        await cc.async_unload_entry(hass, entry)

        entry2 = ha_ce.ConfigEntry("entry_spec", entry.data)
        self.assertTrue(await cc.async_setup_entry(hass, entry2))
        coord2 = entry2.runtime_data
        self.assertEqual(coord2.spec_registry.resolve_urn("demo.switch.x"), demo_urn)
        self.assertIsNotNone(coord2.spec_registry.get_cached_spec(model="demo.switch.x"))
        await cc.async_unload_entry(hass, entry2)
        await cc.async_remove_entry(hass, entry2)


class TestMiotSpecMqttAndWebUi(unittest.IsolatedAsyncioTestCase):
    async def test_mqtt_discovery_commands_events_and_web_ui_status(self) -> None:
        reg = MiotSpecRegistry()
        spec = reg.get_cached_spec(model="linp.switch.qh1db3")
        assert spec is not None

        received_cmds: list[tuple[str, int, int, object]] = []
        bridge = HaMqttBridge(
            {
                "enabled": True,
                "host": "127.0.0.1",
                "port": 1883,
                "discovery_prefix": "homeassistant",
                "topic_prefix": "xiaomi_mesh",
            },
            on_mesh_command=lambda did, siid, piid, val: received_cmds.append((did, siid, piid, val)),
        )
        dev = MeshDevice(
            did="qh1_mqtt",
            name="Hall QH1",
            mac="AA:BB:CC:DD:EE:22",
            pri_address=0x0012,
            ele_num=3,
            model="linp.switch.qh1db3",
            category="switch",
            spec=spec,
        )
        bridge.register_mesh_device(dev, force=True)

        # Verify extended discovery topics for switch, select, number, sensor, and event
        node = node_id_for_did("qh1_mqtt")
        disc_topics = set(bridge._discovery_docs.keys())
        self.assertIn(f"homeassistant/switch/{node}/spec_switch_5_1/config", disc_topics)
        self.assertIn(f"homeassistant/select/{node}/spec_select_2_3/config", disc_topics)
        self.assertIn(f"homeassistant/number/{node}/spec_number_7_7/config", disc_topics)
        self.assertIn(f"homeassistant/sensor/{node}/spec_sensor_7_2/config", disc_topics)
        self.assertIn(f"homeassistant/event/{node}/ev_9/config", disc_topics)

        # Verify incoming MQTT commands translate cleanly to wire types
        bridge._handle_incoming_publish(f"xiaomi_mesh/mesh/{node}/p_5_1/set", b"OFF")
        bridge._handle_incoming_publish(f"xiaomi_mesh/mesh/{node}/p_2_3/set", "无线开关".encode())
        bridge._handle_incoming_publish(f"xiaomi_mesh/mesh/{node}/p_7_7/set", b"35")
        self.assertEqual(
            received_cmds,
            [
                ("qh1_mqtt", 5, 1, False),
                ("qh1_mqtt", 2, 3, 1),
                ("qh1_mqtt", 7, 7, 35),
            ],
        )

        # Verify state & event publishing payloads
        bridge._queue.clear()
        bridge.publish_mesh_state(dev, 2, 3, 1)
        bridge.publish_mesh_state(dev, 5, 1, True)
        bridge.publish_mesh_event(dev, 9, 1, "", label="First Switch Sensor: click", event_slug="click")
        queued = {topic: payload for topic, payload, _ret in bridge._queue}
        self.assertEqual(queued[f"xiaomi_mesh/mesh/{node}/p_2_3/state"], "无线开关".encode())
        self.assertEqual(queued[f"xiaomi_mesh/mesh/{node}/p_5_1/state"], b"ON")
        ev_payload = json.loads(queued[f"xiaomi_mesh/mesh/{node}/ev_9"].decode("utf-8"))
        self.assertEqual(ev_payload["event_type"], "click")

        # Verify BridgeApp + Web UI exposes MIoT-Spec metadata in /api/status
        with tempfile.TemporaryDirectory() as tmp:
            app = BridgeApp(Path(tmp) / "config.json")
            app.store.upsert_mesh_device(
                {
                    "did": "qh1_web",
                    "name": "Web QH1",
                    "mac": "AA:BB:CC:DD:EE:33",
                    "pri_address": 0x0015,
                    "ele_num": 3,
                    "model": "linp.switch.qh1db3",
                    "category": "switch",
                }
            )
            app.reload_mesh_config()
            loop = asyncio.get_running_loop()
            server = create_web_server(app, loop, "127.0.0.1", 0)
            port = server.server_address[1]
            start_web_thread(server)
            try:
                def _get_status() -> dict[str, Any]:
                    req = Request(
                        f"http://127.0.0.1:{port}/api/status",
                        headers={"Authorization": f"Bearer {server.auth_token}"},
                    )
                    with urlopen(req, timeout=3) as resp:
                        return json.loads(resp.read().decode("utf-8"))

                status = await asyncio.to_thread(_get_status)
                self.assertGreaterEqual(status["miot_spec"]["catalog_models"], 4400)
                self.assertGreaterEqual(status["miot_spec"]["bundled_specs"], 330)
                web_dev = next(d for d in status["mesh"]["devices"] if d["did"] == "qh1_web")
                self.assertIsNotNone(web_dev["spec"])
                self.assertGreaterEqual(len(web_dev["spec"]["props"]), 10)

                def _post_sync() -> dict[str, Any]:
                    req = Request(
                        f"http://127.0.0.1:{port}/api/mesh/spec/sync",
                        data=b"{}",
                        headers={
                            "Content-Type": "application/json",
                            "Origin": f"http://127.0.0.1:{port}",
                            "Authorization": f"Bearer {server.auth_token}",
                        },
                        method="POST",
                    )
                    with urlopen(req, timeout=3) as resp:
                        return json.loads(resp.read().decode("utf-8"))

                sync_res = await asyncio.to_thread(_post_sync)
                self.assertTrue(sync_res["ok"])
            finally:
                server.shutdown()
                server.server_close()


        # Verify ESPHome external component supports ESPHome 2026.x static GAP callbacks & PRIu32
        root = Path(__file__).resolve().parent.parent
        adv_dir = root / "esphome" / "components" / "xiaomi_mesh_adv"
        adv_py = (adv_dir / "__init__.py").read_text(encoding="utf-8")
        adv_h = (adv_dir / "xiaomi_mesh_adv.h").read_text(encoding="utf-8")
        adv_cpp = (adv_dir / "xiaomi_mesh_adv.cpp").read_text(encoding="utf-8")
        self.assertIn("register_gap_event_handler", adv_py)
        self.assertIn("USE_XIAOMI_MESH_ADV_STATIC_GAP_CB", adv_py)
        self.assertIn("USE_XIAOMI_MESH_ADV_STATIC_GAP_CB", adv_h)
        self.assertIn("PRIu32", adv_cpp)
        self.assertNotIn('"%u ms"', adv_cpp)
        self.assertIn("XIAOMI_MESH_ADV_HAS_STRING_REF", adv_h)
        self.assertIn("StringRef", adv_h)
        self.assertNotIn("stale_config_drops_", adv_h)
        self.assertNotIn("stale_config_drops_", adv_cpp)
        self.assertIn("this->state_ != AdvTxState::STOPPING", adv_cpp)
        self.assertIn("!esp32_ble::global_ble->is_active()", adv_cpp)
        from xiaomi_mesh import deploy_gen as dg
        self.assertEqual(dg._EMBEDDED_HEADER_H, adv_h)
        self.assertEqual(dg._EMBEDDED_CPP, adv_cpp)
        self.assertEqual(
            (root / "xiaomi_mesh" / "deploy_gen.py").read_text(encoding="utf-8"),
            (root / "custom_components" / "esphome_xiaomi_mesh" / "esphome" / "_deploy_gen.py").read_text(encoding="utf-8"),
        )

    def test_r3_light_curtain_climate_specs_templates_68_168_and_query_props(self) -> None:
        from xiaomi_mesh.miot_spec import default_query_props

        reg = MiotSpecRegistry()
        spec68 = reg.get_cached_spec(model="090615.switch.akstft")
        spec168 = reg.get_cached_spec(model="lemesh.switch.sw2d02")
        assert spec68 is not None and spec168 is not None

        # Template 68: siid=10 has on=1, mode=2, brightness=3, color=4
        ls68 = spec68.light_specs()
        self.assertEqual([x.siid for x in ls68], [8, 9, 10])
        self.assertEqual((ls68[2].on_piid, ls68[2].mode_piid, ls68[2].brightness_piid, ls68[2].color_piid), (1, 2, 3, 4))
        self.assertEqual([c.siid for c in spec68.curtain_specs()], [11, 12])
        self.assertEqual([cl.siid for cl in spec68.climate_specs()], [13])

        # Template 168: 3 RGB+CCT lights [11,12,13], 2 curtains [14,15], climate siid=16 + fan siid=17 + env temp siid=18
        ls168 = spec168.light_specs()
        self.assertEqual([x.siid for x in ls168], [11, 12, 13])
        self.assertTrue(all(x.color_piid == 4 and x.color_temp_piid == 3 for x in ls168))
        self.assertEqual([c.siid for c in spec168.curtain_specs()], [14, 15])
        cl168 = spec168.climate_specs()
        self.assertEqual(len(cl168), 1)
        self.assertEqual((cl168[0].siid, cl168[0].fan_siid, cl168[0].fan_piid), (16, 17, 1))
        self.assertEqual((cl168[0].current_temp_siid, cl168[0].current_temp_piid), (18, 2))

        q168 = default_query_props("switch", 3, spec=spec168)
        self.assertIn((11, 4), q168)
        self.assertIn((14, 5), q168)
        self.assertIn((16, 4), q168)
        self.assertIn((17, 1), q168)
        self.assertIn((18, 2), q168)
        self.assertEqual(default_query_props("climate", 1, spec=None), [(2, 1), (2, 2), (2, 4)])

    def test_plug_centiwatt_electric_power_scaling_without_affecting_1w_switches(self) -> None:
        from xiaomi_mesh.miot_spec import build_device_spec, compact_raw_spec

        raw_plug = {
            "type": "urn:miot-spec-v2:device:outlet:0000A002:zimi-zncz01:2",
            "services": [
                {
                    "iid": 2,
                    "type": "urn:miot-spec-v2:service:switch:0000780C:zimi-zncz01:1",
                    "properties": [
                        {
                            "iid": 1,
                            "type": "urn:miot-spec-v2:property:on:00000006:zimi-zncz01:1",
                            "format": "bool",
                            "access": ["read", "write", "notify"],
                        }
                    ],
                },
                {
                    "iid": 3,
                    "type": "urn:miot-spec-v2:service:power-consumption:0000780E:zimi-zncz01:1",
                    "properties": [
                        {
                            "iid": 1,
                            "type": "urn:miot-spec-v2:property:electric-power:00000066:zimi-zncz01:1",
                            "description": "Electric Power",
                            "format": "uint32",
                            "access": ["read", "notify"],
                            "unit": "watt",
                            "value-range": [0, 350000, 1],
                            "comment": "电功率，单位为0.01w，即上报值为实际功率的100倍",
                        }
                    ],
                },
            ],
        }
        compact_with_comment = compact_raw_spec(raw_plug)
        spec_comment = build_device_spec(compact_with_comment, model="zimi.plug.zncz01")
        p_comment = spec_comment.get_property(3, 1)
        assert p_comment is not None
        self.assertEqual(p_comment.scale, 0.01)
        self.assertEqual(p_comment.suggested_display_precision, 2)
        self.assertEqual(p_comment.apply_scale(465), 4.65)
        self.assertEqual(p_comment.apply_scale(229), 2.29)

        # Cached/compact spec without comment or explicit "k" still infers 0.01W from int uint32 vr=[0, 350000, 1]
        raw_plug_nocomment = json.loads(json.dumps(raw_plug))
        del raw_plug_nocomment["services"][1]["properties"][0]["comment"]
        spec_vr = build_device_spec(compact_raw_spec(raw_plug_nocomment), model="zimi.plug.zncz01")
        p_vr = spec_vr.get_property(3, 1)
        assert p_vr is not None
        self.assertEqual(p_vr.scale, 0.01)
        self.assertEqual(p_vr.apply_scale(465), 4.65)

        # Normal 1W wall switch (vr=[0, 10000, 1]) MUST NOT be scaled
        compact_switch = {
            "s": [
                {
                    "i": 3,
                    "t": "power-consumption",
                    "p": [
                        {
                            "i": 1,
                            "t": "electric-power",
                            "f": "uint16",
                            "a": "rn",
                            "u": "watt",
                            "vr": [0, 10000, 1],
                        }
                    ],
                }
            ]
        }
        spec_sw = build_device_spec(compact_switch, model="linp.switch.sw01")
        p_sw = spec_sw.get_property(3, 1)
        assert p_sw is not None
        self.assertEqual(p_sw.scale, 1.0)
        self.assertEqual(p_sw.apply_scale(465), 465)

    def test_unihome_q16_power_protect_config_tokens_powerstrip_and_offline_backoff(self) -> None:
        """Verify Q16.16 power-value scaling, `-locked`/power-strip categories, and 300s offline backoff."""
        from xiaomi_mesh.miot_spec import infer_category

        zimi_spec = build_device_spec(
            {
                "s": [
                    {
                        "i": 2,
                        "t": "switch",
                        "p": [{"i": 1, "t": "on", "f": "bool", "a": "rwn"}],
                    },
                    {
                        "i": 5,
                        "t": "power-protect",
                        "p": [
                            {"i": 1, "t": "physical-controls-locked", "f": "bool", "a": "rwn"},
                            {"i": 2, "t": "power-value", "f": "uint32", "a": "rwn", "vr": [0, 163840000, 1]},
                        ],
                    },
                ]
            },
            urn="urn:miot-spec-v2:device:outlet:0000A002:zimi-zncz01:1",
            model="zimi.plug.zncz01",
        )
        p_lock = zimi_spec.get_property(5, 1)
        p_limit = zimi_spec.get_property(5, 2)
        assert p_lock is not None and p_limit is not None
        self.assertEqual(p_lock.entity_kind, "switch")
        self.assertEqual(p_lock.entity_category, "config")
        self.assertEqual(p_limit.entity_kind, "number")
        self.assertEqual(p_limit.entity_category, "config")
        self.assertEqual(p_limit.unit, "W")
        self.assertEqual(p_limit.device_class, "power")
        self.assertEqual(p_limit.suggested_display_precision, 0)
        self.assertEqual(p_limit.display_value_range(), (0.0, 2500.0, 1.0))
        self.assertEqual(p_limit.apply_scale(163840000), 2500)
        self.assertIs(type(p_limit.apply_scale(131072000)), int)
        self.assertEqual(p_limit.to_wire_value(2000), 131072000)

        ui_d = p_limit.to_ui_dict(131072000)
        self.assertEqual(ui_d["min"], 0.0)
        self.assertEqual(ui_d["max"], 2500.0)
        self.assertEqual(ui_d["step"], 1.0)
        self.assertEqual(ui_d["value"], 2000)

        # Power-strip outlet classification
        self.assertEqual(infer_category(model="qmi.powerstrip.v1"), "plug")
        self.assertEqual(infer_category(urn="urn:miot-spec-v2:device:powerstrip:0000A002:qmi-v1:1"), "plug")
        ps_spec = build_device_spec(
            {"s": [{"i": 2, "t": "switch", "p": [{"i": 1, "t": "on", "f": "bool", "a": "rwn"}]}]},
            urn="urn:miot-spec-v2:device:switch:0000A003:demo-ps:1",
            model="demo.power-strip.s1",
        )
        self.assertTrue(ps_spec.is_outlet)

        # Failed /instances?status=released fetch backs off for 300s
        reg = MiotSpecRegistry()
        reg.preload_catalog()
        calls = 0

        def _fail_http(*_a: Any, **_kw: Any) -> dict[str, Any]:
            nonlocal calls
            calls += 1
            raise OSError("network offline")

        from unittest.mock import patch

        with patch.object(MiotSpecRegistry, "_http_get_json", side_effect=_fail_http):
            self.assertIsNone(reg.fetch_spec(model="offline.unknown.m1"))
            self.assertIsNone(reg.fetch_spec(model="offline.unknown.m2"))
        self.assertEqual(calls, 1)


if __name__ == "__main__":
    unittest.main()
