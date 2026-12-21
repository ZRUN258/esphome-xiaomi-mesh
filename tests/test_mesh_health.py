"""Tests for Phase-2 power-aware BLE Mesh health monitor in esphome-xiaomi-mesh."""
from __future__ import annotations

import importlib.util
import sys
import types
import unittest
from pathlib import Path
from typing import Any

_ROOT = Path(__file__).resolve().parents[1]
_CC_DIR = _ROOT / "custom_components" / "esphome_xiaomi_mesh"
_CORE_DIR = _CC_DIR / "core"
_MESH_DIR = _CC_DIR / "mesh"
_PKG_NAME = "_esphome_mesh_health_test_pkg"


def _load_health_module() -> types.ModuleType:
    if _PKG_NAME not in sys.modules:
        root_pkg = types.ModuleType(_PKG_NAME)
        root_pkg.__path__ = [str(_CC_DIR)]
        sys.modules[_PKG_NAME] = root_pkg
        core_pkg = types.ModuleType(f"{_PKG_NAME}.core")
        core_pkg.__path__ = [str(_CORE_DIR)]
        sys.modules[f"{_PKG_NAME}.core"] = core_pkg
        mesh_pkg = types.ModuleType(f"{_PKG_NAME}.mesh")
        mesh_pkg.__path__ = [str(_MESH_DIR)]
        sys.modules[f"{_PKG_NAME}.mesh"] = mesh_pkg
    for full, path in (
        (f"{_PKG_NAME}.core._native_loader", _CORE_DIR / "_native_loader.py"),
        (f"{_PKG_NAME}.mesh._miot_spec", _MESH_DIR / "_miot_spec.py"),
        (f"{_PKG_NAME}.mesh.health", _MESH_DIR / "health.py"),
    ):
        if full in sys.modules:
            continue
        spec = importlib.util.spec_from_file_location(full, path)
        assert spec is not None and spec.loader is not None
        mod = importlib.util.module_from_spec(spec)
        sys.modules[full] = mod
        spec.loader.exec_module(mod)
    return sys.modules[f"{_PKG_NAME}.mesh.health"]


_health = _load_health_module()
HealthMonitorConfig = _health.HealthMonitorConfig
HealthState = _health.HealthState
LifeguardObserver = _health.LifeguardObserver
MeshHealthTracker = _health.MeshHealthTracker
MeshProbeScheduler = _health.MeshProbeScheduler
PowerSource = _health.PowerSource
PowerSupplyBinding = _health.PowerSupplyBinding
ProbeOutcome = _health.ProbeOutcome
SupplyBindingMode = _health.SupplyBindingMode
TrafficSource = _health.TrafficSource
is_sleepy_mesh_device = sys.modules[f"{_PKG_NAME}.mesh._miot_spec"].is_sleepy_mesh_device
classify_power_source = _health.classify_power_source


class TestMeshHealthMonitor(unittest.IsolatedAsyncioTestCase):
    def test_classify_power_source_variants(self) -> None:
        self.assertIs(classify_power_source("lemesh.light.wy0c15", "light"), PowerSource.MAINS)
        self.assertIs(classify_power_source("miaomiaoce.sensor_ht.t2", "sensor"), PowerSource.BATTERY)
        self.assertIs(classify_power_source("lumi.remote.b186acn01", "remote"), PowerSource.EVENT_ONLY)
        self.assertIs(classify_power_source("vendor.mystery.z9", None), PowerSource.UNKNOWN)

    def test_sleepy_mains_occupancy_and_wifi_overrides(self) -> None:
        # Mains mmWave occupancy sensors must not be treated as sleepy even if category is sensor.
        self.assertFalse(is_sleepy_mesh_device("090615.sensor_occupy.mw", "sensor"))
        self.assertFalse(is_sleepy_mesh_device("linp.sensor_occupy.hb01", "sensor"))
        self.assertIs(classify_power_source("090615.sensor_occupy.mw", "sensor"), PowerSource.MAINS)
        self.assertIs(classify_power_source("linp.sensor_occupy.hb01", "sensor"), PowerSource.MAINS)

        # Doorbell / cateye / sensor_ht stay sleepy / passive-only.
        self.assertTrue(is_sleepy_mesh_device("madv.doorbell.v1", ""))
        self.assertTrue(is_sleepy_mesh_device("madv.cateye.1", ""))
        self.assertTrue(is_sleepy_mesh_device("cleargrass.sensor_ht.dk1", "sensor"))
        self.assertIs(classify_power_source("madv.doorbell.v1", ""), PowerSource.EVENT_ONLY)
        self.assertIs(classify_power_source("madv.cateye.1", ""), PowerSource.BATTERY)

        # Keep test HA-free: inspect _WIFI_OVERRIDE_MODELS via ast without importing HA-bound cloud module.
        import ast

        mi_cloud_src = (_CC_DIR / "cloud" / "_mi_cloud.py").read_text(encoding="utf-8")
        tree = ast.parse(mi_cloud_src)
        wifi_overrides: set[str] = set()
        for node in tree.body:
            if (
                isinstance(node, ast.Assign)
                and any(isinstance(t, ast.Name) and t.id == "_WIFI_OVERRIDE_MODELS" for t in node.targets)
                and isinstance(node.value, ast.Call)
                and node.value.args
                and isinstance(node.value.args[0], ast.Set)
            ):
                wifi_overrides = {
                    elt.value
                    for elt in node.value.args[0].elts
                    if isinstance(elt, ast.Constant) and isinstance(elt.value, str)
                }
        self.assertTrue({"jdjz.light.grf2", "xiaomi.light.bar2", "xiaomi.light.lamp34"}.issubset(wifi_overrides))

    async def test_three_state_lifeguard_and_generation_safety(self) -> None:
        now = [0.0]
        cfg = HealthMonitorConfig(
            min_silence_timeout_s=15.0,
            startup_grace_min_s=0.0,
            startup_grace_jitter_s=0.0,
            direct_jitter_max_s=0.0,
            fallback_jitter_max_s=0.0,
            probe_max_retries=2,
            retry_backoff_base_s=0.5,
            probe_min_interval_s=0.5,
        )
        tracker = MeshHealthTracker(cfg, clock=lambda: now[0], rng=lambda: 0.0)
        tracker.register("spot1", PowerSource.MAINS, now=now[0])
        tracker.register_probe_candidate("spot1", 2, 1, verified=True)
        for _ in range(3):
            now[0] += 5.0
            tracker.record_seen("spot1", source=TrafficSource.PASSIVE_BEACON, now=now[0])

        rec = tracker.get("spot1")
        self.assertIsNotNone(rec)
        gen0 = rec.generation
        self.assertFalse(tracker.record_seen("spot1", source=TrafficSource.CACHED_OR_REPLAY, now=now[0] + 1.0))
        self.assertEqual(rec.generation, gen0)

        observer = LifeguardObserver()
        outcomes = [ProbeOutcome.SCANNER_UNHEALTHY, ProbeOutcome.NO_RESPONSE, ProbeOutcome.NO_RESPONSE]

        async def _probe(
            _did: str, _timeout: float, **_kw: Any
        ) -> tuple[Any, str, str, float | None]:
            return outcomes.pop(0), "px1", "gatt_proxy", None

        sched = MeshProbeScheduler(tracker, _probe, observer=observer, clock=lambda: now[0])
        now[0] += 20.0
        await sched.run_once()
        self.assertIs(tracker.state_of("spot1"), HealthState.SUSPECT)
        self.assertEqual(rec.retry_count, 0)

        now[0] += 2.0
        await sched.run_once()
        self.assertIs(tracker.state_of("spot1"), HealthState.SUSPECT)
        self.assertEqual(rec.retry_count, 1)

        now[0] += 2.0
        await sched.run_once()
        self.assertIs(tracker.state_of("spot1"), HealthState.OFFLINE)

        self.assertTrue(
            tracker.record_seen("spot1", source=TrafficSource.PASSIVE_PROP_EVENT, now=now[0] + 1.0)
        )
        self.assertIs(tracker.state_of("spot1"), HealthState.ONLINE)

    def test_supply_binding_and_shadow_mode(self) -> None:
        cfg = HealthMonitorConfig(
            startup_grace_min_s=0.0,
            startup_grace_jitter_s=0.0,
            direct_jitter_max_s=0.0,
            probe_max_retries=1,
            shadow_mode=True,
        )
        tracker = MeshHealthTracker(cfg, clock=lambda: 0.0, rng=lambda: 0.0)
        tracker.register("light_hw", PowerSource.MAINS, now=0.0)
        tracker.register("light_flex", PowerSource.MAINS, now=0.0)
        tracker.register_probe_candidate("light_hw", 2, 1, verified=True)
        tracker.register_supply_binding(
            PowerSupplyBinding("sw1", 2, ("light_hw",), SupplyBindingMode.EXPLICIT_HARDWIRED)
        )
        tracker.register_supply_binding(
            PowerSupplyBinding("sw2", 2, ("light_flex",), SupplyBindingMode.FLEX_SWITCH)
        )
        self.assertEqual(tracker.on_switch_state_change("sw2", 2, False, now=0.0), [])
        self.assertEqual(tracker.on_switch_state_change("sw1", 2, False, is_flex_mode=True, now=0.0), [])
        self.assertEqual(tracker.on_switch_state_change("sw1", 2, False, now=0.0), ["light_hw"])
        self.assertIsNone(tracker.record_probe_result("light_hw", outcome=ProbeOutcome.NO_RESPONSE, now=0.0))
        self.assertEqual(tracker.diagnostics()["shadow_deltas"], 1)

    async def test_control_preemption_and_beacon_vs_trusted_recovery(self) -> None:
        now = [0.0]
        cfg = HealthMonitorConfig(
            startup_grace_min_s=0.0,
            startup_grace_jitter_s=0.0,
            direct_jitter_max_s=0.0,
            probe_max_retries=1,
        )
        tracker = MeshHealthTracker(cfg, clock=lambda: now[0], rng=lambda: 0.0)
        tracker.register("spot1", PowerSource.MAINS, now=0.0, initial_online=False)
        self.assertIs(tracker.state_of("spot1"), HealthState.OFFLINE)

        self.assertFalse(tracker.record_seen("spot1", source=TrafficSource.PASSIVE_BEACON, now=5.0))
        self.assertIs(tracker.state_of("spot1"), HealthState.SUSPECT)

        busy = [True]
        probed: list[str] = []

        async def _probe(did: str, _timeout: float) -> bool:
            probed.append(did)
            return True

        sched = MeshProbeScheduler(
            tracker,
            _probe,
            is_control_busy=lambda: busy[0],
            clock=lambda: now[0],
        )
        now[0] = 6.0
        self.assertFalse(await sched.run_once())
        self.assertEqual(probed, [])

        busy[0] = False
        self.assertTrue(await sched.run_once())
        self.assertEqual(probed, ["spot1"])
        self.assertIs(tracker.state_of("spot1"), HealthState.ONLINE)

    def test_offline_non_failure_probe_advances_backoff(self) -> None:
        now = [100.0]
        cfg = HealthMonitorConfig(
            startup_grace_min_s=0.0,
            startup_grace_jitter_s=0.0,
            offline_backoff_s=180.0,
        )
        tracker = MeshHealthTracker(cfg, clock=lambda: now[0], rng=lambda: 0.0)
        tracker.register("spot_off", PowerSource.MAINS, now=now[0], initial_online=False)
        rec = tracker.get("spot_off")
        self.assertIsNotNone(rec)
        rec.next_probe_at = now[0]
        self.assertIsNone(
            tracker.record_probe_result("spot_off", outcome=ProbeOutcome.TX_FAILED, now=now[0])
        )
        self.assertAlmostEqual(rec.next_probe_at, 280.0)
        rec.next_probe_at = now[0]
        self.assertIsNone(
            tracker.record_probe_result(
                "spot_off",
                outcome=ProbeOutcome.NO_RESPONSE,
                cmd=_health.ProbeCommand(2, 1, verified=False),
                now=now[0],
            )
        )
        self.assertAlmostEqual(rec.next_probe_at, 280.0)


    def test_unverified_command_rotation_backoff_and_silence_offline(self) -> None:
        now = [100.0]
        cfg = HealthMonitorConfig(
            startup_grace_min_s=0.0,
            startup_grace_jitter_s=0.0,
            fallback_silence_timeout_s=20.0,
            fallback_jitter_max_s=0.0,
            retry_backoff_base_s=1.0,
            probe_max_retries=2,
            offline_backoff_s=60.0,
            unverified_offline_timeout_s=120.0,
        )
        tracker = MeshHealthTracker(cfg, clock=lambda: now[0], rng=lambda: 0.0)
        tracker.register("lamp_unv", PowerSource.MAINS, now=now[0], initial_online=True)
        tracker.register_probe_candidate("lamp_unv", 2, 1, verified=False)
        tracker.register_probe_candidate("lamp_unv", 2, 2, verified=False)

        now[0] = 125.0
        due, newly_off = tracker.evaluate_due(now=now[0])
        self.assertEqual(due, ["lamp_unv"])
        self.assertEqual(newly_off, [])

        c1 = tracker.select_probe_command("lamp_unv")
        self.assertIsNotNone(c1)
        self.assertEqual((c1.siid, c1.piid), (2, 1))
        tracker.record_probe_result("lamp_unv", outcome=ProbeOutcome.NO_RESPONSE, cmd=c1, now=now[0])

        # Second untried candidate is selected immediately on next round
        c2 = tracker.select_probe_command("lamp_unv")
        self.assertIsNotNone(c2)
        self.assertEqual((c2.siid, c2.piid), (2, 2))
        now[0] += 1.0
        tracker.record_probe_result("lamp_unv", outcome=ProbeOutcome.NO_RESPONSE, cmd=c2, now=now[0])

        # Exhaust both candidates to probe_max_retries=2
        for _ in range(2):
            cx = tracker.select_probe_command("lamp_unv")
            now[0] += 5.0
            tracker.record_probe_result("lamp_unv", outcome=ProbeOutcome.NO_RESPONSE, cmd=cx, now=now[0])

        # Once total silence exceeds max(120, 20*3)=120s, device converges to OFFLINE
        now[0] = 230.0
        _due2, newly_off2 = tracker.evaluate_due(now=now[0])
        self.assertEqual(newly_off2, ["lamp_unv"])
        self.assertIs(tracker.state_of("lamp_unv"), HealthState.OFFLINE)

        # Verify native kernel exports bthome & mesh_health primitives
        from xiaomi_mesh._native_loader import load_native
        nat = load_native()
        self.assertAlmostEqual(nat.mesh_health_percentile([10.0, 20.0, 30.0], 0.5), 20.0)
        ver, mac_s, enc, trig, pkt_id, _cnt, meas = nat.bthome_parse_service_data(
            0xFCD2, bytes([0x40, 0x00, 0x09, 0x01, 0x61]), "AA:BB:CC:DD:EE:FF", None
        )
        self.assertEqual((ver, mac_s, enc, trig, pkt_id), (2, "AA:BB:CC:DD:EE:FF", False, False, 9))
        self.assertEqual(len(meas), 2)
