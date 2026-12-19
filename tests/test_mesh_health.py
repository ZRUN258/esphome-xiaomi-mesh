"""Tests for Phase-2 power-aware BLE Mesh health monitor in esphome-xiaomi-mesh."""
from __future__ import annotations

from typing import Any

import pytest

from custom_components.esphome_xiaomi_mesh.mesh import (
    HealthMonitorConfig,
    HealthState,
    LifeguardObserver,
    MeshHealthTracker,
    MeshProbeScheduler,
    PowerSource,
    PowerSupplyBinding,
    ProbeOutcome,
    SupplyBindingMode,
    TrafficSource,
    classify_power_source,
)


def test_classify_power_source_variants() -> None:
    assert classify_power_source("lemesh.light.wy0c15", "light") is PowerSource.MAINS
    assert classify_power_source("miaomiaoce.sensor_ht.t2", "sensor") is PowerSource.BATTERY
    assert classify_power_source("lumi.remote.b186acn01", "remote") is PowerSource.EVENT_ONLY
    assert classify_power_source("vendor.mystery.z9", None) is PowerSource.UNKNOWN


@pytest.mark.asyncio
async def test_three_state_lifeguard_and_generation_safety() -> None:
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

    # Cached/replay does not mutate generation or state.
    rec = tracker.get("spot1")
    assert rec is not None
    gen0 = rec.generation
    assert tracker.record_seen("spot1", source=TrafficSource.CACHED_OR_REPLAY, now=now[0] + 1.0) is False
    assert rec.generation == gen0

    # TX/RX failure does not mark offline.
    observer = LifeguardObserver()
    outcomes = [ProbeOutcome.SCANNER_UNHEALTHY, ProbeOutcome.NO_RESPONSE, ProbeOutcome.NO_RESPONSE]

    async def _probe(_did: str, _timeout: float, **_kw: Any) -> tuple[ProbeOutcome, str, str, float | None]:
        return outcomes.pop(0), "px1", "gatt_proxy", None

    sched = MeshProbeScheduler(tracker, _probe, observer=observer, clock=lambda: now[0])
    now[0] += 20.0
    await sched.run_once()
    assert tracker.state_of("spot1") is HealthState.SUSPECT
    assert rec.retry_count == 0

    now[0] += 2.0
    await sched.run_once()
    assert tracker.state_of("spot1") is HealthState.SUSPECT
    assert rec.retry_count == 1

    now[0] += 2.0
    await sched.run_once()
    assert tracker.state_of("spot1") is HealthState.OFFLINE

    # Trusted recovery wakes immediately.
    assert tracker.record_seen("spot1", source=TrafficSource.PASSIVE_PROP_EVENT, now=now[0] + 1.0) is True
    assert tracker.state_of("spot1") is HealthState.ONLINE


def test_supply_binding_and_shadow_mode() -> None:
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
    assert tracker.on_switch_state_change("sw2", 2, False, now=0.0) == []
    assert tracker.on_switch_state_change("sw1", 2, False, is_flex_mode=True, now=0.0) == []
    assert tracker.on_switch_state_change("sw1", 2, False, now=0.0) == ["light_hw"]
    assert tracker.record_probe_result("light_hw", outcome=ProbeOutcome.NO_RESPONSE, now=0.0) is None
    assert tracker.diagnostics()["shadow_deltas"] == 1


@pytest.mark.asyncio
async def test_control_preemption_and_beacon_vs_trusted_recovery() -> None:
    now = [0.0]
    cfg = HealthMonitorConfig(
        startup_grace_min_s=0.0,
        startup_grace_jitter_s=0.0,
        direct_jitter_max_s=0.0,
        probe_max_retries=1,
    )
    tracker = MeshHealthTracker(cfg, clock=lambda: now[0], rng=lambda: 0.0)
    tracker.register("spot1", PowerSource.MAINS, now=0.0, initial_online=False)
    assert tracker.state_of("spot1") is HealthState.OFFLINE

    # MAC-only passive beacon moves OFFLINE -> SUSPECT (never unconditionally ONLINE).
    assert tracker.record_seen("spot1", source=TrafficSource.PASSIVE_BEACON, now=5.0) is False
    assert tracker.state_of("spot1") is HealthState.SUSPECT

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
    assert await sched.run_once() is False
    assert probed == []

    busy[0] = False
    assert await sched.run_once() is True
    assert probed == ["spot1"]
    assert tracker.state_of("spot1") is HealthState.ONLINE

