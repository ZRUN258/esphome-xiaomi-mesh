"""Power-aware three-state BLE Mesh health monitor, Lifeguard observer, and probe scheduler."""
from __future__ import annotations

import asyncio
import collections
import contextlib
import inspect
import logging
import math
import random
import time
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
from enum import StrEnum
from typing import Any

from ._miot_spec import (
    _MAINS_OCCUPANCY_MODELS,
    _MAINS_OCCUPANCY_PREFIXES,
)
from ._miot_spec import (
    is_sleepy_mesh_device as is_sleepy_mesh_model,
)

try:
    from ..core._native_loader import load_native as _load_native
except ImportError:
    from xiaomi_mesh._native_loader import load_native as _load_native

try:
    _hc = _load_native()
    _NATIVE_PERCENTILE = getattr(_hc, "mesh_health_percentile", None)
    _NATIVE_SILENCE_TIMEOUT = getattr(_hc, "mesh_health_silence_timeout", None)
    _NATIVE_PROBE_TIMEOUT = getattr(_hc, "mesh_health_probe_timeout", None)
    _NATIVE_CLASSIFY_POWER = getattr(_hc, "classify_mesh_power_source", None)
except Exception:
    _NATIVE_PERCENTILE = None
    _NATIVE_SILENCE_TIMEOUT = None
    _NATIVE_PROBE_TIMEOUT = None
    _NATIVE_CLASSIFY_POWER = None

_LOG = logging.getLogger(__name__)

_RING_MAXLEN = 16
_MAX_PROBE_COMMANDS = 8
_MAX_DIAG_REASONS = 64

_MAINS_CATEGORIES = frozenset({
    "light",
    "curtain",
    "cover",
    "relay",
    "plug",
    "outlet",
    "climate",
    "gateway",
    "fan",
    "heater",
})
_MAINS_MODEL_TOKENS = (
    "light",
    "bulb",
    "lamp",
    "ceiling",
    "curtain",
    "plug",
    "outlet",
    "relay",
    "aircondition",
    "thermostat",
    "mesh_gateway",
)
_EVENT_ONLY_CATEGORIES = frozenset({
    "remote",
    "button",
    "knob",
    "wireless_switch",
    "doorbell",
})
_EVENT_ONLY_TOKENS = (
    "wireless_switch",
    "remote",
    "button",
    "knob",
    "doorbell",
    ".switch.b",
)
_BATTERY_CATEGORY_TOKENS = frozenset({
    "sensor",
    "lock",
})


class PowerSource(StrEnum):
    MAINS = "mains"
    BATTERY = "battery"
    SLEEPY = "sleepy"
    EVENT_ONLY = "event_only"
    UNKNOWN = "unknown"


class HealthState(StrEnum):
    ONLINE = "online"
    SUSPECT = "suspect"
    OFFLINE = "offline"


class TrafficSource(StrEnum):
    """Inbound traffic classification for strict passive/active/cache separation."""

    PASSIVE_BEACON = "passive_beacon"
    PASSIVE_PROP_EVENT = "passive_prop_event"
    PROBE_REPLY = "probe_reply"
    CONTROL_ACK = "control_ack"
    CACHED_OR_REPLAY = "cached_or_replay"


class ProbeOutcome(StrEnum):
    """Fine-grained probe result separating transport/observer faults from device silence."""

    RESPONDED = "responded"
    NO_RESPONSE = "no_response"
    TX_FAILED = "tx_failed"
    PROXY_DISCONNECTED = "proxy_disconnected"
    SCANNER_UNHEALTHY = "scanner_unhealthy"
    CONGESTED = "congested"
    CANCELLED_BY_FRESH_TRAFFIC = "cancelled_by_fresh_traffic"
    UNVERIFIED_COMMAND = "unverified_command"


class SupplyBindingMode(StrEnum):
    """Relationship between a wall switch channel and downstream lighting loads."""

    EXPLICIT_HARDWIRED = "explicit_hardwired"
    FLEX_SWITCH = "flex_switch"
    INFERRED = "inferred"


_TRUSTED_ACTIVE_SOURCES = frozenset({
    TrafficSource.PASSIVE_PROP_EVENT,
    TrafficSource.PROBE_REPLY,
    TrafficSource.CONTROL_ACK,
})
_PASSIVE_ONLY_POWER_SOURCES = frozenset({
    PowerSource.BATTERY,
    PowerSource.SLEEPY,
    PowerSource.EVENT_ONLY,
})
_NON_FAILURE_OUTCOMES = frozenset({
    ProbeOutcome.TX_FAILED,
    ProbeOutcome.PROXY_DISCONNECTED,
    ProbeOutcome.SCANNER_UNHEALTHY,
    ProbeOutcome.CONGESTED,
    ProbeOutcome.CANCELLED_BY_FRESH_TRAFFIC,
    ProbeOutcome.UNVERIFIED_COMMAND,
})


def _percentile(samples: collections.deque[float], pct: float) -> float | None:
    if not samples:
        return None
    if _NATIVE_PERCENTILE is not None:
        return _NATIVE_PERCENTILE(list(samples), float(pct))
    ordered = sorted(samples)
    if len(ordered) == 1:
        return ordered[0]
    pos = max(0.0, min(1.0, pct)) * (len(ordered) - 1)
    lo = math.floor(pos)
    hi = min(len(ordered) - 1, lo + 1)
    frac = pos - lo
    return ordered[lo] * (1.0 - frac) + ordered[hi] * frac


@dataclass(slots=True)
class HealthDimensions:
    """Orthogonal health dimensions tracked internally per device."""

    alive: bool = True
    reachable: bool = True
    controllable: bool = True
    fresh: bool = False


@dataclass(slots=True)
class ProbeCommand:
    """Per-device probe command with verification and success/failure statistics."""

    siid: int
    piid: int
    verified: bool = False
    success_count: int = 0
    fail_count: int = 0

    @property
    def success_rate(self) -> float:
        total = self.success_count + self.fail_count
        return (self.success_count / total) if total > 0 else 0.0


@dataclass(frozen=True, slots=True)
class PowerSupplyBinding:
    """Binding linking a wall switch channel to one or more downstream light devices."""

    switch_did: str
    switch_siid: int
    light_dids: tuple[str, ...]
    mode: SupplyBindingMode = SupplyBindingMode.EXPLICIT_HARDWIRED


@dataclass(frozen=True, slots=True)
class HealthMonitorConfig:
    """Tunable parameters for power-aware BLE Mesh offline detection."""

    min_silence_timeout_s: float = 15.0
    max_silence_timeout_s: float = 180.0
    fallback_silence_timeout_s: float = 60.0
    unknown_silence_timeout_s: float = 180.0
    ema_alpha: float = 0.25
    ema_min_interval_s: float = 5.0
    ema_max_interval_s: float = 90.0
    silence_multiplier: float = 3.0
    direct_jitter_max_s: float = 5.0
    fallback_jitter_max_s: float = 15.0
    probe_timeout_s: float = 2.5
    min_probe_timeout_s: float = 1.2
    max_probe_timeout_s: float = 4.5
    probe_max_retries: int = 2
    retry_backoff_base_s: float = 0.6
    offline_backoff_s: float = 180.0
    unverified_offline_timeout_s: float = 900.0
    battery_timeout_s: float = 24.0 * 3600.0
    max_inflight_probes: int = 1
    probe_min_interval_s: float = 0.5
    startup_grace_min_s: float = 30.0
    startup_grace_jitter_s: float = 20.0
    avalanche_suspect_threshold: int = 5
    scanner_stale_timeout_s: float = 120.0
    breaker_cooldown_s: float = 30.0
    tx_fail_breaker_threshold: int = 3
    tick_interval_s: float = 1.0
    shadow_mode: bool = False


def classify_power_source(
    model: str | None,
    category: str | None = None,
    *,
    has_battery_service: bool = False,
    has_ac_service: bool = False,
    has_writable_actuator: bool | None = None,
    is_event_only: bool = False,
    override: PowerSource | None = None,
) -> PowerSource:
    """Classify a Mesh node strictly into ``MAINS``, ``BATTERY``, ``EVENT_ONLY``, or ``UNKNOWN``."""
    if override is not None:
        return override
    if _NATIVE_CLASSIFY_POWER is not None:
        res = _NATIVE_CLASSIFY_POWER(
            str(model or ""),
            str(category or ""),
            "",
            bool(has_battery_service),
            bool(has_ac_service),
            bool(is_event_only),
        )
        if res == "mains":
            return PowerSource.MAINS
        if res in ("battery", "sleepy"):
            return PowerSource.BATTERY
        if res == "event_only":
            return PowerSource.EVENT_ONLY
        if has_writable_actuator is True:
            return PowerSource.MAINS
        return PowerSource.UNKNOWN
    cat = (category or "").strip().lower()
    m = (model or "").strip().lower()
    if is_event_only or cat in _EVENT_ONLY_CATEGORIES:
        return PowerSource.EVENT_ONLY
    if any(tok in m for tok in _EVENT_ONLY_TOKENS) and cat not in _MAINS_CATEGORIES:
        return PowerSource.EVENT_ONLY
    if m in _MAINS_OCCUPANCY_MODELS or m.startswith(_MAINS_OCCUPANCY_PREFIXES):
        return PowerSource.MAINS
    if is_sleepy_mesh_model(model, category):
        return PowerSource.BATTERY
    if cat in _BATTERY_CATEGORY_TOKENS:
        return PowerSource.BATTERY
    if cat in _MAINS_CATEGORIES:
        return PowerSource.MAINS
    if any(tok in m for tok in _MAINS_MODEL_TOKENS):
        return PowerSource.MAINS
    if cat == "switch" and not any(tok in m for tok in _EVENT_ONLY_TOKENS):
        return PowerSource.MAINS
    if has_battery_service and not has_ac_service:
        return PowerSource.BATTERY
    if has_ac_service or has_writable_actuator is True:
        return PowerSource.MAINS
    return PowerSource.UNKNOWN


@dataclass(slots=True)
class LifeguardObserver:
    """Observes gateway/proxy RX/TX health and manages canary & circuit-breaker protection."""

    proxy_connected: bool = True
    subscription_conflict: bool = False
    last_any_rx_ts: float = 0.0
    tx_fail_streak: int = 0
    consec_congestion: int = 0
    breaker_open_until: float = 0.0
    breaker_reason: str = ""
    canary_checks: int = 0
    canary_failures: int = 0
    breaker_trips: int = 0
    last_canary_ok_ts: float = 0.0

    def record_rx(self, now: float) -> None:
        self.last_any_rx_ts = max(self.last_any_rx_ts, float(now))

    def record_tx_result(self, ok: bool, now: float, *, threshold: int = 3, cooldown_s: float = 30.0) -> None:
        if ok:
            self.tx_fail_streak = 0
            return
        self.tx_fail_streak += 1
        if self.tx_fail_streak >= max(1, threshold):
            self.trip_breaker(now, "tx_fail_streak", cooldown_s=cooldown_s)

    def record_congestion(self, now: float, *, threshold: int = 3, cooldown_s: float = 30.0) -> None:
        self.consec_congestion += 1
        if self.consec_congestion >= max(1, threshold):
            self.trip_breaker(now, "congestion", cooldown_s=cooldown_s)

    def clear_congestion(self) -> None:
        self.consec_congestion = 0

    def set_proxy_state(self, connected: bool, conflict: bool = False) -> None:
        self.proxy_connected = bool(connected)
        self.subscription_conflict = bool(conflict)

    def is_rx_healthy(self, now: float, *, stale_timeout_s: float = 120.0, has_active_devices: bool = False) -> bool:
        if not self.proxy_connected or self.subscription_conflict:
            return False
        if not has_active_devices or self.last_any_rx_ts <= 0.0:
            return True
        return (now - self.last_any_rx_ts) < max(5.0, float(stale_timeout_s))

    def is_breaker_open(self, now: float) -> bool:
        return now < self.breaker_open_until

    def trip_breaker(self, now: float, reason: str, *, cooldown_s: float = 30.0) -> None:
        until = float(now) + max(1.0, float(cooldown_s))
        if until > self.breaker_open_until:
            self.breaker_open_until = until
            self.breaker_reason = reason
            self.breaker_trips += 1

    def select_canary(self, tracker: MeshHealthTracker, exclude_did: str = "") -> str | None:
        best_did: str | None = None
        best_ts = -1.0
        for rec in tracker._records.values():
            if rec.did == exclude_did or rec.power_source in _PASSIVE_ONLY_POWER_SOURCES:
                continue
            if rec.state is HealthState.ONLINE and rec.last_trusted_ts > best_ts:
                best_ts = rec.last_trusted_ts
                best_did = rec.did
        return best_did

    def diagnostics(self, now: float) -> dict[str, Any]:
        return {
            "proxy_connected": self.proxy_connected,
            "subscription_conflict": self.subscription_conflict,
            "tx_fail_streak": self.tx_fail_streak,
            "breaker_open": self.is_breaker_open(now),
            "breaker_reason": self.breaker_reason,
            "breaker_trips": self.breaker_trips,
            "canary_checks": self.canary_checks,
            "canary_failures": self.canary_failures,
        }


@dataclass(slots=True)
class DeviceHealthRecord:
    """Per-device state tracked by :class:`MeshHealthTracker`."""

    did: str
    power_source: PowerSource
    state: HealthState
    last_seen: float
    last_trusted_ts: float = 0.0
    generation: int = 0
    ema_interval: float | None = None
    retry_count: int = 0
    suspect_since: float | None = None
    offline_since: float | None = None
    next_probe_at: float = 0.0
    grace_until: float = 0.0
    jitter_s: float = 0.0
    has_periodic_traffic: bool = False
    dimensions: HealthDimensions = field(default_factory=HealthDimensions)
    passive_intervals: collections.deque[float] = field(
        default_factory=lambda: collections.deque(maxlen=_RING_MAXLEN)
    )
    rtt_samples_ms: collections.deque[float] = field(
        default_factory=lambda: collections.deque(maxlen=_RING_MAXLEN)
    )
    probe_outcomes: collections.deque[bool] = field(
        default_factory=lambda: collections.deque(maxlen=_RING_MAXLEN)
    )
    probe_commands: list[ProbeCommand] = field(default_factory=list)
    best_proxy: str = ""
    last_probe_proxy: str = ""
    last_probe_bearer: str = ""
    probe_inflight: bool = False
    offline_reason: str = ""
    suspect_reason: str = ""
    shadow_state: HealthState = HealthState.ONLINE
    last_beacon_ts: float = 0.0

    @property
    def packet_loss_rate(self) -> float:
        if not self.probe_outcomes:
            return 0.0
        fails = sum(1 for ok in self.probe_outcomes if not ok)
        return fails / len(self.probe_outcomes)


class MeshHealthTracker:
    """Three-state (``Online -> Suspect -> Offline``) tracker with adaptive EMA/quantile timeouts."""

    def __init__(
        self,
        config: HealthMonitorConfig | None = None,
        *,
        clock: Callable[[], float] = time.monotonic,
        rng: Callable[[], float] = random.random,
    ) -> None:
        self.config = config or HealthMonitorConfig()
        self._clock = clock
        self._rng = rng
        self._records: dict[str, DeviceHealthRecord] = {}
        self._supply_bindings: dict[tuple[str, int], list[PowerSupplyBinding]] = {}
        self._outcome_counts: dict[str, int] = {o.value: 0 for o in ProbeOutcome}
        self._shadow_deltas: int = 0
        self._offline_reasons: collections.OrderedDict[str, str] = collections.OrderedDict()

    def register(
        self,
        did: str,
        power_source: PowerSource,
        *,
        now: float | None = None,
        initial_online: bool = True,
    ) -> DeviceHealthRecord:
        ts = self._clock() if now is None else float(now)
        cfg = self.config
        grace = ts + max(0.0, cfg.startup_grace_min_s) + max(0.0, cfg.startup_grace_jitter_s) * self._rng()
        jitter = (
            max(0.0, cfg.direct_jitter_max_s) * self._rng()
            if power_source not in _PASSIVE_ONLY_POWER_SOURCES
            else 0.0
        )
        dims = HealthDimensions(
            alive=initial_online,
            reachable=initial_online,
            controllable=initial_online,
            fresh=initial_online,
        )
        rec = DeviceHealthRecord(
            did=did,
            power_source=power_source,
            state=HealthState.ONLINE if initial_online else HealthState.OFFLINE,
            last_seen=ts,
            last_trusted_ts=ts if initial_online else 0.0,
            grace_until=grace,
            jitter_s=jitter,
            offline_since=None if initial_online else ts,
            next_probe_at=0.0 if initial_online else (ts + max(0.0, cfg.offline_backoff_s)),
            dimensions=dims,
            shadow_state=HealthState.ONLINE if initial_online else HealthState.OFFLINE,
        )
        self._records[did] = rec
        return rec

    def unregister(self, did: str) -> None:
        self._records.pop(did, None)
        self._offline_reasons.pop(did, None)

    def get(self, did: str) -> DeviceHealthRecord | None:
        return self._records.get(did)

    def state_of(self, did: str) -> HealthState | None:
        rec = self._records.get(did)
        return rec.state if rec is not None else None

    def dimensions_of(self, did: str) -> HealthDimensions | None:
        rec = self._records.get(did)
        return rec.dimensions if rec is not None else None

    def clear(self) -> None:
        self._records.clear()
        self._offline_reasons.clear()

    def register_supply_binding(self, binding: PowerSupplyBinding) -> None:
        key = (binding.switch_did, int(binding.switch_siid))
        bucket = self._supply_bindings.setdefault(key, [])
        bucket[:] = [b for b in bucket if b.light_dids != binding.light_dids or b.mode != binding.mode]
        bucket.append(binding)

    def clear_supply_bindings(self) -> None:
        self._supply_bindings.clear()

    def on_switch_state_change(
        self,
        switch_did: str,
        switch_siid: int,
        is_on: bool,
        *,
        is_flex_mode: bool = False,
        now: float | None = None,
    ) -> list[str]:
        """Translate a wall-switch power change into probe hints (never direct offline)."""
        if is_flex_mode:
            return []
        bindings = self._supply_bindings.get((switch_did, int(switch_siid)))
        if not bindings:
            return []
        ts = self._clock() if now is None else float(now)
        affected: list[str] = []
        for binding in bindings:
            if binding.mode is SupplyBindingMode.FLEX_SWITCH:
                continue
            reason = "switch_power_off" if binding.mode is SupplyBindingMode.EXPLICIT_HARDWIRED else "inferred_switch_off"
            for light_did in binding.light_dids:
                rec = self._records.get(light_did)
                if rec is None or rec.power_source in _PASSIVE_ONLY_POWER_SOURCES:
                    continue
                if not is_on:
                    if self.submit_suspect_evidence(light_did, reason=reason, now=ts):
                        affected.append(light_did)
                elif binding.mode is SupplyBindingMode.EXPLICIT_HARDWIRED and rec.state is HealthState.OFFLINE:
                    rec.next_probe_at = ts
                    affected.append(light_did)
        return affected

    def register_probe_candidate(self, did: str, siid: int, piid: int, *, verified: bool = False) -> None:
        rec = self._records.get(did)
        if rec is None:
            return
        si = int(siid)
        pi = int(piid)
        for cmd in rec.probe_commands:
            if cmd.siid == si and cmd.piid == pi:
                if verified:
                    cmd.verified = True
                return
        if len(rec.probe_commands) >= _MAX_PROBE_COMMANDS:
            # Prefer evicting an unverified low-success entry
            evict_idx = next(
                (i for i, c in enumerate(rec.probe_commands) if not c.verified),
                len(rec.probe_commands) - 1,
            )
            rec.probe_commands.pop(evict_idx)
        rec.probe_commands.append(ProbeCommand(siid=si, piid=pi, verified=bool(verified)))

    def select_probe_command(self, did: str) -> ProbeCommand | None:
        rec = self._records.get(did)
        if rec is None or not rec.probe_commands:
            return None
        verified = [c for c in rec.probe_commands if c.verified]
        pool = verified if verified else rec.probe_commands
        return max(pool, key=lambda c: (c.verified, c.success_rate, c.success_count, -c.fail_count))

    def _record_offline_reason(self, did: str, reason: str) -> None:
        if did in self._offline_reasons:
            self._offline_reasons.move_to_end(did)
        self._offline_reasons[did] = reason
        while len(self._offline_reasons) > _MAX_DIAG_REASONS:
            self._offline_reasons.popitem(last=False)

    def _bump_outcome(self, outcome: ProbeOutcome) -> None:
        self._outcome_counts[outcome.value] = self._outcome_counts.get(outcome.value, 0) + 1

    def record_seen(
        self,
        did: str,
        *,
        source: TrafficSource = TrafficSource.PASSIVE_PROP_EVENT,
        now: float | None = None,
        rtt_ms: float | None = None,
        proxy: str = "",
        siid: int | None = None,
        piid: int | None = None,
    ) -> bool:
        """Record inbound traffic with strict source separation.

        - ``CACHED_OR_REPLAY``: ignored completely.
        - ``PASSIVE_BEACON``: updates passive EMA/quantiles and ``alive``/``fresh`` only;
          an ``OFFLINE`` device transitions to ``SUSPECT`` (not unconditionally ``ONLINE``).
        - ``PASSIVE_PROP_EVENT`` / ``PROBE_REPLY`` / ``CONTROL_ACK``: updates generation &
          trusted timestamp, marks ``alive/reachable/controllable/fresh = True``, wakes
          ``OFFLINE -> ONLINE`` immediately (returns ``True``), and never pollutes passive EMA.
        """
        if source is TrafficSource.CACHED_OR_REPLAY:
            return False
        rec = self._records.get(did)
        if rec is None:
            return False
        ts = self._clock() if now is None else float(now)
        cfg = self.config

        if rtt_ms is not None and math.isfinite(rtt_ms) and rtt_ms >= 0.0:
            rec.rtt_samples_ms.append(float(rtt_ms))
        if proxy:
            rec.best_proxy = proxy

        if source is TrafficSource.PASSIVE_BEACON:
            if rec.last_beacon_ts > 0.0:
                dt = ts - rec.last_beacon_ts
                if dt >= 1.0:
                    clamped = min(cfg.ema_max_interval_s, max(cfg.ema_min_interval_s, dt))
                    rec.passive_intervals.append(clamped)
                    if rec.ema_interval is None:
                        rec.ema_interval = clamped
                    else:
                        updated = cfg.ema_alpha * clamped + (1.0 - cfg.ema_alpha) * rec.ema_interval
                        rec.ema_interval = min(cfg.ema_max_interval_s, max(cfg.ema_min_interval_s, updated))
                    rec.has_periodic_traffic = True
            rec.last_beacon_ts = ts
            rec.last_seen = ts
            rec.dimensions.alive = True
            rec.dimensions.fresh = True
            if rec.state is HealthState.OFFLINE:
                # MAC-only beacon does not prove controllability; trigger fast probe confirmation.
                if rec.power_source in _PASSIVE_ONLY_POWER_SOURCES:
                    rec.state = HealthState.ONLINE
                    rec.shadow_state = HealthState.ONLINE
                    rec.offline_since = None
                    rec.offline_reason = ""
                    rec.generation += 1
                    rec.last_trusted_ts = ts
                    return True
                rec.state = HealthState.SUSPECT
                rec.suspect_since = ts
                rec.suspect_reason = "beacon_seen_after_offline"
                rec.retry_count = 0
                rec.next_probe_at = ts
                return False
            if rec.state is HealthState.SUSPECT and rec.dimensions.controllable:
                rec.state = HealthState.ONLINE
                rec.shadow_state = HealthState.ONLINE
                rec.suspect_since = None
                rec.suspect_reason = ""
                rec.retry_count = 0
                rec.next_probe_at = 0.0
            return False

        # Trusted decrypted traffic (PASSIVE_PROP_EVENT, PROBE_REPLY, CONTROL_ACK)
        rec.generation += 1
        rec.last_trusted_ts = ts
        rec.last_seen = ts
        rec.retry_count = 0
        rec.suspect_since = None
        rec.suspect_reason = ""
        rec.offline_since = None
        rec.offline_reason = ""
        rec.next_probe_at = 0.0
        rec.dimensions.alive = True
        rec.dimensions.reachable = True
        rec.dimensions.controllable = True
        rec.dimensions.fresh = True
        if siid is not None and piid is not None:
            self.register_probe_candidate(did, siid, piid, verified=True)
            for cmd in rec.probe_commands:
                if cmd.siid == int(siid) and cmd.piid == int(piid):
                    cmd.verified = True
                    break
        prev = rec.state
        rec.state = HealthState.ONLINE
        rec.shadow_state = HealthState.ONLINE
        return prev is HealthState.OFFLINE

    def submit_suspect_evidence(
        self,
        did: str,
        *,
        reason: str = "control_timeout",
        now: float | None = None,
        generation: int | None = None,
    ) -> bool:
        """Submit suspect evidence without ever bypassing the probe state machine."""
        rec = self._records.get(did)
        if rec is None or rec.power_source in _PASSIVE_ONLY_POWER_SOURCES:
            return False
        if generation is not None and generation != rec.generation:
            self._bump_outcome(ProbeOutcome.CANCELLED_BY_FRESH_TRAFFIC)
            return False
        ts = self._clock() if now is None else float(now)
        if rec.state is HealthState.ONLINE:
            rec.state = HealthState.SUSPECT
            rec.suspect_since = ts
            rec.suspect_reason = reason
            rec.retry_count = 0
            rec.next_probe_at = ts
            return True
        if rec.state is HealthState.SUSPECT:
            rec.next_probe_at = min(rec.next_probe_at, ts)
            if not rec.suspect_reason:
                rec.suspect_reason = reason
            return True
        return False

    def mark_suspect_immediately(self, did: str, *, now: float | None = None) -> bool:
        """Backward-compatible alias for :meth:`submit_suspect_evidence`."""
        return self.submit_suspect_evidence(did, reason="control_timeout", now=now)

    def mark_offline_external(self, did: str, *, reason: str = "external", now: float | None = None) -> None:
        """Align tracker state when an authoritative external source marks a device offline."""
        rec = self._records.get(did)
        if rec is None:
            return
        ts = self._clock() if now is None else float(now)
        rec.state = HealthState.OFFLINE
        rec.shadow_state = HealthState.OFFLINE
        rec.suspect_since = None
        rec.suspect_reason = ""
        rec.offline_since = ts
        rec.offline_reason = reason
        rec.dimensions.alive = False
        rec.dimensions.reachable = False
        rec.dimensions.controllable = False
        rec.dimensions.fresh = False
        rec.next_probe_at = ts + max(0.0, self.config.offline_backoff_s)
        self._record_offline_reason(did, reason)

    def silence_timeout_for(self, rec: DeviceHealthRecord) -> float:
        cfg = self.config
        loss = rec.packet_loss_rate
        if _NATIVE_SILENCE_TIMEOUT is not None:
            return float(
                _NATIVE_SILENCE_TIMEOUT(
                    rec.has_periodic_traffic,
                    rec.ema_interval,
                    list(rec.passive_intervals),
                    rec.power_source is PowerSource.UNKNOWN,
                    loss,
                    rec.jitter_s,
                    cfg.min_silence_timeout_s,
                    cfg.max_silence_timeout_s,
                    cfg.fallback_silence_timeout_s,
                    cfg.unknown_silence_timeout_s,
                    cfg.silence_multiplier,
                    cfg.direct_jitter_max_s,
                    cfg.fallback_jitter_max_s,
                )
            )
        if rec.has_periodic_traffic and rec.ema_interval is not None:
            p75 = _percentile(rec.passive_intervals, 0.75)
            base_interval = (
                (0.5 * rec.ema_interval + 0.5 * p75) if p75 is not None else rec.ema_interval
            )
            scaled = base_interval * cfg.silence_multiplier * (1.0 + loss * 2.0)
            clamped = min(cfg.max_silence_timeout_s, max(cfg.min_silence_timeout_s, scaled))
            return clamped + rec.jitter_s
        if rec.power_source is PowerSource.UNKNOWN:
            return cfg.unknown_silence_timeout_s * (1.0 + loss) + rec.jitter_s
        scale = cfg.fallback_jitter_max_s / max(cfg.direct_jitter_max_s, 1e-6)
        return cfg.fallback_silence_timeout_s * (1.0 + loss) + (rec.jitter_s * scale)

    def probe_timeout_for(self, rec: DeviceHealthRecord) -> float:
        cfg = self.config
        if not rec.rtt_samples_ms:
            return cfg.probe_timeout_s
        if _NATIVE_PROBE_TIMEOUT is not None:
            return float(
                _NATIVE_PROBE_TIMEOUT(
                    list(rec.rtt_samples_ms),
                    rec.packet_loss_rate,
                    cfg.probe_timeout_s,
                    cfg.min_probe_timeout_s,
                    cfg.max_probe_timeout_s,
                )
            )
        p90_s = (_percentile(rec.rtt_samples_ms, 0.90) or 0.0) / 1000.0
        est = max(cfg.probe_timeout_s * 0.6, p90_s * 2.5) * (1.0 + rec.packet_loss_rate * 0.5)
        return min(cfg.max_probe_timeout_s, max(cfg.min_probe_timeout_s, est))

    def evaluate_due(self, *, now: float | None = None) -> tuple[list[str], list[str]]:
        """Evaluate all records and return ``(due_probes, newly_offline)``."""
        ts = self._clock() if now is None else float(now)
        cfg = self.config
        suspect_due: list[str] = []
        offline_due: list[str] = []
        newly_offline: list[str] = []
        for rec in self._records.values():
            if rec.power_source is PowerSource.EVENT_ONLY:
                continue
            if rec.power_source in (PowerSource.BATTERY, PowerSource.SLEEPY):
                if rec.state is HealthState.ONLINE and (ts - rec.last_seen) > cfg.battery_timeout_s:
                    rec.shadow_state = HealthState.OFFLINE
                    if cfg.shadow_mode:
                        self._shadow_deltas += 1
                    else:
                        rec.state = HealthState.OFFLINE
                        rec.offline_since = ts
                        rec.offline_reason = "battery_timeout"
                        rec.dimensions = HealthDimensions(False, False, False, False)
                        self._record_offline_reason(rec.did, "battery_timeout")
                        newly_offline.append(rec.did)
                continue
            if rec.probe_inflight:
                continue
            if rec.state is HealthState.ONLINE:
                if ts >= rec.grace_until and (ts - rec.last_seen) > self.silence_timeout_for(rec):
                    rec.state = HealthState.SUSPECT
                    rec.suspect_since = ts
                    rec.suspect_reason = "silence_timeout"
                    rec.retry_count = 0
                    rec.next_probe_at = ts
                    suspect_due.append(rec.did)
            elif rec.state is HealthState.SUSPECT:
                has_verified = any(c.verified for c in rec.probe_commands)
                all_candidates_exhausted = (
                    not rec.probe_commands
                    or all(c.fail_count >= max(1, cfg.probe_max_retries) for c in rec.probe_commands)
                )
                unverified_timeout = max(
                    cfg.unverified_offline_timeout_s,
                    self.silence_timeout_for(rec) * 3.0,
                )
                if (
                    not has_verified
                    and all_candidates_exhausted
                    and cfg.unverified_offline_timeout_s > 0
                    and (ts - rec.last_seen) > unverified_timeout
                ):
                    rec.shadow_state = HealthState.OFFLINE
                    if cfg.shadow_mode:
                        self._shadow_deltas += 1
                        rec.next_probe_at = ts + max(0.0, cfg.offline_backoff_s)
                    else:
                        rec.state = HealthState.OFFLINE
                        rec.suspect_since = None
                        rec.offline_since = ts
                        rec.offline_reason = "unverified_silence_timeout"
                        rec.dimensions = HealthDimensions(False, False, False, False)
                        rec.next_probe_at = ts + max(0.0, cfg.offline_backoff_s)
                        self._record_offline_reason(rec.did, "unverified_silence_timeout")
                        newly_offline.append(rec.did)
                elif ts >= rec.next_probe_at:
                    suspect_due.append(rec.did)
            elif rec.state is HealthState.OFFLINE:
                if cfg.offline_backoff_s > 0 and ts >= rec.next_probe_at:
                    offline_due.append(rec.did)
        return suspect_due + offline_due, newly_offline

    def record_probe_result(
        self,
        did: str,
        *,
        responded: bool | None = None,
        outcome: ProbeOutcome | None = None,
        start_generation: int | None = None,
        start_trusted_ts: float | None = None,
        proxy: str = "",
        bearer: str = "",
        rtt_ms: float | None = None,
        cmd: ProbeCommand | None = None,
        now: float | None = None,
    ) -> bool | None:
        """Apply the outcome of an active probe with generation/freshness protection."""
        rec = self._records.get(did)
        if rec is None:
            return None
        ts = self._clock() if now is None else float(now)
        cfg = self.config

        if outcome is None:
            outcome = ProbeOutcome.RESPONDED if responded else ProbeOutcome.NO_RESPONSE

        if outcome is not ProbeOutcome.RESPONDED and (
            (start_generation is not None and rec.generation != start_generation)
            or (start_trusted_ts is not None and rec.last_trusted_ts > start_trusted_ts)
        ):
            self._bump_outcome(ProbeOutcome.CANCELLED_BY_FRESH_TRAFFIC)
            return None

        self._bump_outcome(outcome)
        if proxy:
            rec.last_probe_proxy = proxy
        if bearer:
            rec.last_probe_bearer = bearer

        if outcome is ProbeOutcome.RESPONDED:
            rec.probe_outcomes.append(True)
            if cmd is not None:
                cmd.verified = True
                cmd.success_count += 1
            woke = self.record_seen(
                did,
                source=TrafficSource.PROBE_REPLY,
                now=ts,
                rtt_ms=rtt_ms,
                proxy=proxy,
                siid=cmd.siid if cmd is not None else None,
                piid=cmd.piid if cmd is not None else None,
            )
            return True if woke else None

        if outcome in _NON_FAILURE_OUTCOMES:
            if rec.state is HealthState.SUSPECT:
                delay = cfg.retry_backoff_base_s * (1.5 ** min(rec.retry_count, 4))
                rec.next_probe_at = ts + delay
            elif rec.state is HealthState.OFFLINE:
                rec.next_probe_at = ts + max(0.0, cfg.offline_backoff_s)
            return None

        # Genuine NO_RESPONSE when TX succeeded and observer RX is healthy
        if cmd is not None and not cmd.verified:
            cmd.fail_count += 1
            self._bump_outcome(ProbeOutcome.UNVERIFIED_COMMAND)
            if rec.state is HealthState.SUSPECT:
                has_untried = any(c.fail_count == 0 for c in rec.probe_commands)
                if has_untried:
                    delay = cfg.retry_backoff_base_s
                else:
                    min_fails = min((c.fail_count for c in rec.probe_commands), default=1)
                    raw_delay = cfg.retry_backoff_base_s * (1.5 ** min(max(0, min_fails - 1), 12))
                    cap = max(cfg.retry_backoff_base_s, cfg.offline_backoff_s) if cfg.offline_backoff_s > 0 else raw_delay
                    delay = min(cap, raw_delay)
                rec.next_probe_at = ts + delay
            elif rec.state is HealthState.OFFLINE:
                rec.next_probe_at = ts + max(0.0, cfg.offline_backoff_s)
            return None
        if cmd is not None:
            cmd.fail_count += 1
        rec.probe_outcomes.append(False)

        if rec.state is HealthState.SUSPECT:
            rec.retry_count += 1
            if rec.retry_count >= max(1, cfg.probe_max_retries):
                rec.shadow_state = HealthState.OFFLINE
                if cfg.shadow_mode:
                    self._shadow_deltas += 1
                    rec.next_probe_at = ts + max(0.0, cfg.offline_backoff_s)
                    return None
                reason = rec.suspect_reason or "probe_timeout"
                rec.state = HealthState.OFFLINE
                rec.suspect_since = None
                rec.offline_since = ts
                rec.offline_reason = reason
                rec.dimensions = HealthDimensions(False, False, False, False)
                rec.next_probe_at = ts + max(0.0, cfg.offline_backoff_s)
                self._record_offline_reason(did, reason)
                return False
            delay = cfg.retry_backoff_base_s * (1.5 ** (rec.retry_count - 1))
            rec.next_probe_at = ts + delay
            return None
        if rec.state is HealthState.OFFLINE:
            rec.next_probe_at = ts + max(0.0, cfg.offline_backoff_s)
        return None

    def suspect_count(self) -> int:
        return sum(1 for rec in self._records.values() if rec.state is HealthState.SUSPECT)

    def avalanche_detected(self) -> bool:
        return self.suspect_count() > self.config.avalanche_suspect_threshold

    def has_active_devices(self) -> bool:
        return any(rec.power_source not in _PASSIVE_ONLY_POWER_SOURCES for rec in self._records.values())

    def diagnostics(self, *, observer: LifeguardObserver | None = None) -> dict[str, Any]:
        now = self._clock()
        state_counts: dict[str, int] = {s.value: 0 for s in HealthState}
        power_counts: dict[str, int] = {p.value: 0 for p in PowerSource}
        for rec in self._records.values():
            state_counts[rec.state.value] += 1
            power_counts[rec.power_source.value] += 1
        data: dict[str, Any] = {
            "total": len(self._records),
            "state_counts": state_counts,
            "power_counts": power_counts,
            "outcomes": dict(self._outcome_counts),
            "shadow_mode": self.config.shadow_mode,
            "shadow_deltas": self._shadow_deltas,
            "offline_reasons": dict(self._offline_reasons),
        }
        if observer is not None:
            data["lifeguard"] = observer.diagnostics(now)
        return data


def _normalize_probe_result(raw: Any) -> tuple[ProbeOutcome, str, str, float | None]:
    if isinstance(raw, tuple):
        outcome = raw[0] if isinstance(raw[0], ProbeOutcome) else (
            ProbeOutcome.RESPONDED if raw[0] else ProbeOutcome.NO_RESPONSE
        )
        proxy = str(raw[1]) if len(raw) > 1 and raw[1] else ""
        bearer = str(raw[2]) if len(raw) > 2 and raw[2] else ""
        rtt_ms = float(raw[3]) if len(raw) > 3 and raw[3] is not None else None
        return outcome, proxy, bearer, rtt_ms
    if isinstance(raw, ProbeOutcome):
        return raw, "", "", None
    return (ProbeOutcome.RESPONDED if raw else ProbeOutcome.NO_RESPONSE), "", "", None


class MeshProbeScheduler:
    """Gateway-scoped single-flight, rate-limited probe scheduler with Lifeguard & canary checks."""

    def __init__(
        self,
        tracker: MeshHealthTracker,
        probe_fn: Callable[..., Awaitable[Any]],
        *,
        on_offline: Callable[[str], None] | None = None,
        on_online: Callable[[str], None] | None = None,
        is_control_busy: Callable[[], bool] | None = None,
        is_gateway_connected: Callable[[], bool] | None = None,
        is_tx_ready: Callable[[], bool] | None = None,
        is_fresh_on_other_path: Callable[[str], bool] | None = None,
        observer: LifeguardObserver | None = None,
        clock: Callable[[], float] = time.monotonic,
        sleep_fn: Callable[[float], Awaitable[None]] = asyncio.sleep,
    ) -> None:
        self.tracker = tracker
        self._probe_fn = probe_fn
        try:
            sig = inspect.signature(probe_fn)
            self._extended_probe = (
                len(sig.parameters) > 2
                or any(p.kind is inspect.Parameter.VAR_KEYWORD for p in sig.parameters.values())
            )
        except (TypeError, ValueError):
            self._extended_probe = False
        self._on_offline = on_offline
        self._on_online = on_online
        self._is_control_busy = is_control_busy
        self._is_gateway_connected = is_gateway_connected
        self._is_tx_ready = is_tx_ready
        self._is_fresh_on_other_path = is_fresh_on_other_path
        self.observer = observer or LifeguardObserver()
        self._clock = clock
        self._sleep = sleep_fn
        self._task: asyncio.Task[None] | None = None
        self._wake_event = asyncio.Event()
        self._stopped = False
        self._last_probe_ts: float | None = None
        self._inflight = 0
        self.max_observed_inflight = 0
        self.probes_sent = 0

    def start(self) -> None:
        self._stopped = False
        if self._task is None or self._task.done():
            self._task = asyncio.create_task(self._run(), name="unihome_mesh_health_scheduler")

    async def stop(self) -> None:
        self._stopped = True
        self._wake_event.set()
        task = self._task
        self._task = None
        if task is not None and not task.done():
            task.cancel()
            with contextlib.suppress(asyncio.CancelledError):
                await task

    def wake(self) -> None:
        self._wake_event.set()

    async def _invoke_probe(self, did: str, timeout_s: float, rec: DeviceHealthRecord) -> tuple[ProbeOutcome, str, str, float | None, ProbeCommand | None]:
        cmd = self.tracker.select_probe_command(did)
        if self._extended_probe:
            raw = await self._probe_fn(
                did,
                timeout_s,
                attempt=rec.retry_count,
                last_proxy=rec.last_probe_proxy,
                last_bearer=rec.last_probe_bearer,
                cmd=cmd,
            )
        else:
            raw = await self._probe_fn(did, timeout_s)
        outcome, proxy, bearer, rtt_ms = _normalize_probe_result(raw)
        return outcome, proxy, bearer, rtt_ms, cmd

    async def _run_canary(self, now: float, exclude_did: str) -> bool:
        canary_did = self.observer.select_canary(self.tracker, exclude_did=exclude_did)
        if canary_did is None:
            return True
        if now - self.observer.last_canary_ok_ts < 15.0 and self.observer.last_canary_ok_ts > 0.0:
            return True
        rec = self.tracker.get(canary_did)
        if rec is None:
            return True
        self.observer.canary_checks += 1
        rec.probe_inflight = True
        self._inflight += 1
        self.max_observed_inflight = max(self.max_observed_inflight, self._inflight)
        self.probes_sent += 1
        try:
            outcome, _p, _b, rtt_ms, _cmd = await self._invoke_probe(
                canary_did, self.tracker.probe_timeout_for(rec), rec
            )
        except asyncio.CancelledError:
            raise
        except Exception:
            outcome, rtt_ms = ProbeOutcome.TX_FAILED, None
        finally:
            self._inflight -= 1
            rec.probe_inflight = False
        cur = self._clock()
        self._last_probe_ts = cur
        if outcome is ProbeOutcome.RESPONDED:
            self.observer.last_canary_ok_ts = cur
            self.observer.record_rx(cur)
            self.tracker.record_seen(canary_did, source=TrafficSource.PROBE_REPLY, now=cur, rtt_ms=rtt_ms)
            return True
        self.observer.canary_failures += 1
        self.observer.trip_breaker(cur, "canary_failed", cooldown_s=self.tracker.config.breaker_cooldown_s)
        return False

    async def run_once(self) -> bool:
        """Run one scheduling cycle. Returns ``True`` if a probe was dispatched."""
        now = self._clock()
        due_probes, newly_offline = self.tracker.evaluate_due(now=now)
        for did in newly_offline:
            if self._on_offline is not None:
                self._on_offline(did)
        if not due_probes:
            return False
        if self._is_tx_ready is not None and not self._is_tx_ready():
            return False
        if self._is_control_busy is not None and self._is_control_busy():
            return False
        if self.observer.is_breaker_open(now):
            return False

        cfg = self.tracker.config
        if self.tracker.avalanche_detected():
            gw_ok = True if self._is_gateway_connected is None else bool(self._is_gateway_connected())
            rx_ok = self.observer.is_rx_healthy(
                now,
                stale_timeout_s=cfg.scanner_stale_timeout_s,
                has_active_devices=self.tracker.has_active_devices(),
            )
            if not gw_ok or not rx_ok:
                _LOG.debug(
                    "esphome_mesh health avalanche guard: %d suspect devices (gw_ok=%s rx_ok=%s)",
                    self.tracker.suspect_count(),
                    gw_ok,
                    rx_ok,
                )
                return False
            if self._last_probe_ts is not None:
                wait_s = cfg.probe_min_interval_s - (now - self._last_probe_ts)
                if wait_s > 0:
                    await self._sleep(wait_s)
                    if self._stopped or (self._is_control_busy is not None and self._is_control_busy()):
                        return False
            if not await self._run_canary(self._clock(), due_probes[0]):
                return False

        if self._last_probe_ts is not None:
            elapsed = self._clock() - self._last_probe_ts
            wait_s = cfg.probe_min_interval_s - elapsed
            if wait_s > 0:
                await self._sleep(wait_s)
                if self._stopped:
                    return False
                if self._is_control_busy is not None and self._is_control_busy():
                    return False

        did = due_probes[0]
        if self._is_fresh_on_other_path is not None and self._is_fresh_on_other_path(did):
            self.tracker.record_seen(did, source=TrafficSource.PASSIVE_PROP_EVENT, now=self._clock())
            return False

        rec = self.tracker.get(did)
        if (
            rec is None
            or rec.power_source in _PASSIVE_ONLY_POWER_SOURCES
            or rec.state is HealthState.ONLINE
            or rec.probe_inflight
        ):
            return False

        start_gen = rec.generation
        start_trusted_ts = rec.last_trusted_ts
        timeout_s = self.tracker.probe_timeout_for(rec)
        rec.probe_inflight = True
        self._last_probe_ts = self._clock()
        self._inflight += 1
        self.max_observed_inflight = max(self.max_observed_inflight, self._inflight)
        self.probes_sent += 1
        try:
            outcome, proxy, bearer, rtt_ms, cmd = await self._invoke_probe(did, timeout_s, rec)
        except asyncio.CancelledError:
            raise
        except Exception as exc:
            _LOG.debug("esphome_mesh health probe failed for %s: %s", did, exc)
            outcome, proxy, bearer, rtt_ms, cmd = ProbeOutcome.TX_FAILED, "", "", None, None
        finally:
            self._inflight -= 1
            rec.probe_inflight = False

        cur = self._clock()
        if outcome is ProbeOutcome.TX_FAILED:
            self.observer.record_tx_result(
                False,
                cur,
                threshold=cfg.tx_fail_breaker_threshold,
                cooldown_s=cfg.breaker_cooldown_s,
            )
        elif outcome is ProbeOutcome.CONGESTED:
            self.observer.record_congestion(cur, cooldown_s=cfg.breaker_cooldown_s)
        elif outcome is ProbeOutcome.RESPONDED:
            self.observer.record_tx_result(True, cur)
            self.observer.clear_congestion()
            self.observer.record_rx(cur)
        elif outcome is ProbeOutcome.NO_RESPONSE:
            self.observer.record_tx_result(True, cur)

        transition = self.tracker.record_probe_result(
            did,
            outcome=outcome,
            start_generation=start_gen,
            start_trusted_ts=start_trusted_ts,
            proxy=proxy,
            bearer=bearer,
            rtt_ms=rtt_ms,
            cmd=cmd,
            now=cur,
        )
        if transition is False and self._on_offline is not None:
            self._on_offline(did)
        elif transition is True and self._on_online is not None:
            self._on_online(did)
        return True

    async def _run(self) -> None:
        cfg = self.tracker.config
        while not self._stopped:
            dispatched = await self.run_once()
            if self._stopped:
                return
            if dispatched:
                continue
            delay = 0.1 if (self._is_control_busy is not None and self._is_control_busy()) else max(0.05, cfg.tick_interval_s)
            self._wake_event.clear()
            try:
                await asyncio.wait_for(self._wake_event.wait(), timeout=delay)
            except TimeoutError:
                pass
            except asyncio.CancelledError:
                return


__all__ = [
    "DeviceHealthRecord",
    "HealthDimensions",
    "HealthMonitorConfig",
    "HealthState",
    "LifeguardObserver",
    "MeshHealthTracker",
    "MeshProbeScheduler",
    "PowerSource",
    "PowerSupplyBinding",
    "ProbeCommand",
    "ProbeOutcome",
    "SupplyBindingMode",
    "TrafficSource",
    "classify_power_source",
]
