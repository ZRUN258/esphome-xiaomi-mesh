"""Multi-ESPHome Bluetooth Proxy pool, mDNS auto-discovery & Mesh GATT Proxy manager.

Coordinates 1..N ESPHome `bluetooth_proxy` nodes (`:6053`) simultaneously:
  - Streams raw BLE advertisements (`0xFE95`, `0x1828`, `0x2A`, `0x2B`) from every
    ESP32 in the house into a unified deduplicated pipeline.
  - Ranks Mesh GATT Proxy (`0x1828`) candidates across online proxies by circuit
    breaker health, free BLE slot headroom, EWMA RSSI, rolling success rate, and RTT.
  - Maintains an active GATT Proxy session (`0x2ADD` write / `0x2ADE` notify)
    with encrypted Proxy Configuration Blacklist filter, service-handle caching,
    and automatic failover.
  - Supports active `0x2A` ADV-Bearer TX via ESPHome nodes running the
    optional `xiaomi_mesh_adv` external component (`send_mesh_pdu` service).
  - Includes lightweight stdlib-only mDNS (`_esphomelib._tcp.local.`) scanner with
    QU unicast-response and multicast fallback to auto-discover proxies on the LAN.
"""
from __future__ import annotations

import asyncio
import collections
import contextlib
import enum
import functools
import ipaddress
import logging
import math
import os
import random
import socket
import struct
import time
from collections.abc import Awaitable, Callable, Mapping
from dataclasses import dataclass, field
from typing import Any

try:
    from .esphome_api import (
        BLE_HCI_ERR_CONN_FAIL_TO_ESTABLISH,
        EspHomeApiError,
        EspHomeProxyClient,
        finish_cleanup,
    )
    from .mesh_crypto import (
        GATT_PROV_DATA_IN_UUID,
        GATT_PROV_DATA_OUT_UUID,
        GATT_PROV_SERVICE_UUID,
        GATT_PROXY_DATA_IN_UUID,
        GATT_PROXY_DATA_OUT_UUID,
        GATT_PROXY_SERVICE_UUID,
        PROXY_FILTER_BLACKLIST,
        PROXY_MSG_NETWORK,
        PROXY_MSG_PROV,
        MeshEngine,
        ProxySarAssembler,
        encrypt_network_pdu,
        sar_encode,
    )
    from .mesh_provisioner import (
        PbGattProvisioner,
        ProvisioningError,
        ProvisioningResult,
        frame_prov_pdu,
        make_prov_sar_assembler,
    )
    from .mibeacon import ParsedBleAdv, mac_str_to_int, parse_mibeacon
except ImportError:
    from ..mesh._mesh_crypto import (
        GATT_PROV_DATA_IN_UUID,
        GATT_PROV_DATA_OUT_UUID,
        GATT_PROV_SERVICE_UUID,
        GATT_PROXY_DATA_IN_UUID,
        GATT_PROXY_DATA_OUT_UUID,
        GATT_PROXY_SERVICE_UUID,
        PROXY_FILTER_BLACKLIST,
        PROXY_MSG_NETWORK,
        PROXY_MSG_PROV,
        MeshEngine,
        ProxySarAssembler,
        encrypt_network_pdu,
        sar_encode,
    )
    from ..mesh._mesh_provisioner import (
        PbGattProvisioner,
        ProvisioningError,
        ProvisioningResult,
        frame_prov_pdu,
        make_prov_sar_assembler,
    )
    from ..mesh._mibeacon import ParsedBleAdv, mac_str_to_int, parse_mibeacon
    from ._esphome_api import (
        BLE_HCI_ERR_CONN_FAIL_TO_ESTABLISH,
        EspHomeApiError,
        EspHomeProxyClient,
        finish_cleanup,
    )

_LOGGER = logging.getLogger(__name__)

_MAX_CANDIDATES = 256
_MAX_BACKOFF_ENTRIES = 256
_MAX_GATT_HANDLE_CACHE = 64
_MAX_DEVICE_RSSI_ENTRIES = 256
_MAX_PROXIES_PER_DEV = 32
_MAX_PROXY_TRACKERS = 256
_DEVICE_RSSI_TTL_S = 600.0
_SRC_TTL_S = 600.0
_RSSI_EWMA_ALPHA = 0.35
_MAX_CONCURRENT_ADV_PROXIES = 2
_STALE_GATT_RETRY_DELAY_S = 0.35
_AFFINITY_HYSTERESIS_DB = 6.0
_AFFINITY_COOLDOWN_S = 30.0
_AFFINITY_STALE_S = 180.0
_MAX_AFFINITY_ENTRIES = 256
_ROAM_HYSTERESIS_DB = 8.0
_ROAM_COOLDOWN_S = 45.0
_ROAM_IDLE_TX_S = 10.0
_ADV_CO_TX_GRACE_S = 0.06
_SECONDARY_GATT_MIN_FREE_SLOTS = 2
_ELECTION_HYSTERESIS = 12.0
_ELECTION_MIN_HOLD_S = 60.0
_CO_TX_STAGGER_S = 0.025
_LOAD_BALANCE_SOFT_CAP = 4
_LOAD_BALANCE_PENALTY_DB = 0.6
_LOAD_BALANCE_MAX_PENALTY_DB = 4.0
_FAKE_IP_NETS = (
    ipaddress.ip_network("198.18.0.0/15"),
    ipaddress.ip_network("fdfe:dcba:9876::/64"),
)


def _is_fake_ip(host: str) -> bool:
    """Return True when `host` is a TUN/Clash/Surge Fake-IP (`198.18.0.0/15` or `fdfe:dcba:9876::/64`)."""
    try:
        addr = ipaddress.ip_address(host.strip().split("%", 1)[0])
    except ValueError:
        return False
    return any(addr in net for net in _FAKE_IP_NETS)


def proxy_seeds_within_epsilon(
    cur: Mapping[str, Mapping[str, float]] | None,
    prev: Mapping[str, Mapping[str, float]] | None,
    *,
    rtt_abs_tol_ms: float = 0.5,
    rtt_rel_tol: float = 0.10,
    rssi_tol_db: float = 1.0,
    sr_tol: float = 0.02,
) -> bool:
    """Return True when two `export_health_seeds()` snapshots differ only within negligible jitter."""
    if prev is None:
        return not cur
    if cur is None:
        return not prev
    if len(cur) != len(prev) or cur.keys() != prev.keys():
        return False
    for pk, cur_vals in cur.items():
        prev_vals = prev.get(pk)
        if not isinstance(prev_vals, Mapping) or len(cur_vals) != len(prev_vals) or cur_vals.keys() != prev_vals.keys():
            return False
        for metric, raw_cur in cur_vals.items():
            raw_prev = prev_vals.get(metric)
            if not isinstance(raw_cur, (int, float)) or not isinstance(raw_prev, (int, float)):
                return False
            c_val = float(raw_cur)
            p_val = float(raw_prev)
            if metric == "rtt_ms":
                if abs(c_val - p_val) > max(rtt_abs_tol_ms, abs(p_val) * rtt_rel_tol):
                    return False
            elif metric == "ema_rssi":
                if abs(c_val - p_val) > rssi_tol_db:
                    return False
            elif metric == "success_rate":
                if abs(c_val - p_val) > sr_tol:
                    return False
            elif abs(c_val - p_val) > 1e-6:
                return False
    return True


@functools.lru_cache(maxsize=128)
def _parse_mibeacon_cached(raw: bytes, fallback_mac: str):
    return parse_mibeacon(raw, fallback_mac=fallback_mac)
_STALE_BLE_CONNECT_ERR_CODES = frozenset(
    {
        BLE_HCI_ERR_CONN_FAIL_TO_ESTABLISH,  # 0x3E (62): Connection Failed to be Established
        0x0B,  # 11: ACL Connection Already Exists
        0x0D,  # 13: Connection Rejected due to Limited Resources
        0x0E,  # 14: Connection Rejected due to Security Reasons
        0x0F,  # 15: Connection Rejected due to Unacceptable BD_ADDR
        0x16,  # 22: Connection Terminated by Local Host
        0x22,  # 34: LMP Response Timeout
        0x2A,  # 42: Different Transaction Collision
    }
)


def _is_stale_gatt_connect_error(exc: Exception, client: EspHomeProxyClient) -> bool:
    """Return True when a BLE connect failure indicates HCI 0x3E or a stale/refused session."""
    code = int(getattr(exc, "error_code", 0) or getattr(client, "last_ble_error", 0) or 0)
    if code in _STALE_BLE_CONNECT_ERR_CODES or (code & 0xFF) == BLE_HCI_ERR_CONN_FAIL_TO_ESTABLISH:
        return True
    msg = str(exc).lower()
    return any(
        tok in msg
        for tok in ("0x3e", "err=62", "already connected", "already exists", "connection refused", "refused")
    )


# ---------------------------------------------------------------------------
# Shared Connection Resilience Primitives (zero external dependencies)
# ---------------------------------------------------------------------------

def put_lru(store: collections.OrderedDict, key: object, value: object, limit: int = 128) -> None:
    """Insert or refresh `key` in a bounded LRU `OrderedDict`."""
    store[key] = value
    store.move_to_end(key)
    while len(store) > limit:
        store.popitem(last=False)


class ConnectionBackoff:
    """Exponential reconnect backoff with spread jitter and short-session storm guard."""

    __slots__ = ("attempt", "factor", "max_s", "min_s", "settle_s", "spread", "stable_s")

    def __init__(
        self,
        min_s: float = 1.5,
        max_s: float = 30.0,
        *,
        factor: float = 1.8,
        spread: float = 0.2,
        stable_s: float = 15.0,
        settle_s: float = 1.0,
    ) -> None:
        self.min_s = float(min_s)
        self.max_s = max(self.min_s, float(max_s))
        self.factor = float(factor)
        self.spread = float(spread)
        self.stable_s = float(stable_s)
        self.settle_s = float(settle_s)
        self.attempt: int = 0

    def delay(self, attempt: int) -> float:
        base = min(self.max_s, self.min_s * (self.factor ** min(max(attempt, 0), 20)))
        if self.spread > 0.0:
            return base * (1.0 - self.spread + 2.0 * self.spread * random.random())
        return base

    def next(self) -> float:
        wait = self.delay(self.attempt)
        self.attempt += 1
        return wait

    def reset(self) -> None:
        self.attempt = 0

    def after_session(self, lasted: float) -> float:
        """Reset backoff only after a stable session; flapping sessions keep escalating."""
        if lasted >= self.stable_s:
            self.reset()
            return self.settle_s
        return self.next()

    @staticmethod
    def cand_delay(fails: int, *, base_s: float = 5.0, max_s: float = 120.0, spread: float = 0.2) -> float:
        """Compute jittered retry delay for a failing BLE GATT candidate."""
        base = min(max_s, base_s * (2 ** min(max(fails - 1, 0), 5)))
        if spread > 0.0:
            return base * (1.0 - spread + 2.0 * spread * random.random())
        return base


class BreakerState(enum.StrEnum):
    CLOSED = "closed"
    OPEN = "open"
    HALF_OPEN = "half_open"


class ProxyCircuitBreaker:
    """Per-proxy circuit breaker (`closed -> open -> half_open`) with exponential cooldown."""

    __slots__ = (
        "_clock",
        "_consecutive",
        "_cur_cooldown",
        "_opened_at",
        "_probe_in_flight",
        "_state",
        "cooldown",
        "failures",
        "max_cooldown",
        "trips",
    )

    def __init__(
        self,
        failures: int = 3,
        cooldown: float = 10.0,
        max_cooldown: float = 120.0,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self.failures = max(1, int(failures))
        self.cooldown = float(cooldown)
        self.max_cooldown = max(self.cooldown, float(max_cooldown))
        self._clock = clock
        self._state = BreakerState.CLOSED
        self._consecutive = 0
        self._opened_at = 0.0
        self._cur_cooldown = self.cooldown
        self._probe_in_flight = False
        self.trips = 0

    @property
    def state(self) -> BreakerState:
        if self._state is BreakerState.OPEN and (self._clock() - self._opened_at) >= self._cur_cooldown:
            self._state = BreakerState.HALF_OPEN
            self._probe_in_flight = False
        return self._state

    @property
    def healthy(self) -> bool:
        return self.state is BreakerState.CLOSED

    def acquire(self) -> bool:
        st = self.state
        if st is BreakerState.CLOSED:
            return True
        if st is BreakerState.HALF_OPEN and not self._probe_in_flight:
            self._probe_in_flight = True
            return True
        return False

    def release(self) -> None:
        self._probe_in_flight = False

    def record_success(self) -> None:
        self._state = BreakerState.CLOSED
        self._consecutive = 0
        self._cur_cooldown = self.cooldown
        self._probe_in_flight = False

    def record_failure(self) -> None:
        st = self.state
        self._probe_in_flight = False
        if st is BreakerState.HALF_OPEN:
            self._cur_cooldown = min(self._cur_cooldown * 2.0, self.max_cooldown)
            self._trip()
            return
        if st is BreakerState.OPEN:
            return
        self._consecutive += 1
        if self._consecutive >= self.failures:
            self._cur_cooldown = self.cooldown
            self._trip()

    def force_open(self) -> None:
        if self._state is not BreakerState.OPEN:
            self._cur_cooldown = self.cooldown
            self._trip()

    def _trip(self) -> None:
        self._state = BreakerState.OPEN
        self._opened_at = self._clock()
        self._consecutive = 0
        self.trips += 1


class ProxyHealth:
    """Lightweight per-proxy health metrics (EWMA RSSI, ACK latency, rolling success rate, TX counters)."""

    __slots__ = (
        "adv_tx_err",
        "adv_tx_ok",
        "ema_ack_ms",
        "ema_rssi",
        "failures",
        "gatt_tx_err",
        "gatt_tx_ok",
        "successes",
    )

    def __init__(self) -> None:
        self.ema_rssi: float | None = None
        self.ema_ack_ms: float | None = None
        self.successes: float = 0.0
        self.failures: float = 0.0
        self.adv_tx_ok: int = 0
        self.adv_tx_err: int = 0
        self.gatt_tx_ok: int = 0
        self.gatt_tx_err: int = 0

    def observe_rssi(self, rssi: int) -> None:
        val = float(rssi)
        if self.ema_rssi is None:
            self.ema_rssi = val
        else:
            self.ema_rssi = (1.0 - _RSSI_EWMA_ALPHA) * self.ema_rssi + _RSSI_EWMA_ALPHA * val

    def record_ack_latency(self, latency_ms: float) -> None:
        if not math.isfinite(latency_ms):
            return
        val = max(1.0, min(10000.0, float(latency_ms)))
        if self.ema_ack_ms is None:
            self.ema_ack_ms = val
        else:
            self.ema_ack_ms = (1.0 - _RSSI_EWMA_ALPHA) * self.ema_ack_ms + _RSSI_EWMA_ALPHA * val

    def record_outcome(self, ok: bool) -> None:
        if ok:
            self.successes += 1.0
        else:
            self.failures += 1.0
        if (self.successes + self.failures) >= 40.0:
            self.successes *= 0.5
            self.failures *= 0.5

    def record_gatt_tx(self, ok: bool) -> None:
        if ok:
            self.gatt_tx_ok += 1
        else:
            self.gatt_tx_err += 1
        self.record_outcome(ok)

    def record_adv_tx(self, ok: bool) -> None:
        if ok:
            self.adv_tx_ok += 1
        else:
            self.adv_tx_err += 1
        self.record_outcome(ok)

    @property
    def success_rate(self) -> float:
        # Laplace-smoothed prior of 0.75 so a fresh proxy starts healthy without dominating proven links
        return (self.successes + 1.5) / (self.successes + self.failures + 2.0)


class ProxyRssiSample:
    """Bounded per-(device, proxy) EWMA RSSI observation."""

    __slots__ = ("ema_rssi", "last_rssi", "last_seen", "source")

    def __init__(self, rssi: int, now: float, source: str = "gap") -> None:
        self.ema_rssi: float = float(rssi)
        self.last_rssi: int = int(rssi)
        self.last_seen: float = float(now)
        self.source: str = source

    def update(self, rssi: int, now: float, source: str) -> None:
        val = float(rssi)
        self.ema_rssi = (1.0 - _RSSI_EWMA_ALPHA) * self.ema_rssi + _RSSI_EWMA_ALPHA * val
        self.last_rssi = int(rssi)
        self.last_seen = float(now)
        self.source = source


@dataclass(slots=True)
class ProxyConfig:
    host: str
    port: int = 6053
    noise_psk: str = ""
    name: str = ""
    enabled: bool = True
    room: str = ""

    @property
    def key(self) -> str:
        return f"{self.host}:{self.port}"


def _proxy_config_equal(a: ProxyConfig, b: ProxyConfig) -> bool:
    """Return True when two ProxyConfig instances carry identical effective fields."""
    return (
        a.host == b.host
        and a.port == b.port
        and a.noise_psk == b.noise_psk
        and a.name == b.name
        and a.enabled == b.enabled
        and a.room == b.room
    )


def _proxy_config_connection_changed(a: ProxyConfig, b: ProxyConfig) -> bool:
    """Return True when connection/authentication fields require restarting the proxy task."""
    return (
        a.host != b.host
        or a.port != b.port
        or a.noise_psk != b.noise_psk
        or a.name != b.name
    )


@dataclass(slots=True)
class ProxyCandidate:
    proxy_key: str
    ble_mac: str
    address_type: int
    rssi: int
    last_seen: float
    matched_addr: int | None = None
    ema_rssi: float | None = None


@dataclass(slots=True)
class DeviceProxyAffinity:
    """Hysteresis-stabilized primary/backup proxy assignment for one Mesh device."""

    owner_proxy: str
    backup_proxy: str = ""
    owner_rssi: float = -100.0
    assigned_at: float = 0.0
    preferred_bearer: str = ""
    ema_ack_ms: float | None = None
    last_ack_at: float = 0.0


@dataclass(slots=True)
class ActiveGattSession:
    proxy_key: str
    ble_mac: str
    ble_addr_int: int
    mtu: int
    handle_data_in: int
    handle_data_out: int
    connected_at: float
    sar: ProxySarAssembler = field(default_factory=ProxySarAssembler)
    rssi: int = -75
    ema_rssi: float = -75.0
    last_tx_at: float = 0.0
    generation: int = 0


@dataclass(slots=True)
class DiscoveredEspHome:
    name: str
    host: str
    port: int = 6053
    mac: str = ""
    board: str = ""


def _dns_read_name(pkt: bytes, offset: int) -> tuple[str, int]:
    labels: list[str] = []
    jumped = False
    orig_next = offset
    seen: set[int] = set()
    n = len(pkt)
    while offset < n:
        if offset in seen:
            break
        seen.add(offset)
        length = pkt[offset]
        if length == 0:
            offset += 1
            if not jumped:
                orig_next = offset
            break
        if (length & 0xC0) == 0xC0 and offset + 1 < n:
            ptr = ((length & 0x3F) << 8) | pkt[offset + 1]
            if not jumped:
                orig_next = offset + 2
                jumped = True
            offset = ptr
            continue
        offset += 1
        if offset + length > n:
            break
        labels.append(pkt[offset : offset + length].decode("utf-8", errors="replace"))
        offset += length
        if not jumped:
            orig_next = offset
    return ".".join(labels), orig_next


def _build_mdns_ptr_query(service: str = "_esphomelib._tcp.local", *, unicast_response: bool = True) -> bytes:
    hdr = struct.pack(">HHHHHH", 0, 0, 1, 0, 0, 0)
    qname = b"".join(bytes([len(p)]) + p.encode("ascii") for p in service.strip(".").split(".")) + b"\x00"
    qclass = 0x8001 if unicast_response else 0x0001  # QU bit (RFC 6762 Section 5.4)
    return hdr + qname + struct.pack(">HH", 12, qclass)  # PTR, IN (+ QU)


def discover_esphome_mdns(timeout: float = 2.0) -> list[DiscoveredEspHome]:
    """Send a one-shot mDNS PTR query for `_esphomelib._tcp.local.` (QU + multicast listener)."""
    mcast_grp = "224.0.0.251"
    mcast_port = 5353
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_UDP)
    try:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        with contextlib.suppress(AttributeError, OSError):
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEPORT, 1)
        # Join multicast group on port 5353 when permitted so multicast-only responders are captured too
        joined_mcast = False
        try:
            sock.bind(("", mcast_port))
            mreq = socket.inet_aton(mcast_grp) + socket.inet_aton("0.0.0.0")
            sock.setsockopt(socket.IPPROTO_IP, socket.IP_ADD_MEMBERSHIP, mreq)
            joined_mcast = True
        except OSError:
            pass
        sock.settimeout(0.25)
        sock.sendto(_build_mdns_ptr_query(unicast_response=True), (mcast_grp, mcast_port))
        if joined_mcast:
            with contextlib.suppress(OSError):
                sock.sendto(_build_mdns_ptr_query(unicast_response=False), (mcast_grp, mcast_port))

        srv_map: dict[str, tuple[str, int]] = {}  # instance -> (target_host, port)
        a_map: dict[str, str] = {}  # target_host -> ipv4
        aaaa_map: dict[str, str] = {}  # target_host -> ipv6
        rejected_fake_targets: set[str] = set()
        txt_map: dict[str, dict[str, str]] = {}  # instance -> kv

        deadline = time.monotonic() + max(0.3, min(10.0, timeout))
        while time.monotonic() < deadline:
            try:
                pkt, _addr = sock.recvfrom(4096)
            except TimeoutError:
                continue
            except OSError:
                break
            if len(pkt) < 12:
                continue
            _tid, _flags, qd, an, ns, ar = struct.unpack_from(">HHHHHH", pkt, 0)
            pos = 12
            for _ in range(qd):
                if pos >= len(pkt):
                    break
                _, pos = _dns_read_name(pkt, pos)
                pos += 4
            for _ in range(an + ns + ar):
                if pos >= len(pkt):
                    break
                rname, pos = _dns_read_name(pkt, pos)
                if pos + 10 > len(pkt):
                    break
                rtype, _rclass, _ttl, rdlen = struct.unpack_from(">HHIH", pkt, pos)
                pos += 10
                rdata_start = pos
                pos += rdlen
                if pos > len(pkt):
                    break
                rlow = rname.lower()
                if rtype == 33 and rdlen >= 6:  # SRV
                    _prio, _wt, port = struct.unpack_from(">HHH", pkt, rdata_start)
                    target, _ = _dns_read_name(pkt, rdata_start + 6)
                    if "_esphomelib._tcp" in rlow:
                        srv_map[rlow] = (target.lower(), port)
                elif rtype == 1 and rdlen == 4:  # A
                    ip_str = socket.inet_ntoa(pkt[rdata_start : rdata_start + 4])
                    if _is_fake_ip(ip_str):
                        rejected_fake_targets.add(rlow)
                    else:
                        a_map[rlow] = ip_str
                elif rtype == 28 and rdlen == 16:  # AAAA
                    ip6_str = socket.inet_ntop(socket.AF_INET6, pkt[rdata_start : rdata_start + 16])
                    if _is_fake_ip(ip6_str):
                        rejected_fake_targets.add(rlow)
                    else:
                        aaaa_map[rlow] = ip6_str
                elif rtype == 16:  # TXT
                    if "_esphomelib._tcp" in rlow:
                        kv: dict[str, str] = {}
                        p = rdata_start
                        while p < rdata_start + rdlen:
                            tl = pkt[p]
                            p += 1
                            if p + tl > rdata_start + rdlen:
                                break
                            item = pkt[p : p + tl].decode("utf-8", errors="replace")
                            p += tl
                            if "=" in item:
                                k, v = item.split("=", 1)
                                kv[k.strip().lower()] = v.strip()
                        txt_map[rlow] = kv

        found: dict[str, DiscoveredEspHome] = {}
        for inst, (target, port) in srv_map.items():
            ip = a_map.get(target) or aaaa_map.get(target)
            if ip is None:
                if target in rejected_fake_targets:
                    continue
                ip = target
            if _is_fake_ip(ip):
                continue
            name = inst.split("._esphomelib._tcp")[0]
            kv = txt_map.get(inst, {})
            found[f"{ip}:{port}"] = DiscoveredEspHome(
                name=name,
                host=ip,
                port=port,
                mac=kv.get("mac", ""),
                board=kv.get("board", ""),
            )
        return sorted(found.values(), key=lambda x: x.name)
    except OSError:
        return []
    finally:
        sock.close()


class EspHomeProxyPool:
    """Manages multiple ESPHome proxies, GATT Proxy roaming, and BLE advertisement dispatch."""

    def __init__(
        self,
        mesh_engine: MeshEngine,
        *,
        on_mesh_event: Callable[[dict], None] | None = None,
        on_mibeacon_adv: Callable[[str, ParsedBleAdv], None] | None = None,
        on_raw_adv: Callable[[str, ParsedBleAdv], None] | None = None,
        on_gatt_connected: Callable[[ActiveGattSession], None] | None = None,
        on_gatt_disconnected: Callable[[], None] | None = None,
        external_gatt_active: Callable[[], bool] | None = None,
        candidate_ttl_s: float = 45.0,
        nearby_ttl_s: float = 120.0,
        max_gatt_sessions: int = 2,
    ) -> None:
        self.mesh = mesh_engine
        self._on_mesh_event = on_mesh_event
        self._on_mibeacon_adv = on_mibeacon_adv
        self._on_raw_adv = on_raw_adv
        self._on_gatt_connected = on_gatt_connected
        self._on_gatt_disconnected = on_gatt_disconnected
        self._external_gatt_active = external_gatt_active
        self._candidate_ttl_s = candidate_ttl_s
        self._nearby_ttl_s = nearby_ttl_s
        self._max_gatt_sessions = max(1, min(4, int(max_gatt_sessions)))

        self._configs: dict[str, ProxyConfig] = {}
        self._clients: dict[str, EspHomeProxyClient] = {}
        self._tasks: dict[str, asyncio.Task] = {}
        self._proxy_gen_seq: int = 0
        self._proxy_generations: dict[str, int] = {}
        self._client_generations: dict[str, int] = {}
        self._session_generations: dict[str, int] = {}
        self._bg_tasks: set[asyncio.Task] = set()
        self._breakers: dict[str, ProxyCircuitBreaker] = {}
        self._proxy_health: dict[str, ProxyHealth] = {}
        self._health_seeds: collections.OrderedDict[str, dict[str, float]] = collections.OrderedDict()
        self._gatt_handle_cache: collections.OrderedDict[str, tuple[int, int, int]] = collections.OrderedDict()
        self._candidates: collections.OrderedDict[tuple[str, str], ProxyCandidate] = collections.OrderedDict()
        self._cand_backoff: dict[tuple[str, str], tuple[int, float]] = {}  # (proxy_key, ble_mac) -> (fails, retry_at)
        self._session: ActiveGattSession | None = None
        self._primary_key: str = ""
        self._sessions: dict[str, ActiveGattSession] = {}
        self._device_affinity: collections.OrderedDict[str, DeviceProxyAffinity] = collections.OrderedDict()
        self._last_tx_proxy: collections.OrderedDict[str, tuple[str, str]] = collections.OrderedDict()
        self._tx_diag_history: collections.OrderedDict[str, tuple[str, str]] = collections.OrderedDict()
        self._cluster_primary: str = ""
        self._cluster_secondary: str = ""
        self._cluster_roles: dict[str, str] = {}
        self._cluster_scores: dict[str, float] = {}
        self._cluster_epoch: int = 0
        self._cluster_elected_at: float = 0.0
        self._cluster_reason: str = ""
        self._cluster_cache_ts: float = 0.0
        self._cluster_cache_fp: tuple[Any, ...] | None = None
        self._cluster_cache_result: tuple[str, str] = ("", "")
        self._connect_lock = asyncio.Lock()
        self._prov_lock = asyncio.Lock()
        self._provisioning = False
        self._prov_hook: tuple[str, int, int, asyncio.Queue[bytes], ProxySarAssembler] | None = None
        self._adv_probe_hook: dict[bytes, tuple[str, asyncio.Future[tuple[str, int, str]]]] = {}
        self._event_waiters: set[tuple[str, int, asyncio.Future[dict]]] = set()
        self._running = False
        self._manager_task: asyncio.Task | None = None
        self._gatt_wake: asyncio.Event | None = None
        self._proxy_tx_locks: collections.OrderedDict[str, asyncio.Lock] = collections.OrderedDict()

        # Live nearby BLE / Mesh discovery & diagnostics (O(1) LRU, bounded to 128 entries each)
        self._nearby_proxies: collections.OrderedDict[str, dict] = collections.OrderedDict()
        self._nearby_unprov_sig: collections.OrderedDict[str, dict] = collections.OrderedDict()
        self._nearby_unprov_xiaomi: collections.OrderedDict[str, dict] = collections.OrderedDict()
        self._nearby_mibeacon: collections.OrderedDict[str, dict] = collections.OrderedDict()
        # Track highest-TTL direct 0x2A originator MAC per Mesh src address: src -> (ttl, mac, last_seen)
        self._src_best_ttl: collections.OrderedDict[int, tuple[int, str, float]] = collections.OrderedDict()
        # Bounded per-device, per-proxy EWMA RSSI matrix: dev_key -> {proxy_key -> ProxyRssiSample}
        self._device_proxy_rssi: collections.OrderedDict[str, dict[str, ProxyRssiSample]] = collections.OrderedDict()

        # Stats & diagnostics
        self.adv_total: int = 0
        self.mibeacon_total: int = 0
        self.mesh_adv_total: int = 0
        self.mesh_gatt_rx_total: int = 0
        self.mesh_tx_total: int = 0
        self.last_gatt_error: str = ""

    # ------------------------------------------------------------------
    # Public inspection properties & helpers (no private attribute poking)
    # ------------------------------------------------------------------

    @property
    def engine(self) -> MeshEngine:
        return self.mesh

    @property
    def running(self) -> bool:
        return self._running

    @property
    def active_session(self) -> ActiveGattSession | None:
        return self._session

    def _reconcile_sessions(self) -> None:
        """Honor external `self._session = None` assignments by pruning the retired primary slot."""
        if self._session is None and self._primary_key:
            self._sessions.pop(self._primary_key, None)
            self._primary_key = ""
            if self._sessions:
                self._promote_primary_session()

    @property
    def active_sessions(self) -> list[ActiveGattSession]:
        """Return all active GATT Proxy sessions (primary first, deduplicated by proxy key)."""
        self._reconcile_sessions()
        out: list[ActiveGattSession] = []
        seen: set[str] = set()
        if self._session is not None:
            out.append(self._session)
            seen.add(self._session.proxy_key)
        for pk, sess in self._sessions.items():
            if pk not in seen:
                out.append(sess)
                seen.add(pk)
        return out

    @property
    def has_active_gatt(self) -> bool:
        for sess in self.active_sessions:
            cl = self._clients.get(sess.proxy_key)
            if cl is not None and cl.connected:
                return True
        return False

    @property
    def cluster_primary(self) -> str:
        """Currently elected Primary coordinator proxy key (if any)."""
        return self._cluster_primary

    @property
    def cluster_secondary(self) -> str:
        """Currently elected Zone-Diverse Secondary standby/co-TX proxy key."""
        return self._cluster_secondary

    @property
    def cluster_epoch(self) -> int:
        """Monotonic election epoch incremented whenever Primary changes."""
        return self._cluster_epoch

    def cluster_snapshot(self, now: float | None = None) -> dict[str, Any]:
        """Return current cluster election state for diagnostics & UI."""
        t = time.monotonic() if now is None else now
        return {
            "primary": self._cluster_primary,
            "secondary": self._cluster_secondary,
            "epoch": self._cluster_epoch,
            "reason": self._cluster_reason,
            "held_s": round(max(0.0, t - self._cluster_elected_at), 1) if self._cluster_primary else 0.0,
            "roles": dict(self._cluster_roles),
            "scores": dict(self._cluster_scores),
        }

    def _invalidate_cluster_cache(self) -> None:
        self._cluster_cache_fp = None
        self._cluster_cache_ts = 0.0

    def _cluster_election_fingerprint(self) -> tuple[Any, ...]:
        client_sig = tuple(
            sorted(
                (
                    k,
                    bool(getattr(cl, "connected", False)),
                    bool(getattr(cl, "supports_adv_tx", False)),
                    int(getattr(cl, "connections_free", 0) or 0),
                    bool(getattr(cl, "subscription_conflict", False)),
                    round(float(getattr(cl, "ping_ms", 0.0) or 0.0), 1),
                )
                for k, cl in self._clients.items()
            )
        )
        health_sig = tuple(
            sorted(
                (
                    k,
                    round(h.successes + h.failures, 1),
                    round(h.success_rate, 3),
                    round(float(h.ema_ack_ms or 0.0), 1),
                )
                for k, h in self._proxy_health.items()
            )
        )
        breaker_sig = tuple(sorted((k, b.state) for k, b in self._breakers.items()))
        return (
            tuple(sorted(self._configs.keys())),
            client_sig,
            health_sig,
            breaker_sig,
            len(self._device_proxy_rssi),
        )

    def elect_cluster_roles(self, now: float | None = None) -> tuple[str, str]:
        """Elect deterministic `(primary, secondary)` cluster roles with hysteresis & zone diversity."""
        t = time.monotonic() if now is None else now
        fp: tuple[Any, ...] | None = None
        if now is None:
            fp = self._cluster_election_fingerprint()
            if self._cluster_cache_fp == fp and (t - self._cluster_cache_ts) < 1.0:
                return self._cluster_cache_result
        else:
            self._invalidate_cluster_cache()
        all_keys: list[str] = list(self._configs.keys())
        seen_keys = set(all_keys)
        for ck in self._clients:
            if ck not in seen_keys:
                all_keys.append(ck)
                seen_keys.add(ck)

        if not all_keys:
            self._cluster_primary = ""
            self._cluster_secondary = ""
            self._cluster_roles.clear()
            self._cluster_scores.clear()
            self._cluster_reason = "no_proxies"
            if now is None and fp is not None:
                self._cluster_cache_fp = fp
                self._cluster_cache_ts = t
                self._cluster_cache_result = ("", "")
            return ("", "")

        rssi_cutoff = t - _AFFINITY_STALE_S
        covered_devices: dict[str, int] = {}
        dev_rssi_by_proxy: dict[str, dict[str, float]] = {}
        for dev_key, pmap in self._device_proxy_rssi.items():
            for pkey, sample in pmap.items():
                if sample.last_seen >= rssi_cutoff:
                    covered_devices[pkey] = covered_devices.get(pkey, 0) + 1
                    dev_rssi_by_proxy.setdefault(pkey, {})[dev_key] = float(sample.ema_rssi)

        scores: dict[str, float] = {}
        eligible: list[str] = []
        roles: dict[str, str] = {}
        for k in all_keys:
            cl = self._clients.get(k)
            br = self._breakers.get(k)
            is_open = br is not None and br.state is BreakerState.OPEN
            has_conflict = bool(getattr(cl, "subscription_conflict", False)) if cl is not None else False
            if cl is None or not getattr(cl, "connected", False) or is_open or has_conflict:
                roles[k] = "standby"
                continue
            h = self._proxy_health.get(k)
            seed = self._health_seeds.get(k, {})
            if h is not None:
                sr = h.success_rate
            elif isinstance(seed.get("success_rate"), (int, float)):
                sr = float(seed["success_rate"])
            else:
                sr = 0.75
            sr_score = (sr - 0.5) * 24.0
            rtt = self._effective_rtt(k, cl)
            rtt_score = max(-15.0, 12.0 - min(float(rtt), 250.0) * 0.08) if isinstance(rtt, (int, float)) else 0.0
            ack_ms = h.ema_ack_ms if h is not None else None
            ack_score = max(-10.0, 8.0 - min(float(ack_ms), 2000.0) * 0.008) if isinstance(ack_ms, (int, float)) else 0.0
            adv_bonus = 15.0 if getattr(cl, "supports_adv_tx", False) else 0.0
            slot_bonus = min(4, max(0, int(getattr(cl, "connections_free", 0) or 0))) * 3.0
            cov_bonus = min(10.0, covered_devices.get(k, 0) * 1.2)
            br_penalty = -10.0 if (br is not None and br.state is BreakerState.HALF_OPEN) else 0.0
            total = 50.0 + sr_score + rtt_score + ack_score + adv_bonus + slot_bonus + cov_bonus + br_penalty
            scores[k] = round(total, 1)
            eligible.append(k)

        self._cluster_scores = scores
        if not eligible:
            self._cluster_primary = ""
            self._cluster_secondary = ""
            self._cluster_roles = roles
            self._cluster_reason = "no_eligible"
            if now is None and fp is not None:
                self._cluster_cache_fp = fp
                self._cluster_cache_ts = t
                self._cluster_cache_result = ("", "")
            return ("", "")

        eligible.sort(key=lambda pk: (scores[pk], pk), reverse=True)
        top_pk = eligible[0]
        top_score = scores[top_pk]
        prev_pri = self._cluster_primary
        prev_sec = self._cluster_secondary

        new_pri = top_pk
        reason = "initial"
        if prev_pri and prev_pri in scores:
            cur_score = scores[prev_pri]
            held_s = t - self._cluster_elected_at
            if prev_pri == top_pk or held_s < _ELECTION_MIN_HOLD_S or top_score < (cur_score + _ELECTION_HYSTERESIS):
                new_pri = prev_pri
                reason = self._cluster_reason or "steady"
            else:
                reason = "better_score_preempt"
        elif prev_pri:
            # Failover immediately; break close ties in favor of previous Secondary
            best_cand = top_pk
            if prev_sec and prev_sec in scores and scores[prev_sec] >= (top_score - 2.0):
                best_cand = prev_sec
            new_pri = best_cand
            reason = "failover"

        if new_pri != prev_pri:
            self._cluster_epoch += 1
            self._cluster_elected_at = t
            self._cluster_reason = reason
            _LOGGER.info(
                "Cluster Primary elected: %s (epoch=%d, reason=%s, score=%.1f)",
                new_pri,
                self._cluster_epoch,
                reason,
                scores.get(new_pri, 0.0),
            )
        elif not self._cluster_reason:
            self._cluster_reason = reason

        pri_cfg = self._configs.get(new_pri)
        pri_room = pri_cfg.room.strip().casefold() if (pri_cfg is not None and pri_cfg.room) else ""
        pri_devs = dev_rssi_by_proxy.get(new_pri, {})

        new_sec = ""
        best_sec_score = -1e9
        for k in eligible:
            if k == new_pri:
                continue
            k_cfg = self._configs.get(k)
            k_room = k_cfg.room.strip().casefold() if (k_cfg is not None and k_cfg.room) else ""
            room_bonus = 10.0 if (k_room and pri_room and k_room != pri_room) else 0.0
            disjoint = 0
            for dkey in dev_rssi_by_proxy.get(k, {}):
                if dkey not in pri_devs or pri_devs[dkey] < -75.0:
                    disjoint += 1
            zone_score = scores[k] + room_bonus + min(8.0, disjoint * 2.0)
            if zone_score > best_sec_score:
                best_sec_score = zone_score
                new_sec = k

        for k in eligible:
            if k == new_pri:
                roles[k] = "primary"
            elif k == new_sec:
                roles[k] = "secondary"
            else:
                roles[k] = "follower"

        self._cluster_primary = new_pri
        self._cluster_secondary = new_sec
        self._cluster_roles = roles
        if now is None and fp is not None:
            self._cluster_cache_fp = fp
            self._cluster_cache_ts = t
            self._cluster_cache_result = (new_pri, new_sec)
        return (new_pri, new_sec)

    @property
    def has_adv_tx(self) -> bool:
        """Return True when at least one connected proxy exposes `send_mesh_pdu`."""
        return any(bool(cl.connected and getattr(cl, "supports_adv_tx", False)) for cl in self._clients.values())

    @property
    def adv_tx_proxy_keys(self) -> list[str]:
        return [k for k, cl in self._clients.items() if cl.connected and getattr(cl, "supports_adv_tx", False)]

    @property
    def connected_proxy_keys(self) -> list[str]:
        return [k for k, cl in self._clients.items() if cl.connected]

    @property
    def subscription_conflicts(self) -> list[str]:
        """Return proxy keys currently reporting a BLE advertisement single-subscriber conflict."""
        return [k for k, cl in self._clients.items() if bool(getattr(cl, "subscription_conflict", False))]

    @property
    def candidate_count(self) -> int:
        cutoff = time.monotonic() - self._candidate_ttl_s
        for k, cand in list(self._candidates.items()):
            if cand.last_seen < cutoff:
                self._candidates.pop(k, None)
        return len(self._candidates)

    def _prune_nearby(self, store: collections.OrderedDict[str, dict], now: float) -> dict[str, dict]:
        cutoff = now - self._nearby_ttl_s
        for k, rec in list(store.items()):
            if float(rec.get("last_seen", 0.0)) < cutoff:
                store.pop(k, None)
        return dict(store)

    def get_nearby_unprov_sig(self) -> dict[str, dict]:
        return self._prune_nearby(self._nearby_unprov_sig, time.monotonic())

    def get_nearby_unprov_xiaomi(self) -> dict[str, dict]:
        return self._prune_nearby(self._nearby_unprov_xiaomi, time.monotonic())

    def get_nearby_mibeacon(self) -> dict[str, dict]:
        return self._prune_nearby(self._nearby_mibeacon, time.monotonic())

    def get_mismatched_network_ids(self) -> set[str]:
        if not self.mesh.keys_ready:
            return set()
        now = time.monotonic()
        cutoff = now - self._nearby_ttl_s
        own = self.mesh.network_id.hex()
        out: set[str] = set()
        for k, p in list(self._nearby_proxies.items()):
            if float(p.get("last_seen", 0.0)) < cutoff:
                self._nearby_proxies.pop(k, None)
                continue
            nid = str(p.get("network_id") or "")
            if nid and not p.get("matches_network") and nid != own:
                out.add(nid)
        return out

    def find_srcs_for_mac(self, mac: str) -> list[int]:
        """Return Mesh unicast `src` addresses recently observed originating from `mac`."""
        target = mac.strip().upper()
        if not target:
            return []
        cutoff = time.monotonic() - _SRC_TTL_S
        out: list[int] = []
        for src, (_ttl, seen_mac, ts) in list(self._src_best_ttl.items()):
            if ts < cutoff:
                self._src_best_ttl.pop(src, None)
                continue
            if seen_mac == target and 1 <= src <= 0x7FFF:
                out.append(src)
        return out

    def _proxy_tx_lock(self, proxy_key: str) -> asyncio.Lock:
        lk = self._proxy_tx_locks.get(proxy_key)
        if lk is None:
            lk = asyncio.Lock()
            put_lru(self._proxy_tx_locks, proxy_key, lk, limit=_MAX_PROXY_TRACKERS)
        else:
            self._proxy_tx_locks.move_to_end(proxy_key)
        return lk

    def _breaker_for(self, proxy_key: str) -> ProxyCircuitBreaker:
        br = self._breakers.get(proxy_key)
        if br is None:
            br = ProxyCircuitBreaker(failures=3, cooldown=10.0, max_cooldown=120.0)
            self._breakers[proxy_key] = br
        return br

    def _health_for(self, proxy_key: str) -> ProxyHealth:
        h = self._proxy_health.get(proxy_key)
        if h is None:
            h = ProxyHealth()
            self._proxy_health[proxy_key] = h
        return h

    def _effective_rtt(self, proxy_key: str, client: EspHomeProxyClient | None) -> float | None:
        rtt = getattr(client, "rtt_ms", None) if client is not None else None
        if isinstance(rtt, (int, float)) and not isinstance(rtt, bool) and math.isfinite(float(rtt)):
            return float(rtt)
        seed_rtt = self._health_seeds.get(proxy_key, {}).get("rtt_ms")
        if isinstance(seed_rtt, (int, float)) and math.isfinite(float(seed_rtt)):
            return float(seed_rtt)
        return None

    def _snapshot_client_rtt(self, proxy_key: str, client: EspHomeProxyClient | None) -> None:
        if self._configs and proxy_key not in self._configs:
            return
        rtt = getattr(client, "rtt_ms", None) if client is not None else None
        if isinstance(rtt, (int, float)) and not isinstance(rtt, bool) and math.isfinite(float(rtt)):
            clamped = round(max(1.0, min(2000.0, float(rtt))), 2)
            seed = self._health_seeds.get(proxy_key)
            if seed is None:
                seed = {}
                put_lru(self._health_seeds, proxy_key, seed, limit=64)
            else:
                self._health_seeds.move_to_end(proxy_key)
            seed["rtt_ms"] = clamped

    def export_health_seeds(self) -> dict[str, dict[str, float]]:
        """Export bounded per-proxy RTT, RSSI, and success-rate hints for fast restart warm-up."""
        if self._configs:
            for stale_key in [k for k in self._health_seeds if k not in self._configs]:
                self._health_seeds.pop(stale_key, None)
            keys = set(self._configs)
        else:
            keys = set(self._proxy_health) | set(self._clients) | set(self._health_seeds)
        out: dict[str, dict[str, float]] = {}
        for key in keys:
            entry: dict[str, float] = {}
            seed = self._health_seeds.get(key, {})
            rtt = self._effective_rtt(key, self._clients.get(key))
            if rtt is not None:
                entry["rtt_ms"] = round(max(1.0, min(2000.0, rtt)), 2)
            h = self._proxy_health.get(key)
            ema_rssi = h.ema_rssi if (h is not None and h.ema_rssi is not None) else seed.get("ema_rssi")
            if isinstance(ema_rssi, (int, float)) and math.isfinite(float(ema_rssi)):
                entry["ema_rssi"] = round(max(-127.0, min(0.0, float(ema_rssi))), 2)
            if h is not None and (h.successes > 0.0 or h.failures > 0.0):
                entry["success_rate"] = round(max(0.0, min(1.0, h.success_rate)), 4)
            elif isinstance(seed.get("success_rate"), (int, float)) and math.isfinite(float(seed["success_rate"])):
                entry["success_rate"] = round(max(0.0, min(1.0, float(seed["success_rate"]))), 4)
            if entry:
                out[key] = entry
        return out

    def import_health_seeds(self, seeds: Mapping[str, Any]) -> None:
        """Restore persisted per-proxy RTT, RSSI, and success-rate hints before ranking."""
        if not isinstance(seeds, Mapping):
            return
        if self._configs:
            for stale_key in [k for k in self._health_seeds if k not in self._configs]:
                self._health_seeds.pop(stale_key, None)
        for raw_key, raw_vals in seeds.items():
            key = str(raw_key or "").strip()
            if not key or not isinstance(raw_vals, Mapping):
                continue
            if self._configs and key not in self._configs:
                continue
            cleaned: dict[str, float] = {}
            raw_rtt = raw_vals.get("rtt_ms")
            if isinstance(raw_rtt, (int, float)) and not isinstance(raw_rtt, bool) and math.isfinite(float(raw_rtt)):
                rtt = round(max(1.0, min(2000.0, float(raw_rtt))), 2)
                cleaned["rtt_ms"] = rtt
                cl = self._clients.get(key)
                if cl is not None and getattr(cl, "rtt_ms", None) is None:
                    cl.rtt_ms = rtt
            raw_rssi = raw_vals.get("ema_rssi")
            if isinstance(raw_rssi, (int, float)) and not isinstance(raw_rssi, bool) and math.isfinite(float(raw_rssi)):
                rssi = round(max(-127.0, min(0.0, float(raw_rssi))), 2)
                cleaned["ema_rssi"] = rssi
                h = self._health_for(key)
                if h.ema_rssi is None:
                    h.ema_rssi = rssi
            raw_sr = raw_vals.get("success_rate")
            if isinstance(raw_sr, (int, float)) and not isinstance(raw_sr, bool) and math.isfinite(float(raw_sr)):
                sr = round(max(0.0, min(1.0, float(raw_sr))), 4)
                cleaned["success_rate"] = sr
                h = self._health_for(key)
                if h.successes == 0.0 and h.failures == 0.0:
                    h.successes = sr * 6.0
                    h.failures = (1.0 - sr) * 6.0
            if cleaned:
                put_lru(self._health_seeds, key, cleaned, limit=64)

    def _spawn_bg(self, coro: Awaitable[object], *, name: str = "") -> None:
        try:
            loop = asyncio.get_running_loop()
        except RuntimeError:
            if asyncio.iscoroutine(coro):
                coro.close()
            return
        task = loop.create_task(coro, name=name or None)
        self._bg_tasks.add(task)

        def _done(t: asyncio.Task) -> None:
            self._bg_tasks.discard(t)
            if not t.cancelled():
                with contextlib.suppress(BaseException):
                    t.exception()

        task.add_done_callback(_done)

    def _wake_gatt_manager(self) -> None:
        if self._gatt_wake is not None:
            self._gatt_wake.set()

    def _promote_primary_session(self) -> ActiveGattSession | None:
        """Promote the healthiest connected secondary session when `_session` is absent."""
        best: tuple[int, int, ActiveGattSession] | None = None
        for pk, s in list(self._sessions.items()):
            cl = self._clients.get(pk)
            if cl is None or not cl.connected:
                self._sessions.pop(pk, None)
                continue
            br = self._breakers.get(pk)
            br_tier = 1 if (br is None or br.healthy) else 0
            cand = (br_tier, int(round(s.ema_rssi)), s)
            if best is None or cand[:2] > best[:2]:
                best = cand
        self._session = best[2] if best is not None else None
        self._primary_key = self._session.proxy_key if self._session is not None else ""
        return self._session

    def _next_proxy_generation(self, proxy_key: str) -> int:
        self._proxy_gen_seq += 1
        gen = self._proxy_gen_seq
        self._proxy_generations[proxy_key] = gen
        return gen

    def _owns_proxy_generation(self, proxy_key: str, gen: int | None) -> bool:
        if gen is None:
            return proxy_key in self._configs
        return self._proxy_generations.get(proxy_key) == gen

    def _owns_client(
        self,
        proxy_key: str,
        client: EspHomeProxyClient,
        gen: int | None = None,
    ) -> bool:
        if self._clients.get(proxy_key) is not client:
            return False
        if gen is None:
            return True
        return (
            self._proxy_generations.get(proxy_key) == gen
            and self._client_generations.get(proxy_key) == gen
        )

    def _start_proxy_task(self, key: str, cfg: ProxyConfig) -> asyncio.Task:
        gen = self._next_proxy_generation(key)
        task = asyncio.create_task(
            self._proxy_runner(cfg, gen=gen),
            name=f"proxy-run-{key}",
        )
        self._tasks[key] = task
        return task

    def _clear_session(
        self,
        *,
        proxy_key: str | None = None,
        notify: bool = True,
        promote: bool = True,
        expected_gen: int | None = None,
    ) -> ActiveGattSession | None:
        if proxy_key is None:
            popped = self._session
            if popped is None and self._sessions:
                popped = next(iter(self._sessions.values()))
            self._sessions.clear()
            self._session_generations.clear()
            self._session = None
            self._primary_key = ""
            self._wake_gatt_manager()
            if notify and popped is not None:
                self._notify_gatt_disconnected()
            return popped

        if expected_gen is not None:
            sess_gen = self._session_generations.get(proxy_key)
            proxy_gen = self._proxy_generations.get(proxy_key)
            if sess_gen is not None:
                if sess_gen != expected_gen:
                    return None
            elif proxy_gen != expected_gen:
                return None

        popped = self._sessions.pop(proxy_key, None)
        self._session_generations.pop(proxy_key, None)
        if self._session is not None and self._session.proxy_key == proxy_key:
            popped = popped or self._session
            self._session = None
        if self._primary_key == proxy_key:
            self._primary_key = ""
        if popped is None:
            return None
        promoted = (self._promote_primary_session() if promote else None) if self._session is None else self._session
        self._wake_gatt_manager()
        if notify and promoted is None:
            self._notify_gatt_disconnected()
        return popped

    def set_proxies(self, proxies: list[ProxyConfig]) -> None:
        """Replace configured proxies; retains equivalent configs and restarts modified tasks once."""
        old_map = self._configs
        incoming = {p.key: p for p in proxies if p.enabled and p.host}
        removed = set(old_map.keys()) - set(incoming.keys())
        modified: set[str] = set()
        new_map: dict[str, ProxyConfig] = {}
        for k, cfg in incoming.items():
            prev = old_map.get(k)
            if prev is None:
                new_map[k] = cfg
            elif _proxy_config_equal(prev, cfg):
                new_map[k] = prev
            elif not _proxy_config_connection_changed(prev, cfg):
                prev.room = cfg.room
                new_map[k] = prev
            else:
                modified.add(k)
                new_map[k] = cfg
        self._configs = new_map
        self._invalidate_cluster_cache()

        for key in removed:
            self._breakers.pop(key, None)
            self._proxy_health.pop(key, None)
            self._health_seeds.pop(key, None)
            lk = self._proxy_tx_locks.get(key)
            if lk is not None and not lk.locked():
                self._proxy_tx_locks.pop(key, None)
            for ck in [k for k in self._candidates if k[0] == key]:
                self._candidates.pop(ck, None)
            for bk in [k for k in self._cand_backoff if k[0] == key]:
                self._cand_backoff.pop(bk, None)
            for pmap in self._device_proxy_rssi.values():
                pmap.pop(key, None)
            for dkey, aff in list(self._device_affinity.items()):
                if aff.owner_proxy == key:
                    self._device_affinity.pop(dkey, None)
                elif aff.backup_proxy == key:
                    aff.backup_proxy = ""
        for stale_seed in [k for k in self._health_seeds if k not in new_map]:
            self._health_seeds.pop(stale_seed, None)

        if not self._running:
            return
        for key in removed | modified:
            self._stop_proxy_task(key)
        for key, cfg in new_map.items():
            if key not in self._tasks or self._tasks[key].done():
                self._start_proxy_task(key, cfg)

    async def start(self) -> None:
        if self._running:
            return
        self._running = True
        self._gatt_wake = asyncio.Event()
        for key, cfg in list(self._configs.items()):
            self._start_proxy_task(key, cfg)
        self._manager_task = asyncio.create_task(self._gatt_manager_loop(), name="mesh-gatt-mgr")

    async def stop(self) -> None:
        self._running = False
        ack_timer = getattr(self, "_partial_ack_handle", None)
        if ack_timer is not None:
            ack_timer.cancel()
            self._partial_ack_handle = None
        self._wake_gatt_manager()
        self._proxy_generations.clear()
        for _w_kind, _w_src, fut in list(self._event_waiters):
            if not fut.done():
                fut.cancel()
        self._event_waiters.clear()
        for _probe_pdu, (_pkey, fut) in list(self._adv_probe_hook.items()):
            if not fut.done():
                fut.cancel()
        self._adv_probe_hook.clear()
        old_sessions = self.active_sessions
        self._clear_session(notify=False)
        for sess in old_sessions:
            cl = self._clients.get(sess.proxy_key)
            if cl is not None and cl.connected and hasattr(cl, "ble_disconnect"):
                with contextlib.suppress(BaseException):
                    await asyncio.wait_for(cl.ble_disconnect(sess.ble_addr_int), timeout=2.0)
        tasks: list[asyncio.Task] = []
        if self._manager_task is not None:
            self._manager_task.cancel()
            tasks.append(self._manager_task)
            self._manager_task = None
        for key in list(self._tasks.keys()):
            t = self._tasks.pop(key, None)
            if t is not None and not t.done():
                t.cancel()
                tasks.append(t)
        for bg in list(self._bg_tasks):
            if not bg.done():
                bg.cancel()
            tasks.append(bg)
        self._bg_tasks.clear()
        if tasks:
            await asyncio.gather(*tasks, return_exceptions=True)
        for k, cl in self._clients.items():
            self._snapshot_client_rtt(k, cl)
        clients = list(self._clients.values())
        self._clients.clear()
        self._client_generations.clear()
        self._session_generations.clear()
        if clients:
            await asyncio.gather(*(c.close() for c in clients), return_exceptions=True)
        self._gatt_wake = None

    @staticmethod
    async def _disconnect_and_close_client(client: EspHomeProxyClient, ble_addr_int: int | None) -> None:
        try:
            if ble_addr_int is not None and client.connected and hasattr(client, "ble_disconnect"):
                with contextlib.suppress(BaseException):
                    await asyncio.wait_for(client.ble_disconnect(ble_addr_int), timeout=1.5)
        finally:
            await client.close()

    def _stop_proxy_task(self, key: str) -> None:
        self._proxy_generations.pop(key, None)
        sess = self._clear_session(proxy_key=key, notify=True)
        task = self._tasks.pop(key, None)
        if task is not None and not task.done():
            task.cancel()
        self._client_generations.pop(key, None)
        client = self._clients.pop(key, None)
        if client is not None:
            ble_addr = sess.ble_addr_int if sess is not None else None
            self._spawn_bg(self._disconnect_and_close_client(client, ble_addr), name=f"proxy-close-{key}")

    async def _proxy_runner(self, cfg: ProxyConfig, gen: int | None = None) -> None:
        if gen is None:
            gen = self._proxy_generations.get(cfg.key)
            if gen is None:
                gen = self._next_proxy_generation(cfg.key)
        backoff = ConnectionBackoff(min_s=1.5, max_s=30.0, factor=1.8, spread=0.2, stable_s=15.0, settle_s=1.0)
        breaker = self._breaker_for(cfg.key)
        while self._running and cfg.key in self._configs and self._owns_proxy_generation(cfg.key, gen):
            disc_ev = asyncio.Event()
            connected_at: float | None = None
            client = EspHomeProxyClient(
                cfg.host,
                cfg.port,
                noise_psk=cfg.noise_psk,
                name=cfg.name or cfg.key,
            )
            client._on_raw_adv = (
                lambda _pname, adv, k=cfg.key, cl=client, g=gen: self._on_client_raw_adv(k, cl, adv, g)
            )
            client._on_gatt_notify = (
                lambda _pname, addr, handle, data, k=cfg.key, cl=client, g=gen: self._on_client_gatt_notify(
                    k, cl, addr, handle, data, g
                )
            )
            client._on_disconnect = (
                lambda _pname, reason, k=cfg.key, ev=disc_ev, cl=client, g=gen: self._on_client_disconnect(
                    k, cl, reason, ev, g
                )
            )
            seed_rtt = self._health_seeds.get(cfg.key, {}).get("rtt_ms")
            if isinstance(seed_rtt, (int, float)):
                client.rtt_ms = float(seed_rtt)
            if not self._owns_proxy_generation(cfg.key, gen):
                with contextlib.suppress(Exception):
                    await client.close()
                return
            self._clients[cfg.key] = client
            self._client_generations[cfg.key] = gen
            try:
                await client.connect(timeout=10.0)
                if not self._running or not self._owns_proxy_generation(cfg.key, gen):
                    return
                await client.subscribe_bluetooth()
                if not self._running or not self._owns_proxy_generation(cfg.key, gen):
                    return
                connected_at = time.monotonic()
                breaker.record_success()
                self.elect_cluster_roles(now=connected_at)
                self._wake_gatt_manager()
                _LOGGER.info("Connected to ESPHome proxy %s (%s)", client.name, cfg.key)
                if self._running and client.connected and cfg.key in self._configs and self._owns_proxy_generation(cfg.key, gen):
                    await disc_ev.wait()
            except asyncio.CancelledError:
                return
            except Exception as exc:
                breaker.record_failure()
                _LOGGER.warning("ESPHome proxy %s error: %s", cfg.key, exc)
            finally:
                owns_gen = self._owns_proxy_generation(cfg.key, gen)
                owns_client = self._clients.get(cfg.key) is client
                if owns_client:
                    self._snapshot_client_rtt(cfg.key, client)
                    self._clients.pop(cfg.key, None)
                    if self._client_generations.get(cfg.key) == gen:
                        self._client_generations.pop(cfg.key, None)
                self._clear_session(proxy_key=cfg.key, notify=True, expected_gen=gen)
                if owns_gen or owns_client:
                    self.elect_cluster_roles()
                with contextlib.suppress(Exception):
                    await client.close()
            if not self._running or cfg.key not in self._configs or not self._owns_proxy_generation(cfg.key, gen):
                return
            if connected_at is not None:
                lasted = time.monotonic() - connected_at
                if lasted < backoff.stable_s:
                    breaker.force_open()
                delay = backoff.after_session(lasted)
            else:
                delay = backoff.next()
            await asyncio.sleep(delay)

    def _on_client_raw_adv(
        self, proxy_key: str, client: EspHomeProxyClient, adv: ParsedBleAdv, gen: int | None = None
    ) -> None:
        if not self._owns_client(proxy_key, client, gen):
            return
        self._handle_raw_adv(proxy_key, adv)

    def _on_client_gatt_notify(
        self,
        proxy_key: str,
        client: EspHomeProxyClient,
        addr: int,
        handle: int,
        data: bytes,
        gen: int | None = None,
    ) -> None:
        if not self._owns_client(proxy_key, client, gen):
            return
        self._handle_gatt_notify(proxy_key, addr, handle, data)

    def _on_client_disconnect(
        self,
        proxy_key: str,
        client: EspHomeProxyClient,
        reason: str,
        disc_ev: asyncio.Event | None = None,
        gen: int | None = None,
    ) -> None:
        if disc_ev is not None:
            disc_ev.set()
        if not self._owns_client(proxy_key, client, gen):
            return
        self._handle_proxy_disconnect(proxy_key, reason, disc_ev)

    def _handle_proxy_disconnect(
        self,
        proxy_key: str,
        _reason: str,
        disc_ev: asyncio.Event | None = None,
    ) -> None:
        if disc_ev is not None:
            disc_ev.set()
        self._breaker_for(proxy_key).force_open()
        self._clear_session(proxy_key=proxy_key, notify=True)
        self.elect_cluster_roles()

    def _prefer_stronger_proxy(
        self, prev: dict | None, proxy_key: str, rssi: int, now: float
    ) -> tuple[str, int]:
        if prev is not None and (now - float(prev.get("last_seen", 0.0)) < 15.0) and int(prev.get("rssi", -127)) > rssi:
            prev_pk = str(prev.get("proxy") or "")
            prev_cl = self._clients.get(prev_pk) if prev_pk else None
            if prev_cl is not None and prev_cl.connected:
                return prev_pk, int(prev.get("rssi", rssi))
        return proxy_key, rssi

    def _prune_candidates(self, now: float) -> None:
        if len(self._candidates) <= _MAX_CANDIDATES:
            return
        cutoff_c = now - self._candidate_ttl_s
        for ck in [k for k, v in self._candidates.items() if v.last_seen < cutoff_c]:
            self._candidates.pop(ck, None)
        while len(self._candidates) > _MAX_CANDIDATES:
            self._candidates.popitem(last=False)

    def _upsert_candidate(
        self,
        proxy_key: str,
        ble_mac: str,
        address_type: int,
        rssi: int,
        now: float,
        matched_addr: int | None,
    ) -> None:
        key = (proxy_key, ble_mac)
        prev = self._candidates.get(key)
        if prev is not None:
            prev_ema = prev.ema_rssi if prev.ema_rssi is not None else float(prev.rssi)
            ema = (1.0 - _RSSI_EWMA_ALPHA) * prev_ema + _RSSI_EWMA_ALPHA * float(rssi)
            prev.address_type = address_type
            prev.rssi = rssi
            prev.last_seen = now
            prev.matched_addr = matched_addr if matched_addr is not None else prev.matched_addr
            prev.ema_rssi = ema
            self._candidates.move_to_end(key)
        else:
            self._candidates[key] = ProxyCandidate(
                proxy_key=proxy_key,
                ble_mac=ble_mac,
                address_type=address_type,
                rssi=rssi,
                last_seen=now,
                matched_addr=matched_addr,
                ema_rssi=float(rssi),
            )
            self._prune_candidates(now)
            if self._session is None:
                self._wake_gatt_manager()

    def _promote_matched_proxy(self, mac: str, rec: dict, matched_addr: int | None, now: float) -> None:
        if now - float(rec.get("last_seen", 0.0)) <= self._candidate_ttl_s:
            pk = str(rec.get("proxy") or "")
            if pk:
                self._upsert_candidate(
                    pk,
                    mac,
                    int(rec.get("address_type", 0)),
                    int(rec.get("rssi", -75)),
                    float(rec.get("last_seen", now)),
                    matched_addr,
                )

    def recheck_nearby_network_matches(self) -> None:
        """Re-evaluate nearby `0x1828` nodes after NetKey/AppKey changes."""
        now = time.monotonic()
        self._candidates.clear()
        self._cand_backoff.clear()
        self._src_best_ttl.clear()
        old_sessions = self.active_sessions
        self._clear_session(notify=True)
        for old_sess in old_sessions:
            client = self._clients.get(old_sess.proxy_key)
            if client is not None and client.connected:
                self._spawn_bg(
                    client.ble_disconnect(old_sess.ble_addr_int),
                    name=f"ble-disc-{old_sess.ble_mac}",
                )
        topo_ver = self.mesh.topology_version
        for mac, rec in list(self._nearby_proxies.items()):
            rec.pop("_match_cache", None)
            raw_svc = rec.get("_raw_svc")
            if isinstance(raw_svc, bytes) and self.mesh.keys_ready:
                matched, matched_addr = self.mesh.match_proxy_adv(raw_svc, adv_mac=mac)
                rec["_match_cache"] = (raw_svc, self.mesh.network_id, topo_ver, matched, matched_addr)
            else:
                matched, matched_addr = False, None
            rec["matches_network"] = bool(matched)
            rec["matched_addr"] = matched_addr
            if matched:
                self._promote_matched_proxy(mac, rec, matched_addr, now)
                for reb in self.mesh.pop_pending_rebinds():
                    self._emit_mesh_event({"kind": "self_heal_rebind", **reb}, str(rec.get("proxy") or "esphome"))

    def recheck_node_identity_matches(self) -> int:
        """Re-check nearby `0x1828` Node Identity ads after new `src` addresses are discovered."""
        if not self.mesh.keys_ready:
            return 0
        now = time.monotonic()
        newly_matched = 0
        own_nid = self.mesh.network_id
        topo_ver = self.mesh.topology_version
        for mac, rec in list(self._nearby_proxies.items()):
            if rec.get("matches_network"):
                continue
            raw_svc = rec.get("_raw_svc")
            if not isinstance(raw_svc, bytes) or not raw_svc or raw_svc[0] != 0x01:
                continue
            matched, matched_addr = self.mesh.match_proxy_adv(raw_svc, adv_mac=mac)
            rec["_match_cache"] = (raw_svc, own_nid, topo_ver, matched, matched_addr)
            if matched:
                rec["matches_network"] = True
                rec["matched_addr"] = matched_addr
                newly_matched += 1
                self.mesh.bind_node_identity_mac(matched_addr, mac)
                self._promote_matched_proxy(mac, rec, matched_addr, now)
                for reb in self.mesh.pop_pending_rebinds():
                    self._emit_mesh_event({"kind": "self_heal_rebind", **reb}, str(rec.get("proxy") or "esphome"))
        return newly_matched

    def _upsert_nearby(
        self,
        store: collections.OrderedDict[str, dict],
        mac: str,
        proxy_key: str,
        rssi: int,
        now: float,
        fields: dict[str, Any],
        *,
        prefer_stronger: bool = True,
        local_name: str = "",
    ) -> None:
        prev = store.get(mac)
        if prefer_stronger:
            keep_proxy, keep_rssi = self._prefer_stronger_proxy(prev, proxy_key, rssi, now)
        else:
            keep_proxy, keep_rssi = proxy_key, rssi
        if prev is not None:
            prev.update(fields)
            prev["proxy"] = keep_proxy
            prev["rssi"] = keep_rssi
            prev["last_seen"] = now
            if local_name:
                prev["local_name"] = local_name
            store.move_to_end(mac)
        else:
            put_lru(
                store,
                mac,
                {
                    "mac": mac,
                    "proxy": keep_proxy,
                    "rssi": keep_rssi,
                    "last_seen": now,
                    "local_name": local_name,
                    **fields,
                },
            )

    def _observe_device_rssi(
        self,
        device_key: str,
        proxy_key: str,
        rssi: int,
        now: float,
        source: str,
    ) -> None:
        if not device_key or not proxy_key:
            return
        pmap = self._device_proxy_rssi.get(device_key)
        if pmap is None:
            pmap = {}
            put_lru(self._device_proxy_rssi, device_key, pmap, limit=_MAX_DEVICE_RSSI_ENTRIES)
        else:
            self._device_proxy_rssi.move_to_end(device_key)
        sample = pmap.get(proxy_key)
        if sample is None:
            if len(pmap) >= _MAX_PROXIES_PER_DEV:
                cutoff = now - _DEVICE_RSSI_TTL_S
                for pk_old, s_old in list(pmap.items()):
                    if s_old.last_seen < cutoff:
                        pmap.pop(pk_old, None)
                if len(pmap) >= _MAX_PROXIES_PER_DEV:
                    oldest_pk = min(pmap, key=lambda k: pmap[k].last_seen)
                    pmap.pop(oldest_pk, None)
            pmap[proxy_key] = ProxyRssiSample(rssi, now, source)
            self._invalidate_cluster_cache()
        else:
            sample.update(rssi, now, source)

    def _handle_raw_adv(self, proxy_key: str, adv: ParsedBleAdv) -> None:
        now = time.monotonic()
        self.adv_total += 1
        self._health_for(proxy_key).observe_rssi(adv.rssi)

        if self._on_raw_adv is not None:
            with contextlib.suppress(Exception):
                self._on_raw_adv(proxy_key, adv)

        norm_adv_mac = adv.mac.strip().upper()
        dev_gap = self.mesh.devices_by_mac.get(norm_adv_mac) if norm_adv_mac else None
        if norm_adv_mac:
            if dev_gap is not None:
                self._observe_device_rssi(dev_gap.did, proxy_key, adv.rssi, now, "gap")
            elif adv.has_passive_ble or adv.mesh_proxy_data is not None or adv.is_sig_unprovisioned:
                self._observe_device_rssi(norm_adv_mac, proxy_key, adv.rssi, now, "ble")

        # 1. Passive AD Type 0x2B Secure Network Beacon -> track IV index
        if self.mesh.keys_ready and adv.mesh_beacons:
            for beacon in adv.mesh_beacons:
                prev_iv = self.mesh.iv_index
                info = self.mesh.ingest_adv_beacon(beacon)
                if info is not None and self.mesh.iv_index != prev_iv:
                    self._emit_mesh_event({"kind": "mesh_beacon", "iv_index": self.mesh.iv_index}, proxy_key)

        # 2. Passive AD Type 0x2A Mesh Message -> probe witness check + instant decryption across proxies
        if adv.mesh_pdus:
            if self._adv_probe_hook:
                for net_pdu in adv.mesh_pdus:
                    hook_entry = self._adv_probe_hook.get(net_pdu)
                    if hook_entry is not None:
                        _tx_pk, fut = hook_entry
                        if not fut.done():
                            fut.set_result((proxy_key, adv.rssi, norm_adv_mac))
            if self.mesh.keys_ready:
                for net_pdu in adv.mesh_pdus:
                    if self._adv_probe_hook and net_pdu in self._adv_probe_hook:
                        continue
                    events = self.mesh.ingest_adv_mesh_pdu(net_pdu)
                    if not events and self.mesh.last_adv_dedup_hit is not None:
                        hit_src, hit_ttl = self.mesh.last_adv_dedup_hit
                        entry_2a = self.mesh.addr_to_dev.get(hit_src)
                        if entry_2a is not None:
                            dev_2a = entry_2a[0]
                            dev_mac = dev_2a.mac.strip().upper() if dev_2a.mac else ""
                            prev_t = self._src_best_ttl.get(hit_src)
                            ttl_not_worse = prev_t is None or (now - prev_t[2] > _SRC_TTL_S) or hit_ttl >= prev_t[0]
                            if not (dev_mac and norm_adv_mac and dev_mac != norm_adv_mac and (hit_ttl < 5 or not ttl_not_worse)):
                                self._observe_device_rssi(dev_2a.did, proxy_key, adv.rssi, now, "mesh_0x2a")
                    for evt in events:
                        self.mesh_adv_total += 1
                        src = evt.get("src")
                        ttl = int(evt.get("ttl", 0))
                        if isinstance(src, int):
                            prev_t = self._src_best_ttl.get(src)
                            is_best_ttl = prev_t is None or (now - prev_t[2] > _SRC_TTL_S) or ttl >= prev_t[0]
                            if is_best_ttl:
                                put_lru(self._src_best_ttl, src, (ttl, norm_adv_mac, now), limit=512)
                                evt["adv_mac"] = adv.mac
                                evt["adv_rssi"] = adv.rssi
                            entry_2a = self.mesh.addr_to_dev.get(src)
                            if entry_2a is not None:
                                dev_2a = entry_2a[0]
                                dev_mac = dev_2a.mac.strip().upper() if dev_2a.mac else ""
                                if is_best_ttl or (dev_mac and dev_mac == norm_adv_mac):
                                    self._observe_device_rssi(dev_2a.did, proxy_key, adv.rssi, now, "mesh_0x2a")
                        self._emit_mesh_event(evt, proxy_key)
                self._schedule_pending_segment_acks()

        # 3. 0x1828 GATT Proxy Service Data (or Service UUID) -> record nearby proxies & match our NetworkID
        if adv.mesh_proxy_data or (0x1828 in adv.service_uuids_16):
            raw_svc = adv.mesh_proxy_data or b""
            prev = self._nearby_proxies.get(adv.mac)
            match_cache: tuple[bytes, bytes, int, bool, int | None] | None = None
            if raw_svc:
                if self.mesh.keys_ready:
                    own_nid = self.mesh.network_id
                    topo_ver = self.mesh.topology_version
                    bypass_cache = bool(
                        dev_gap is not None and (dev_gap.factory_reset_pending or dev_gap.pri_address == 0)
                    )
                    cached = None if bypass_cache else (prev.get("_match_cache") if prev is not None else None)
                    if (
                        isinstance(cached, tuple)
                        and len(cached) == 5
                        and cached[0] == raw_svc
                        and cached[1] == own_nid
                        and cached[2] == topo_ver
                    ):
                        matched, matched_addr = bool(cached[3]), cached[4]
                        match_cache = cached
                    else:
                        matched, matched_addr = self.mesh.match_proxy_adv(raw_svc, adv_mac=adv.mac)
                        match_cache = (raw_svc, own_nid, self.mesh.topology_version, bool(matched), matched_addr)
                else:
                    matched, matched_addr = False, None
            else:
                matched = bool(prev and prev.get("matches_network"))
                matched_addr = prev.get("matched_addr") if prev is not None else None
                if prev is not None:
                    match_cache = prev.get("_match_cache")
            if matched:
                if norm_adv_mac:
                    self.mesh.note_registered_seen(norm_adv_mac, now=now)
                for reb in self.mesh.pop_pending_rebinds():
                    self._emit_mesh_event({"kind": "self_heal_rebind", **reb}, proxy_key)
                self.mesh.bind_node_identity_mac(matched_addr, adv.mac)
                entry_1828 = self.mesh.addr_to_dev.get(matched_addr) if matched_addr is not None else None
                if entry_1828 is not None:
                    self._observe_device_rssi(entry_1828[0].did, proxy_key, adv.rssi, now, "gatt_0x1828")
                elif norm_adv_mac:
                    self._observe_device_rssi(norm_adv_mac, proxy_key, adv.rssi, now, "gatt_0x1828")
            fields: dict[str, Any] = {
                "address_type": adv.address_type,
                "matches_network": bool(matched),
                "matched_addr": matched_addr,
            }
            if match_cache is not None:
                fields["_match_cache"] = match_cache
            if raw_svc or prev is None:
                fields["_raw_svc"] = raw_svc
            if adv.mesh_proxy_id_type is not None or prev is None:
                fields["id_type"] = adv.mesh_proxy_id_type
            if adv.mesh_proxy_network_id or prev is None:
                fields["network_id"] = adv.mesh_proxy_network_id or ""
            self._upsert_nearby(
                self._nearby_proxies,
                adv.mac,
                proxy_key,
                adv.rssi,
                now,
                fields,
            )
            if matched:
                self._upsert_candidate(proxy_key, adv.mac, adv.address_type, adv.rssi, now, matched_addr)
                live_sess = self._sessions.get(proxy_key)
                if live_sess is not None and live_sess.ble_mac == norm_adv_mac:
                    live_sess.rssi = adv.rssi
                    live_sess.ema_rssi = (1.0 - _RSSI_EWMA_ALPHA) * live_sess.ema_rssi + _RSSI_EWMA_ALPHA * float(adv.rssi)
                elif (
                    self._session is not None
                    and self._session.proxy_key == proxy_key
                    and self._session.ble_mac == norm_adv_mac
                ):
                    self._session.rssi = adv.rssi
                    self._session.ema_rssi = (
                        (1.0 - _RSSI_EWMA_ALPHA) * self._session.ema_rssi + _RSSI_EWMA_ALPHA * float(adv.rssi)
                    )

        if 0x1828 in adv.service_uuids_16 and norm_adv_mac:
            self.mesh.note_registered_seen(norm_adv_mac, now=now)

        pre_frame = None
        fe95_prov = False
        if adv.mibeacon_raw is not None:
            raw_mb = adv.mibeacon_raw
            cache_mac = "" if (len(raw_mb) >= 5 and (raw_mb[0] & 0x10)) else adv.mac
            pre_frame = _parse_mibeacon_cached(raw_mb, cache_mac)
            if pre_frame is not None and (
                pre_frame.is_registered
                or pre_frame.is_encrypted
                or (pre_frame.is_mesh and pre_frame.version == 5 and not pre_frame.is_unprov and pre_frame.mesh_ver > 0)
            ):
                fe95_prov = True
                self.mesh.note_registered_seen(pre_frame.mac, now=now)

        # 4. 0x1827 PB-GATT / 0x2A Unprovisioned Standard SIG Mesh device
        if adv.is_sig_unprovisioned and not fe95_prov:
            prev_u = self._nearby_unprov_sig.get(adv.mac)
            sig_fields: dict[str, Any] = {"address_type": adv.address_type}
            if adv.mesh_prov_uuid or prev_u is None:
                sig_fields["uuid"] = adv.mesh_prov_uuid or ""
            self._upsert_nearby(
                self._nearby_unprov_sig,
                adv.mac,
                proxy_key,
                adv.rssi,
                now,
                sig_fields,
                local_name=adv.local_name or "",
            )
            if (
                norm_adv_mac
                and norm_adv_mac in self.mesh.devices_by_mac
                and not self.mesh.has_fresh_registered(norm_adv_mac, now=now)
            ):
                self._emit_mesh_event(
                    {
                        "kind": "unprov_sig",
                        "mac": norm_adv_mac,
                        "pb_gatt": bool((0x1827 in adv.service_data_16) or (0x1827 in adv.service_uuids_16)),
                    },
                    proxy_key,
                )

        # 5. Passive BLE telemetry (0xFE95 MiBeacon & Qingping/ATC/BTHome/SwitchBot) + unprov Xiaomi Mesh
        if adv.has_passive_ble:
            self.mibeacon_total += 1
            if adv.mibeacon_raw is not None:
                frame = pre_frame
                if frame is not None:
                    if not fe95_prov and frame.is_mesh and frame.is_unprov:
                        self.mesh.note_unprovisioned_seen(frame.mac, now=now)
                    dev_mb = self.mesh.devices_by_mac.get(frame.mac)
                    self._observe_device_rssi(
                        dev_mb.did if dev_mb is not None else frame.mac,
                        proxy_key,
                        adv.rssi,
                        now,
                        "mibeacon",
                    )
                    if frame.is_mesh and frame.is_unprov:
                        self._upsert_nearby(
                            self._nearby_unprov_xiaomi,
                            frame.mac,
                            proxy_key,
                            adv.rssi,
                            now,
                            {
                                "pdid": frame.pdid,
                                "mesh_ver": frame.mesh_ver,
                                "pb_type": frame.pb_type,
                            },
                            local_name=adv.local_name or "",
                        )
                    else:
                        self._upsert_nearby(
                            self._nearby_mibeacon,
                            frame.mac,
                            proxy_key,
                            adv.rssi,
                            now,
                            {
                                "pdid": frame.pdid,
                                "version": frame.version,
                                "encrypted": frame.is_encrypted,
                                "has_object": frame.has_object,
                            },
                            local_name=adv.local_name or "",
                        )
            else:
                passive = adv.passive_ble_raw
                proto_id = passive[0] if passive is not None else 0
                if norm_adv_mac:
                    dev_pb = self.mesh.devices_by_mac.get(norm_adv_mac)
                    self._observe_device_rssi(
                        dev_pb.did if dev_pb is not None else norm_adv_mac,
                        proxy_key,
                        adv.rssi,
                        now,
                        "ble_passive",
                    )
                self._upsert_nearby(
                    self._nearby_mibeacon,
                    adv.mac,
                    proxy_key,
                    adv.rssi,
                    now,
                    {
                        "pdid": proto_id,
                        "version": 0,
                        "encrypted": False,
                        "has_object": True,
                    },
                    local_name=adv.local_name or "",
                )
            if self._on_mibeacon_adv is not None:
                with contextlib.suppress(Exception):
                    self._on_mibeacon_adv(proxy_key, adv)

    def _handle_gatt_notify(self, proxy_key: str, addr: int, handle: int, data: bytes) -> None:
        # 1. Check active PB-GATT provisioning hook first
        hook = self._prov_hook
        if hook is not None and hook[0] == proxy_key and hook[1] == addr:
            _pk, _addr, h_out, q, asm = hook
            if handle == 0 and not data:
                with contextlib.suppress(asyncio.QueueFull):
                    q.put_nowait(b"")
                return
            if handle == h_out and data:
                assembled = asm.feed(data)
                if assembled is not None and assembled[0] == PROXY_MSG_PROV:
                    with contextlib.suppress(asyncio.QueueFull):
                        q.put_nowait(assembled[1])
                return

        # 2. Active 0x1828 Mesh GATT Proxy session (supports primary + secondary zone sessions)
        sess = self._sessions.get(proxy_key)
        if sess is None or sess.ble_addr_int != addr:
            sess = self._session if (self._session is not None and self._session.proxy_key == proxy_key and self._session.ble_addr_int == addr) else None
        if sess is None:
            return
        if handle == 0 and not data:
            _LOGGER.info("Mesh GATT Proxy %s disconnected from %s", sess.ble_mac, proxy_key)
            self._clear_session(proxy_key=proxy_key, notify=True)
            return
        if handle != sess.handle_data_out or not data:
            return
        assembled = sess.sar.feed(data)
        if assembled is None:
            return
        mtype, payload = assembled
        events = self.mesh.ingest_proxy_pdu(mtype, payload)
        self._schedule_pending_segment_acks()
        for evt in events:
            self.mesh_gatt_rx_total += 1
            self._emit_mesh_event(evt, proxy_key)

    def _on_partial_ack_timer(self) -> None:
        self._partial_ack_handle = None
        if self._running:
            self._schedule_pending_segment_acks()

    def _schedule_pending_segment_acks(self) -> None:
        if not self.has_active_gatt and not self.has_adv_tx:
            return
        if self.mesh.has_pending_segment_acks():
            acks = self.mesh.pop_pending_segment_acks()
            if acks:
                self._spawn_bg(self._send_segment_acks(acks), name="mesh-seg-ack")
        delay_fn = getattr(self.mesh, "next_partial_ack_delay", None)
        delay = delay_fn() if callable(delay_fn) else None
        if delay is not None and self._running:
            if getattr(self, "_partial_ack_handle", None) is None:
                try:
                    loop = asyncio.get_running_loop()
                except RuntimeError:
                    return
                self._partial_ack_handle = loop.call_later(
                    max(0.05, float(delay)),
                    self._on_partial_ack_timer,
                )

    async def _send_segment_acks(self, ack_pdus: list[bytes]) -> None:
        ordered = self._select_ordered_gatt_sessions()
        if ordered:
            sess, client = ordered[0]
            try:
                async with self._proxy_tx_lock(sess.proxy_key):
                    if self._sessions.get(sess.proxy_key) is sess or self._session is sess:
                        await self._write_gatt_pdus_locked(sess, client, ack_pdus)
                        self.mesh_tx_total += len(ack_pdus)
                        return
            except Exception as exc:
                _LOGGER.debug("Best-effort Segment Ack TX failed on %s: %s", sess.ble_mac, exc)
        if self.has_adv_tx:
            await self._dispatch_adv_tx(ack_pdus)

    def _emit_mesh_event(self, evt: dict, proxy_key: str) -> None:
        evt["proxy"] = proxy_key
        kind = str(evt.get("kind") or "")
        src = evt.get("src")
        if self._event_waiters:
            for waiter in list(self._event_waiters):
                w_kind, w_src, fut = waiter
                if fut.done():
                    self._event_waiters.discard(waiter)
                elif (not w_kind or w_kind == kind) and (w_src == 0 or w_src == src):
                    fut.set_result(evt)
                    self._event_waiters.discard(waiter)
        if self._on_mesh_event is not None:
            with contextlib.suppress(Exception):
                self._on_mesh_event(evt)

    async def wait_mesh_event(self, kind: str, src: int = 0, timeout: float = 4.0) -> dict | None:
        """Await the next decoded Mesh event matching `(kind, src)`."""
        loop = asyncio.get_running_loop()
        fut: asyncio.Future[dict] = loop.create_future()
        waiter = (kind, int(src), fut)
        self._event_waiters.add(waiter)
        try:
            return await asyncio.wait_for(fut, timeout=timeout)
        except TimeoutError:
            return None
        finally:
            self._event_waiters.discard(waiter)

    def _record_cand_failure(self, proxy_key: str, ble_mac: str) -> None:
        now = time.monotonic()
        key = (proxy_key, ble_mac)
        fails, _ = self._cand_backoff.get(key, (0, 0.0))
        fails += 1
        delay = ConnectionBackoff.cand_delay(fails)
        self._cand_backoff[key] = (fails, now + delay)
        if len(self._cand_backoff) > _MAX_BACKOFF_ENTRIES:
            for k in [bk for bk, (_f, ra) in self._cand_backoff.items() if ra <= now]:
                self._cand_backoff.pop(k, None)
            if len(self._cand_backoff) > _MAX_BACKOFF_ENTRIES:
                by_retry = sorted(self._cand_backoff.items(), key=lambda kv: kv[1][1])
                for bk, _ in by_retry[: len(self._cand_backoff) - _MAX_BACKOFF_ENTRIES]:
                    self._cand_backoff.pop(bk, None)

    def _clear_cand_failure(self, proxy_key: str, ble_mac: str) -> None:
        self._cand_backoff.pop((proxy_key, ble_mac), None)

    def _client_slot_tier(self, client: EspHomeProxyClient) -> int:
        """Return 2 for confirmed free slots, 1 for unreported active BLE, 0 for full/inactive."""
        free = int(getattr(client, "connections_free", 0) or 0)
        if free > 0:
            return 2
        reported = getattr(client, "connections_reported", True)
        if not reported and getattr(client, "supports_active_ble", False):
            return 1
        return 0

    def _candidate_score(self, cand: ProxyCandidate, client: EspHomeProxyClient) -> tuple[int, int, float]:
        """Composite ranking key: `(breaker_tier, slot_tier, score)` (higher is better)."""
        br = self._breakers.get(cand.proxy_key)
        if br is None:
            br_tier = 2
        else:
            st = br.state
            br_tier = 2 if st is BreakerState.CLOSED else (1 if st is BreakerState.HALF_OPEN else 0)
        slot_tier = self._client_slot_tier(client)
        eff_rssi = cand.ema_rssi if cand.ema_rssi is not None else float(cand.rssi)
        free = max(0, int(getattr(client, "connections_free", 0) or 0))
        health = self._proxy_health.get(cand.proxy_key)
        sr = health.success_rate if health is not None else 0.75
        rtt = self._effective_rtt(cand.proxy_key, client)
        rtt_penalty = min(float(rtt), 200.0) * 0.05 if isinstance(rtt, (int, float)) else 0.0
        score = eff_rssi + min(free, 3) * 4.0 + (sr - 0.5) * 16.0 - rtt_penalty
        return (br_tier, slot_tier, score)

    def select_best_candidate(
        self,
        now: float | None = None,
        *,
        ignore_backoff: bool = False,
        prefer_mac: str = "",
        exclude: tuple[str, str] | None = None,
    ) -> ProxyCandidate | None:
        """Select the best fresh `0x1828` candidate ranked by breaker health, free slots, RSSI, and RTT."""
        t = time.monotonic() if now is None else now
        cluster_pri, _ = self.elect_cluster_roles(now=t)
        cutoff = t - self._candidate_ttl_s
        pref = prefer_mac.strip().upper()
        ready: list[tuple[int, tuple[int, int, float], ProxyCandidate]] = []
        backed_off: list[tuple[int, float, tuple[int, int, float], ProxyCandidate]] = []
        saw_zero_slots = False

        for k, cand in list(self._candidates.items()):
            if cand.last_seen < cutoff:
                self._candidates.pop(k, None)
                continue
            if exclude is not None and k == exclude:
                continue
            client = self._clients.get(cand.proxy_key)
            if client is None or not client.connected:
                continue
            slot_tier = self._client_slot_tier(client)
            if slot_tier <= 0:
                saw_zero_slots = True
                continue
            rank = self._candidate_score(cand, client)
            if cluster_pri and cand.proxy_key == cluster_pri:
                rank = (rank[0], rank[1], rank[2] + 2.0)
            pref_hit = 1 if (pref and cand.ble_mac == pref) else 0
            bo = self._cand_backoff.get(k)
            is_open = rank[0] == 0
            if (bo is not None and bo[1] > t) or is_open:
                if ignore_backoff:
                    retry_at = bo[1] if bo is not None else t
                    backed_off.append((pref_hit, -retry_at, rank, cand))
                continue
            ready.append((pref_hit, rank, cand))

        if ready:
            ready.sort(key=lambda item: (item[0], item[1]), reverse=True)
            return ready[0][2]
        if ignore_backoff and backed_off:
            backed_off.sort(key=lambda item: (item[0], item[2], item[1]), reverse=True)
            return backed_off[0][3]
        if saw_zero_slots and not self._session:
            self.last_gatt_error = "所有在线 ESPHome 代理均无空闲 BLE 连接槽 (connections_free=0)"
        return None

    def should_roam(self, sess: ActiveGattSession, best: ProxyCandidate, now: float | None = None) -> bool:
        """Return True when *best* significantly outperforms active `sess` without thrashing."""
        t = time.monotonic() if now is None else now
        if best.proxy_key == sess.proxy_key and best.ble_mac == sess.ble_mac:
            return False
        if (t - sess.connected_at) < _ROAM_COOLDOWN_S:
            return False
        if sess.last_tx_at > 0.0 and (t - sess.last_tx_at) < _ROAM_IDLE_TX_S:
            return False
        for other in self.active_sessions:
            if other is not sess and other.ble_mac == best.ble_mac:
                return False
        client = self._clients.get(best.proxy_key)
        if client is None or not client.connected or self._client_slot_tier(client) <= 0:
            return False
        br = self._breakers.get(best.proxy_key)
        if br is not None and not br.healthy:
            return False
        best_rssi = best.ema_rssi if best.ema_rssi is not None else float(best.rssi)
        return best_rssi >= float(sess.ema_rssi) + _ROAM_HYSTERESIS_DB

    def select_secondary_candidate(self, now: float | None = None) -> ProxyCandidate | None:
        """Select a distinct-proxy, distinct-node `0x1828` candidate with `>= 2` free BLE slots."""
        if len(self._sessions) >= self._max_gatt_sessions:
            return None
        t = time.monotonic() if now is None else now
        _pri, cluster_sec = self.elect_cluster_roles(now=t)
        cutoff = t - self._candidate_ttl_s
        used_proxies = {s.proxy_key for s in self.active_sessions}
        used_macs = {s.ble_mac for s in self.active_sessions}
        ready: list[tuple[tuple[int, int, float], ProxyCandidate]] = []
        for k, cand in list(self._candidates.items()):
            if cand.last_seen < cutoff:
                self._candidates.pop(k, None)
                continue
            if cand.proxy_key in used_proxies or cand.ble_mac in used_macs:
                continue
            client = self._clients.get(cand.proxy_key)
            if client is None or not client.connected:
                continue
            if int(getattr(client, "connections_free", 0) or 0) < _SECONDARY_GATT_MIN_FREE_SLOTS:
                continue
            br = self._breakers.get(cand.proxy_key)
            if br is not None and not br.healthy:
                continue
            bo = self._cand_backoff.get(k)
            if bo is not None and bo[1] > t:
                continue
            rank = self._candidate_score(cand, client)
            if cluster_sec and cand.proxy_key == cluster_sec:
                rank = (rank[0], rank[1], rank[2] + 6.0)
            ready.append((rank, cand))
        if not ready:
            return None
        ready.sort(key=lambda item: item[0], reverse=True)
        return ready[0][1]

    def _notify_gatt_disconnected(self) -> None:
        if self._on_gatt_disconnected is not None:
            with contextlib.suppress(Exception):
                self._on_gatt_disconnected()

    async def _gatt_manager_loop(self) -> None:
        wake = self._gatt_wake
        wait_s = 0.0
        while self._running:
            try:
                if wait_s > 0.0:
                    if wake is not None:
                        wake.clear()
                        with contextlib.suppress(TimeoutError):
                            await asyncio.wait_for(wake.wait(), timeout=wait_s)
                    else:
                        await asyncio.sleep(wait_s)
                if not self._running:
                    return
                if not self.mesh.keys_ready or self._provisioning:
                    wait_s = 30.0
                    continue
                for pk in list(self._sessions):
                    cl = self._clients.get(pk)
                    if cl is None or not cl.connected:
                        self._clear_session(proxy_key=pk, notify=True)
                if self._session is not None:
                    client = self._clients.get(self._session.proxy_key)
                    if client is None or not client.connected:
                        self._clear_session(proxy_key=self._session.proxy_key, notify=True)
                if self._external_gatt_active is not None and self._external_gatt_active():
                    wait_s = 15.0
                    continue
                now = time.monotonic()
                self.elect_cluster_roles(now=now)
                if self._session is not None:
                    best = self.select_best_candidate(now=now)
                    if best is not None and self.should_roam(self._session, best, now=now):
                        prev_primary = self._session
                        if best.proxy_key != prev_primary.proxy_key and self._client_slot_tier(self._clients.get(best.proxy_key)) > 0:
                            # Make-before-break cross-proxy roaming: connect new proxy before tearing down old primary.
                            await self.connect_gatt_candidate(best, timeout=15.0, replace_primary=True)
                        else:
                            old = self._clear_session(proxy_key=prev_primary.proxy_key, notify=False, promote=False)
                            if old is not None:
                                old_cl = self._clients.get(old.proxy_key)
                                if old_cl is not None and old_cl.connected and hasattr(old_cl, "ble_disconnect"):
                                    with contextlib.suppress(Exception):
                                        await asyncio.wait_for(old_cl.ble_disconnect(old.ble_addr_int), timeout=2.0)
                            roamed = await self.connect_gatt_candidate(best, timeout=15.0)
                            if not roamed and self._session is None:
                                self._promote_primary_session()
                if self._session is None:
                    cand = self.select_best_candidate(now=now)
                    if cand is not None:
                        await self.connect_gatt_candidate(cand, timeout=15.0)
                if self._session is not None and len(self._sessions) < self._max_gatt_sessions:
                    sec = self.select_secondary_candidate(now=time.monotonic())
                    if sec is not None:
                        await self.connect_gatt_candidate(sec, timeout=12.0, as_secondary=True)
                if self._session is not None:
                    wait_s = 45.0
                else:
                    next_bo = [ra - now for _f, ra in self._cand_backoff.values() if ra > now]
                    wait_s = max(0.5, min(30.0, min(next_bo))) if next_bo else 30.0
            except asyncio.CancelledError:
                return
            except Exception as exc:
                _LOGGER.debug("GATT manager loop error: %s", exc)
                wait_s = 2.0

    async def wait_for_gatt_ready(
        self,
        timeout: float = 12.0,
        *,
        prefer_mac: str = "",
        fail_fast_if_empty: bool = False,
    ) -> bool:
        """Wait for (or actively establish) a `0x1828` GATT Proxy session within `timeout`."""
        deadline = time.monotonic() + max(0.25, float(timeout))
        pref = prefer_mac.strip().upper()
        tried_fallback = False
        while True:
            rem = deadline - time.monotonic()
            if rem <= 0.0:
                break
            if self.has_active_gatt:
                return True
            if self._session is not None:
                self._clear_session(proxy_key=self._session.proxy_key, notify=True)
            now = time.monotonic()
            cand = self.select_best_candidate(now=now, ignore_backoff=False, prefer_mac=pref)
            if cand is None and not tried_fallback:
                cand = self.select_best_candidate(now=now, ignore_backoff=True, prefer_mac=pref)
                tried_fallback = cand is not None
            if cand is None and fail_fast_if_empty:
                return False
            if cand is not None:
                rem = deadline - time.monotonic()
                if rem <= 0.15:
                    break
                try:
                    ok = await asyncio.wait_for(self.connect_gatt_candidate(cand, timeout=rem), timeout=rem)
                except TimeoutError:
                    ok = False
                if ok:
                    return True
            sleep_s = min(0.35, max(0.0, deadline - time.monotonic()))
            if sleep_s <= 0.0:
                break
            wake = self._gatt_wake
            if wake is not None and not wake.is_set():
                with contextlib.suppress(TimeoutError):
                    await asyncio.wait_for(wake.wait(), timeout=sleep_s)
            else:
                await asyncio.sleep(min(sleep_s, 0.05))
        return self.has_active_gatt

    @staticmethod
    def _find_cccd_handle(ch: Any) -> int:
        cccd = int(getattr(ch, "cccd_handle", 0) or 0)
        if cccd > 0:
            return cccd
        for d in getattr(ch, "descriptors", ()) or ():
            du = str(getattr(d, "uuid", "") or "").lower()
            if du.startswith("00002902-") or du in ("2902", "0x2902"):
                return int(getattr(d, "handle", 0) or 0)
        return 0

    @classmethod
    def _resolve_gatt_handles(
        cls, services: list[Any], svc_uuid: str, in_uuid: str, out_uuid: str
    ) -> tuple[int, int, int]:
        h_in = 0
        h_out = 0
        cccd_out = 0
        for svc in services:
            if svc.uuid.lower() == svc_uuid:
                for ch in svc.characteristics:
                    u = ch.uuid.lower()
                    if u == in_uuid:
                        h_in = ch.handle
                    elif u == out_uuid:
                        h_out = ch.handle
                        cccd_out = cls._find_cccd_handle(ch)
        return h_in, h_out, cccd_out

    @staticmethod
    async def _enable_gatt_notify(
        client: EspHomeProxyClient,
        addr_int: int,
        h_out: int,
        cccd_out: int,
        *,
        mac: str,
        label: str,
        notify_timeout: float,
        cccd_timeout: float,
    ) -> None:
        await client.ble_start_notify(addr_int, h_out, enable=True, timeout=notify_timeout)
        # ESPHome v3 REMOTE_CACHING proxies require client-side CCCD 0x2902 write;
        # tolerate missing CCCD or rejected writes after ble_start_notify succeeds.
        if cccd_out and getattr(client, "supports_remote_caching", True):
            try:
                await client.ble_write_descriptor(addr_int, cccd_out, b"\x01\x00", timeout=cccd_timeout)
            except Exception as exc:
                ble_addrs = getattr(client, "ble_connected_addrs", None)
                if ble_addrs is not None and addr_int not in ble_addrs:
                    raise
                _LOGGER.debug(
                    "Ignoring %s CCCD 0x2902 write error on %s handle %d: %s",
                    label,
                    mac,
                    cccd_out,
                    exc,
                )
        elif not cccd_out:
            _LOGGER.debug("%s notify char on %s has no CCCD 0x2902 descriptor; continuing", label, mac)

    async def provision_pb_gatt(
        self,
        ble_mac: str,
        *,
        pri_address: int,
        proxy_key: str = "",
        address_type: int | None = None,
        step_timeout: float = 10.0,
        resolve_address: Callable[[int, int], int] | None = None,
    ) -> ProvisioningResult:
        """Provision a standard SIG Mesh `0x1827` PB-GATT device via an online ESPHome proxy."""
        if not self.mesh.keys_ready:
            raise ProvisioningError("Mesh NetKey / AppKey 未就绪，请先生成本地离线密钥或导入密钥")
        mac = ble_mac.strip().upper()
        if not mac:
            raise ProvisioningError("BLE MAC 不能为空")
        addr_int = mac_str_to_int(mac)

        async with self._prov_lock:
            self._provisioning = True
            try:
                seen = self._nearby_unprov_sig.get(mac)
                chosen_key = proxy_key.strip() or (str(seen.get("proxy") or "") if seen else "")
                atype = int(address_type) if address_type is not None else (int(seen.get("address_type", 0)) if seen else 0)

                candidates: list[tuple[str, EspHomeProxyClient]] = []
                seen_pks: set[str] = set()
                if chosen_key:
                    cl0 = self._clients.get(chosen_key)
                    if cl0 is not None and cl0.connected and self._client_slot_tier(cl0) > 0:
                        candidates.append((chosen_key, cl0))
                        seen_pks.add(chosen_key)
                rssi_map = self._resolve_device_rssi_map(target_mac=mac)
                now_pb = time.monotonic()
                ranked = sorted(
                    (
                        (
                            self._client_slot_tier(cl),
                            (
                                float(rssi_map[k].ema_rssi)
                                if (rssi_map and k in rssi_map and (now_pb - rssi_map[k].last_seen) <= _DEVICE_RSSI_TTL_S)
                                else -95.0
                            ),
                            cl.connections_free,
                            k,
                            cl,
                        )
                        for k, cl in self._clients.items()
                        if k not in seen_pks and cl.connected and self._client_slot_tier(cl) > 0
                    ),
                    key=lambda x: (x[0], x[1], x[2]),
                    reverse=True,
                )
                for _t, _r, _f, k, cl in ranked[:3]:
                    candidates.append((k, cl))
                if not candidates:
                    raise ProvisioningError("当前没有在线且有空闲 BLE 连接槽的 ESPHome 蓝牙代理")

                sel_key = ""
                sel_client: EspHomeProxyClient | None = None
                mtu = 23
                h_in = 0
                h_out = 0
                cccd_out = 0
                q: asyncio.Queue[bytes] = asyncio.Queue(maxsize=32)
                last_exc: Exception | None = None

                # Hold _connect_lock strictly for connect + GATT service discovery across top ranked proxies.
                for idx, (cand_key, cand_client) in enumerate(candidates[:3]):
                    async with self._connect_lock:
                        ble_ok = False
                        try:
                            mtu = await cand_client.ble_connect(addr_int, address_type=atype, timeout=15.0)
                            ble_ok = True
                            services = await cand_client.ble_get_services(addr_int, timeout=10.0)
                            h_in, h_out, cccd_out = self._resolve_gatt_handles(
                                services, GATT_PROV_SERVICE_UUID, GATT_PROV_DATA_IN_UUID, GATT_PROV_DATA_OUT_UUID
                            )
                            if not h_in or not h_out:
                                raise ProvisioningError(
                                    "该设备未暴露标准 SIG Mesh PB-GATT (0x1827 / 0x2ADB / 0x2ADC) 服务；"
                                    "如果是小米原厂 Mesh 设备，请先用米家 App / XiaomiHub 入网后再导入密钥"
                                )
                            sel_key, sel_client = cand_key, cand_client
                            break
                        except asyncio.CancelledError:
                            if ble_ok:
                                with contextlib.suppress(BaseException):
                                    await finish_cleanup(cand_client.ble_disconnect(addr_int), grace=2.0)
                            raise
                        except Exception as exc:
                            last_exc = exc
                            if ble_ok:
                                with contextlib.suppress(BaseException):
                                    await finish_cleanup(cand_client.ble_disconnect(addr_int), grace=2.0)
                            if isinstance(exc, ProvisioningError) and idx == len(candidates[:3]) - 1:
                                raise
                if sel_client is None:
                    assert last_exc is not None
                    if isinstance(last_exc, ProvisioningError):
                        raise last_exc
                    raise ProvisioningError(f"PB-GATT 连接失败: {last_exc}") from last_exc

                try:
                    self._prov_hook = (sel_key, addr_int, h_out, q, make_prov_sar_assembler())
                    await self._enable_gatt_notify(
                        sel_client,
                        addr_int,
                        h_out,
                        cccd_out,
                        mac=mac,
                        label="PB-GATT 0x2ADC",
                        notify_timeout=6.0,
                        cccd_timeout=4.0,
                    )
                    eff_mtu = max(23, int(mtu or 23))

                    async def _write_pdu(pdu: bytes) -> None:
                        chunks = frame_prov_pdu(pdu, mtu=eff_mtu)
                        for c_idx, chunk in enumerate(chunks):
                            if c_idx > 0 and chunks[c_idx - 1] and (chunks[c_idx - 1][0] >> 6) in (1, 2):
                                await asyncio.sleep(0.012)
                            await sel_client.ble_write_gatt(addr_int, h_in, chunk, response=False)

                    async def _recv_pdu(tmo: float) -> bytes:
                        try:
                            data = await asyncio.wait_for(q.get(), timeout=tmo)
                        except TimeoutError as exc:
                            raise ProvisioningError(f"等待设备 PB-GATT 响应超时 ({tmo:.0f}s)") from exc
                        if not data:
                            raise ProvisioningError("配网过程中蓝牙连接意外断开")
                        return data

                    prov = PbGattProvisioner(
                        net_key=self.mesh.net_key,
                        iv_index=self.mesh.iv_index,
                        pri_address=pri_address,
                        flags=0x02 if self.mesh.iv_update_in_progress else 0x00,
                        step_timeout=step_timeout,
                        resolve_address=resolve_address,
                    )
                    res = await prov.run(_write_pdu, _recv_pdu)
                    self._nearby_unprov_sig.pop(mac, None)
                    return res
                finally:
                    self._prov_hook = None
                    with contextlib.suppress(BaseException):
                        await finish_cleanup(sel_client.ble_disconnect(addr_int), grace=3.0)
            finally:
                self._provisioning = False

    async def _setup_gatt_session(
        self,
        client: EspHomeProxyClient,
        cand: ProxyCandidate,
        addr_int: int,
        *,
        use_cache: bool,
        cached_handles: tuple[int, int, int] | None,
        deadline: float,
    ) -> ActiveGattSession | None:
        """Connect, discover/reuse handles, enable notify, and apply Blacklist filter."""
        def _budget(cap: float) -> float:
            rem = deadline - time.monotonic()
            if rem <= 0.2:
                raise TimeoutError("GATT connect budget exhausted")
            return min(cap, rem)

        ble_connected = False
        try:
            mtu = await client.ble_connect(
                addr_int,
                address_type=cand.address_type,
                use_cache=use_cache,
                timeout=_budget(10.0),
            )
            ble_connected = True
            if use_cache and cached_handles is not None:
                h_in, h_out, cccd_out = cached_handles
            else:
                services = await client.ble_get_services(addr_int, timeout=_budget(8.0))
                h_in, h_out, cccd_out = self._resolve_gatt_handles(
                    services, GATT_PROXY_SERVICE_UUID, GATT_PROXY_DATA_IN_UUID, GATT_PROXY_DATA_OUT_UUID
                )
                if not h_in or not h_out:
                    self.last_gatt_error = f"{cand.ble_mac} 缺少 0x1828/0x2ADD/0x2ADE 特征"
                    await client.ble_disconnect(addr_int)
                    return None
                put_lru(self._gatt_handle_cache, cand.ble_mac, (h_in, h_out, cccd_out), limit=_MAX_GATT_HANDLE_CACHE)

            sess = ActiveGattSession(
                proxy_key=cand.proxy_key,
                ble_mac=cand.ble_mac,
                ble_addr_int=addr_int,
                mtu=max(23, mtu),
                handle_data_in=h_in,
                handle_data_out=h_out,
                connected_at=time.monotonic(),
            )
            await self._enable_gatt_notify(
                client,
                addr_int,
                h_out,
                cccd_out,
                mac=cand.ble_mac,
                label="GATT Proxy 0x2ADE",
                notify_timeout=_budget(5.0),
                cccd_timeout=_budget(4.0),
            )

            # Initialize Mesh Proxy Filter to Blacklist (accept all) on 0x2ADD (required for session readiness)
            filter_pdu = self.mesh.build_proxy_set_filter_type_pdu(PROXY_FILTER_BLACKLIST)
            if filter_pdu:
                async with self._proxy_tx_lock(cand.proxy_key):
                    await asyncio.wait_for(
                        client.ble_write_gatt(addr_int, h_in, filter_pdu, response=False),
                        timeout=_budget(4.0),
                    )
            return sess
        except asyncio.CancelledError:
            ble_addrs = getattr(client, "ble_connected_addrs", None)
            if ble_connected or (isinstance(ble_addrs, (set, frozenset)) and addr_int in ble_addrs):
                with contextlib.suppress(BaseException):
                    await finish_cleanup(client.ble_disconnect(addr_int), grace=2.0)
            raise
        except Exception:
            ble_addrs = getattr(client, "ble_connected_addrs", None)
            if ble_connected or (isinstance(ble_addrs, (set, frozenset)) and addr_int in ble_addrs):
                with contextlib.suppress(Exception):
                    await asyncio.wait_for(client.ble_disconnect(addr_int), timeout=1.5)
            raise

    async def connect_gatt_candidate(
        self,
        cand: ProxyCandidate,
        *,
        timeout: float | None = None,
        as_secondary: bool = False,
        replace_primary: bool = False,
    ) -> bool:
        """Establish SIG Mesh GATT Proxy (`0x1828`) session through an ESPHome proxy."""
        budget = 18.0 if timeout is None else max(1.0, float(timeout))
        deadline = time.monotonic() + budget
        async with self._connect_lock:
            if as_secondary:
                existing = self._sessions.get(cand.proxy_key)
                if existing is not None:
                    ex_cl = self._clients.get(existing.proxy_key)
                    if ex_cl is not None and ex_cl.connected:
                        return True
                    self._clear_session(proxy_key=cand.proxy_key, notify=False)
                if len(self._sessions) >= self._max_gatt_sessions:
                    return False
                if any(s.ble_mac == cand.ble_mac for s in self.active_sessions):
                    return False
            elif self._session is not None and not replace_primary:
                cur_cl = self._clients.get(self._session.proxy_key)
                if cur_cl is not None and cur_cl.connected:
                    return True
                self._clear_session(proxy_key=self._session.proxy_key, notify=True)
            client = self._clients.get(cand.proxy_key)
            conn_gen = self._client_generations.get(cand.proxy_key)
            if client is None or not client.connected or self._client_slot_tier(client) <= 0:
                return False

            breaker = self._breaker_for(cand.proxy_key)
            health = self._health_for(cand.proxy_key)
            if not breaker.acquire():
                return False

            addr_int = mac_str_to_int(cand.ble_mac)
            cached = self._gatt_handle_cache.get(cand.ble_mac)
            can_use_cache = bool(
                cached is not None and cached[2] > 0 and getattr(client, "supports_remote_caching", False)
            )
            try:
                async def _attempt_setup(use_cache_flag: bool) -> ActiveGattSession | None:
                    return await self._setup_gatt_session(
                        client,
                        cand,
                        addr_int,
                        use_cache=use_cache_flag,
                        cached_handles=cached if use_cache_flag else None,
                        deadline=deadline,
                    )

                sess: ActiveGattSession | None = None
                try:
                    sess = await _attempt_setup(can_use_cache)
                except EspHomeApiError as exc:
                    if can_use_cache:
                        self._gatt_handle_cache.pop(cand.ble_mac, None)
                    stale = _is_stale_gatt_connect_error(exc, client) and (
                        (deadline - time.monotonic()) > (_STALE_GATT_RETRY_DELAY_S + 0.25)
                    )
                    if stale:
                        _LOGGER.debug(
                            "Stale GATT connect error on %s -> %s (%s); disconnecting and retrying once",
                            cand.proxy_key,
                            cand.ble_mac,
                            exc,
                        )
                        with contextlib.suppress(Exception):
                            await client.ble_disconnect(addr_int)
                        await asyncio.sleep(_STALE_GATT_RETRY_DELAY_S)
                    if can_use_cache or stale:
                        sess = await _attempt_setup(False)
                    else:
                        raise

                if sess is None:
                    self._record_cand_failure(cand.proxy_key, cand.ble_mac)
                    health.record_outcome(False)
                    breaker.record_failure()
                    return False

                ble_addrs = getattr(client, "ble_connected_addrs", None)
                if not client.connected or (ble_addrs is not None and addr_int not in ble_addrs):
                    if client.connected and hasattr(client, "ble_disconnect"):
                        with contextlib.suppress(Exception):
                            await asyncio.wait_for(client.ble_disconnect(addr_int), timeout=2.0)
                    self._record_cand_failure(cand.proxy_key, cand.ble_mac)
                    health.record_outcome(False)
                    breaker.record_failure()
                    return False

                if not self._owns_client(cand.proxy_key, client, conn_gen):
                    if client.connected and hasattr(client, "ble_disconnect"):
                        with contextlib.suppress(Exception):
                            await asyncio.wait_for(client.ble_disconnect(addr_int), timeout=2.0)
                    return False

                prev_primary = self._session if (replace_primary and self._session is not None and self._session.proxy_key != cand.proxy_key) else None
                prev_sess = self._sessions.get(cand.proxy_key)
                if prev_sess is not None and prev_sess.ble_addr_int != sess.ble_addr_int:
                    with contextlib.suppress(Exception):
                        await asyncio.wait_for(client.ble_disconnect(prev_sess.ble_addr_int), timeout=2.0)
                sess.rssi = cand.rssi
                sess.ema_rssi = cand.ema_rssi if cand.ema_rssi is not None else float(cand.rssi)
                sess.generation = conn_gen or 0
                self._sessions[cand.proxy_key] = sess
                if conn_gen is not None:
                    self._session_generations[cand.proxy_key] = conn_gen
                else:
                    self._session_generations.pop(cand.proxy_key, None)
                became_primary = (self._session is None) or replace_primary
                if became_primary:
                    self._session = sess
                    self._primary_key = sess.proxy_key
                if prev_primary is not None:
                    self._sessions.pop(prev_primary.proxy_key, None)
                    prev_cl = self._clients.get(prev_primary.proxy_key)
                    if prev_cl is not None and prev_cl.connected and hasattr(prev_cl, "ble_disconnect"):
                        self._spawn_bg(
                            asyncio.wait_for(prev_cl.ble_disconnect(prev_primary.ble_addr_int), timeout=2.0),
                            name=f"gatt_roam_disc_{prev_primary.proxy_key}",
                        )
                self._clear_cand_failure(cand.proxy_key, cand.ble_mac)
                health.record_outcome(True)
                breaker.record_success()
                self.last_gatt_error = ""
                _LOGGER.info(
                    "Mesh GATT Proxy %s ready via %s -> %s (RSSI %d dBm, MTU %d)",
                    "secondary" if not became_primary else "primary",
                    cand.proxy_key,
                    cand.ble_mac,
                    cand.rssi,
                    sess.mtu,
                )
                if became_primary and self._on_gatt_connected is not None:
                    with contextlib.suppress(Exception):
                        self._on_gatt_connected(sess)
                return True
            except asyncio.CancelledError:
                ble_addrs = getattr(client, "ble_connected_addrs", None)
                if client.connected and isinstance(ble_addrs, (set, frozenset)) and addr_int in ble_addrs:
                    self._spawn_bg(
                        asyncio.wait_for(client.ble_disconnect(addr_int), timeout=1.5),
                        name=f"gatt_cancel_disc_{cand.proxy_key}",
                    )
                self._clear_session(proxy_key=cand.proxy_key, notify=False)
                breaker.release()
                raise
            except (TimeoutError, EspHomeApiError, Exception) as exc:
                ble_addrs = getattr(client, "ble_connected_addrs", None)
                if client.connected and isinstance(ble_addrs, (set, frozenset)) and addr_int in ble_addrs:
                    with contextlib.suppress(Exception):
                        await asyncio.wait_for(client.ble_disconnect(addr_int), timeout=1.5)
                self.last_gatt_error = f"{cand.proxy_key} -> {cand.ble_mac}: {exc}"
                _LOGGER.warning("GATT Proxy connect failed (%s -> %s): %s", cand.proxy_key, cand.ble_mac, exc)
                self._clear_session(proxy_key=cand.proxy_key, notify=False)
                self._record_cand_failure(cand.proxy_key, cand.ble_mac)
                health.record_outcome(False)
                breaker.record_failure()
                return False

    async def _write_gatt_pdus_locked(self, sess: ActiveGattSession, client: EspHomeProxyClient, net_pdus: list[bytes]) -> None:
        first = True
        for net_pdu in net_pdus:
            for chunk in sar_encode(PROXY_MSG_NETWORK, net_pdu, mtu=sess.mtu):
                if not first:
                    await asyncio.sleep(0.012)
                first = False
                await asyncio.wait_for(
                    client.ble_write_gatt(
                        sess.ble_addr_int,
                        sess.handle_data_in,
                        chunk,
                        response=False,
                    ),
                    timeout=5.0,
                )
        sess.last_tx_at = time.monotonic()

    def _resolve_device_rssi_map(
        self, *, target_did: str = "", target_mac: str = ""
    ) -> dict[str, ProxyRssiSample] | None:
        did = target_did.strip()
        mac = target_mac.strip().upper()
        if did and did in self._device_proxy_rssi:
            return self._device_proxy_rssi[did]
        if mac:
            if mac in self._device_proxy_rssi:
                return self._device_proxy_rssi[mac]
            dev = self.mesh.devices_by_mac.get(mac)
            if dev is not None and dev.did in self._device_proxy_rssi:
                return self._device_proxy_rssi[dev.did]
        if did:
            dev = self.mesh.devices_by_did.get(did)
            if dev is not None and dev.mac:
                dmac = dev.mac.strip().upper()
                if dmac in self._device_proxy_rssi:
                    return self._device_proxy_rssi[dmac]
        return None

    def resolve_device_proxy_assignment(
        self,
        *,
        target_did: str = "",
        target_mac: str = "",
        require_adv_tx: bool = False,
        now: float | None = None,
    ) -> tuple[str, str]:
        """Compute Xiaomi Central-style `(owner_proxy, backup_proxy)` with 6 dB hysteresis."""
        akey = target_did.strip() or target_mac.strip().upper()
        dev_rssi_map = self._resolve_device_rssi_map(target_did=target_did, target_mac=target_mac)
        if not akey or not dev_rssi_map:
            return ("", "")

        t = time.monotonic() if now is None else now
        assign_counts: dict[str, int] = {}
        for dkey, prev_aff in self._device_affinity.items():
            if dkey != akey and prev_aff.owner_proxy:
                assign_counts[prev_aff.owner_proxy] = assign_counts.get(prev_aff.owner_proxy, 0) + 1
        scored: list[tuple[int, float, float, str]] = []
        by_proxy: dict[str, tuple[int, float, float]] = {}
        for k, cl in self._clients.items():
            if not getattr(cl, "connected", False):
                continue
            if require_adv_tx and not getattr(cl, "supports_adv_tx", False):
                continue
            sample = dev_rssi_map.get(k)
            if sample is None or (t - sample.last_seen) > _AFFINITY_STALE_S:
                continue
            br = self._breakers.get(k)
            br_tier = 2 if (br is None or br.healthy) else (1 if br.state is BreakerState.HALF_OPEN else 0)
            health = self._proxy_health.get(k)
            sr = health.success_rate if health is not None else 0.75
            rtt = self._effective_rtt(k, cl)
            rtt_pen = min(float(rtt), 200.0) * 0.05 if isinstance(rtt, (int, float)) else 0.0
            ack_ms = health.ema_ack_ms if health is not None else None
            ack_pen = min(float(ack_ms), 2500.0) * 0.004 if isinstance(ack_ms, (int, float)) else 0.0
            extra_assigned = max(0, assign_counts.get(k, 0) - _LOAD_BALANCE_SOFT_CAP)
            load_pen = min(_LOAD_BALANCE_MAX_PENALTY_DB, extra_assigned * _LOAD_BALANCE_PENALTY_DB)
            comp = float(sample.ema_rssi) + (sr - 0.5) * 10.0 - rtt_pen - ack_pen - load_pen
            scored.append((br_tier, comp, float(sample.ema_rssi), k))
            by_proxy[k] = (br_tier, comp, float(sample.ema_rssi))

        if not scored:
            return ("", "")
        scored.sort(key=lambda item: (item[0], item[1]), reverse=True)
        top_tier, top_comp, top_rssi, top_pk = scored[0]

        prev = self._device_affinity.get(akey)
        owner = top_pk
        owner_rssi = top_rssi
        assigned_at = t
        if prev is not None and prev.owner_proxy in by_proxy:
            o_tier, o_comp, o_rssi = by_proxy[prev.owner_proxy]
            if (
                prev.owner_proxy == top_pk
                or (
                    o_tier >= top_tier
                    and o_tier >= 2
                    and (
                        (t - prev.assigned_at) < _AFFINITY_COOLDOWN_S
                        or top_comp < (o_comp + _AFFINITY_HYSTERESIS_DB)
                    )
                )
            ):
                owner = prev.owner_proxy
                owner_rssi = o_rssi
                assigned_at = prev.assigned_at

        backup = next((pk for _tier, _c, _r, pk in scored if pk != owner), "")
        if require_adv_tx and prev is not None and prev.owner_proxy != owner:
            prev_cl = self._clients.get(prev.owner_proxy)
            if prev_cl is not None and prev_cl.connected and not getattr(prev_cl, "supports_adv_tx", False):
                # Do not clobber healthy GATT affinity during ADV-only TX fallback lookups
                return (owner, backup)
        if prev is not None and prev.owner_proxy == owner:
            prev.backup_proxy = backup
            prev.owner_rssi = owner_rssi
            prev.assigned_at = assigned_at
            self._device_affinity.move_to_end(akey)
        else:
            put_lru(
                self._device_affinity,
                akey,
                DeviceProxyAffinity(
                    owner_proxy=owner,
                    backup_proxy=backup,
                    owner_rssi=owner_rssi,
                    assigned_at=assigned_at,
                    preferred_bearer=prev.preferred_bearer if prev is not None else "",
                    ema_ack_ms=prev.ema_ack_ms if prev is not None else None,
                ),
                limit=_MAX_AFFINITY_ENTRIES,
            )
        return (owner, backup)

    def record_device_ack(
        self,
        target_did: str,
        latency_ms: float,
        *,
        proxy_key: str = "",
        bearer: str = "",
    ) -> None:
        """Record real end-to-end command ACK RTT onto proxy and device affinity."""
        if not math.isfinite(latency_ms):
            return
        val = max(1.0, min(10000.0, float(latency_ms)))
        akey = target_did.strip()
        pk = proxy_key.strip()
        eff_bearer = bearer
        if not pk and akey:
            last_tx = self._last_tx_proxy.pop(akey, None)
            if last_tx is not None:
                pk = last_tx[0]
                if not eff_bearer:
                    eff_bearer = last_tx[1]
        if pk and pk not in self._configs and pk not in self._clients:
            matched_pk = ""
            for ck, cl in self._clients.items():
                if getattr(cl, "name", None) == pk:
                    matched_pk = ck
                    break
            if not matched_pk:
                pk_upper = pk.upper()
                for s in self.active_sessions:
                    if s.ble_mac.upper() == pk_upper:
                        matched_pk = s.proxy_key
                        break
            if not matched_pk and akey:
                existing_aff = self._device_affinity.get(akey)
                if existing_aff is not None and existing_aff.owner_proxy:
                    matched_pk = existing_aff.owner_proxy
            pk = matched_pk
        if pk and (pk in self._configs or pk in self._clients):
            self._health_for(pk).record_ack_latency(val)
        if not akey:
            return
        aff = self._device_affinity.get(akey)
        if aff is None:
            if not pk:
                return
            aff = DeviceProxyAffinity(owner_proxy=pk, assigned_at=time.monotonic())
            put_lru(self._device_affinity, akey, aff, limit=_MAX_AFFINITY_ENTRIES)
        else:
            self._device_affinity.move_to_end(akey)
        aff.ema_ack_ms = val if aff.ema_ack_ms is None else (1.0 - _RSSI_EWMA_ALPHA) * aff.ema_ack_ms + _RSSI_EWMA_ALPHA * val
        aff.last_ack_at = time.monotonic()
        if eff_bearer:
            aff.preferred_bearer = eff_bearer

    def device_assignments_snapshot(self, now: float | None = None) -> dict[str, dict[str, Any]]:
        t = time.monotonic() if now is None else now
        out: dict[str, dict[str, Any]] = {}
        for akey, aff in self._device_affinity.items():
            out[akey] = {
                "owner_proxy": aff.owner_proxy,
                "backup_proxy": aff.backup_proxy,
                "owner_rssi": round(aff.owner_rssi, 1),
                "preferred_bearer": aff.preferred_bearer,
                "ema_ack_ms": round(aff.ema_ack_ms, 1) if aff.ema_ack_ms is not None else None,
                "age_s": round(max(0.0, t - aff.assigned_at), 1) if aff.assigned_at > 0 else None,
            }
        return out

    def _select_ordered_gatt_sessions(
        self, *, target_did: str = "", target_mac: str = ""
    ) -> list[tuple[ActiveGattSession, EspHomeProxyClient]]:
        """Rank all live GATT sessions by direct MAC hit, assigned owner proxy, and per-device RSSI."""
        sessions = self.active_sessions
        if not sessions:
            return []
        norm_mac = target_mac.strip().upper()
        if not norm_mac and target_did:
            dev = self.mesh.devices_by_did.get(target_did.strip())
            if dev is not None and dev.mac:
                norm_mac = dev.mac.strip().upper()
        owner_proxy, _backup = self.resolve_device_proxy_assignment(target_did=target_did, target_mac=norm_mac)
        dev_rssi_map = self._resolve_device_rssi_map(target_did=target_did, target_mac=norm_mac)
        now = time.monotonic()
        ranked: list[tuple[int, int, float, ActiveGattSession, EspHomeProxyClient]] = []
        for sess in sessions:
            cl = self._clients.get(sess.proxy_key)
            if cl is None or not cl.connected:
                continue
            direct_hit = 1 if (norm_mac and sess.ble_mac == norm_mac) else 0
            owner_hit = 1 if (owner_proxy and sess.proxy_key == owner_proxy) else 0
            health = self._proxy_health.get(sess.proxy_key)
            sr = health.success_rate if health is not None else 0.75
            rtt = self._effective_rtt(sess.proxy_key, cl)
            rtt_pen = min(float(rtt), 200.0) * 0.05 if isinstance(rtt, (int, float)) else 0.0
            ack_ms = health.ema_ack_ms if health is not None else None
            ack_pen = min(float(ack_ms), 2500.0) * 0.004 if isinstance(ack_ms, (int, float)) else 0.0
            target_rssi = float(sess.ema_rssi)
            if dev_rssi_map is not None:
                sample = dev_rssi_map.get(sess.proxy_key)
                if sample is not None and (now - sample.last_seen) <= _DEVICE_RSSI_TTL_S:
                    target_rssi = float(sample.ema_rssi)
            score = target_rssi + (sr - 0.5) * 16.0 - rtt_pen - ack_pen
            ranked.append((direct_hit, owner_hit, score, sess, cl))
        ranked.sort(key=lambda item: (item[0], item[1], item[2]), reverse=True)
        return [(s, cl) for _d, _o, _sc, s, cl in ranked]

    def _select_adv_tx_clients(
        self, *, target_did: str = "", target_mac: str = "", retry_attempt: int = 0
    ) -> list[tuple[str, EspHomeProxyClient]]:
        """Select up to `_MAX_CONCURRENT_ADV_PROXIES` healthiest ADV-capable connected proxies."""
        now = time.monotonic()
        cluster_pri, cluster_sec = self.elect_cluster_roles(now=now)
        dev_rssi_map = self._resolve_device_rssi_map(target_did=target_did, target_mac=target_mac)
        owner_proxy, backup_proxy = self.resolve_device_proxy_assignment(
            target_did=target_did, target_mac=target_mac, require_adv_tx=True, now=now
        )
        untargeted = (not target_did and not target_mac) or dev_rssi_map is None
        ranked: list[tuple[int, float, str, EspHomeProxyClient]] = []
        for k, cl in list(self._clients.items()):
            if not (cl.connected and getattr(cl, "supports_adv_tx", False)):
                continue
            br = self._breakers.get(k)
            br_tier = 2 if (br is None or br.healthy) else (1 if br.state is BreakerState.HALF_OPEN else 0)
            health = self._proxy_health.get(k)
            sr = health.success_rate if health is not None else 0.75
            rtt = self._effective_rtt(k, cl)
            rtt_pen = min(float(rtt), 200.0) * 0.05 if isinstance(rtt, (int, float)) else 0.0
            ack_ms = health.ema_ack_ms if health is not None else None
            ack_pen = min(float(ack_ms), 2500.0) * 0.004 if isinstance(ack_ms, (int, float)) else 0.0
            score = sr * 20.0 - rtt_pen - ack_pen
            if dev_rssi_map is not None:
                sample = dev_rssi_map.get(k)
                target_rssi = (
                    sample.ema_rssi
                    if (sample is not None and (now - sample.last_seen) <= _DEVICE_RSSI_TTL_S)
                    else -105.0
                )
                score += target_rssi
            if untargeted:
                if k == cluster_pri:
                    score += 14.0 if retry_attempt == 0 else 4.0
                elif k == cluster_sec:
                    score += 14.0 if retry_attempt > 0 else 10.0
            elif retry_attempt == 0 and owner_proxy and k == owner_proxy:
                score += 4.0
            elif retry_attempt > 0 and backup_proxy and k == backup_proxy:
                score += 10.0
            ranked.append((br_tier, score, k, cl))
        ranked.sort(key=lambda item: (item[0], item[1]), reverse=True)
        return [(k, cl) for _, _, k, cl in ranked[:_MAX_CONCURRENT_ADV_PROXIES]]

    def _fail_gatt_tx(
        self,
        sess: ActiveGattSession,
        client: EspHomeProxyClient,
        label: str,
        exc: Exception,
        *,
        record_health: bool,
    ) -> None:
        is_current = self._sessions.get(sess.proxy_key) is sess or self._session is sess
        self.last_gatt_error = f"{label}: {exc}"
        if is_current:
            self._clear_session(proxy_key=sess.proxy_key, notify=True)
        self._record_cand_failure(sess.proxy_key, sess.ble_mac)
        if record_health:
            self._health_for(sess.proxy_key).record_gatt_tx(False)
            self._breaker_for(sess.proxy_key).record_failure()
        if is_current and hasattr(client, "ble_disconnect"):
            self._spawn_bg(client.ble_disconnect(sess.ble_addr_int), name=f"ble-disc-{sess.ble_mac}")

    async def _dispatch_adv_tx(
        self,
        net_pdus: list[bytes],
        *,
        target_did: str = "",
        target_mac: str = "",
        retry_attempt: int = 0,
    ) -> str | None:
        adv_targets = self._select_adv_tx_clients(
            target_did=target_did, target_mac=target_mac, retry_attempt=retry_attempt
        )
        if not adv_targets:
            return None

        async def _send_one_adv(pk: str, cl: EspHomeProxyClient, delay_s: float = 0.0) -> tuple[str, str] | None:
            try:
                if delay_s > 0.0:
                    await asyncio.sleep(delay_s)
                ok_any = False
                if len(net_pdus) == 1:
                    ok_any = bool(await asyncio.wait_for(cl.send_adv_mesh_pdu(net_pdus[0]), timeout=4.0))
                elif isinstance(cl, EspHomeProxyClient):
                    ok_any = bool(await asyncio.wait_for(cl.send_adv_mesh_pdu(net_pdus), timeout=4.0))
                else:
                    for net_pdu in net_pdus:
                        if await asyncio.wait_for(cl.send_adv_mesh_pdu(net_pdu), timeout=4.0):
                            ok_any = True
                if ok_any:
                    self._health_for(pk).record_adv_tx(True)
                    return (pk, cl.name)
                self._health_for(pk).record_adv_tx(False)
                return None
            except Exception as exc:
                self._health_for(pk).record_adv_tx(False)
                self._breaker_for(pk).record_failure()
                _LOGGER.warning("ESPHome ADV TX failed on %s: %s", cl.name, exc)
                return None

        tdid = target_did.strip()
        if len(adv_targets) == 1:
            hit = await _send_one_adv(*adv_targets[0])
            if hit is not None:
                hit_pk, hit_name = hit
                if tdid:
                    put_lru(self._last_tx_proxy, tdid, (hit_pk, "adv_0x2a"), 512)
                    put_lru(self._tx_diag_history, tdid, (hit_pk, "adv_0x2a"), 512)
                self.mesh_tx_total += len(net_pdus)
                return f"adv_0x2a({hit_name})"
            return None

        tasks = [
            asyncio.create_task(_send_one_adv(k, c, idx * _CO_TX_STAGGER_S))
            for idx, (k, c) in enumerate(adv_targets)
        ]
        pending: set[asyncio.Task[tuple[str, str] | None]] = set(tasks)
        adv_pairs: list[tuple[str, str]] = []
        try:
            while pending:
                tmo = _ADV_CO_TX_GRACE_S if adv_pairs else None
                done, pending = await asyncio.wait(pending, timeout=tmo, return_when=asyncio.FIRST_COMPLETED)
                if not done:
                    break
                for t in done:
                    with contextlib.suppress(BaseException):
                        res = t.result()
                        if res is not None:
                            adv_pairs.append(res)
        except asyncio.CancelledError:
            for t in pending:
                t.cancel()
            if pending:
                with contextlib.suppress(BaseException):
                    await asyncio.gather(*pending, return_exceptions=True)
            raise
        if pending:
            async def _drain_stragglers(rem: set[asyncio.Task[tuple[str, str] | None]]) -> None:
                await asyncio.gather(*rem, return_exceptions=True)

            self._spawn_bg(_drain_stragglers(pending), name="adv-tx-straggler")
        if adv_pairs:
            if tdid:
                put_lru(self._last_tx_proxy, tdid, (adv_pairs[0][0], "adv_0x2a"), 512)
                put_lru(self._tx_diag_history, tdid, (adv_pairs[0][0], "adv_0x2a"), 512)
            self.mesh_tx_total += len(net_pdus)
            return f"adv_0x2a({','.join(name for _, name in adv_pairs)})"
        return None

    async def send_mesh_pdus_detailed(
        self,
        net_pdus: list[bytes],
        *,
        prefer_adv_fallback: bool = True,
        target_did: str = "",
        target_mac: str = "",
        prefer_bearer: str = "",
        retry_attempt: int = 0,
    ) -> tuple[bool, str, str]:
        """Transmit encrypted Mesh Network PDUs; returns `(sent, bearer, detail)`."""
        if not net_pdus:
            return False, "none", "无法构造加密 Mesh 指令包（请检查密钥与设备地址）"

        sent_via: list[str] = []

        async def _try_gatt_tx() -> None:
            failed_cand: tuple[str, str] | None = None
            failed_list: list[tuple[ActiveGattSession, EspHomeProxyClient, Exception]] = []
            for sess, client in self._select_ordered_gatt_sessions(target_did=target_did, target_mac=target_mac):
                try:
                    async with self._proxy_tx_lock(sess.proxy_key):
                        if self._sessions.get(sess.proxy_key) is not sess and self._session is not sess:
                            continue
                        await self._write_gatt_pdus_locked(sess, client, net_pdus)
                        self.mesh_tx_total += len(net_pdus)
                        self._health_for(sess.proxy_key).record_gatt_tx(True)
                        if target_did:
                            put_lru(self._last_tx_proxy, target_did.strip(), (sess.proxy_key, "gatt_proxy"), 512)
                            put_lru(self._tx_diag_history, target_did.strip(), (sess.proxy_key, "gatt_proxy"), 512)
                        sent_via.append(f"gatt_proxy({sess.ble_mac})")
                        break
                except Exception as exc:
                    _LOGGER.warning("GATT Proxy write failed: %s", exc)
                    failed_cand = (sess.proxy_key, sess.ble_mac)
                    failed_list.append((sess, client, exc))
            for f_sess, f_client, f_exc in failed_list:
                self._fail_gatt_tx(f_sess, f_client, "GATT 写入失败", f_exc, record_health=True)
            if not sent_via:
                for sess in self.active_sessions:
                    cl = self._clients.get(sess.proxy_key)
                    if cl is None or not cl.connected:
                        self._clear_session(proxy_key=sess.proxy_key, notify=True)

            if not sent_via and failed_cand is not None:
                if prefer_adv_fallback and self.has_adv_tx:
                    self._wake_gatt_manager()
                    return
                alt = self.select_best_candidate(ignore_backoff=False, exclude=failed_cand)
                if alt is not None and await self.connect_gatt_candidate(alt, timeout=4.0):
                    for sess2, cl2 in self._select_ordered_gatt_sessions(target_did=target_did, target_mac=target_mac):
                        try:
                            async with self._proxy_tx_lock(sess2.proxy_key):
                                if self._sessions.get(sess2.proxy_key) is not sess2 and self._session is not sess2:
                                    continue
                                await self._write_gatt_pdus_locked(sess2, cl2, net_pdus)
                                self.mesh_tx_total += len(net_pdus)
                                self._health_for(sess2.proxy_key).record_gatt_tx(True)
                                if target_did:
                                    put_lru(self._last_tx_proxy, target_did.strip(), (sess2.proxy_key, "gatt_proxy"), 512)
                                    put_lru(self._tx_diag_history, target_did.strip(), (sess2.proxy_key, "gatt_proxy"), 512)
                                sent_via.append(f"gatt_proxy({sess2.ble_mac})")
                                return
                        except Exception as exc:
                            self._fail_gatt_tx(sess2, cl2, "GATT 切换写入失败", exc, record_health=False)

        eff_prefer_bearer = prefer_bearer
        if not eff_prefer_bearer and retry_attempt == 0 and target_did:
            aff = self._device_affinity.get(target_did.strip())
            if (
                aff is not None
                and aff.preferred_bearer == "adv_0x2a"
                and prefer_adv_fallback
                and self.has_adv_tx
                and (time.monotonic() - max(aff.assigned_at, aff.last_ack_at)) <= _AFFINITY_STALE_S
            ):
                eff_prefer_bearer = "adv_0x2a"

        if eff_prefer_bearer == "adv_0x2a" and prefer_adv_fallback and self.has_adv_tx:
            adv_detail = await self._dispatch_adv_tx(
                net_pdus, target_did=target_did, target_mac=target_mac, retry_attempt=retry_attempt
            )
            if adv_detail:
                sent_via.append(adv_detail)
            else:
                await _try_gatt_tx()
        else:
            await _try_gatt_tx()
            if not sent_via and prefer_adv_fallback:
                adv_detail = await self._dispatch_adv_tx(
                    net_pdus, target_did=target_did, target_mac=target_mac, retry_attempt=retry_attempt
                )
                if adv_detail:
                    sent_via.append(adv_detail)

        if sent_via:
            bearer = "gatt_proxy" if sent_via[0].startswith("gatt_proxy") else "adv_0x2a"
            return True, bearer, " + ".join(sent_via)
        return (
            False,
            "none",
            "当前无可用下行通道：未连上 0x1828 GATT Proxy 节点，且 ESP32 未启用 xiaomi_mesh_adv (0x2A TX)",
        )

    async def send_mesh_pdus(
        self,
        net_pdus: list[bytes],
        *,
        prefer_adv_fallback: bool = True,
        target_did: str = "",
        target_mac: str = "",
        prefer_bearer: str = "",
        retry_attempt: int = 0,
    ) -> bool:
        """Transmit encrypted Mesh Network PDUs via GATT Proxy `0x2ADD` or optional `0x2A` ADV TX."""
        ok, _bearer, _detail = await self.send_mesh_pdus_detailed(
            net_pdus,
            prefer_adv_fallback=prefer_adv_fallback,
            target_did=target_did,
            target_mac=target_mac,
            prefer_bearer=prefer_bearer,
            retry_attempt=retry_attempt,
        )
        return ok

    async def run_tx_self_test(
        self,
        *,
        proxy_key: str = "",
        target_did: str = "",
        timeout: float = 2.5,
    ) -> dict[str, Any]:
        """Run a live TX diagnostic across Ping RTT, `send_mesh_pdu`, 0x2A RF loopback, and optional device ACK."""
        chosen_key = proxy_key.strip()
        client: EspHomeProxyClient | None = None
        if chosen_key:
            client = self._clients.get(chosen_key)
        else:
            adv_ranked = self._select_adv_tx_clients(target_did=target_did)
            if adv_ranked:
                chosen_key, client = adv_ranked[0]
            elif self._session is not None and self._session.proxy_key in self._clients:
                chosen_key = self._session.proxy_key
                client = self._clients.get(chosen_key)
            else:
                for k, cl in self._clients.items():
                    if getattr(cl, "connected", False):
                        chosen_key, client = k, cl
                        break

        if client is None or not getattr(client, "connected", False):
            return {
                "ok": False,
                "proxy": chosen_key,
                "proxy_name": chosen_key,
                "ping_ok": False,
                "rtt_ms": None,
                "supports_adv_tx": False,
                "adv_tx_args": [],
                "adv_tx_ok": False,
                "rf_loopback_ok": None,
                "rf_witness_proxy": "",
                "rf_witness_rssi": None,
                "has_gatt_session": self.has_active_gatt,
                "device_ack_ok": None,
                "device_ack_kind": "",
                "device_ack_rtt_ms": None,
                "error": "proxy not connected",
            }

        eff_tmo = max(0.5, float(timeout))
        ping_ok = False
        rtt_ms: float | None = None
        err_msg = ""
        try:
            if hasattr(client, "ping"):
                rtt_ms = await client.ping(timeout=min(eff_tmo, 3.0))
                ping_ok = True
            else:
                rtt_ms = getattr(client, "rtt_ms", None)
                ping_ok = bool(getattr(client, "connected", False))
        except Exception as exc:
            err_msg = f"ping failed: {exc}"

        supports_adv_tx = bool(getattr(client, "supports_adv_tx", False))
        services = getattr(client, "services", None)
        svc = services.get("send_mesh_pdu") if isinstance(services, Mapping) else None
        adv_tx_args = [a[0] for a in getattr(svc, "args", ())] if svc is not None else []

        adv_tx_ok: bool | None = None
        rf_loopback_ok: bool | None = None
        rf_witness_proxy = ""
        rf_witness_rssi: int | None = None

        if supports_adv_tx:
            if self.mesh.keys_ready:
                tx_iv = getattr(self.mesh, "tx_iv_index", self.mesh.iv_index)
                probe_pdu = encrypt_network_pdu(
                    nid=self.mesh.nid,
                    enc_key=self.mesh.enc_key,
                    priv_key=self.mesh.priv_key,
                    iv_index=tx_iv,
                    ctl=True,
                    ttl=0,
                    seq=self.mesh.next_seq(),
                    src=self.mesh.unicast_address,
                    dst=0x0000,
                    transport_pdu=b"\x0a" + os.urandom(4),
                )
            else:
                probe_pdu = b"\x7f" + os.urandom(15)

            peer_online = any(
                k != chosen_key and getattr(cl, "connected", False) for k, cl in self._clients.items()
            )
            fut: asyncio.Future[tuple[str, int, str]] = asyncio.get_running_loop().create_future()
            self._adv_probe_hook[probe_pdu] = (chosen_key, fut)
            try:
                adv_tx_ok = bool(
                    await asyncio.wait_for(client.send_adv_mesh_pdu(probe_pdu), timeout=min(eff_tmo, 4.0))
                )
                self._health_for(chosen_key).record_adv_tx(bool(adv_tx_ok))
                if adv_tx_ok:
                    wait_rf = min(eff_tmo, 1.2) if peer_online else min(eff_tmo, 0.25)
                    try:
                        w_proxy, w_rssi, _w_mac = await asyncio.wait_for(fut, timeout=wait_rf)
                        rf_loopback_ok = True
                        rf_witness_proxy = w_proxy
                        rf_witness_rssi = w_rssi
                    except TimeoutError:
                        rf_loopback_ok = False if peer_online else None
            except Exception as exc:
                adv_tx_ok = False
                self._health_for(chosen_key).record_adv_tx(False)
                if not err_msg:
                    err_msg = f"adv tx failed: {exc}"
            finally:
                self._adv_probe_hook.pop(probe_pdu, None)

        device_ack_ok: bool | None = None
        device_ack_kind = ""
        device_ack_rtt_ms: float | None = None
        did = target_did.strip()
        if did and self.mesh.keys_ready:
            dev = self.mesh.devices_by_did.get(did)
            if dev is not None and dev.pri_address > 0 and not dev.is_group:
                siids = dev.switch_siids() if hasattr(dev, "switch_siids") else []
                probe_siid = siids[0] if siids else 2
                pdus = self.mesh.build_get_property_pdus(did, probe_siid, 1, ttl=7)
                if pdus:
                    wait_task = asyncio.create_task(
                        self.wait_mesh_event("", src=dev.pri_address, timeout=min(eff_tmo, 2.5))
                    )
                    t_ack0 = time.monotonic()
                    try:
                        sent_ok, _bearer, _detail = await self.send_mesh_pdus_detailed(pdus, target_did=did)
                        if sent_ok:
                            evt = await wait_task
                            if evt is not None:
                                device_ack_ok = True
                                device_ack_kind = str(evt.get("kind") or "")
                                device_ack_rtt_ms = round((time.monotonic() - t_ack0) * 1000.0, 2)
                            else:
                                device_ack_ok = False
                        else:
                            device_ack_ok = False
                    finally:
                        if not wait_task.done():
                            wait_task.cancel()
                            with contextlib.suppress(BaseException):
                                await wait_task

        overall_ok = bool(ping_ok and (adv_tx_ok is not False))
        return {
            "ok": overall_ok,
            "proxy": chosen_key,
            "proxy_name": getattr(client, "name", chosen_key),
            "ping_ok": ping_ok,
            "rtt_ms": round(rtt_ms, 2) if isinstance(rtt_ms, (int, float)) else None,
            "supports_adv_tx": supports_adv_tx,
            "adv_tx_args": adv_tx_args,
            "adv_tx_ok": adv_tx_ok,
            "rf_loopback_ok": rf_loopback_ok,
            "rf_witness_proxy": rf_witness_proxy,
            "rf_witness_rssi": rf_witness_rssi,
            "has_gatt_session": self.has_active_gatt,
            "device_ack_ok": device_ack_ok,
            "device_ack_kind": device_ack_kind,
            "device_ack_rtt_ms": device_ack_rtt_ms,
            "error": err_msg,
        }

    def _fresh_nearby(self, store: dict[str, dict], now: float) -> list[dict]:
        cutoff = now - self._nearby_ttl_s
        out: list[dict] = []
        for k, rec in list(store.items()):
            ts = float(rec.get("last_seen", 0.0))
            if ts < cutoff:
                store.pop(k, None)
                continue
            item = {fk: fv for fk, fv in rec.items() if not fk.startswith("_")}
            item["age_s"] = round(max(0.0, now - ts), 1)
            out.append(item)
        out.sort(key=lambda x: int(x.get("rssi", -127)), reverse=True)
        return out

    def proxy_status(self) -> list[dict]:
        """Return per-proxy status summaries including `subscription_conflict` and TX health."""
        self.elect_cluster_roles()
        assign_counts: dict[str, int] = {}
        for aff in self._device_affinity.values():
            if aff.owner_proxy:
                assign_counts[aff.owner_proxy] = assign_counts.get(aff.owner_proxy, 0) + 1
        proxies_out: list[dict] = []
        for key, cfg in self._configs.items():
            client = self._clients.get(key)
            br = self._breakers.get(key)
            h = self._proxy_health.get(key)
            seed = self._health_seeds.get(key, {})
            rtt = getattr(client, "rtt_ms", None) if client else None
            ema_rssi = h.ema_rssi if (h is not None and h.ema_rssi is not None) else seed.get("ema_rssi")
            ema_ack_ms = h.ema_ack_ms if h is not None else None
            if h is not None:
                sr = h.success_rate
            elif isinstance(seed.get("success_rate"), (int, float)):
                sr = float(seed["success_rate"])
            else:
                sr = 0.75
            services = getattr(client, "services", None) if client else None
            svc = services.get("send_mesh_pdu") if isinstance(services, Mapping) else None
            adv_tx_args = [a[0] for a in getattr(svc, "args", ())] if svc is not None else []
            dev_info = getattr(client, "device_info", None) if client else None
            proxies_out.append(
                {
                    "key": key,
                    "name": client.name if client else (cfg.name or key),
                    "host": cfg.host,
                    "port": cfg.port,
                    "room": cfg.room,
                    "encrypted": bool(cfg.noise_psk),
                    "connected": bool(client and client.connected),
                    "connections_free": client.connections_free if client else 0,
                    "connections_limit": client.connections_limit if client else 0,
                    "supports_adv_tx": bool(client and client.supports_adv_tx),
                    "adv_tx_args": adv_tx_args,
                    "adv_count": client.adv_count if client else 0,
                    "esphome_version": str(getattr(dev_info, "esphome_version", "") or "") if dev_info else "",
                    "mac_address": str(getattr(dev_info, "mac_address", "") or "") if dev_info else "",
                    "bluetooth_mac_address": str(getattr(dev_info, "bluetooth_mac_address", "") or "") if dev_info else "",
                    "rtt_ms": round(rtt, 1) if isinstance(rtt, (int, float)) else None,
                    "ema_rssi": round(float(ema_rssi), 1) if isinstance(ema_rssi, (int, float)) else None,
                    "ema_ack_ms": round(float(ema_ack_ms), 1) if isinstance(ema_ack_ms, (int, float)) else None,
                    "assigned_devices": assign_counts.get(key, 0),
                    "role": self._cluster_roles.get(key, "standby"),
                    "election_score": self._cluster_scores.get(key),
                    "success_rate": round(float(sr), 4),
                    "adv_tx_ok": h.adv_tx_ok if h is not None else 0,
                    "adv_tx_err": h.adv_tx_err if h is not None else 0,
                    "gatt_tx_ok": h.gatt_tx_ok if h is not None else 0,
                    "gatt_tx_err": h.gatt_tx_err if h is not None else 0,
                    "breaker": br.state.value if br is not None else "closed",
                    "subscription_confirmed": bool(getattr(client, "subscription_confirmed", False)) if client else False,
                    "subscription_conflict": bool(getattr(client, "subscription_conflict", False)) if client else False,
                    "scanner_state": getattr(client, "scanner_state", None) if client else None,
                    "scanner_mode": getattr(client, "scanner_mode", None) if client else None,
                    "last_error": client.last_error if client else "",
                }
            )
        return proxies_out

    def snapshot(self) -> dict:
        """Public diagnostics snapshot (never contains Noise PSKs or Mesh keys)."""
        now = time.monotonic()
        proxies_out = self.proxy_status()
        sess = self._session
        all_sessions = self.active_sessions
        nearby_proxies = self._fresh_nearby(self._nearby_proxies, now)
        own_nid = self.mesh.network_id.hex() if self.mesh.keys_ready else ""
        mismatched_net_ids = sorted(
            {
                str(p["network_id"])
                for p in nearby_proxies
                if p.get("network_id") and not p.get("matches_network") and str(p["network_id"]) != own_nid
            }
        )
        device_rssi_out: dict[str, dict[str, dict[str, Any]]] = {}
        rssi_cutoff = now - _DEVICE_RSSI_TTL_S
        for dev_key, pmap in list(self._device_proxy_rssi.items()):
            per_proxy: dict[str, dict[str, Any]] = {}
            for pkey, sample in list(pmap.items()):
                if sample.last_seen < rssi_cutoff:
                    pmap.pop(pkey, None)
                    continue
                per_proxy[pkey] = {
                    "ema_rssi": round(sample.ema_rssi, 1),
                    "last_rssi": sample.last_rssi,
                    "age_s": round(max(0.0, now - sample.last_seen), 1),
                    "source": sample.source,
                }
            if per_proxy:
                device_rssi_out[dev_key] = per_proxy
            else:
                self._device_proxy_rssi.pop(dev_key, None)

        return {
            "proxies": proxies_out,
            "cluster": self.cluster_snapshot(now=now),
            "subscription_conflicts": [str(p["key"]) for p in proxies_out if p.get("subscription_conflict")],
            "adv_tx_proxies": self.adv_tx_proxy_keys,
            "gatt_session": (
                {
                    "proxy": sess.proxy_key,
                    "ble_mac": sess.ble_mac,
                    "mtu": sess.mtu,
                    "rssi": sess.rssi,
                    "uptime_s": round(now - sess.connected_at, 1),
                }
                if sess is not None
                else None
            ),
            "gatt_sessions": [
                {
                    "proxy": s.proxy_key,
                    "ble_mac": s.ble_mac,
                    "mtu": s.mtu,
                    "rssi": s.rssi,
                    "uptime_s": round(now - s.connected_at, 1),
                }
                for s in all_sessions
            ],
            "candidates": self.candidate_count,
            "last_gatt_error": self.last_gatt_error,
            "provisioning": self._provisioning,
            "device_rssi": device_rssi_out,
            "device_assignments": self.device_assignments_snapshot(now=now),
            "nearby": {
                "mesh_proxies": nearby_proxies,
                "unprov_sig": self._fresh_nearby(self._nearby_unprov_sig, now),
                "unprov_xiaomi": self._fresh_nearby(self._nearby_unprov_xiaomi, now),
                "mibeacon": self._fresh_nearby(self._nearby_mibeacon, now),
            },
            "mismatched_network_ids": mismatched_net_ids,
            "stats": {
                "adv_total": self.adv_total,
                "mibeacon_total": self.mibeacon_total,
                "mesh_adv_rx": self.mesh_adv_total,
                "mesh_adv_rx_unmatched": self.mesh.rx_adv_unmatched,
                "mesh_gatt_rx": self.mesh_gatt_rx_total,
                "mesh_tx": self.mesh_tx_total,
            },
        }
