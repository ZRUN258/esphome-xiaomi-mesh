"""Home Assistant Bluetooth & Direct ESPHome Coordinator for Xiaomi BLE Mesh 1.0/2.0 & MiBeacon.

Supports BOTH Home Assistant's built-in `bluetooth` integration (ESPHome proxies
paired into HA + local adapters) AND direct ESPHome Native API (`:6053`) connections
with LAN mDNS (`_esphomelib._tcp.local.`) fallback when HA Bluetooth is disabled
or lacks active scanners.

Key runtime behaviors:
  - Refreshes `async_discovered_service_info` on startup and while disconnected so
    static `0x1828` GATT Proxy Service Data stays fresh without polling while connected.
  - Registers bounded per-MAC `async_register_advertisement_callback` listeners so
    repeated `0x2A` Mesh packets and static `0x1828` beacons bypass change-only filters.
  - Deduplicates MiBeacon frames before AES-CCM decryption with cached binary keys,
    reboot-safe counter reset, and unencrypted spoof rejection.
  - Routes entity updates through targeted per-`did` / per-`mac` listeners and
    coalesces rapid per-device property writes.
  - Persists SEQ, IV Index, auto-discovered devices, learned MIoT/SIG channel rules,
    and user-deleted (`suppressed_dids`) exclusions in Home Assistant's JSON `Store`.
"""
from __future__ import annotations

import asyncio
import collections
import contextlib
import hashlib
import json  # noqa: F401
import logging
import math
import re  # noqa: F401
import time
import zlib
from collections.abc import Callable, Mapping, Sequence
from typing import Any, TypeAlias

import bleak_retry_connector

from bleak_retry_connector import BleakClientWithServiceCache as _BleakClientCls

try:
    from homeassistant.components import bluetooth
except ImportError:  # pragma: no cover - optional when HA bluetooth disabled
    bluetooth = None  # type: ignore[assignment]

from homeassistant.config_entries import ConfigEntry
from homeassistant.core import HomeAssistant, callback
from homeassistant.exceptions import ConfigEntryError
from homeassistant.helpers import device_registry as dr
from homeassistant.helpers.storage import Store

try:
    from homeassistant.helpers import area_registry as ar
except ImportError:  # minimal stubbed test runners without area_registry
    ar = None  # type: ignore[assignment]

try:
    from homeassistant.helpers import issue_registry as ir
except ImportError:  # minimal stubbed test runners without issue_registry
    ir = None  # type: ignore[assignment]

from ..const import (
    CONF_APP_KEY,
    CONF_AUTO_ASSIGN_ROOM,
    CONF_AUTO_DISCOVER,
    CONF_AUTO_DISCOVER_BLE,
    CONF_AUTO_SELF_HEAL,
    CONF_COMMAND_RETRIES,
    CONF_COMMAND_VERIFY,
    CONF_DEVICES,
    CONF_IV_INDEX,
    CONF_MESH_GATEWAYS,
    CONF_MIBEACON_DEVICES,
    CONF_NET_KEY,
    CONF_PROXIES,
    CONF_SEQ,
    CONF_UNICAST_ADDRESS,
    DOMAIN,
)
from ..esphome import (
    ActiveGattSession,
    EspHomeProxyPool,
    ProxyConfig,
    discover_esphome_mdns,
)
from ..esphome._esphome_api import finish_cleanup
from ..esphome._esphome_pool import ConnectionBackoff, proxy_seeds_within_epsilon, put_lru  # noqa: F401
from ..mesh import (  # noqa: F401
    PENDING_WATCHDOG_INTERVAL_S,
    WATCHDOG_INTERVAL_S,
    GATT_PROV_DATA_IN_UUID,
    GATT_PROV_DATA_OUT_UUID,
    GATT_PROXY_DATA_IN_UUID,
    GATT_PROXY_DATA_OUT_UUID,
    PASSIVE_BLE_UUID_META,
    PROXY_MSG_NETWORK,
    PROXY_MSG_PROV,
    HealthMonitorConfig,
    LifeguardObserver,
    MeshDevice,
    MeshEngine,
    MeshHealthTracker,
    MeshProbeScheduler,
    MeshSelfHealCoordinator,
    MeshSpecRule,
    MiotSpecRegistry,
    PbGattProvisioner,
    PeerRoomSample,
    PowerSource,
    ProbeCommand,
    ProbeOutcome,
    ProvisioningError,
    ProxySarAssembler,
    TrafficSource,
    build_restore_writes,
    canonicalize_room_name,
    classify_power_source,
    configure_provisioned_node,
    decode_mibeacon_eid,
    decrypt_mibeacon,
    find_default_power_on_prop,
    find_device_routing_conflicts,
    find_switch_flex_prop,
    frame_prov_pdu,
    infer_nearest_room,
    infer_proxy_room_from_peers,
    is_placeholder_beaconkey,
    is_sleepy_mesh_device,
    make_prov_sar_assembler,
    maybe_update_restore_prefs,
    normalize_gateway_list,
    normalize_proxy_key,
    normalize_room_key,
    parse_mibeacon,
    parse_mibeacon_objects,
    redact_gateway_list,
    sar_encode,
    update_device_restore_prefs,
    validate_device_unicast_span,
)
from ..mesh._mesh_crypto import (  # noqa: F401
    PROXY_FILTER_BLACKLIST,
    AsyncCommandVerifier,
    PendingCommandVerify,
    is_group_address,
    normalize_mac,
    normalize_single_light_sig_rules,
    parse_mesh_address,
)
from ..mesh._mibeacon import (
    MiBeaconCounterTracker,
    ParsedBleAdv,
    _has_relevant_ble_ad,
    decode_multi_brand_passive_adv,
    extract_mibeacon_frame_counter,
    parse_mesh_raw_ad,
)
from ..mesh._miot_spec import query_props_for_device
from ._bundle import (  # noqa: F401
    HEX24_OR_32_RE,
    VALID_CATEGORIES,
    _norm_split_names,
    compute_controller_unique_id,
)
from ._entity_base import strip_device_identifiers_from_config, update_config_entry_data  # noqa: F401
from ._native_loader import load_native
from ._coord_cluster_health import CoordinatorClusterHealthMixin
from ._coord_persistence import (  # noqa: F401
    CoordinatorPersistenceMixin,
    _restore_learned_rules,
    _serialize_learned_rules,
    runtime_store_key,
)
from ._coord_provisioning import CoordinatorProvisioningSelfHealMixin
from ._coord_rooms import CoordinatorRoomProximityMixin
from ._seq_store import MeshSeqJournal

XiaomiMeshConfigEntry: TypeAlias = ConfigEntry["XiaomiMeshCoordinator"]

_LOGGER = logging.getLogger(__name__)
_SEQ_STARTUP_STRIDE = 64
_SEQ_BLOCK_RESERVE = 4096
_MAX_ADV_MAC_WATCHES = 128
_MAX_AUTO_MIBEACON = 64
_MAX_PROXY_CANDIDATES = 256
_MAX_BACKOFF_ENTRIES = 256
_PROXY_CAND_TTL_S = 60.0
_GATT_WRITE_TIMEOUT_S = 6.0
_DISCONNECT_TIMEOUT_S = 4.0
RUNTIME_STORE_VERSION = 1

_UUID_1828 = "00001828-0000-1000-8000-00805f9b34fb"
_UUID_1827 = "00001827-0000-1000-8000-00805f9b34fb"
_UUID_FE95 = "0000fe95-0000-1000-8000-00805f9b34fb"
_PASSIVE_BLE_SHORT_KEYS = (
    "fe95",
    "1828",
    "1827",
    *(short for _full, short, _uid16 in PASSIVE_BLE_UUID_META),
)



def _normalize_svc_data(raw_map: dict[Any, Any] | None) -> dict[str, bytes]:
    out: dict[str, bytes] = {}
    if not raw_map:
        return out
    for k, v in raw_map.items():
        if v is None:
            continue
        ks = str(k).strip().lower()
        out[ks] = bytes(v)
    return out


def _get_svc_bytes(svc_data: dict[str, bytes], full_uuid: str, short_hex: str) -> bytes:
    if full_uuid in svc_data:
        return svc_data[full_uuid]
    if short_hex in svc_data:
        return svc_data[short_hex]
    pref = f"0000{short_hex}-"
    for k, v in svc_data.items():
        if k.startswith(pref):
            return v
    return b""



def _parse_proxy_configs(raw_list: Any) -> list[ProxyConfig]:
    out: list[ProxyConfig] = []
    if not isinstance(raw_list, list):
        return out
    seen_keys: set[str] = set()
    for item in raw_list:
        if not isinstance(item, dict):
            continue
        host = str(item.get("host") or "").strip()
        if not host:
            continue
        try:
            port = int(item.get("port") or 6053)
        except (ValueError, TypeError):
            port = 6053
        if not (1 <= port <= 65535):
            port = 6053
        cfg = ProxyConfig(
            host=host,
            port=port,
            noise_psk=str(item.get("noise_psk") or "").strip(),
            name=str(item.get("name") or host).strip(),
            enabled=bool(item.get("enabled", True)),
            room=str(item.get("room") or "").strip(),
        )
        if cfg.key not in seen_keys:
            seen_keys.add(cfg.key)
            out.append(cfg)
    return out


class XiaomiMeshCoordinator(
    CoordinatorPersistenceMixin,
    CoordinatorRoomProximityMixin,
    CoordinatorClusterHealthMixin,
    CoordinatorProvisioningSelfHealMixin,
):
    """Bridges HA Bluetooth + optional direct ESPHome `:6053` proxies with `MeshEngine`."""

    def __init__(self, hass: HomeAssistant, entry: XiaomiMeshConfigEntry) -> None:
        self.hass = hass
        self.entry = entry
        self.mesh = MeshEngine()
        self.runtime = load_native().MeshRuntime(2048)
        self._rust_gatt_proxies: set[str] = set()
        self._rust_synced_net_cfg: tuple[bytes, bytes, int, int] | None = None
        self._rust_synced_seq_ceiling: int = 0
        self._rust_synced_mesh_devs: dict[str, tuple[Any, ...]] = {}
        self._rust_synced_mb_keys: dict[str, tuple[bytes, str]] = {}
        self.spec_registry = MiotSpecRegistry()
        store_key = runtime_store_key(entry.entry_id)
        self._store: Store[dict[str, Any]] = Store(
            hass, RUNTIME_STORE_VERSION, store_key
        )
        self._seq_journal = MeshSeqJournal(hass, store_key)
        self._runtime_save_timer: asyncio.TimerHandle | None = None
        self._runtime_save_task: asyncio.Task | None = None
        self._runtime_save_lock: asyncio.Lock | None = None
        self._runtime_save_fsync: bool = False
        # Targeted listener fan-out: global listeners + discovery/hub listeners + per-did + per-mac buckets
        self._listeners: list[Callable[[], None]] = []
        self._discovery_listeners: list[Callable[[], None]] = []
        self._did_listeners: dict[str, list[Callable[[], None]]] = {}
        self._mac_listeners: dict[str, list[Callable[[], None]]] = {}
        self._mibeacon_action_listeners: dict[str, list[Callable[[str], None]]] = {}
        self._event_listeners: dict[str, list[Callable[[str, int, int, dict], None]]] = {}
        self._unsub_bt: Callable[[], None] | None = None
        self._adv_mac_unsubs: collections.OrderedDict[str, Callable[[], None]] = (
            collections.OrderedDict()
        )
        self._last_watched_info: collections.OrderedDict[str, tuple[int, Any]] = (
            collections.OrderedDict()
        )
        self._gatt_task: asyncio.Task | None = None
        self._sync_task: asyncio.Task | None = None
        self._mdns_task: asyncio.Task | None = None
        self._spec_task: asyncio.Task | None = None
        self._trim_task: asyncio.Task | None = None
        self._room_assign_task: asyncio.Task | None = None
        self._bg_tasks: set[asyncio.Task] = set()
        self._gatt_wake: asyncio.Event | None = None
        self._client = None
        self._tx_lock = asyncio.Lock()
        self._gatt_conn_lock = asyncio.Lock()
        self._prov_lock = asyncio.Lock()
        self._stop_lock = asyncio.Lock()
        self._write_locks: dict[str, asyncio.Lock] = {}
        self._coalesced_writes: dict[tuple[str, int, int], list[Any]] = {}
        self._provisioning = False
        self._event_waiters: list[tuple[str, int, asyncio.Future[dict]]] = []
        self._running = False
        self._suppress_reload = False

        # Candidate 0x1828 proxy nodes from HA Bluetooth: mac -> (ble_device, rssi, last_seen)
        self._proxy_candidates: dict[str, tuple[object, int, float]] = {}
        self._proxy_connectable: dict[str, bool] = {}
        self._nearby_proxies: collections.OrderedDict[str, tuple[bytes, int, float, object, bool]] = (
            collections.OrderedDict()
        )
        self._cand_backoff: dict[str, tuple[int, float]] = {}  # mac -> (fails, retry_after)
        self._src_best_ttl: collections.OrderedDict[int, tuple[int, str, float]] = (
            collections.OrderedDict()
        )  # src -> (ttl, mac, last_seen)
        self.active_proxy_mac: str = ""
        self.active_proxy_source: str = ""
        self._ha_gatt_connected_at: float = 0.0
        self._ha_gatt_rssi: int = -75
        self._ha_gatt_last_tx_at: float = 0.0

        # Discovery / suppression controls
        self.auto_discover: bool = True
        self.auto_assign_room: bool = True
        self.auto_discover_ble: bool = False
        self.suppressed_dids: set[str] = set()
        self.suppressed_mibeacon_macs: set[str] = set()
        self._auto_mibeacon_macs: set[str] = set()
        self._ha_source_rssi: collections.OrderedDict[str, dict[str, float]] = collections.OrderedDict()
        self._ha_adv_health: dict[str, dict[str, float]] = {}
        self._ha_adv_affinity: collections.OrderedDict[str, tuple[str, float, float]] = collections.OrderedDict()
        self._ha_adv_primary: str = ""
        self._ha_adv_secondary: str = ""
        self._ha_adv_epoch: int = 0
        self._ha_adv_elected_at: float = 0.0
        self._ha_adv_summary_svcs: tuple[str, ...] = ()
        self._ha_adv_summary_ts: float = 0.0
        self._last_tx_meta: collections.OrderedDict[str, tuple[float, str, str]] = collections.OrderedDict()
        self.avg_ack_ms: float | None = None
        self._last_saved_proxy_seeds: dict[str, dict[str, float]] | None = None
        self._last_saved_runtime_digest: bytes | None = None
        self._proxy_configs: list[ProxyConfig] = []

        # Post-command ACK verification, retry & fallback GET state sync
        self.command_verify: bool = True
        self.command_retries: int = 2
        self._cmd_verify_wait_s: float = 0.85
        self._cmd_verify_get_wait_s: float = 1.2
        self._cmd_verifier = AsyncCommandVerifier()
        self._cmd_verify_stats = self._cmd_verifier.stats

        # Live nearby discovery & diagnostics (for sensor attributes + OptionsFlow UI)
        self.nearby_mismatched_network_ids: set[str] = set()
        self.nearby_unprov_sig: collections.OrderedDict[str, dict] = collections.OrderedDict()
        self.nearby_unprov_xiaomi: collections.OrderedDict[str, dict] = collections.OrderedDict()
        self.nearby_mibeacon: collections.OrderedDict[str, dict] = collections.OrderedDict()

        # MiBeacon keys (cached decoded bytes), reboot-safe replay tracker, and state map
        self._mibeacon_keys: dict[str, dict] = {}
        self._mibeacon_key_bytes: dict[str, bytes] = {}
        self._mibeacon_placeholder_macs: set[str] = set()
        self._mibeacon_counters = MiBeaconCounterTracker(max_entries=512)
        self._mibeacon_last_cnt: collections.OrderedDict[str, int] = collections.OrderedDict()
        self.mibeacon_states: collections.OrderedDict[str, dict[str, object]] = (
            collections.OrderedDict()
        )
        self.mibeacon_seen_keys: dict[str, set[str]] = {}
        self._mibeacon_unhandled_eids: collections.OrderedDict[str, dict[str, str]] = (
            collections.OrderedDict()
        )
        self._mibeacon_dynamic_migrated: bool = False

        self._scope_fingerprint: str = ""
        self._persisted_seq: int = 1
        self._reserved_seq: int = 1
        self._persisted_iv: int = 0
        self._runtime_dirty: bool = False
        self._pending_store_flush: bool = False
        self._unreachable_dids: set[str] = set()
        self._restoring_dids: set[str] = set()
        self._health_monitor_enabled: bool = True
        self._health_tracker = MeshHealthTracker(HealthMonitorConfig())
        self._lifeguard = LifeguardObserver()
        self._active_health_controls: int = 0
        self._last_health_adv_ts: dict[str, float] = {}
        self._probe_scheduler = MeshProbeScheduler(
            self._health_tracker,
            self._probe_health_device,
            on_offline=self._on_health_offline,
            on_online=self._on_health_online,
            is_control_busy=lambda: self._active_health_controls > 0,
            is_gateway_connected=lambda: bool(self.pool.connected_proxy_keys or self.has_adv_tx_ready),
            is_tx_ready=lambda: bool(self.pool.has_active_gatt or self.has_adv_tx_ready or self._has_ha_bleak_gatt()),
            observer=self._lifeguard,
        )
        self.last_gatt_error: str = ""
        self._active_repair_issues: set[str] = set()
        self._device_split_names: dict[str, dict[str, str]] = {}
        self.auto_self_heal: bool = True
        self._mesh_gateways: list[dict[str, Any]] = []
        self._entry_pri_map: dict[str, int] = {}
        self.self_healer = MeshSelfHealCoordinator()
        self._self_heal_run_lock = asyncio.Lock()
        self._self_heal_task: asyncio.Task | None = None
        self._self_heal_watchdog_task: asyncio.Task | None = None
        self._restore_tasks: set[asyncio.Task] = set()

        self.pool = EspHomeProxyPool(
            self.mesh,
            on_mesh_event=self._handle_pool_mesh_event,
            on_mibeacon_adv=self._handle_pool_mibeacon,
            on_gatt_connected=self._handle_pool_gatt_connected,
            on_gatt_disconnected=self._handle_pool_gatt_disconnected,
            external_gatt_active=self._has_ha_bleak_gatt,
        )

        self._load_config()

    @property
    def mibeacon_keys(self) -> dict[str, dict]:
        return self._mibeacon_keys

    def get_device_split_names(self, did: str) -> dict[str, str]:
        """Return per-channel custom gang names synced from Mi Home for `did`."""
        return self._device_split_names.get(did, {})

    def _merged_entry_config(self) -> dict[str, Any]:
        # Omit CONF_SEQ from entry.options so runtime SEQ is governed by HA Store
        opts = {k: v for k, v in self.entry.options.items() if k != CONF_SEQ}
        return {**self.entry.data, **opts}

    def _compute_scope_fingerprint(self, nk: str, uni: int) -> str:
        return hashlib.sha256(f"{nk.lower()}:{uni}".encode("ascii")).hexdigest()[:16]

    def _load_config(self) -> None:
        data = self._merged_entry_config()
        self.auto_discover = bool(data.get(CONF_AUTO_DISCOVER, True))
        self.auto_assign_room = bool(data.get(CONF_AUTO_ASSIGN_ROOM, True))
        self.auto_discover_ble = bool(data.get(CONF_AUTO_DISCOVER_BLE, False))
        self.auto_self_heal = bool(data.get(CONF_AUTO_SELF_HEAL, True))
        self._mesh_gateways = normalize_gateway_list(data.get(CONF_MESH_GATEWAYS, []))
        self.command_verify = bool(data.get(CONF_COMMAND_VERIFY, True))
        try:
            self.command_retries = max(0, min(3, int(data.get(CONF_COMMAND_RETRIES, 2))))
        except (ValueError, TypeError):
            self.command_retries = 2
        self._proxy_configs = _parse_proxy_configs(data.get(CONF_PROXIES))
        if self._proxy_configs:
            self.pool.set_proxies(self._proxy_configs)

        nk = str(data.get(CONF_NET_KEY) or "").strip()
        ak = str(data.get(CONF_APP_KEY) or "").strip()
        iv = max(0, int(data.get(CONF_IV_INDEX, 0)))
        uni = max(1, min(0x7FFF, int(data.get(CONF_UNICAST_ADDRESS, 1))))
        seq = max(1, int(data.get(CONF_SEQ, 1)))
        self._scope_fingerprint = self._compute_scope_fingerprint(nk, uni) if nk else ""
        if nk and ak:
            self.mesh.configure(
                net_key_hex=nk,
                app_key_hex=ak,
                iv_index=iv,
                unicast_address=uni,
                seq=seq,
            )
            self._persisted_seq = self.mesh.seq
            self._persisted_iv = self.mesh.iv_index
        raw_devices = [item for item in data.get(CONF_DEVICES, []) if isinstance(item, dict)]
        conflicts = find_device_routing_conflicts(raw_devices, controller_addr=uni)
        if conflicts:
            summary = "; ".join(conflicts)
            if ir is not None:
                with contextlib.suppress(Exception):
                    ir.async_create_issue(
                        self.hass,
                        DOMAIN,
                        f"routing_conflict_{self.entry.entry_id}",
                        is_fixable=False,
                        severity=ir.IssueSeverity.ERROR,
                        translation_key="routing_conflict",
                        translation_placeholders={"details": summary},
                    )
            raise ConfigEntryError(f"Mesh device routing conflict: {summary}")
        for item in raw_devices:
            pri = int(item.get("pri_address") or 0)
            mac_s = str(item.get("mac") or "").strip().upper()
            if pri <= 0 and not mac_s:
                continue
            did = str(
                item.get("did")
                or (f"mesh_{pri:04x}" if pri > 0 else f"mesh_{mac_s.replace(':', '').lower()}")
            )
            self.suppressed_dids.discard(did)
            model_s = str(item.get("model") or "").strip()
            urn_s = str(item.get("urn") or item.get("spec_type") or "").strip()
            self._entry_pri_map[did] = pri
            dev_obj = MeshDevice(
                did=did,
                name=str(
                    item.get("name")
                    or (f"Mesh {mac_s[-5:]}" if mac_s else f"Xiaomi Mesh 0x{pri:04X}")
                ),
                mac=mac_s,
                pdid=int(item.get("pdid") or 0),
                model=model_s,
                urn=urn_s,
                pri_address=pri,
                ele_num=max(1, min(16, int(item.get("ele_num") or 1))),
                mesh_type=int(item.get("mesh_type") or 0),
                category=str(item.get("category") or "switch"),
                proto=str(item.get("proto") or "auto"),
                dev_key=str(item.get("dev_key") or "").strip().lower(),
                room=str(item.get("room") or "").strip()[:64],
                restore_prefs=(
                    dict(item.get("restore_prefs"))
                    if isinstance(item.get("restore_prefs"), dict)
                    else {}
                ),
                member_dids=tuple(
                    str(x).strip()
                    for x in (item.get("members") or item.get("member_dids") or ())
                    if str(x or "").strip()
                ),
                saved=True,
            )
            self.mesh.register_device(dev_obj)
            s_names = _norm_split_names(item.get("split_names"))
            if s_names:
                self._device_split_names[did] = s_names
        self._mibeacon_placeholder_macs.clear()
        for mb in data.get(CONF_MIBEACON_DEVICES, []):
            if isinstance(mb, dict) and mb.get("mac"):
                mac = str(mb["mac"]).strip().upper()
                self.suppressed_mibeacon_macs.discard(mac)
                self._mibeacon_keys[mac] = dict(mb)
                raw_bk = str(mb.get("beaconkey") or "").strip()
                if is_placeholder_beaconkey(raw_bk):
                    self._mibeacon_placeholder_macs.add(mac)
                    _LOGGER.warning(
                        "MiBeacon device %s (%s, %s) has placeholder beaconkey (%s); "
                        "ignoring placeholder key — enter the real 32-hex key in Options to decrypt encrypted frames",
                        str(mb.get("name") or mac),
                        str(mb.get("model") or "unknown"),
                        f"...{mac[-5:]}",
                        f"{raw_bk[:4]}...{raw_bk[-4:]}",
                    )
                elif raw_bk:
                    with contextlib.suppress(ValueError):
                        self._mibeacon_key_bytes[mac] = bytes.fromhex(raw_bk)
        self._sync_rust_runtime()

    def _sync_rust_runtime(self) -> None:
        """Incrementally mirror keys, devices, bindkeys, and GATT proxy state into Rust `MeshRuntime`."""
        rt = getattr(self, "runtime", None)
        if rt is None:
            return
        synced_mesh_devs = getattr(self, "_rust_synced_mesh_devs", None)
        if synced_mesh_devs is None:
            synced_mesh_devs = {}
            self._rust_synced_mesh_devs = synced_mesh_devs
        synced_mb_keys = getattr(self, "_rust_synced_mb_keys", None)
        if synced_mb_keys is None:
            synced_mb_keys = {}
            self._rust_synced_mb_keys = synced_mb_keys
        synced_proxies = getattr(self, "_rust_gatt_proxies", None)
        if synced_proxies is None:
            synced_proxies = set()
            self._rust_gatt_proxies = synced_proxies

        with contextlib.suppress(Exception):
            if self.mesh.keys_ready:
                nk_bytes = bytes(self.mesh.net_key)
                ak_bytes = bytes(self.mesh.app_key)
                iv_idx = int(self.mesh.iv_index)
                uni_addr = int(self.mesh.unicast_address)
                mesh_seq = int(self.mesh.seq)
                seq_ceiling = max(
                    mesh_seq,
                    int(getattr(self.mesh, "seq_ceiling", mesh_seq)),
                )
                net_cfg = (nk_bytes, ak_bytes, iv_idx, uni_addr)
                prev_net_cfg = getattr(self, "_rust_synced_net_cfg", None)
                prev_ceiling = int(getattr(self, "_rust_synced_seq_ceiling", 0) or 0)
                if net_cfg != prev_net_cfg or seq_ceiling > prev_ceiling:
                    rt.configure(
                        nk_bytes,
                        ak_bytes,
                        iv_index=iv_idx,
                        unicast_address=uni_addr,
                        seq=mesh_seq,
                        committed_watermark=seq_ceiling,
                    )
                    if prev_net_cfg is not None and (
                        prev_net_cfg[0] != nk_bytes
                        or prev_net_cfg[2] != iv_idx
                        or prev_net_cfg[3] != uni_addr
                    ):
                        synced_mesh_devs.clear()
                    self._rust_synced_net_cfg = net_cfg
                    self._rust_synced_seq_ceiling = seq_ceiling

            cur_mesh_devs: dict[str, tuple[Any, ...]] = {}
            for dev in self.mesh.devices_by_did.values():
                if not (1 <= dev.pri_address <= 0xFFFF):
                    continue
                dk: bytes | None = None
                if len(dev.dev_key) == 32:
                    with contextlib.suppress(ValueError):
                        dk = bytes.fromhex(dev.dev_key)
                rules = tuple(sorted((r.siid, r.piid, r.fmt, r.notify) for r in dev.learned_rules.values()))
                cur_mesh_devs[dev.did] = (
                    int(dev.pri_address),
                    dev.mac or "",
                    dev.model or "",
                    dev.category or "switch",
                    dk,
                    rules,
                )
            for removed_did in list(synced_mesh_devs.keys() - cur_mesh_devs.keys()):
                rt.unregister_mesh_device(removed_did)
                synced_mesh_devs.pop(removed_did, None)
            for did, spec in cur_mesh_devs.items():
                if synced_mesh_devs.get(did) == spec:
                    continue
                pri_addr, mac_s, model_s, cat_s, dk, rules = spec
                rt.register_mesh_device(
                    did,
                    pri_addr,
                    mac=mac_s,
                    model=model_s,
                    category=cat_s,
                    dev_key=dk,
                    rules=list(rules),
                )
                synced_mesh_devs[did] = spec

            cur_mb_keys: dict[str, tuple[bytes, str]] = {}
            for mac, bk_bytes in self._mibeacon_key_bytes.items():
                meta = self._mibeacon_keys.get(mac) or {}
                model_s = str(meta.get("model") or "") if isinstance(meta, Mapping) else ""
                cur_mb_keys[mac] = (bytes(bk_bytes), model_s)
            for removed_mac in list(synced_mb_keys.keys() - cur_mb_keys.keys()):
                rt.unregister_mibeacon_key(removed_mac)
                synced_mb_keys.pop(removed_mac, None)
            for mac, mb_spec in cur_mb_keys.items():
                if synced_mb_keys.get(mac) == mb_spec:
                    continue
                bk_bytes, model_s = mb_spec
                with contextlib.suppress(Exception):
                    rt.register_mibeacon_key(mac, bk_bytes, model=model_s)
                    synced_mb_keys[mac] = mb_spec

            cur_proxies = {str(p) for p in self.pool.connected_proxy_keys}
            if self.active_proxy_source == "ha_bluetooth" and self.active_proxy_mac:
                cur_proxies.add(self.active_proxy_mac)
            for pkey in synced_proxies - cur_proxies:
                rt.set_proxy_gatt_state(pkey, False, False)
            for pkey in cur_proxies - synced_proxies:
                rt.set_proxy_gatt_state(pkey, True, False)
            self._rust_gatt_proxies = cur_proxies

    def _mark_rust_proxy_disconnected(self, proxy_key: str) -> None:
        if not proxy_key:
            return
        self._rust_gatt_proxies.discard(proxy_key)
        rt = getattr(self, "runtime", None)
        if rt is not None:
            with contextlib.suppress(Exception):
                rt.set_proxy_gatt_state(proxy_key, False, False)

    def is_device_exposed(self, dev: MeshDevice) -> bool:
        """Whether `dev` should currently create Home Assistant entities."""
        if dev.did in self.suppressed_dids:
            return False
        return bool(dev.saved or self.auto_discover)

    @property
    def all_nearby_unprov_sig(self) -> dict[str, dict]:
        merged = dict(self.nearby_unprov_sig)
        for mac, rec in self.pool.get_nearby_unprov_sig().items():
            if mac not in merged:
                merged[mac] = rec
        return merged

    @property
    def all_nearby_unprov_xiaomi(self) -> dict[str, dict]:
        merged = dict(self.nearby_unprov_xiaomi)
        for mac, rec in self.pool.get_nearby_unprov_xiaomi().items():
            if mac not in merged:
                merged[mac] = rec
        return merged

    @property
    def all_nearby_mibeacon(self) -> dict[str, dict]:
        merged = dict(self.nearby_mibeacon)
        for mac, rec in self.pool.get_nearby_mibeacon().items():
            if mac not in merged:
                merged[mac] = rec
        return merged

    @property
    def all_mismatched_network_ids(self) -> set[str]:
        return set(self.nearby_mismatched_network_ids) | self.pool.get_mismatched_network_ids()

    def mismatched_network_details(self) -> tuple[list[str], list[str], list[str]]:
        """Return `(all_mismatched_nids, own_device_mismatched_nids, own_device_labels)`."""
        own_nid = self.mesh.network_id.hex() if self.mesh.keys_ready else ""
        all_nids = set(self.all_mismatched_network_ids)
        own_dev_nids: set[str] = set()
        own_dev_labels: list[str] = []
        seen_mac_nid: set[tuple[str, str]] = set()

        def _check_entry(mac: str, nid_hex: str, matches_net: bool) -> None:
            if not nid_hex or matches_net or nid_hex == own_nid:
                return
            all_nids.add(nid_hex)
            norm_mac = mac.strip().upper()
            dev = self.mesh.devices_by_mac.get(norm_mac) if norm_mac else None
            if dev is not None and dev.saved:
                own_dev_nids.add(nid_hex)
                pair = (norm_mac, nid_hex)
                if pair not in seen_mac_nid:
                    seen_mac_nid.add(pair)
                    own_dev_labels.append(f"{dev.name or norm_mac} ({nid_hex})")

        for mac, (proxy_bytes, _rssi, _ts, _dev_obj, _conn) in list(self._nearby_proxies.items()):
            if isinstance(proxy_bytes, (bytes, bytearray)) and len(proxy_bytes) >= 9 and proxy_bytes[0] == 0x00:
                nid_hex = bytes(proxy_bytes[1:9]).hex()
                matched = bool(self.mesh.keys_ready and nid_hex == own_nid)
                _check_entry(mac, nid_hex, matched)

        for mac, rec in list(self.pool._nearby_proxies.items()):
            if isinstance(rec, dict):
                _check_entry(
                    str(rec.get("mac") or mac),
                    str(rec.get("network_id") or ""),
                    bool(rec.get("matches_network")),
                )

        return sorted(all_nids), sorted(own_dev_nids), own_dev_labels

    @property
    def direct_proxies_online(self) -> list[str]:
        return self.pool.connected_proxy_keys

    def get_diagnostics_snapshot(
        self,
        *,
        device_did: str | None = None,
        mibeacon_mac: str | None = None,
    ) -> dict[str, Any]:
        """Return a secret-free runtime snapshot for HA Diagnostics & System Health."""
        mesh = self.mesh
        all_devs = list(mesh.devices_by_did.values())
        exposed_count = sum(1 for d in all_devs if self.is_device_exposed(d))
        unsaved_count = sum(1 for d in all_devs if not d.saved and d.did not in self.suppressed_dids)
        mismatched, own_mismatched, own_labels = self.mismatched_network_details()
        snapshot: dict[str, Any] = {
            "keys_ready": mesh.keys_ready,
            "network_id": mesh.network_id.hex() if mesh.keys_ready else "",
            "iv_index": mesh.iv_index,
            "iv_update_in_progress": mesh.iv_update_in_progress,
            "detected_iv_index": mesh.detected_iv_index,
            "suggested_iv_index": mesh.suggested_iv_index,
            "seq": mesh.seq,
            "unicast_address": f"0x{mesh.unicast_address:04X}",
            "active_proxy_mac": self.active_proxy_mac,
            "active_proxy_source": self.active_proxy_source or "none",
            "has_adv_tx": self.has_adv_tx_ready,
            "avg_ack_ms": round(self.avg_ack_ms, 1) if self.avg_ack_ms is not None else None,
            "cluster": self.cluster_summary,
            "last_gatt_error": self.last_gatt_error or self.pool.last_gatt_error,
            "auto_discover": self.auto_discover,
            "auto_discover_ble": self.auto_discover_ble,
            "auto_assign_room": self.auto_assign_room,
            "auto_self_heal": self.auto_self_heal,
            "mesh_gateways": redact_gateway_list(self._mesh_gateways),
            "self_heal_history": list(self.self_healer.history),
            "unreachable_dids": sorted(self._unreachable_dids),
            "health": self.health_diagnostics(),
            "ha_bluetooth": {
                "scanner_count": self._bt_scanner_count(),
                "candidate_count": len(self._proxy_candidates),
                "watched_adv_macs": len(self._adv_mac_unsubs),
                "gatt_connected": self._has_ha_bleak_gatt(),
            },
            "direct_pool": {
                "running": self.pool.running,
                "connected_proxies": self.pool.connected_proxy_keys,
                "gatt_connected": self.pool.has_active_gatt,
                "subscription_conflicts": self.pool.subscription_conflicts,
                "snapshot": (pool_snap := self.pool.snapshot()),
            },
            "device_rssi": pool_snap.get("device_rssi", {}),
            "subscription_conflicts": self.pool.subscription_conflicts,
            "mesh_stats": {
                "rx_pdus": mesh.rx_pdus,
                "rx_adv_pdus": mesh.rx_adv_pdus,
                "rx_adv_decrypted": mesh.rx_adv_decrypted,
                "rx_adv_unmatched": mesh.rx_adv_unmatched,
                "rx_adv_foreign_nid": mesh.rx_adv_foreign_nid,
                "rx_adv_mic_failed": mesh.rx_adv_mic_failed,
                "detected_iv_index": mesh.detected_iv_index,
                "suggested_iv_index": mesh.suggested_iv_index,
                "tx_pdus": mesh.tx_pdus,
                "device_count": len(all_devs),
                "exposed_device_count": exposed_count,
                "unsaved_device_count": unsaved_count,
                "suppressed_dids_count": len(self.suppressed_dids),
                "mibeacon_count": len(self._mibeacon_keys),
                "placeholder_beaconkey_count": len(self._mibeacon_placeholder_macs),
                "spec_cache_size": len(getattr(self.spec_registry, "_cached_compact", ())),
                "catalog_loaded": bool(getattr(self.spec_registry, "_catalog_loaded", False)),
                "command_verify": self.command_verify,
                "command_retries": self.command_retries,
                "command_verify_stats": dict(self._cmd_verify_stats),
            },
            "mismatched_network_ids": mismatched,
            "own_device_mismatched_network_ids": own_mismatched,
            "own_device_mismatched_labels": own_labels,
            "rust_runtime": self.runtime.diagnostics_snapshot(),
            "native_build": load_native().native_build_info(),
        }
        if device_did is not None:
            dev = mesh.devices_by_did.get(device_did)
            if dev is not None:
                dev_rssi_map = pool_snap.get("device_rssi", {})
                tx_hist = getattr(self.pool, "_tx_diag_history", None) or getattr(self.pool, "_last_tx_proxy", {})
                tx_rec = tx_hist.get(dev.did) if isinstance(tx_hist, dict) else None
                snapshot["device"] = {
                    **dev.to_dict(),
                    "exposed": self.is_device_exposed(dev),
                    "learned_rules": _serialize_learned_rules(dev),
                    "last_tx_proxy": str(tx_rec[0] or "") if isinstance(tx_rec, tuple) and len(tx_rec) >= 2 else "",
                    "last_tx_bearer": str(tx_rec[1] or "") if isinstance(tx_rec, tuple) and len(tx_rec) >= 2 else "",
                    "device_rssi": dev_rssi_map.get(dev.did) or dev_rssi_map.get(dev.mac) or {},
                }
        elif mibeacon_mac is not None:
            norm = mibeacon_mac.strip().upper()
            meta = self._mibeacon_keys.get(norm)
            dev_rssi_map = pool_snap.get("device_rssi", {})
            ble_ident = f"ble_{norm.replace(':', '').lower()}"
            snapshot["mibeacon_device"] = {
                "mac": norm,
                "name": str(meta.get("name") or "") if isinstance(meta, dict) else "",
                "model": str(meta.get("model") or "") if isinstance(meta, dict) else "",
                "has_beaconkey": norm in self._mibeacon_key_bytes,
                "placeholder_beaconkey": norm in self._mibeacon_placeholder_macs,
                "last_cnt": self._mibeacon_last_cnt.get(norm),
                "state": dict(self.mibeacon_states.get(norm, {})),
                "seen_keys": sorted(self.mibeacon_seen_keys.get(norm, ())),
                "device_rssi": dev_rssi_map.get(ble_ident) or dev_rssi_map.get(norm) or {},
                "unhandled_eids": dict(self._mibeacon_unhandled_eids.get(norm, {})),
            }
        else:
            snapshot["devices"] = [
                {
                    "did": d.did,
                    "name": d.name,
                    "mac": d.mac,
                    "model": d.model,
                    "pri_address": f"0x{d.pri_address:04X}" if d.pri_address else "unbound",
                    "is_group": d.is_group,
                    "ele_num": d.ele_num,
                    "category": d.category,
                    "proto": d.proto,
                    "learned_proto": d.learned_proto,
                    "saved": d.saved,
                    "exposed": self.is_device_exposed(d),
                    "factory_reset_pending": d.factory_reset_pending,
                    "room": d.room,
                    "has_spec": d.spec is not None,
                    "values_count": len(d.last_values),
                }
                for d in all_devs
            ]
            snapshot["mibeacon_devices"] = [
                {
                    "mac": mac,
                    "name": str(meta.get("name") or "") if isinstance(meta, dict) else "",
                    "model": str(meta.get("model") or "") if isinstance(meta, dict) else "",
                    "has_beaconkey": mac in self._mibeacon_key_bytes,
                    "placeholder_beaconkey": mac in self._mibeacon_placeholder_macs,
                    "state_keys": sorted(self.mibeacon_states.get(mac, {}).keys()),
                    "seen_keys": sorted(self.mibeacon_seen_keys.get(mac, ())),
                    "unhandled_eids": sorted(self._mibeacon_unhandled_eids.get(mac, {}).keys()),
                }
                for mac, meta in sorted(self._mibeacon_keys.items())
            ]
        return snapshot

    def _attach_cached_spec(self, dev: MeshDevice) -> bool:
        if dev.spec is not None or not (dev.model or dev.urn):
            return dev.spec is not None
        spec = self.spec_registry.get_cached_spec(model=dev.model, urn=dev.urn)
        if spec is None:
            return False
        dev.spec = spec
        if normalize_single_light_sig_rules(dev):
            self._runtime_dirty = True
        if not dev.urn and spec.urn:
            dev.urn = spec.urn
        return True

    async def _async_fetch_missing_specs(self) -> None:
        targets = [
            dev
            for dev in list(self.mesh.devices_by_did.values())
            if dev.spec is None and (dev.model or dev.urn)
        ]
        if not targets:
            return
        updated = False
        for dev in targets:
            if not self._running:
                return
            try:
                spec = await self.hass.async_add_executor_job(
                    lambda m=dev.model, u=dev.urn: self.spec_registry.fetch_spec(model=m, urn=u, timeout=8.0)
                )
            except asyncio.CancelledError:
                return
            except Exception:
                spec = None
            if spec is not None:
                dev.spec = spec
                normalize_single_light_sig_rules(dev)
                if not dev.urn and spec.urn:
                    dev.urn = spec.urn
                updated = True
        if updated and self._running:
            self._runtime_dirty = True
            self._schedule_runtime_save()
            self._notify_listeners()

    def mibeacon_has_key(self, mac: str, key: str) -> bool:
        """Whether MiBeacon entity `key` has live or persisted observations for `mac`."""
        mb_state = self.mibeacon_states.get(mac)
        if mb_state is not None and mb_state.get(key) is not None:
            return True
        return key in self.mibeacon_seen_keys.get(mac, ())


    @property
    def discovered_unsaved_devices(self) -> list[MeshDevice]:
        return sorted(
            (
                d
                for d in self.mesh.devices_by_did.values()
                if not d.saved and d.did not in self.suppressed_dids
            ),
            key=lambda d: (-float(d.last_seen or 0.0), d.pri_address),
        )

    def suggest_next_unicast_address(self, start: int = 0x0010, ele_num: int = 1) -> int:
        return self.mesh.suggest_next_unicast_address(start=start, ele_num=ele_num)

    @callback
    def async_add_listener(
        self,
        update_callback: Callable[[], None],
        *,
        did: str | None = None,
        mac: str | None = None,
    ) -> Callable[[], None]:
        """Register an entity update callback, optionally scoped to one Mesh `did` or MiBeacon `mac`."""
        if did is not None:
            bucket = self._did_listeners.setdefault(did, [])
            bucket.append(update_callback)

            def _remove_did() -> None:
                lst = self._did_listeners.get(did)
                if lst is not None and update_callback in lst:
                    lst.remove(update_callback)
                    if not lst:
                        self._did_listeners.pop(did, None)

            return _remove_did

        if mac is not None:
            norm_mac = mac.strip().upper()
            bucket = self._mac_listeners.setdefault(norm_mac, [])
            bucket.append(update_callback)

            def _remove_mac() -> None:
                lst = self._mac_listeners.get(norm_mac)
                if lst is not None and update_callback in lst:
                    lst.remove(update_callback)
                    if not lst:
                        self._mac_listeners.pop(norm_mac, None)

            return _remove_mac

        self._listeners.append(update_callback)

        def _remove_global() -> None:
            if update_callback in self._listeners:
                self._listeners.remove(update_callback)

        return _remove_global

    add_listener = async_add_listener

    @callback
    def async_add_discovery_listener(
        self,
        update_callback: Callable[[], None],
    ) -> Callable[[], None]:
        """Register a hub/platform discovery callback invoked only on structural/proxy/discovery changes."""
        self._discovery_listeners.append(update_callback)

        def _remove_discovery() -> None:
            if update_callback in self._discovery_listeners:
                self._discovery_listeners.remove(update_callback)

        return _remove_discovery

    @callback
    def async_add_event_listener(
        self,
        event_callback: Callable[[str, int, int, dict], None],
        *,
        did: str | None = None,
    ) -> Callable[[], None]:
        bucket_key = did or ""
        bucket = self._event_listeners.setdefault(bucket_key, [])
        bucket.append(event_callback)

        def _remove() -> None:
            lst = self._event_listeners.get(bucket_key)
            if lst is not None and event_callback in lst:
                lst.remove(event_callback)
                if not lst:
                    self._event_listeners.pop(bucket_key, None)

        return _remove

    @callback
    def async_add_mibeacon_action_listener(
        self,
        mac: str,
        listener: Callable[[str], None],
    ) -> Callable[[], None]:
        """Register a per-MAC callback fired whenever a MiBeacon button `action` arrives."""
        norm = mac.strip().upper()
        self._mibeacon_action_listeners.setdefault(norm, []).append(listener)

        def _remove() -> None:
            bucket = self._mibeacon_action_listeners.get(norm)
            if bucket and listener in bucket:
                bucket.remove(listener)
                if not bucket:
                    self._mibeacon_action_listeners.pop(norm, None)

        return _remove

    @callback
    def _notify_event_listeners(self, dev: MeshDevice, ev_out: dict) -> None:
        siid = int(ev_out.get("siid") or 0)
        eiid = int(ev_out.get("eiid") or 0)
        targets: list[Callable[[str, int, int, dict], None]] = []
        did_cbs = self._event_listeners.get(dev.did)
        if did_cbs:
            targets.extend(did_cbs)
        global_cbs = self._event_listeners.get("")
        if global_cbs:
            targets.extend(global_cbs)
        for cb in targets:
            try:
                cb(dev.did, siid, eiid, ev_out)
            except Exception:
                _LOGGER.exception("Error notifying event entity listener")
        self.hass.bus.async_fire(
            f"{DOMAIN}_event",
            {
                "did": dev.did,
                "name": dev.name,
                "mac": dev.mac,
                "model": dev.model,
                "siid": siid,
                "eiid": eiid,
                "event": str(ev_out.get("event_slug") or f"{siid}:{eiid}"),
                "event_name": str(ev_out.get("event_name") or dev.last_event),
                "data_hex": str(ev_out.get("data_hex") or ""),
            },
        )

    @callback
    def _notify_hub_listeners(self) -> None:
        """Invoke global and hub/discovery listeners without waking per-device entity listeners."""
        targets: list[Callable[[], None]] = [*self._listeners, *self._discovery_listeners]
        for cb in targets:
            try:
                cb()
            except Exception:
                _LOGGER.exception("Error notifying hub listener")

    @callback
    def _notify_listeners(
        self,
        *,
        did: str | None = None,
        mac: str | None = None,
        discover: bool | None = None,
    ) -> None:
        """Invoke matching device/MAC listeners, global listeners, and discovery listeners when needed."""
        targets: list[Callable[[], None]] = list(self._listeners)
        if discover is True or discover is None or (did is None and mac is None):
            targets.extend(self._discovery_listeners)
        if did is not None:
            did_cbs = self._did_listeners.get(did)
            if did_cbs:
                targets.extend(did_cbs)
        elif mac is not None:
            mac_cbs = self._mac_listeners.get(mac.strip().upper())
            if mac_cbs:
                targets.extend(mac_cbs)
        else:
            for cbs in list(self._did_listeners.values()):
                targets.extend(cbs)
            for cbs in list(self._mac_listeners.values()):
                targets.extend(cbs)
        for cb in targets:
            try:
                cb()
            except Exception:
                _LOGGER.exception("Error notifying entity listener")

    # ------------------------------------------------------------------
    # Home Assistant 2026.9+ Bluetooth helpers
    # ------------------------------------------------------------------

    def _bt_scanner_count(self) -> int:
        if bluetooth is None:
            return 0
        try:
            passive = int(bluetooth.async_scanner_count(self.hass, connectable=False))
            conn = int(bluetooth.async_scanner_count(self.hass, connectable=True))
            return max(passive, conn)
        except Exception:
            return 0

    def _bt_ble_device_from_address(self, mac: str, *, connectable: bool = True) -> Any:
        if bluetooth is None:
            return None
        try:
            return bluetooth.async_ble_device_from_address(self.hass, mac, connectable=connectable)
        except Exception:
            return None

    @callback
    def _watch_raw_adv_mac(self, mac: str) -> None:
        if not self._running or bluetooth is None:
            return
        norm = mac.strip().upper()
        if not norm:
            return
        if norm in self._adv_mac_unsubs:
            self._adv_mac_unsubs.move_to_end(norm)
            return
        try:
            unsub = bluetooth.async_register_advertisement_callback(
                self.hass, self._handle_raw_bt_adv, norm
            )
        except Exception:
            return
        self._adv_mac_unsubs[norm] = unsub
        while len(self._adv_mac_unsubs) > _MAX_ADV_MAC_WATCHES:
            _old_mac, old_unsub = self._adv_mac_unsubs.popitem(last=False)
            with contextlib.suppress(Exception):
                old_unsub()

    @callback
    def _refresh_bt_discovered(self, *, include_raw: bool = False) -> None:
        if bluetooth is None:
            return
        now = time.monotonic()
        for conn_flag in (True, False):
            try:
                infos = bluetooth.async_discovered_service_info(self.hass, connectable=conn_flag)
            except Exception:
                continue
            for info in infos or ():
                if info is None:
                    continue
                mac = normalize_mac(getattr(info, "address", "")) or str(getattr(info, "address", "") or "").upper()
                if not mac or not self._is_relevant_ha_service_info(info, mac):
                    continue
                t_seen = getattr(info, "time", None)
                if isinstance(t_seen, (int, float)) and 0 < t_seen <= now and (now - float(t_seen)) > 120.0:
                    continue
                self._ingest_ha_service_info(
                    info,
                    include_raw=include_raw,
                    connectable_hint=conn_flag,
                )

    def _prune_proxy_caches(self, now: float) -> None:
        cutoff = now - _PROXY_CAND_TTL_S
        for mac in [m for m, (_d, _r, ts) in self._proxy_candidates.items() if ts < cutoff]:
            self._proxy_candidates.pop(mac, None)
            self._proxy_connectable.pop(mac, None)
        if len(self._proxy_candidates) > _MAX_PROXY_CANDIDATES:
            oldest = sorted(self._proxy_candidates.items(), key=lambda kv: kv[1][2])
            for mac, _ in oldest[: len(self._proxy_candidates) - _MAX_PROXY_CANDIDATES]:
                self._proxy_candidates.pop(mac, None)
                self._proxy_connectable.pop(mac, None)
        for mac in [m for m in self._proxy_connectable if m not in self._proxy_candidates]:
            self._proxy_connectable.pop(mac, None)
        if len(self._cand_backoff) > _MAX_BACKOFF_ENTRIES:
            for mac in [m for m, (_f, ra) in self._cand_backoff.items() if ra <= now]:
                self._cand_backoff.pop(mac, None)
            if len(self._cand_backoff) > _MAX_BACKOFF_ENTRIES:
                by_retry = sorted(self._cand_backoff.items(), key=lambda kv: kv[1][1])
                for mac, _ in by_retry[: len(self._cand_backoff) - _MAX_BACKOFF_ENTRIES]:
                    self._cand_backoff.pop(mac, None)

    @callback
    def _recheck_node_identity_matches(self) -> None:
        if not self.mesh.keys_ready:
            return
        now = time.monotonic()
        for mac, (raw_p, rssi, ts, dev_obj, conn) in list(self._nearby_proxies.items()):
            if now - ts > _PROXY_CAND_TTL_S:
                self._nearby_proxies.pop(mac, None)
                continue
            # Type 0x00 is matched on ingest; only re-evaluate Type 0x01 Node Identity entries
            if not raw_p or raw_p[0] != 0x01:
                continue
            prev_cand = self._proxy_candidates.get(mac)
            if prev_cand is not None and prev_cand[2] >= ts:
                continue
            matched, matched_addr = self.mesh.match_proxy_adv(raw_p, adv_mac=mac)
            if not matched:
                continue
            for reb in self.mesh.pop_pending_rebinds():
                reb_dev = self.mesh.devices_by_did.get(str(reb.get("did") or ""))
                if reb_dev is not None and reb_dev.saved:
                    self._finalize_healed_device(
                        reb_dev,
                        old_pri=int(reb.get("old_pri") or 0),
                        path="node_identity",
                        removed_orphans=reb.get("removed_orphans") or (),
                    )
            self._proxy_candidates[mac] = (dev_obj, rssi, ts)
            if conn:
                self._proxy_connectable[mac] = True
            if self.mesh.bind_node_identity_mac(matched_addr, mac):
                self._runtime_dirty = True
                self._schedule_runtime_save()

    def _wake_gatt_loop(self) -> None:
        if self._gatt_wake is not None:
            self._gatt_wake.set()

    def _spawn_bg_task(self, coro: Any, *, name: str) -> asyncio.Task:
        task = self.hass.async_create_background_task(coro, name=name)
        self._bg_tasks.add(task)

        def _done(t: asyncio.Task) -> None:
            self._bg_tasks.discard(t)
            if not t.cancelled():
                with contextlib.suppress(BaseException):
                    t.exception()

        task.add_done_callback(_done)
        return task

    def _check_duplicate_controller_entry(self) -> None:
        merged = self._merged_entry_config()
        nk = str(merged.get(CONF_NET_KEY) or "").strip()
        if not nk:
            return
        uni = max(1, min(0x7FFF, int(merged.get(CONF_UNICAST_ADDRESS, 1) or 1)))
        try:
            my_uid = compute_controller_unique_id(nk, uni)
        except ValueError:
            return
        cfg_entries = getattr(self.hass, "config_entries", None)
        async_entries = getattr(cfg_entries, "async_entries", None)
        if not callable(async_entries):
            return
        for other in async_entries(DOMAIN):
            if other.entry_id == self.entry.entry_id:
                continue
            other_merged = {**other.data, **other.options}
            other_nk = str(other_merged.get(CONF_NET_KEY) or "").strip()
            if not other_nk:
                continue
            other_uni = max(1, min(0x7FFF, int(other_merged.get(CONF_UNICAST_ADDRESS, 1) or 1)))
            try:
                other_uid = compute_controller_unique_id(other_nk, other_uni)
            except ValueError:
                continue
            if other_uid == my_uid or other.unique_id == my_uid:
                raise ConfigEntryError(
                    f"Duplicate Mesh controller {my_uid} conflicts with existing entry {other.entry_id}"
                )

    async def async_start(self) -> None:
        if self._running:
            return
        self._check_duplicate_controller_entry()
        self._running = True
        self._gatt_wake = asyncio.Event()
        try:
            # Offload gzipped MIoT catalog decompression to the executor thread pool
            await self.hass.async_add_executor_job(self.spec_registry.preload_catalog)
            await self._async_load_runtime_state()
            for dev in list(self.mesh.devices_by_did.values()):
                self._attach_cached_spec(dev)

            # Subscribe HA Bluetooth global passive callback
            if bluetooth is not None:
                try:
                    self._unsub_bt = bluetooth.async_register_callback(
                        self.hass,
                        self._handle_bt_adv,
                        bluetooth.BluetoothCallbackMatcher(connectable=False),
                        bluetooth.BluetoothScanningMode.PASSIVE,
                    )
                except Exception as exc:
                    _LOGGER.debug("HA Bluetooth callback unavailable (%s); direct ESPHome pool remains active", exc)
                    self._unsub_bt = None

            # Watch known Mesh & MiBeacon MACs for raw 0x2A packet delivery (bypasses dedup)
            for dev in list(self.mesh.devices_by_did.values()):
                if dev.mac:
                    self._watch_raw_adv_mac(dev.mac)
            for mac in list(self._mibeacon_keys.keys()):
                self._watch_raw_adv_mac(mac)

            # Pull currently cached HA Bluetooth devices once on startup
            self._refresh_bt_discovered(include_raw=True)

            # Start direct ESPHome :6053 pool if configured; otherwise probe mDNS when HA BT has 0 scanners
            if self._proxy_configs:
                self.pool.set_proxies(self._proxy_configs)
                await self.pool.start()
            elif self._bt_scanner_count() == 0:
                self._mdns_task = self.hass.async_create_background_task(
                    self._async_mdns_auto_connect(),
                    name=f"esphome_xiaomi_mesh_mdns_{self.entry.entry_id}",
                )

            if any(dev.spec is None and (dev.model or dev.urn) for dev in self.mesh.devices_by_did.values()):
                self._spec_task = self.hass.async_create_background_task(
                    self._async_fetch_missing_specs(),
                    name=f"esphome_xiaomi_mesh_spec_{self.entry.entry_id}",
                )

            self._gatt_task = self.hass.async_create_background_task(
                self._gatt_loop(),
                name=f"esphome_xiaomi_mesh_gatt_{self.entry.entry_id}",
            )
            self._trim_task = self.hass.async_create_background_task(
                self._async_trim_idle_caches(),
                name=f"esphome_xiaomi_mesh_trim_{self.entry.entry_id}",
            )
            self._schedule_room_assignment(delay_s=1.0)
            self._ensure_self_heal_watchdog()
            self._sync_repair_issues()
            if self._health_monitor_enabled:
                self._register_health_devices()
                self._probe_scheduler.start()
        except BaseException:
            with contextlib.suppress(BaseException):
                await self.async_stop()
            raise

    async def _async_trim_idle_caches(self) -> None:
        try:
            await asyncio.sleep(45.0)
        except asyncio.CancelledError:
            return
        if self._running:
            self.spec_registry.trim_idle_caches()

    @callback
    def _sync_repair_issues(self) -> None:
        if ir is None:
            return
        conflicts = set(getattr(self.pool, "subscription_conflicts", ()) or ()) if self._running else set()
        if not conflicts and not self._active_repair_issues:
            return
        desired = {f"subscription_conflict_{proxy_key}": str(proxy_key) for proxy_key in conflicts}
        for stale_id in list(self._active_repair_issues - set(desired)):
            with contextlib.suppress(Exception):
                ir.async_delete_issue(self.hass, DOMAIN, stale_id)
            self._active_repair_issues.discard(stale_id)
        for issue_id, proxy_key in desired.items():
            if issue_id not in self._active_repair_issues:
                with contextlib.suppress(Exception):
                    ir.async_create_issue(
                        self.hass,
                        DOMAIN,
                        issue_id,
                        is_fixable=False,
                        severity=ir.IssueSeverity.WARNING,
                        translation_key="proxy_subscription_conflict",
                        translation_placeholders={"proxy": proxy_key},
                    )
                self._active_repair_issues.add(issue_id)

    async def _async_mdns_auto_connect(self) -> None:
        try:
            discovered = await self.hass.async_add_executor_job(discover_esphome_mdns, 2.0)
            if not self._running or not discovered or self._proxy_configs:
                return
            cfgs = [ProxyConfig(host=d.host, port=d.port, name=d.name) for d in discovered]
            self.pool.set_proxies(cfgs)
            await self.pool.start()
            self._probe_scheduler.wake()
            self._notify_hub_listeners()
        except asyncio.CancelledError:
            return
        except Exception as exc:
            _LOGGER.debug("Auto mDNS ESPHome proxy discovery failed: %s", exc)

    @staticmethod
    async def _safe_disconnect_client(client: Any) -> None:
        with contextlib.suppress(Exception):
            await asyncio.wait_for(client.disconnect(), timeout=_DISCONNECT_TIMEOUT_S)

    async def async_stop(self) -> None:
        stop_lock = getattr(self, "_stop_lock", None)
        if stop_lock is None:
            stop_lock = asyncio.Lock()
            self._stop_lock = stop_lock
        async with stop_lock:
            event_waiters = getattr(self, "_event_waiters", None)
            if (
                not self._running
                and self._unsub_bt is None
                and not self._adv_mac_unsubs
                and self._client is None
                and not self.pool.running
                and not self._bg_tasks
                and not self._restore_tasks
                and not event_waiters
            ):
                return
            self._running = False
            probe_sched = getattr(self, "_probe_scheduler", None)
            if probe_sched is not None:
                await probe_sched.stop()
            self._wake_gatt_loop()
            if self._unsub_bt is not None:
                with contextlib.suppress(Exception):
                    self._unsub_bt()
                self._unsub_bt = None
            for unsub in list(self._adv_mac_unsubs.values()):
                with contextlib.suppress(Exception):
                    unsub()
            self._adv_mac_unsubs.clear()
            if event_waiters:
                for _w_kind, _w_src, fut in list(event_waiters):
                    if not fut.done():
                        fut.cancel()
                event_waiters.clear()

            async def _cancel_runtime_tasks(include_cmd_verifier: bool) -> None:
                to_cancel: list[asyncio.Task] = []
                if include_cmd_verifier:
                    to_cancel.extend(t for t in self._cmd_verifier.tasks if not t.done())
                    self._cmd_verifier.clear()
                for task_attr in (
                    "_trim_task",
                    "_spec_task",
                    "_mdns_task",
                    "_sync_task",
                    "_gatt_task",
                    "_room_assign_task",
                    "_self_heal_task",
                    "_self_heal_watchdog_task",
                ):
                    task = getattr(self, task_attr, None)
                    if task is not None:
                        setattr(self, task_attr, None)
                        if not task.done():
                            task.cancel()
                        to_cancel.append(task)
                for rtask in list(self._restore_tasks):
                    if not rtask.done():
                        rtask.cancel()
                    to_cancel.append(rtask)
                self._restore_tasks.clear()
                for bg in list(self._bg_tasks):
                    if not bg.done():
                        bg.cancel()
                    to_cancel.append(bg)
                self._bg_tasks.clear()
                if to_cancel:
                    await asyncio.gather(*to_cancel, return_exceptions=True)

            await _cancel_runtime_tasks(True)
            await self.pool.stop()
            pool_waiters = getattr(self.pool, "_event_waiters", None)
            if pool_waiters:
                for _w_kind, _w_src, fut in list(pool_waiters):
                    if not fut.done():
                        fut.cancel()
                pool_waiters.clear()
            pool_hooks = getattr(self.pool, "_adv_probe_hook", None)
            if pool_hooks:
                for _probe_pdu, (_pkey, fut) in list(pool_hooks.items()):
                    if not fut.done():
                        fut.cancel()
                pool_hooks.clear()
            await _cancel_runtime_tasks(False)

            for issue_id in list(self._active_repair_issues):
                if ir is not None:
                    with contextlib.suppress(Exception):
                        ir.async_delete_issue(self.hass, DOMAIN, issue_id)
                self._active_repair_issues.discard(issue_id)

            if self._client is not None:
                client = self._client
                disc_mac = self.active_proxy_mac if self.active_proxy_source == "ha_bluetooth" else ""
                self._client = None
                self.active_proxy_mac = ""
                self.active_proxy_source = ""
                self._mark_rust_proxy_disconnected(disc_mac)
                with contextlib.suppress(BaseException):
                    await finish_cleanup(self._safe_disconnect_client(client), grace=_DISCONNECT_TIMEOUT_S)

            self._write_locks.clear()
            self._coalesced_writes.clear()
            self._last_watched_info.clear()
            ha_adv_health = getattr(self, "_ha_adv_health", None)
            if ha_adv_health is not None:
                ha_adv_health.clear()
            self._gatt_wake = None

            self._cancel_pending_store_save()
            in_flight_save = getattr(self, "_runtime_save_task", None)
            if in_flight_save is not None:
                self._runtime_save_task = None
                if not in_flight_save.done():
                    in_flight_save.cancel()
                    with contextlib.suppress(BaseException):
                        await in_flight_save

            if (
                self.mesh.keys_ready
                or self._runtime_dirty
                or self._pending_store_flush
                or self.mibeacon_seen_keys
                or self._mibeacon_dynamic_migrated
            ):
                with contextlib.suppress(Exception):
                    await self.async_save_runtime_state(fsync=True)
            self._cancel_pending_store_save()

    def _record_cand_failure(self, mac: str) -> None:
        now = time.monotonic()
        fails, _ = self._cand_backoff.get(mac, (0, 0.0))
        fails += 1
        self._cand_backoff[mac] = (fails, now + ConnectionBackoff.cand_delay(fails))
        if len(self._cand_backoff) > _MAX_BACKOFF_ENTRIES:
            self._prune_proxy_caches(now)

    def _has_ha_bleak_gatt(self) -> bool:
        return bool(self._client is not None and getattr(self._client, "is_connected", False))

    def _ha_esphome_adv_services(self) -> list[str]:
        svcs = getattr(self.hass, "services", None)
        if svcs is None or not hasattr(svcs, "async_services_for_domain"):
            return []
        with contextlib.suppress(Exception):
            esphome_svcs = svcs.async_services_for_domain("esphome")
            if isinstance(esphome_svcs, Mapping):
                return [str(name) for name in esphome_svcs if str(name).endswith("_send_mesh_pdu")]
        return []

    @property
    def has_adv_tx_ready(self) -> bool:
        """Return True when either direct `:6053` pool or HA `esphome.*_send_mesh_pdu` is available."""
        if self.pool.running and self.pool.has_adv_tx:
            return True
        return bool(self._ha_esphome_adv_services())

    def _has_any_gatt(self) -> bool:
        return self._has_ha_bleak_gatt() or self.pool.has_active_gatt

    def _is_relevant_ha_service_info(self, service_info: Any, mac: str) -> bool:
        if (
            mac in self._adv_mac_unsubs
            or mac in self.mesh.devices_by_mac
            or mac in self._mibeacon_keys
        ):
            return True
        raw_sdata = getattr(service_info, "service_data", None)
        if raw_sdata:
            for k in raw_sdata:
                kl = str(k).lower()
                if any(tok in kl for tok in _PASSIVE_BLE_SHORT_KEYS):
                    return True
        raw_mfr = getattr(service_info, "manufacturer_data", None)
        if raw_mfr and 0x0969 in raw_mfr:
            return True
        raw_uuids = getattr(service_info, "service_uuids", None)
        if raw_uuids:
            for u in raw_uuids:
                ul = str(u).lower()
                if "1828" in ul or "1827" in ul:
                    return True
        raw_adv = getattr(service_info, "raw", None)
        return bool(isinstance(raw_adv, (bytes, bytearray)) and raw_adv and _has_relevant_ble_ad(memoryview(raw_adv)))

    def _seen_watched_dispatch(self, mac: str, service_info: Any) -> bool:
        prev = self._last_watched_info.get(mac)
        if prev is not None and prev[1] is service_info:
            return True
        self._last_watched_info[mac] = (id(service_info), service_info)
        self._last_watched_info.move_to_end(mac)
        while len(self._last_watched_info) > _MAX_ADV_MAC_WATCHES:
            self._last_watched_info.popitem(last=False)
        return False

    @callback
    def _handle_bt_adv(
        self,
        service_info: bluetooth.BluetoothServiceInfoBleak,
        _change: bluetooth.BluetoothChange,
    ) -> None:
        mac = str(getattr(service_info, "address", "") or "").upper()
        if not mac or not self._is_relevant_ha_service_info(service_info, mac):
            return
        if mac in self._adv_mac_unsubs and self._seen_watched_dispatch(mac, service_info):
            return
        self._ingest_ha_service_info(service_info, include_raw=True)

    @callback
    def _handle_raw_bt_adv(self, service_info: bluetooth.BluetoothServiceInfoBleak) -> None:
        mac = str(getattr(service_info, "address", "") or "").upper()
        if not mac:
            return
        if self._health_monitor_enabled:
            dev_hit = self.mesh.devices_by_mac.get(mac) if hasattr(self.mesh, "devices_by_mac") else None
            if dev_hit is None:
                norm_m = normalize_mac(mac)
                dev_hit = next(
                    (d for d in self.mesh.devices_by_did.values() if d.mac and normalize_mac(d.mac) == norm_m),
                    None,
                )
            if dev_hit is not None and not dev_hit.is_group:
                now = time.monotonic()
                self._lifeguard.record_rx(now)
                prev_adv = self._last_health_adv_ts.get(dev_hit.did)
                if prev_adv is None or (now - prev_adv) >= 5.0:
                    self._last_health_adv_ts[dev_hit.did] = now
                    self._register_health_device(dev_hit)
                    self._health_tracker.record_seen(
                        dev_hit.did, source=TrafficSource.PASSIVE_BEACON, now=now
                    )
                    rec_adv = self._health_tracker.get(dev_hit.did)
                    if rec_adv is not None and rec_adv.state.value == "suspect":
                        self._probe_scheduler.wake()
        if self._seen_watched_dispatch(mac, service_info):
            return
        self._ingest_ha_service_info(service_info, include_raw=True)

    def _record_ha_source_rssi(self, mac: str, source: object, rssi: int) -> None:
        ha_src = str(source or "").strip()
        if not ha_src or not mac:
            return
        src_map = self._ha_source_rssi.get(mac)
        if src_map is None:
            src_map = {}
        put_lru(self._ha_source_rssi, mac, src_map, 512)
        prev = src_map.get(ha_src)
        src_map[ha_src] = float(rssi) if prev is None else round(0.35 * float(rssi) + 0.65 * prev, 2)


    @callback
    def _ingest_ha_service_info(
        self,
        service_info: bluetooth.BluetoothServiceInfoBleak,
        *,
        include_raw: bool = True,
        connectable_hint: bool | None = None,
    ) -> None:
        mac = str(getattr(service_info, "address", "") or "").upper()
        if not mac:
            return
        raw_rssi = getattr(service_info, "rssi", None)
        rssi = int(raw_rssi) if raw_rssi is not None else -75
        svc_data = _normalize_svc_data(getattr(service_info, "service_data", None))
        svc_uuids = {str(u).lower() for u in (getattr(service_info, "service_uuids", None) or ())}
        now = time.monotonic()
        conn_attr = getattr(service_info, "connectable", None)
        is_connectable = bool(conn_attr if conn_attr is not None else (True if connectable_hint is None else connectable_hint))
        ble_dev_obj = getattr(service_info, "device", None)
        self._record_ha_source_rssi(mac, getattr(service_info, "source", ""), rssi)

        should_watch = mac in self._mibeacon_keys or mac in self.mesh.devices_by_mac

        # 1. Check 0x1828 GATT Proxy Service Data
        proxy_bytes = _get_svc_bytes(svc_data, _UUID_1828, "1828")
        if proxy_bytes:
            prev_proxy = self._nearby_proxies.get(mac)
            keep_dev = ble_dev_obj
            keep_conn = is_connectable
            if not is_connectable and prev_proxy is not None and prev_proxy[4]:
                keep_dev = prev_proxy[3]
                keep_conn = True
            put_lru(self._nearby_proxies, mac, (proxy_bytes, rssi, now, keep_dev, keep_conn), 128)

            if self.mesh.keys_ready:
                matched, matched_addr = self.mesh.match_proxy_adv(proxy_bytes, adv_mac=mac)
                if matched:
                    self.mesh.note_registered_seen(mac, now=now)
                    for reb in self.mesh.pop_pending_rebinds():
                        reb_dev = self.mesh.devices_by_did.get(str(reb.get("did") or ""))
                        if reb_dev is not None and reb_dev.saved:
                            self._finalize_healed_device(
                                reb_dev,
                                old_pri=int(reb.get("old_pri") or 0),
                                path="node_identity",
                                removed_orphans=reb.get("removed_orphans") or (),
                            )
                    should_watch = True
                    prev_c = self._proxy_candidates.get(mac)
                    if not is_connectable and prev_c is not None and self._proxy_connectable.get(mac):
                        self._proxy_candidates[mac] = (prev_c[0], rssi, now)
                    else:
                        self._proxy_candidates[mac] = (keep_dev, rssi, now)
                        if keep_conn:
                            self._proxy_connectable[mac] = True
                    if len(self._proxy_candidates) > _MAX_PROXY_CANDIDATES:
                        self._prune_proxy_caches(now)
                    if not self._has_any_gatt():
                        self._wake_gatt_loop()
                    if self.mesh.bind_node_identity_mac(matched_addr, mac):
                        self._runtime_dirty = True
                        self._schedule_runtime_save()
                elif len(proxy_bytes) >= 9 and proxy_bytes[0] == 0x00:
                    nid_hex = proxy_bytes[1:9].hex()
                    if (
                        nid_hex != self.mesh.network_id.hex()
                        and nid_hex not in self.nearby_mismatched_network_ids
                        and len(self.nearby_mismatched_network_ids) < 16
                    ):
                        self.nearby_mismatched_network_ids.add(nid_hex)
                        self._notify_hub_listeners()

        # 2. Check 0x1827 PB-GATT unprovisioned standard SIG Mesh devices
        prov_bytes = _get_svc_bytes(svc_data, _UUID_1827, "1827")
        if prov_bytes or _UUID_1827 in svc_uuids or "1827" in svc_uuids:
            uuid_hex = prov_bytes[:16].hex() if len(prov_bytes) >= 16 else ""
            loc_name = str(getattr(service_info, "name", "") or "").strip()
            prev_sig = self.nearby_unprov_sig.get(mac)
            if prev_sig is not None:
                prev_sig["rssi"] = rssi
                if loc_name:
                    prev_sig["name"] = loc_name
                if uuid_hex:
                    prev_sig["uuid"] = uuid_hex
                if ble_dev_obj is not None:
                    prev_sig["device"] = ble_dev_obj
                prev_sig["last_seen"] = now
                self.nearby_unprov_sig.move_to_end(mac)
            else:
                put_lru(
                    self.nearby_unprov_sig,
                    mac,
                    {
                        "mac": mac,
                        "name": loc_name,
                        "rssi": rssi,
                        "uuid": uuid_hex,
                        "device": ble_dev_obj,
                        "last_seen": now,
                    },
                    64,
                )
            self._observe_known_device_reset(mac, kind="sig_1827", pb_gatt=True)

        # 3. Check 0xFE95 Xiaomi MiBeacon & multi-brand passive BLE service/manufacturer data (both may coexist)
        local_name = str(getattr(service_info, "name", "") or "").strip()
        ha_source = str(getattr(service_info, "source", "") or "ha_bluetooth")
        mb_bytes = _get_svc_bytes(svc_data, _UUID_FE95, "fe95")
        if mb_bytes:
            self._handle_mibeacon(
                mac,
                rssi,
                mb_bytes,
                now,
                local_name=local_name,
                source=ha_source,
            )
        svc_16 = {
            uid16: raw_val
            for uuid_full, uuid_short, uid16 in PASSIVE_BLE_UUID_META
            if (raw_val := _get_svc_bytes(svc_data, uuid_full, uuid_short))
        }
        raw_mfr = getattr(service_info, "manufacturer_data", None)
        mfr_val = raw_mfr.get(0x0969) if isinstance(raw_mfr, Mapping) else None
        mfr_16 = {0x0969: bytes(mfr_val)} if isinstance(mfr_val, (bytes, bytearray, memoryview)) and mfr_val else {}
        if svc_16 or mfr_16:
            self._handle_passive_ble_adv(
                ParsedBleAdv(
                    mac=mac,
                    rssi=rssi,
                    local_name=local_name,
                    service_data_16=svc_16,
                    manufacturer_data=mfr_16,
                ),
                now,
            )

        # 4. Passive raw AD Type 0x2A Mesh Message & 0x2B Beacons (unprovisioned or Secure Network)
        raw_adv = getattr(service_info, "raw", None) if include_raw else None
        if isinstance(raw_adv, (bytes, bytearray)) and raw_adv:
            mesh_pdus, mesh_beacons = parse_mesh_raw_ad(raw_adv)
            if mesh_beacons:
                for beacon in mesh_beacons:
                    if len(beacon) >= 17 and beacon[0] == 0x00:
                        uuid_b = beacon[1:17].hex()
                        loc_name_b = str(getattr(service_info, "name", "") or "").strip()
                        put_lru(
                            self.nearby_unprov_sig,
                            mac,
                            {
                                "mac": mac,
                                "name": loc_name_b,
                                "rssi": rssi,
                                "uuid": uuid_b,
                                "device": ble_dev_obj,
                                "last_seen": now,
                            },
                            64,
                        )
                        self._observe_known_device_reset(
                            mac,
                            kind="sig_2b",
                            pb_gatt=bool(prov_bytes or _UUID_1827 in svc_uuids or "1827" in svc_uuids),
                        )
            if self.mesh.keys_ready:
                if mesh_beacons:
                    prev_iv = self.mesh.iv_index
                    for beacon in mesh_beacons:
                        if self.mesh.ingest_adv_beacon(beacon) is not None:
                            should_watch = True
                    if self.mesh.iv_index != prev_iv:
                        self._sync_rust_runtime()
                        self._schedule_runtime_save(force=True)
                if mesh_pdus:
                    changed_dids: dict[str, bool] = {}
                    _sig_full_decode_kinds = (
                        "sig",
                        "lightness_status",
                        "ctl_status",
                        "ctl_temp_status",
                        "light_hsl_status",
                        "gen_level_status",
                    )
                    for net_pdu in mesh_pdus:
                        rt_muts: Any = ()
                        rt_status = 0
                        with contextlib.suppress(Exception):
                            rt_status, rt_muts = self.runtime.ingest_ble_adv_with_status(
                                ha_source,
                                mac,
                                int(rssi),
                                0x002A,
                                bytes(net_pdu),
                                int(now * 1000.0),
                            )
                        # Rust `MeshRuntime` strips SIG transition targets/remaining_time and `src`/`dst`,
                        # so re-decode unsegmented SIG status frames via `ingest_adv_mesh_pdu`.
                        defer_sig_to_mesh = bool(
                            rt_muts
                            and not any(m.get("kind") in ("mesh_seg_ack", "mesh_ind_ack") for m in rt_muts)
                            and any(m.get("kind") in _sig_full_decode_kinds for m in rt_muts)
                        )
                        if rt_muts and not defer_sig_to_mesh and self._apply_runtime_mesh_mutations(rt_muts, now, changed_dids):
                            self.mesh.rx_adv_pdus += 1
                            self.mesh.rx_adv_decrypted += 1
                            should_watch = True
                            continue
                        if rt_status == 1:
                            self.mesh.rx_adv_pdus += 1
                            if (net_pdu[0] & 0x7F) != (self.mesh.nid & 0x7F):
                                self.mesh.rx_adv_foreign_nid += 1
                            continue
                        if rt_status == 5:
                            self.mesh.rx_adv_pdus += 1
                            should_watch = True
                            continue
                        decoded_evts = self.mesh.ingest_adv_mesh_pdu(net_pdu)
                        if decoded_evts:
                            should_watch = True
                        elif defer_sig_to_mesh and self.mesh.last_adv_dedup_hit is None:
                            if self._apply_runtime_mesh_mutations(rt_muts, now, changed_dids):
                                self.mesh.rx_adv_decrypted += 1
                                should_watch = True
                            continue
                        for evt in decoded_evts:
                            src = evt.get("src")
                            ttl = int(evt.get("ttl", 0))
                            if isinstance(src, int):
                                prev_t = self._src_best_ttl.get(src)
                                if prev_t is None or (now - prev_t[2] > 600.0) or ttl >= prev_t[0]:
                                    put_lru(self._src_best_ttl, src, (ttl, mac, now), 512)
                                    evt["adv_mac"] = mac
                                    evt["adv_rssi"] = rssi
                                    evt.setdefault("bearer", "ha_adv_0x2a")
                                    evt.setdefault("proxy", ha_source)
                            prev_vals: dict[tuple[int, int], Any] | None = None
                            if rt_status == 2 and not self._cmd_verifier.pending and isinstance(src, int):
                                pe = self.mesh.addr_to_dev.get(src)
                                if pe is not None:
                                    prev_vals = dict(pe[0].last_values)
                            ok_evt, did_evt, disc_evt = self._apply_resolved_event_did_info(evt, now)
                            if ok_evt and did_evt:
                                if prev_vals is not None and not disc_evt:
                                    cur_dev = self.mesh.devices_by_did.get(did_evt)
                                    if cur_dev is not None and cur_dev.last_values == prev_vals:
                                        continue
                                changed_dids[did_evt] = changed_dids.get(did_evt, False) or disc_evt
                    for changed_did, need_disc in changed_dids.items():
                        self._notify_listeners(did=changed_did, discover=need_disc)
                    self._schedule_pending_segment_acks()

        if should_watch:
            self._watch_raw_adv_mac(mac)

    def _apply_runtime_mesh_mutations(
        self,
        rt_muts: Sequence[Mapping[str, Any]],
        now: float,
        changed_dids: dict[str, bool],
    ) -> bool:
        """Apply pre-decoded Rust `MeshRuntime` mutations for known devices without Python re-decryption."""
        sig_light_kinds = (
            "gen_level_status",
            "lightness_status",
            "ctl_status",
            "ctl_temp_status",
            "light_hsl_status",
        )
        ack_muts: list[tuple[int, str, bytes]] = []
        resolved: list[tuple[MeshDevice, Mapping[str, Any]]] = []
        for m in rt_muts:
            kind = m.get("kind")
            did = str(m.get("did") or "")
            if kind in ("mesh_seg_ack", "mesh_ind_ack"):
                if did in self.suppressed_dids:
                    return False
                dev = self.mesh.devices_by_did.get(did)
                if dev is not None and dev.factory_reset_pending:
                    return False
                src_addr = dev.pri_address if dev is not None else 0
                if not src_addr:
                    with contextlib.suppress(ValueError, TypeError):
                        src_addr = int(str(m.get("key") or "0"), 0)
                raw_val = m.get("value")
                if isinstance(raw_val, (bytes, bytearray, memoryview)):
                    ack_bytes = bytes(raw_val)
                elif isinstance(raw_val, str) and raw_val:
                    try:
                        ack_bytes = bytes.fromhex(raw_val)
                    except ValueError:
                        return False
                else:
                    return False
                ack_muts.append((src_addr, str(kind), ack_bytes))
                continue
            if kind not in ("prop", "sig", "event") and not (
                kind in sig_light_kinds and isinstance(m.get("value"), Mapping)
            ):
                return False
            dev = self.mesh.devices_by_did.get(did)
            if dev is None or dev.factory_reset_pending or did in self.suppressed_dids:
                return False
            resolved.append((dev, m))

        for src_addr, ack_kind, ack_bytes in ack_muts:
            if not (1 <= src_addr <= 0x7FFF) or not ack_bytes:
                continue
            if ack_kind == "mesh_seg_ack":
                ack_pdus = self.mesh.build_control_network_pdus(src_addr, ack_bytes)
            else:
                ack_pdus = self.mesh.build_network_pdus_for_access(src_addr, ack_bytes)
            if ack_pdus:
                self.mesh._pending_seg_acks.extend(ack_pdus)
        if ack_muts:
            self._schedule_pending_segment_acks()

        for dev, m in resolved:
            kind = str(m["kind"])
            if kind in sig_light_kinds:
                val_map = m["value"]
                evt: dict[str, Any] = {
                    "kind": kind,
                    "src": dev.pri_address,
                    "adv_mac": str(m.get("mac") or dev.mac or ""),
                    "adv_rssi": int(m.get("rssi") or 0),
                    "bearer": "ha_adv_0x2a",
                    "proxy": str(m.get("proxy_id") or "ha_bluetooth"),
                }
                if "lightness" in val_map:
                    evt["present_lightness"] = val_map["lightness"]
                if "temp_k" in val_map:
                    evt["present_temperature"] = val_map["temp_k"]
                if "hue" in val_map:
                    evt["present_hue"] = val_map["hue"]
                if "sat" in val_map:
                    evt["present_saturation"] = val_map["sat"]
                if "rgb24" in val_map:
                    evt["rgb24"] = val_map["rgb24"]
                if "level" in val_map:
                    evt["present_level"] = val_map["level"]
                if "on" in val_map:
                    evt["present_onoff"] = 1 if val_map["on"] else 0
                ok_evt, did_evt, disc_evt = self._apply_resolved_event_did_info(evt, now)
                if ok_evt and did_evt:
                    changed_dids[did_evt] = changed_dids.get(did_evt, False) or disc_evt
                continue
            dev.last_seen = now
            self._lifeguard.record_rx(now)
            self._register_health_device(dev)
            woke_health = self._health_tracker.record_seen(
                dev.did,
                source=TrafficSource.PASSIVE_PROP_EVENT,
                now=now,
                siid=int(m["siid"]) if kind in ("prop", "sig") and "siid" in m else None,
                piid=int(m["piid"]) if kind in ("prop", "sig") and "piid" in m else None,
            )
            if dev.mac:
                self._watch_raw_adv_mac(dev.mac)
            if dev.did in self._unreachable_dids or woke_health:
                self._unreachable_dids.discard(dev.did)
                self._notify_hub_listeners()
            if kind in ("prop", "sig"):
                siid = int(m["siid"])
                piid = int(m["piid"])
                val = m["value"]
                dev.last_values[(siid, piid)] = val
                props = [{"siid": siid, "piid": piid, "value": val}]
                tx_meta = self._last_tx_meta.get(dev.did)
                if tx_meta is not None:
                    prev_matched = {
                        k for k, p in self._cmd_verifier.pending.items() if k[0] == dev.did and p.matched
                    }
                    self._cmd_verifier.observe_properties(dev.did, props)
                    if any(
                        k not in prev_matched and p.matched
                        for k, p in self._cmd_verifier.pending.items()
                        if k[0] == dev.did
                    ):
                        self._last_tx_meta.pop(dev.did, None)
                        tx_ts, tx_bearer, tx_proxy = tx_meta
                        self._record_ack_latency(
                            dev.did, (now - tx_ts) * 1000.0, bearer=tx_bearer, proxy_key=tx_proxy
                        )
                else:
                    self._cmd_verifier.observe_properties(dev.did, props)
                if maybe_update_restore_prefs(dev, self.self_healer):
                    self._runtime_dirty = True
                    self._schedule_runtime_save()
                if not dev.is_group and siid == 2 and piid == 1:
                    self._sync_group_state_from_member(dev.did, now)
                changed_dids[dev.did] = changed_dids.get(dev.did, False)
            else:
                had_last_event = bool(dev.last_event)
                siid = int(m.get("siid") or 0)
                eiid = int(m.get("eiid") or 0)
                data_hex = str(m.get("value") or "")
                spec_ev = dev.spec.get_event(siid, eiid) if dev.spec is not None else None
                if spec_ev is not None:
                    summary = spec_ev.name + (f" ({data_hex})" if data_hex else "")
                else:
                    summary = f"{siid}:{eiid}" + (f"({data_hex})" if data_hex else "")
                dev.last_event = summary[:255]
                ev_out: dict[str, Any] = {
                    "did": dev.did,
                    "src": dev.pri_address,
                    "siid": siid,
                    "eiid": eiid,
                    "data_hex": data_hex,
                }
                if spec_ev is not None:
                    ev_out["event_slug"] = spec_ev.slug
                    ev_out["event_name"] = spec_ev.name
                    ev_out["service_type"] = spec_ev.service_type
                self._notify_event_listeners(dev, ev_out)
                changed_dids[dev.did] = changed_dids.get(dev.did, False) or (
                    not had_last_event and bool(dev.last_event)
                )
        return True

    def _cleanup_stale_device_registry(self, orphan_dids: tuple[str, ...]) -> None:
        if not orphan_dids:
            return
        try:
            dev_reg = dr.async_get(self.hass)
        except Exception:
            return
        for did in orphan_dids:
            with contextlib.suppress(Exception):
                dev_entry = dev_reg.async_get_device(identifiers={(DOMAIN, did)})
                if dev_entry is not None:
                    dev_reg.async_remove_device(dev_entry.id)

    def _apply_resolved_event_did_info(self, evt: dict, now: float) -> tuple[bool, str | None, bool]:
        src = evt.get("src")
        adv_mac = normalize_mac(str(evt.get("adv_mac") or ""))
        prev_entry = self.mesh.addr_to_dev.get(src) if isinstance(src, int) else None
        prev_dev = prev_entry[0] if prev_entry is not None else None
        pending_mac_dev = self.mesh.devices_by_mac.get(adv_mac) if adv_mac else None
        was_reset_pending = bool(
            (prev_dev is not None and prev_dev.factory_reset_pending)
            or (pending_mac_dev is not None and pending_mac_dev.factory_reset_pending)
        )
        prev_mac_pri = pending_mac_dev.pri_address if pending_mac_dev is not None else 0
        had_last_event = bool(prev_dev.last_event) if prev_dev is not None else False
        prev_val_cnt = len(prev_dev.last_values) if prev_dev is not None else 0

        dev, props, ev_out, meta_changed, removed_orphans = self.mesh.resolve_decoded_event_with_meta(evt, now)
        if dev is None:
            return False, None, False
        rebinds = self.mesh.pop_pending_rebinds()

        if removed_orphans:
            self._cleanup_stale_device_registry(removed_orphans)
            self._runtime_dirty = True

        if dev.mac:
            self._watch_raw_adv_mac(dev.mac)

        if dev.saved and (rebinds or (was_reset_pending and not dev.factory_reset_pending)):
            reb_old_pri = int(rebinds[-1]["old_pri"]) if rebinds else prev_mac_pri
            self._finalize_healed_device(
                dev,
                old_pri=reb_old_pri,
                path="mesh_rebind" if rebinds else "mesh_rejoin",
                removed_orphans=(),
            )
        elif meta_changed:
            self._sync_rust_runtime()
            self._runtime_dirty = True
            self._schedule_runtime_save()
            self._recheck_node_identity_matches()
            if self.auto_assign_room and not dev.room and not dev.is_group:
                self._schedule_room_assignment()

        if dev.did in self.suppressed_dids:
            return False, None, False
        self._lifeguard.record_rx(now)
        self._register_health_device(dev)
        _p0 = props[0] if props else None
        woke_health = self._health_tracker.record_seen(
            dev.did,
            source=TrafficSource.PASSIVE_PROP_EVENT,
            now=now,
            proxy=str(evt.get("proxy") or ""),
            siid=int(_p0["siid"]) if isinstance(_p0, dict) and "siid" in _p0 else None,
            piid=int(_p0["piid"]) if isinstance(_p0, dict) and "piid" in _p0 else None,
        )
        if dev.did in self._unreachable_dids or woke_health:
            self._unreachable_dids.discard(dev.did)
            self._notify_hub_listeners()
        tx_meta = self._last_tx_meta.get(dev.did)
        if tx_meta is not None and props:
            prev_matched = {
                k for k, p in self._cmd_verifier.pending.items() if k[0] == dev.did and p.matched
            }
            self._cmd_verifier.observe_properties(dev.did, props)
            now_matched = any(
                k not in prev_matched and p.matched
                for k, p in self._cmd_verifier.pending.items()
                if k[0] == dev.did
            )
            if now_matched:
                self._last_tx_meta.pop(dev.did, None)
                tx_ts, tx_bearer, tx_proxy = tx_meta
                self._record_ack_latency(dev.did, (now - tx_ts) * 1000.0, bearer=tx_bearer, proxy_key=tx_proxy)
        else:
            self._cmd_verifier.observe_properties(dev.did, props)
        if props and _LOGGER.isEnabledFor(logging.DEBUG):
            _LOGGER.debug(
                "Mesh RX %s (%s) src=0x%04X bearer=%s proxy=%s props=%s",
                dev.name or dev.did,
                dev.did,
                src if isinstance(src, int) else 0,
                evt.get("bearer", ""),
                evt.get("proxy", ""),
                [(p.get("siid"), p.get("piid"), p.get("value")) for p in props],
            )
        if maybe_update_restore_prefs(dev, self.self_healer):
            self._runtime_dirty = True
            self._schedule_runtime_save()
        if props and not dev.is_group and any(
            isinstance(p, Mapping) and p.get("siid") == 2 and p.get("piid") == 1 for p in props
        ):
            self._sync_group_state_from_member(dev.did, now)
        if ev_out is not None:
            self._notify_event_listeners(dev, ev_out)
        need_discover = (
            meta_changed
            or (prev_dev is not dev)
            or (not had_last_event and bool(dev.last_event))
            or (dev.category == "sensor" and len(dev.last_values) > prev_val_cnt)
        )
        return bool(props or ev_out is not None or self.is_device_exposed(dev)), dev.did, need_discover

    def _sync_group_state_from_member(self, member_did: str, now: float) -> None:
        if not member_did:
            return
        for grp in list(self.mesh.devices_by_did.values()):
            if not grp.is_group or not grp.member_dids or member_did not in grp.member_dids:
                continue
            any_on = any(
                bool(m.last_values.get((2, 1)))
                for mdid in grp.member_dids
                if (m := self.mesh.devices_by_did.get(mdid)) is not None
            )
            if grp.last_values.get((2, 1)) != any_on:
                grp.last_values[(2, 1)] = any_on
                grp.last_seen = now
                self._notify_listeners(did=grp.did, discover=False)

    def _apply_resolved_event(self, evt: dict, now: float) -> bool:
        ok, _did, _disc = self._apply_resolved_event_did_info(evt, now)
        return ok

    def _handle_mibeacon(
        self,
        mac: str,
        rssi: int,
        raw: bytes,
        now: float,
        *,
        update_nearby: bool = True,
        local_name: str = "",
        source: str = "",
    ) -> None:
        frame = parse_mibeacon(raw, rssi=rssi, fallback_mac=mac)
        if frame is None:
            return
        if frame.is_mesh and frame.is_registered:
            self.mesh.note_registered_seen(frame.mac, now=now)
        if frame.is_mesh and frame.is_unprov:
            self._observe_known_device_reset(frame.mac, kind="xiaomi_fe95", pb_gatt=False)
        if update_nearby:
            if frame.is_mesh and frame.is_unprov:
                prev_ux = self.nearby_unprov_xiaomi.get(frame.mac)
                if prev_ux is not None:
                    prev_ux["pdid"] = frame.pdid
                    prev_ux["rssi"] = rssi
                    prev_ux["mesh_ver"] = frame.mesh_ver
                    prev_ux["pb_type"] = frame.pb_type
                    if local_name:
                        prev_ux["local_name"] = local_name
                    prev_ux["last_seen"] = now
                    self.nearby_unprov_xiaomi.move_to_end(frame.mac)
                else:
                    put_lru(
                        self.nearby_unprov_xiaomi,
                        frame.mac,
                        {
                            "mac": frame.mac,
                            "pdid": frame.pdid,
                            "rssi": rssi,
                            "mesh_ver": frame.mesh_ver,
                            "pb_type": frame.pb_type,
                            "local_name": local_name,
                            "last_seen": now,
                        },
                        64,
                    )
            elif not frame.is_mesh:
                mb_sig = zlib.crc32(raw) & 0xFFFFFFFF
                prev_mb = self.nearby_mibeacon.get(frame.mac)
                if prev_mb is not None:
                    prev_mb["pdid"] = frame.pdid
                    prev_mb["rssi"] = rssi
                    prev_mb["encrypted"] = frame.is_encrypted
                    prev_mb["protocol"] = "mibeacon"
                    prev_mb["brand"] = prev_mb.get("brand") or "Xiaomi"
                    if local_name:
                        prev_mb["local_name"] = local_name
                    prev_mb["passive_sig"] = mb_sig
                    prev_mb["last_seen"] = now
                    self.nearby_mibeacon.move_to_end(frame.mac)
                else:
                    put_lru(
                        self.nearby_mibeacon,
                        frame.mac,
                        {
                            "mac": frame.mac,
                            "pdid": frame.pdid,
                            "rssi": rssi,
                            "encrypted": frame.is_encrypted,
                            "protocol": "mibeacon",
                            "brand": "Xiaomi",
                            "local_name": local_name,
                            "passive_sig": mb_sig,
                            "last_seen": now,
                        },
                        64,
                    )
        if not frame.has_object:
            return
        if frame.mac not in self._mibeacon_keys:
            if (
                not self.auto_discover_ble
                or frame.is_encrypted
                or rssi < -75
                or frame.mac in self.suppressed_mibeacon_macs
            ):
                return
            pre_cnt_auto = extract_mibeacon_frame_counter(frame)
            if pre_cnt_auto is None or not self._mibeacon_counters.should_decrypt(
                frame.mac, pre_cnt_auto, now, strict_v4=False
            ):
                return
            dec_auto = decrypt_mibeacon(frame, b"")
            if dec_auto is None:
                return
            plaintext_auto, full_cnt_auto = dec_auto
            if not self._mibeacon_counters.commit(frame.mac, full_cnt_auto, now, strict_v4=False):
                return
            items_auto: list[tuple[str, Any]] = []
            for obj in parse_mibeacon_objects(plaintext_auto):
                decoded = decode_mibeacon_eid(obj.eid, obj.edata)
                if decoded:
                    for key, val, _comp, _m in decoded:
                        items_auto.append((key, val))
            if not items_auto:
                return
            disp_name = local_name or f"MiBeacon {frame.mac[-5:]}"
            if self._auto_register_passive_ble(
                frame.mac,
                name=disp_name,
                model=f"pdid_{frame.pdid}" if frame.pdid else "",
                rssi=rssi,
            ):
                put_lru(self._mibeacon_last_cnt, frame.mac, full_cnt_auto, 512)
                self._record_passive_items(frame.mac, items_auto)
            return

        bkey = self._mibeacon_key_bytes.get(frame.mac, b"")
        if frame.is_encrypted and not bkey:
            return
        # Devices with a configured bindkey emit encrypted frames; reject matching plaintext spoofs
        if not frame.is_encrypted and bkey:
            return
        rt_muts: Any = ()
        rt_status = 0
        proxy_src = source or self.active_proxy_source or "ha_bluetooth"
        with contextlib.suppress(Exception):
            rt_status, rt_muts = self.runtime.ingest_ble_adv_with_status(
                proxy_src,
                frame.mac,
                int(rssi),
                0xFE95,
                bytes(raw),
                int(now * 1000.0),
            )
        if rt_muts:
            pre_cnt_rt = extract_mibeacon_frame_counter(frame)
            if pre_cnt_rt is not None:
                put_lru(self._mibeacon_last_cnt, frame.mac, pre_cnt_rt, 512)
            items_rt = [(str(m["key"]), m["value"]) for m in rt_muts]
            if items_rt:
                self._record_passive_items(frame.mac, items_rt)
            return
        if rt_status in (1, 2) or (rt_status == 3 and frame.mac in self._mibeacon_unhandled_eids):
            if rt_status in (2, 3):
                pre_cnt_rt = extract_mibeacon_frame_counter(frame)
                if pre_cnt_rt is not None:
                    put_lru(self._mibeacon_last_cnt, frame.mac, pre_cnt_rt, 512)
            return

        strict_v4 = frame.is_encrypted and frame.version >= 4
        pre_cnt = extract_mibeacon_frame_counter(frame)
        if pre_cnt is None or not self._mibeacon_counters.should_decrypt(
            frame.mac, pre_cnt, now, strict_v4=strict_v4
        ):
            return

        dec = decrypt_mibeacon(frame, bkey)
        if dec is None:
            return
        plaintext, full_cnt = dec
        if not self._mibeacon_counters.commit(frame.mac, full_cnt, now, strict_v4=strict_v4):
            return
        put_lru(self._mibeacon_last_cnt, frame.mac, full_cnt, 512)

        dev_model = str((self._mibeacon_keys.get(frame.mac) or {}).get("model") or "")
        items: list[tuple[str, Any]] = []
        for obj in parse_mibeacon_objects(plaintext):
            decoded = decode_mibeacon_eid(obj.eid, obj.edata, model=dev_model)
            if not decoded:
                eid_hex = f"0x{obj.eid:04X}"
                unhandled = self._mibeacon_unhandled_eids.get(frame.mac)
                if unhandled is None:
                    unhandled = {}
                put_lru(self._mibeacon_unhandled_eids, frame.mac, unhandled, 256)
                first_for_mac = eid_hex not in unhandled
                if eid_hex in unhandled or len(unhandled) < 16:
                    unhandled[eid_hex] = obj.edata[:8].hex()
                if first_for_mac:
                    _LOGGER.debug(
                        "Unhandled MiBeacon EID %s (len=%d) from ...%s",
                        eid_hex,
                        len(obj.edata),
                        frame.mac[-5:],
                    )
                continue
            for key, val, _comp, _m in decoded:
                items.append((key, val))
        if items:
            self._record_passive_items(frame.mac, items)

    def _record_passive_items(self, mac: str, items: Sequence[tuple[Any, ...]]) -> None:
        """Persist decoded passive BLE key-value items and notify listeners."""
        bucket = self.mibeacon_states.get(mac)
        if bucket is None:
            bucket = {}
        put_lru(self.mibeacon_states, mac, bucket, 512)

        prev_bucket_keys = set(bucket.keys())
        prev_seen = self.mibeacon_seen_keys.get(mac)
        changed = False
        actions: list[str] = []
        new_keys: set[str] = set()
        for entry in items:
            key, val = entry[0], entry[1]
            bucket[key] = val
            changed = True
            if key not in prev_bucket_keys or not prev_seen or key not in prev_seen:
                new_keys.add(key)
            if key == "action" and isinstance(val, str) and val:
                actions.append(val)
        if changed:
            if new_keys and mac in self._mibeacon_keys:
                mac_seen = self.mibeacon_seen_keys.setdefault(mac, set())
                before_len = len(mac_seen)
                mac_seen.update(new_keys)
                if len(mac_seen) != before_len:
                    self._runtime_dirty = True
                    self._schedule_runtime_save()
            self._notify_listeners(mac=mac, discover=bool(new_keys))
            if actions:
                for cb in list(self._mibeacon_action_listeners.get(mac, ())):
                    for act in actions:
                        try:
                            cb(act)
                        except Exception:
                            _LOGGER.exception("Error notifying MiBeacon button listener")

    @staticmethod
    def _passive_ble_sig(adv: ParsedBleAdv) -> int:
        crc = 0
        for uid16, payload in sorted(adv.service_data_16.items()):
            if uid16 == 0xFE95:
                continue
            crc = zlib.crc32(uid16.to_bytes(2, "little"), crc)
            crc = zlib.crc32(payload, crc)
        for cid, payload in sorted(adv.manufacturer_data.items()):
            crc = zlib.crc32(cid.to_bytes(2, "little"), crc)
            crc = zlib.crc32(payload, crc)
        return crc & 0xFFFFFFFF

    def _upsert_nearby_passive_ble(
        self,
        mac: str,
        *,
        rssi: int,
        now: float,
        local_name: str,
        brand: str,
        protocol: str,
        pdid: int,
        encrypted: bool,
        passive_sig: int,
    ) -> None:
        prev_mb = self.nearby_mibeacon.get(mac)
        if prev_mb is not None:
            prev_mb["pdid"] = pdid
            prev_mb["rssi"] = rssi
            prev_mb["encrypted"] = encrypted
            prev_mb["protocol"] = protocol
            prev_mb["brand"] = brand
            if local_name:
                prev_mb["local_name"] = local_name
            prev_mb["passive_sig"] = passive_sig
            prev_mb["last_seen"] = now
            self.nearby_mibeacon.move_to_end(mac)
            return
        put_lru(
            self.nearby_mibeacon,
            mac,
            {
                "mac": mac,
                "pdid": pdid,
                "rssi": rssi,
                "encrypted": encrypted,
                "protocol": protocol,
                "brand": brand,
                "local_name": local_name,
                "passive_sig": passive_sig,
                "last_seen": now,
            },
            64,
        )

    def _handle_passive_ble_adv(
        self,
        adv: ParsedBleAdv,
        now: float,
        *,
        update_nearby: bool = True,
    ) -> None:
        mac = adv.mac.upper()
        if not mac:
            return
        passive_sig = self._passive_ble_sig(adv)
        passive_raw = adv.passive_ble_raw
        proto_id = passive_raw[0] if passive_raw is not None else 0

        if mac not in self._mibeacon_keys:
            can_auto = (
                self.auto_discover_ble
                and adv.rssi >= -75
                and mac not in self.suppressed_mibeacon_macs
            )
            if not update_nearby and not can_auto:
                return
            prev_mb = self.nearby_mibeacon.get(mac)
            if not can_auto and prev_mb is not None and prev_mb.get("passive_sig") == passive_sig:
                prev_mb["rssi"] = adv.rssi
                if adv.local_name:
                    prev_mb["local_name"] = adv.local_name
                prev_mb["last_seen"] = now
                self.nearby_mibeacon.move_to_end(mac)
                return
            meta_res = decode_multi_brand_passive_adv(
                adv,
                bindkey=b"",
                counter_tracker=self._mibeacon_counters if can_auto else None,
                now=now,
            )
            if meta_res is None:
                return
            if update_nearby:
                self._upsert_nearby_passive_ble(
                    mac,
                    rssi=adv.rssi,
                    now=now,
                    local_name=adv.local_name,
                    brand=meta_res.brand,
                    protocol=meta_res.protocol,
                    pdid=proto_id,
                    encrypted=meta_res.encrypted,
                    passive_sig=passive_sig,
                )
            if can_auto and not meta_res.encrypted and meta_res.items:
                disp_name = adv.local_name or f"{meta_res.brand} {mac[-5:]}"
                if self._auto_register_passive_ble(
                    mac,
                    name=disp_name,
                    model=meta_res.model or meta_res.brand,
                    rssi=adv.rssi,
                ):
                    self._record_passive_items(meta_res.mac, meta_res.items)
            return

        bkey = self._mibeacon_key_bytes.get(mac, b"")
        res = decode_multi_brand_passive_adv(
            adv,
            bindkey=bkey,
            counter_tracker=self._mibeacon_counters,
            now=now,
        )
        if res is None:
            return
        if update_nearby:
            self._upsert_nearby_passive_ble(
                mac,
                rssi=adv.rssi,
                now=now,
                local_name=adv.local_name,
                brand=res.brand,
                protocol=res.protocol,
                pdid=proto_id,
                encrypted=res.encrypted,
                passive_sig=passive_sig,
            )
        if res.items:
            self._record_passive_items(res.mac, res.items)

    # ------------------------------------------------------------------
    # Direct ESPHome :6053 Pool Callbacks
    # ------------------------------------------------------------------

    @callback
    def _handle_pool_mesh_event(self, evt: dict) -> None:
        if not self._running:
            return
        self._dispatch_waiters(evt)
        self._schedule_pending_segment_acks()
        self._sync_repair_issues()
        kind = str(evt.get("kind") or "")
        if kind == "mesh_beacon":
            if self.mesh.iv_index != self._persisted_iv:
                self._sync_rust_runtime()
                self._schedule_runtime_save(force=True)
            return
        if kind == "unprov_sig":
            rmac = str(evt.get("mac") or "").strip().upper()
            if rmac:
                has_pb = bool(evt.get("pb_gatt", False))
                self._observe_known_device_reset(
                    rmac,
                    kind="sig_1827" if has_pb else "sig_2b",
                    pb_gatt=has_pb,
                )
            return
        if kind == "self_heal_rebind":
            reb_dev = self.mesh.devices_by_did.get(str(evt.get("did") or ""))
            if reb_dev is not None and reb_dev.saved:
                self._finalize_healed_device(
                    reb_dev,
                    old_pri=int(evt.get("old_pri") or 0),
                    path="node_identity",
                    removed_orphans=evt.get("removed_orphans") or (),
                )
            return
        ok, did, need_disc = self._apply_resolved_event_did_info(evt, time.monotonic())
        if ok and did:
            self._notify_listeners(did=did, discover=need_disc)

    @callback
    def _handle_pool_mibeacon(self, proxy_key: str, adv: Any) -> None:
        if not self._running:
            return
        self._sync_repair_issues()
        now = time.monotonic()
        if getattr(adv, "mibeacon_raw", None):
            self._handle_mibeacon(
                adv.mac,
                adv.rssi,
                bytes(adv.mibeacon_raw),
                now,
                update_nearby=False,
                local_name=getattr(adv, "local_name", "") or "",
                source=proxy_key,
            )
        if isinstance(adv, ParsedBleAdv):
            if adv.is_sig_unprovisioned and adv.mac:
                has_pb_gatt = (0x1827 in adv.service_data_16) or (0x1827 in adv.service_uuids_16)
                self._observe_known_device_reset(
                    adv.mac,
                    kind="sig_1827" if has_pb_gatt else "sig_2b",
                    pb_gatt=has_pb_gatt,
                )
            if adv.passive_ble_raw is not None:
                self._handle_passive_ble_adv(adv, now, update_nearby=False)

    @callback
    def _handle_pool_gatt_connected(self, sess: ActiveGattSession) -> None:
        if not self._running:
            return
        self._sync_repair_issues()
        if not self._has_ha_bleak_gatt():
            self.active_proxy_mac = sess.ble_mac
            self.active_proxy_source = "esphome_pool"
            pkey = str(sess.proxy_key)
            self._rust_gatt_proxies.add(pkey)
            with contextlib.suppress(Exception):
                self.runtime.set_proxy_gatt_state(pkey, True, False)
            self.last_gatt_error = ""
            self._schedule_runtime_save()
            self._notify_hub_listeners()
            if self._sync_task is None or self._sync_task.done():
                self._sync_task = self.hass.async_create_background_task(
                    self._async_initial_sync(),
                    name=f"esphome_xiaomi_mesh_sync_{self.entry.entry_id}",
                )

    @callback
    def _handle_pool_gatt_disconnected(self) -> None:
        if not self._running:
            return
        self._sync_repair_issues()
        cur_proxies = {str(p) for p in self.pool.connected_proxy_keys}
        if self.active_proxy_source == "ha_bluetooth" and self.active_proxy_mac:
            cur_proxies.add(self.active_proxy_mac)
        for pkey in list(self._rust_gatt_proxies - cur_proxies):
            with contextlib.suppress(Exception):
                self.runtime.set_proxy_gatt_state(pkey, False, False)
        self._rust_gatt_proxies = cur_proxies
        if self.active_proxy_source == "esphome_pool" and not self._has_ha_bleak_gatt():
            self.active_proxy_mac = ""
            self.active_proxy_source = ""
            self._wake_gatt_loop()
            self._notify_hub_listeners()

    # ------------------------------------------------------------------
    # GATT Proxy Management (HA Bleak + Pool)
    # ------------------------------------------------------------------

    def _select_ha_candidates(
        self,
        *,
        prefer_mac: str = "",
        ignore_backoff: bool = False,
    ) -> list[tuple[str, object, int]]:
        now = time.monotonic()
        self._prune_proxy_caches(now)
        fresh: list[tuple[str, object, int]] = []
        pref = prefer_mac.strip().upper()
        for mac, (dev, rssi, _ts) in list(self._proxy_candidates.items()):
            bo = self._cand_backoff.get(mac)
            if not ignore_backoff and bo is not None and bo[1] > now:
                continue
            fresh.append((mac, dev, rssi))
        fresh.sort(key=lambda item: (1 if (pref and item[0] == pref) else 0, item[2]), reverse=True)
        return fresh

    async def _restart_initial_sync(self) -> None:
        prev = self._sync_task
        if prev is not None and not prev.done():
            prev.cancel()
            with contextlib.suppress(asyncio.CancelledError, Exception):
                await prev
        self._sync_task = self.hass.async_create_background_task(
            self._async_initial_sync(),
            name=f"esphome_xiaomi_mesh_sync_{self.entry.entry_id}",
        )

    async def _connect_ha_bleak_candidate(self, mac: str, fallback_dev: object, rssi: int) -> bool:
        async with self._gatt_conn_lock:
            if self._has_ha_bleak_gatt():
                return True
            fresh_dev = self._bt_ble_device_from_address(mac, connectable=True)
            if fresh_dev is None and self._proxy_connectable.get(mac):
                fresh_dev = fallback_dev
            if fresh_dev is None:
                self.last_gatt_error = (
                    f"{mac}: no connectable HA Bluetooth proxy "
                    "(enable bluetooth_proxy active: true or configure a direct :6053 proxy)"
                )
                return False

            client = None
            connected = False
            try:
                sar = ProxySarAssembler()

                def _on_disc(cl) -> None:
                    def _clear() -> None:
                        if self._client is cl:
                            disc_mac = self.active_proxy_mac if self.active_proxy_source == "ha_bluetooth" else ""
                            self._client = None
                            if self.active_proxy_source == "ha_bluetooth":
                                sess = self.pool.active_session
                                if sess is not None and self.pool.has_active_gatt:
                                    self.active_proxy_mac = sess.ble_mac
                                    self.active_proxy_source = "esphome_pool"
                                else:
                                    self.active_proxy_mac = ""
                                    self.active_proxy_source = ""
                            self._mark_rust_proxy_disconnected(disc_mac)
                            self._wake_gatt_loop()
                            self._notify_hub_listeners()

                    self.hass.loop.call_soon_threadsafe(_clear)

                client = await bleak_retry_connector.establish_connection(
                    _BleakClientCls,
                    fresh_dev,
                    f"xiaomi_mesh_{mac}",
                    disconnected_callback=_on_disc,
                )
                connected = True

                def _on_notify(_sender, data: bytearray) -> None:
                    self.hass.loop.call_soon_threadsafe(self._process_gatt_chunk, sar, bytes(data))

                await asyncio.wait_for(
                    client.start_notify(GATT_PROXY_DATA_OUT_UUID, _on_notify),
                    timeout=_GATT_WRITE_TIMEOUT_S,
                )

                # Explicit 0x2902 CCCD descriptor write for ESPHome/BlueZ interoperability
                services = getattr(client, "services", None)
                if services is not None:
                    for svc in services:
                        for ch in getattr(svc, "characteristics", ()) or ():
                            if str(getattr(ch, "uuid", "")).lower() == GATT_PROXY_DATA_OUT_UUID:
                                for desc in getattr(ch, "descriptors", ()) or ():
                                    if str(getattr(desc, "uuid", "")).lower().startswith("00002902"):
                                        with contextlib.suppress(Exception):
                                            await asyncio.wait_for(
                                                client.write_gatt_descriptor(desc.handle, b"\x01\x00"),
                                                timeout=4.0,
                                            )

                mtu = int(getattr(client, "mtu_size", 23) or 23)
                filter_pdu = self.mesh.build_proxy_set_filter_type_pdu(PROXY_FILTER_BLACKLIST)
                if filter_pdu:
                    async with self._tx_lock:
                        try:
                            await asyncio.wait_for(
                                client.write_gatt_char(GATT_PROXY_DATA_IN_UUID, filter_pdu, response=False),
                                timeout=_GATT_WRITE_TIMEOUT_S,
                            )
                        except Exception as exc:
                            _LOGGER.debug(
                                "Proxy Config Blacklist filter write ignored on %s: %s",
                                mac,
                                exc,
                            )

                self._client = client
                self.active_proxy_mac = mac
                self.active_proxy_source = "ha_bluetooth"
                self._rust_gatt_proxies.add(mac)
                with contextlib.suppress(Exception):
                    self.runtime.set_proxy_gatt_state(mac, True, False)
                self._ha_gatt_connected_at = time.monotonic()
                self._ha_gatt_rssi = int(rssi)
                self._ha_gatt_last_tx_at = 0.0
                self.last_gatt_error = ""
                self._cand_backoff.pop(mac, None)
                self._schedule_runtime_save()
                _LOGGER.info(
                    "Connected to Xiaomi Mesh GATT Proxy %s via HA Bluetooth (RSSI %d dBm, MTU %d)",
                    mac,
                    rssi,
                    mtu,
                )
                self._notify_hub_listeners()
                await self._restart_initial_sync()
                return True
            except asyncio.CancelledError:
                if connected and client is not None:
                    with contextlib.suppress(BaseException):
                        await finish_cleanup(self._safe_disconnect_client(client), grace=_DISCONNECT_TIMEOUT_S)
                raise
            except Exception as exc:
                self.last_gatt_error = f"{mac}: {exc}"
                _LOGGER.debug("Xiaomi Mesh GATT Proxy connect to %s failed: %s", mac, exc)
                self._record_cand_failure(mac)
                if self._client is client:
                    self._client = None
                if connected and client is not None:
                    await self._safe_disconnect_client(client)
                return False

    async def _gatt_loop(self) -> None:
        wake = self._gatt_wake
        last_prune = time.monotonic()
        no_cands = False
        while self._running:
            try:
                is_connected = self._has_any_gatt()
                wait_s = 45.0 if is_connected else (18.0 if no_cands else 2.0)
                if wake is not None:
                    wake.clear()
                    with contextlib.suppress(TimeoutError):
                        await asyncio.wait_for(wake.wait(), timeout=wait_s)
                else:
                    await asyncio.sleep(wait_s)
            except asyncio.CancelledError:
                return
            if not self._running:
                return
            self._sync_repair_issues()
            if not self.mesh.keys_ready or self._provisioning:
                continue

            now = time.monotonic()
            if (now - last_prune) >= 30.0:
                self._prune_proxy_caches(now)
                last_prune = now

            # While GATT is connected, skip HA Bluetooth full discovery scans and ECB loops
            if self._has_ha_bleak_gatt():
                if (
                    not self._tx_lock.locked()
                    and (now - self._ha_gatt_connected_at) >= 45.0
                    and (self._ha_gatt_last_tx_at <= 0.0 or (now - self._ha_gatt_last_tx_at) >= 10.0)
                ):
                    self._refresh_bt_discovered(include_raw=False)
                    self._recheck_node_identity_matches()
                    roam_cands = self._select_ha_candidates(ignore_backoff=False)
                    if (
                        roam_cands
                        and roam_cands[0][0] != self.active_proxy_mac
                        and roam_cands[0][2] >= (self._ha_gatt_rssi + 8)
                    ):
                        old_client = self._client
                        old_mac = self.active_proxy_mac
                        self._client = None
                        self.active_proxy_mac = ""
                        self.active_proxy_source = ""
                        self._mark_rust_proxy_disconnected(old_mac)
                        if old_client is not None:
                            await self._safe_disconnect_client(old_client)
                        try:
                            await asyncio.wait_for(
                                self._connect_ha_bleak_candidate(*roam_cands[0]), timeout=15.0
                            )
                        except asyncio.CancelledError:
                            return
                        except TimeoutError:
                            self._record_cand_failure(roam_cands[0][0])
                no_cands = False
                continue
            if self.pool.has_active_gatt and self.pool.active_session is not None:
                self.active_proxy_mac = self.pool.active_session.ble_mac
                self.active_proxy_source = "esphome_pool"
                no_cands = False
                continue

            if self.active_proxy_source == "ha_bluetooth":
                self.active_proxy_mac = ""
                self.active_proxy_source = ""

            # Refresh HA Bluetooth candidates only while disconnected
            self._refresh_bt_discovered(include_raw=False)
            self._recheck_node_identity_matches()

            cands = self._select_ha_candidates(ignore_backoff=False)
            if not cands:
                no_cands = True
                continue
            no_cands = False
            mac, ble_dev, rssi = cands[0]
            try:
                ok = await asyncio.wait_for(self._connect_ha_bleak_candidate(mac, ble_dev, rssi), timeout=15.0)
            except asyncio.CancelledError:
                return
            except TimeoutError:
                self._record_cand_failure(mac)
                ok = False
            if not ok:
                await asyncio.sleep(1.5)

    async def async_ensure_gatt_connected(
        self,
        timeout: float = 8.0,
        *,
        prefer_mac: str = "",
        fail_fast_if_empty: bool = False,
    ) -> bool:
        """Establish an active `0x1828` GATT Proxy connection strictly bounded by `timeout`."""
        if not self.mesh.keys_ready:
            return False
        if self._has_any_gatt():
            return True

        deadline = time.monotonic() + max(1.0, float(timeout))
        self._refresh_bt_discovered(include_raw=False)
        self._recheck_node_identity_matches()

        cands = self._select_ha_candidates(prefer_mac=prefer_mac, ignore_backoff=False)
        if not cands:
            cands = self._select_ha_candidates(prefer_mac=prefer_mac, ignore_backoff=True)
        for mac, ble_dev, rssi in cands[:2]:
            rem = deadline - time.monotonic()
            if rem <= 0.25:
                break
            try:
                if await asyncio.wait_for(self._connect_ha_bleak_candidate(mac, ble_dev, rssi), timeout=rem):
                    return True
            except TimeoutError:
                self.last_gatt_error = f"{mac}: GATT connect timed out"
                self._record_cand_failure(mac)

        rem = deadline - time.monotonic()
        if self.pool.running and rem > 0.25:
            return await self.pool.wait_for_gatt_ready(
                timeout=rem, prefer_mac=prefer_mac, fail_fast_if_empty=fail_fast_if_empty
            )
        return self._has_any_gatt()

    async def _async_initial_sync(self) -> None:
        try:
            await asyncio.sleep(0.5)
            for did in list(self.mesh.devices_by_did.keys()):
                if not self._running or not self._has_any_gatt():
                    break
                dev = self.mesh.devices_by_did.get(did)
                if dev is None or not self.is_device_exposed(dev) or dev.pri_address <= 0 or dev.is_group:
                    continue
                await self.async_query_device_state(did)
                await asyncio.sleep(0.15)
        except asyncio.CancelledError:
            return

    def _dispatch_waiters(self, evt: dict) -> None:
        if not self._event_waiters:
            return
        kind = str(evt.get("kind") or "")
        src = evt.get("src")
        rem: list[tuple[str, int, asyncio.Future[dict]]] = []
        for w_kind, w_src, fut in self._event_waiters:
            if fut.done():
                continue
            if w_kind == kind and (w_src == 0 or w_src == src):
                fut.set_result(evt)
            else:
                rem.append((w_kind, w_src, fut))
        self._event_waiters = rem

    @callback
    def _schedule_pending_segment_acks(self) -> None:
        if not self._running or not self._has_any_gatt():
            return
        acks = self.mesh.pop_pending_segment_acks()
        if not acks:
            return
        self._spawn_bg_task(
            self._async_send_segment_acks(acks),
            name=f"esphome_xiaomi_mesh_seg_ack_{self.entry.entry_id}",
        )

    async def _async_send_segment_acks(self, ack_pdus: list[bytes]) -> None:
        if not ack_pdus:
            return
        if self._has_ha_bleak_gatt():
            async with self._tx_lock:
                client = self._client
                if client is not None and getattr(client, "is_connected", False):
                    try:
                        mtu = int(getattr(client, "mtu_size", 23) or 23)
                        chunks = [
                            chunk
                            for ack_pdu in ack_pdus
                            for chunk in sar_encode(PROXY_MSG_NETWORK, ack_pdu, mtu=mtu)
                        ]
                        for idx, chunk in enumerate(chunks):
                            if idx > 0:
                                await asyncio.sleep(0.012)
                            await asyncio.wait_for(
                                client.write_gatt_char(GATT_PROXY_DATA_IN_UUID, chunk, response=False),
                                timeout=_GATT_WRITE_TIMEOUT_S,
                            )
                        self._schedule_runtime_save()
                        return
                    except Exception as exc:
                        _LOGGER.debug("Best-effort HA Bleak Segment Ack TX failed: %s", exc)
                        return
        if self.pool.running and self.pool.has_active_gatt:
            with contextlib.suppress(Exception):
                await self.pool.send_mesh_pdus_detailed(ack_pdus, prefer_adv_fallback=False)
                self._schedule_runtime_save()

    @callback
    def _process_gatt_chunk(self, sar: ProxySarAssembler, data: bytes) -> None:
        if not self._running:
            return
        assembled = sar.feed(data)
        if assembled is None:
            return
        mtype, payload = assembled
        changed_dids: dict[str, bool] = {}
        now = time.monotonic()
        for evt in self.mesh.ingest_proxy_pdu(mtype, payload):
            kind = str(evt.get("kind") or "")
            self._dispatch_waiters(evt)
            if kind == "mesh_beacon":
                if self.mesh.iv_index != self._persisted_iv:
                    self._sync_rust_runtime()
                    self._schedule_runtime_save(force=True)
                continue
            evt.setdefault("bearer", "ha_gatt_proxy")
            evt.setdefault("proxy", self.active_proxy_mac or "ha_bluetooth")
            ok, did, need_disc = self._apply_resolved_event_did_info(evt, now)
            if ok and did:
                changed_dids[did] = changed_dids.get(did, False) or need_disc
        self._schedule_pending_segment_acks()
        for did, need_disc in changed_dids.items():
            self._notify_listeners(did=did, discover=need_disc)

    async def _wait_mesh_event(self, kind: str, src: int = 0, timeout: float = 4.0) -> dict | None:
        fut: asyncio.Future[dict] = self.hass.loop.create_future()
        waiter = (kind, int(src), fut)
        self._event_waiters.append(waiter)
        try:
            return await asyncio.wait_for(fut, timeout=timeout)
        except TimeoutError:
            return None
        finally:
            if waiter in self._event_waiters:
                self._event_waiters.remove(waiter)

    async def _send_raw_mesh_pdus(self, pdus: list[bytes]) -> bool:
        if not pdus or not self._has_ha_bleak_gatt():
            return False
        async with self._tx_lock:
            client = self._client
            if client is None or not getattr(client, "is_connected", False):
                return False
            try:
                self._ha_gatt_last_tx_at = time.monotonic()
                mtu = int(getattr(client, "mtu_size", 23) or 23)
                chunks = [
                    chunk
                    for net_pdu in pdus
                    for chunk in sar_encode(PROXY_MSG_NETWORK, net_pdu, mtu=mtu)
                ]
                for idx, chunk in enumerate(chunks):
                    if idx > 0:
                        await asyncio.sleep(0.012)
                    await asyncio.wait_for(
                        client.write_gatt_char(GATT_PROXY_DATA_IN_UUID, chunk, response=False),
                        timeout=_GATT_WRITE_TIMEOUT_S,
                    )
                self._ha_gatt_last_tx_at = time.monotonic()
                self._schedule_runtime_save()
                return True
            except Exception as exc:
                self.last_gatt_error = f"GATT 写入失败: {exc}"
                _LOGGER.warning("Failed writing Mesh GATT Proxy command: %s", exc)
                if self._client is client:
                    mac = self.active_proxy_mac
                    self._client = None
                    if self.active_proxy_source == "ha_bluetooth":
                        self.active_proxy_mac = ""
                        self.active_proxy_source = ""
                    self._mark_rust_proxy_disconnected(mac)
                    if mac:
                        self._record_cand_failure(mac)
                    self._wake_gatt_loop()
                    self._notify_hub_listeners()
                await self._safe_disconnect_client(client)
                return False

    def _record_ack_latency(
        self,
        did: str,
        latency_ms: float,
        *,
        bearer: str = "",
        proxy_key: str = "",
    ) -> None:
        if not math.isfinite(latency_ms):
            return
        val = max(1.0, min(15000.0, float(latency_ms)))
        self.avg_ack_ms = val if self.avg_ack_ms is None else round(0.25 * val + 0.75 * self.avg_ack_ms, 1)
        if bearer == "ha_esphome_adv_0x2a" and proxy_key:
            st = self._ha_adv_health.setdefault(proxy_key, {"ok": 0.0, "err": 0.0})
            prev_ema = st.get("ema_ack_ms")
            st["ema_ack_ms"] = val if prev_ema is None else (0.25 * val + 0.75 * prev_ema)
        elif self.pool is not None:
            self.pool.record_device_ack(did, val, proxy_key=proxy_key, bearer=bearer)


    async def _send_any_mesh_pdus_targeted(
        self,
        pdus: list[bytes],
        *,
        prefer_mac: str = "",
        target_did: str = "",
        allow_on_demand: bool = True,
        prefer_bearer: str = "",
        retry_attempt: int = 0,
    ) -> tuple[bool, str]:
        if "_send_any_mesh_pdus" in self.__dict__:
            try:
                return await self._send_any_mesh_pdus(
                    pdus,
                    prefer_mac=prefer_mac,
                    allow_on_demand=allow_on_demand,
                    prefer_bearer=prefer_bearer,
                    retry_attempt=retry_attempt,
                )
            except TypeError:
                return await self._send_any_mesh_pdus(
                    pdus,
                    prefer_mac=prefer_mac,
                    allow_on_demand=allow_on_demand,
                )
        return await self._send_any_mesh_pdus_impl(
            pdus,
            prefer_mac=prefer_mac,
            target_did=target_did,
            allow_on_demand=allow_on_demand,
            prefer_bearer=prefer_bearer,
            retry_attempt=retry_attempt,
        )

    async def _send_any_mesh_pdus_impl(
        self,
        pdus: list[bytes],
        *,
        prefer_mac: str = "",
        target_did: str = "",
        allow_on_demand: bool = True,
        prefer_bearer: str = "",
        retry_attempt: int = 0,
    ) -> tuple[bool, str]:
        if not pdus:
            return False, "无法构造加密 Mesh 指令包（请检查 NetKey/AppKey 与设备地址）"

        def _record_tx_meta(bearer: str, proxy_key: str = "") -> None:
            if target_did:
                put_lru(self._last_tx_meta, target_did, (time.monotonic(), bearer, proxy_key), 256)

        exclude_ha_svc = ""
        if retry_attempt > 0 and target_did:
            prev_meta = self._last_tx_meta.get(target_did)
            if prev_meta is not None and prev_meta[1] == "ha_esphome_adv_0x2a":
                exclude_ha_svc = prev_meta[2]

        async def _try_adv_fast() -> tuple[bool, str] | None:
            if self.pool.running and self.pool.has_adv_tx:
                ok, _bearer, detail = await self.pool.send_mesh_pdus_detailed(
                    pdus,
                    prefer_adv_fallback=True,
                    target_did=target_did,
                    target_mac=prefer_mac,
                    prefer_bearer="adv_0x2a",
                    retry_attempt=retry_attempt,
                )
                if ok:
                    self._schedule_runtime_save()
                    _record_tx_meta("adv_0x2a", "")
                    return True, detail
            ok_ha, winner_svc = await self._send_via_ha_esphome_adv_service_detailed(
                pdus,
                target_did=target_did,
                target_mac=prefer_mac,
                exclude_svc=exclude_ha_svc,
            )
            if ok_ha:
                _record_tx_meta("ha_esphome_adv_0x2a", winner_svc)
                return True, f"ha_esphome_adv_0x2a({winner_svc})"
            return None

        # 1. Existing GATT Proxy sessions (unless retrying explicitly via 0x2A ADV-TX)
        if prefer_bearer != "adv_0x2a":
            if await self._send_raw_mesh_pdus(pdus):
                _record_tx_meta("ha_gatt_proxy", self.active_proxy_mac)
                return True, "ha_gatt_proxy"
            if self.pool.running and self.pool.has_active_gatt:
                ok, _bearer, detail = await self.pool.send_mesh_pdus_detailed(
                    pdus,
                    prefer_adv_fallback=False,
                    target_did=target_did,
                    target_mac=prefer_mac,
                    retry_attempt=retry_attempt,
                )
                if ok:
                    self._schedule_runtime_save()
                    _record_tx_meta("gatt_proxy", "")
                    return True, detail

        # 2. Zero-stall 0x2A fast path when no active GATT link exists (or explicit 0x2A retry)
        tried_adv = False
        if prefer_bearer == "adv_0x2a" or (not self._has_any_gatt() and self.has_adv_tx_ready):
            tried_adv = True
            adv_res = await _try_adv_fast()
            if adv_res is not None:
                return adv_res

        # 3. On-demand GATT Proxy connection (fail fast when neither HA nor pool has 0x1828 candidates)
        if allow_on_demand and await self.async_ensure_gatt_connected(
            timeout=8.0, prefer_mac=prefer_mac, fail_fast_if_empty=True
        ):
            if await self._send_raw_mesh_pdus(pdus):
                _record_tx_meta("ha_gatt_proxy", self.active_proxy_mac)
                return True, "ha_gatt_proxy"
            if self.pool.running:
                ok, _bearer, detail = await self.pool.send_mesh_pdus_detailed(
                    pdus,
                    prefer_adv_fallback=False,
                    target_did=target_did,
                    target_mac=prefer_mac,
                    retry_attempt=retry_attempt,
                )
                if ok:
                    self._schedule_runtime_save()
                    _record_tx_meta("gatt_proxy", "")
                    return True, detail

        # 4. Final 0x2A ADV-Bearer TX fallback (when active GATT dropped and wasn't retried yet)
        if not tried_adv:
            adv_res = await _try_adv_fast()
            if adv_res is not None:
                return adv_res

        # 5. Build clear diagnostic reason for UI notification
        reasons: list[str] = ["no active Mesh GATT Proxy connection"]
        if not self._proxy_candidates and self.pool.candidate_count == 0:
            own_nid = self.mesh.network_id.hex() if self.mesh.keys_ready else "unset"
            mismatched, own_mismatched, own_labels = self.mismatched_network_details()
            has_decrypted_adv = self.mesh.rx_adv_decrypted > 0 or (
                self.mesh.rx_adv_pdus > 0
                and self.mesh.rx_adv_unmatched == 0
                and self.mesh.rx_adv_foreign_nid == 0
                and self.mesh.rx_adv_mic_failed == 0
            )
            if own_mismatched:
                reasons.append(
                    f"own device 0x1828 NetworkID mismatch (device {', '.join(own_labels[:2])} vs configured {own_nid}) "
                    "— re-scan with the Mi Home owner account or import this home's real NetKey/AppKey"
                )
            elif mismatched and has_decrypted_adv:
                reasons.append(
                    f"configured NetKey (NetworkID {own_nid}) already decrypts 0x2A states, so nearby 0x1828 "
                    f"({', '.join(mismatched[:2])}) belongs to another/neighbor Mesh network; your own devices are not "
                    "advertising 0x1828 GATT Proxy — add a same-network 0x1828 constant-power Mesh node or flash "
                    "xiaomi_mesh_adv on an ESP32 for 0x2A TX"
                )
            elif mismatched:
                reasons.append(
                    f"nearby 0x1828 NetworkID ({', '.join(mismatched[:2])}) differs from configured NetKey "
                    f"(NetworkID {own_nid}) — verify whether that 0x1828 node is your own device (if so, re-scan "
                    "with the Mi Home owner account / import real NetKey) or a neighbor's device (if your switch does "
                    "not advertise 0x1828, add a same-network 0x1828 node or ESP32 xiaomi_mesh_adv)"
                )
            elif self._bt_scanner_count() == 0 and not self.direct_proxies_online:
                reasons.append("0 active HA Bluetooth scanners and 0 direct :6053 ESPHome proxies online")
            elif has_decrypted_adv:
                reasons.append(
                    f"receiving 0x2A states (NetworkID {own_nid}) but no matching 0x1828 GATT Proxy seen nearby "
                    "— add a same-network 0x1828 constant-power Mesh node or flash xiaomi_mesh_adv on an ESP32"
                )
            else:
                reasons.append(
                    f"no matching 0x1828 Mesh GATT Proxy advertisements seen nearby (configured NetworkID {own_nid})"
                )
        elif self.last_gatt_error or self.pool.last_gatt_error:
            reasons.append(self.last_gatt_error or self.pool.last_gatt_error)
        return False, "; ".join(reasons)

    def _try_bind_mac_from_seen(self, dev: MeshDevice) -> bool:
        """If a MAC-only device already transmitted a 0x2A frame, bind its unicast `src` now."""
        if dev.pri_address > 0 or not dev.mac:
            return dev.pri_address > 0
        target_mac = dev.mac.strip().upper()
        matched_srcs: list[int] = []
        for src, (_ttl, seen_mac, _ts) in list(self._src_best_ttl.items()):
            if seen_mac.strip().upper() == target_mac and 1 <= src <= 0x7FFF:
                occ = self.mesh.addr_to_dev.get(src)
                if occ is None or occ[0].did == dev.did:
                    matched_srcs.append(src)
        for src in self.pool.find_srcs_for_mac(target_mac):
            occ = self.mesh.addr_to_dev.get(src)
            if occ is None or occ[0].did == dev.did:
                matched_srcs.append(src)
        if not matched_srcs:
            return False
        dev.pri_address = min(matched_srcs)
        self.mesh.register_device(dev)
        self._sync_rust_runtime()
        self._runtime_dirty = True
        self._schedule_runtime_save()
        return True

    def _cancel_device_verifies(self, did: str) -> None:
        self._cmd_verifier.cancel(did)

    async def _exec_set_property_detailed(
        self, did: str, siid: int, piid: int, value: object
    ) -> tuple[bool, str]:
        dev = self.mesh.devices_by_did.get(did)
        if dev is None:
            return False, f"device {did} not registered"
        if dev.factory_reset_pending and did not in self._restoring_dids:
            return False, f"{dev.name or did} is pending factory-reset recovery"
        is_grp = dev.is_group
        key = (did, siid, piid)
        self._cmd_verifier.cancel(did, siid, piid)
        pending: PendingCommandVerify | None = None
        if self.command_verify and not is_grp and self._running:
            pending = self._cmd_verifier.prepare(
                did,
                siid,
                piid,
                category=dev.category,
                target=value,
                max_retries=self.command_retries,
            )
        pdus = self.mesh.build_set_property_pdus(
            did, siid, piid, value, ack=not is_grp, dual_fallback=True
        )
        ok, detail = await self._send_any_mesh_pdus_targeted(
            pdus,
            prefer_mac="" if is_grp else dev.mac,
            target_did="" if is_grp else dev.did,
            allow_on_demand=True,
        )
        if _LOGGER.isEnabledFor(logging.DEBUG):
            _LOGGER.debug(
                "Mesh TX %s (%s) %d:%d=%r -> ok=%s (%s, %d pdus)",
                dev.name or did,
                did,
                siid,
                piid,
                value,
                ok,
                detail,
                len(pdus),
            )
        if not ok:
            self._cmd_verifier.discard(pending)
            return False, detail
        if pending is not None and pending.matched:
            self._cmd_verifier.discard(pending)
            self._cmd_verifier.stats["confirmed"] += 1
            return True, detail
        dev.last_values[(siid, piid)] = value
        self._notify_listeners(did=did, discover=False)
        if is_grp and dev.member_dids:
            now_grp = time.monotonic()
            for mdid in dev.member_dids:
                mdev = self.mesh.devices_by_did.get(mdid)
                if mdev is not None and not mdev.is_group:
                    mdev.last_values[(siid, piid)] = value
                    mdev.last_seen = now_grp
                    self._notify_listeners(did=mdid, discover=False)
        elif not is_grp and siid == 2 and piid == 1:
            self._sync_group_state_from_member(did, time.monotonic())
        if pending is not None and self._running:
            async def _send_retry(entry: PendingCommandVerify, attempt: int) -> bool | None:
                lock = self._write_locks.setdefault(entry.did, asyncio.Lock())
                async with lock:
                    if (
                        not self._running
                        or entry.key in self._coalesced_writes
                        or entry.cancelled
                        or self._cmd_verifier.pending.get(entry.key) is not entry
                        or entry.matched
                    ):
                        return None
                    d = self.mesh.devices_by_did.get(entry.did)
                    if d is None or d.pri_address <= 0 or d.is_group:
                        return None
                    r_pdus = self.mesh.build_set_property_pdus(
                        entry.did, entry.siid, entry.piid, entry.target, ack=True, dual_fallback=True
                    )
                    if not r_pdus:
                        return None
                    retry_bearer = ""
                    if attempt % 2 == 1:
                        prev_meta = self._last_tx_meta.get(entry.did)
                        prev_b = prev_meta[1] if prev_meta is not None else ""
                        if prev_b in ("ha_gatt_proxy", "gatt_proxy") and self.has_adv_tx_ready:
                            retry_bearer = "adv_0x2a"
                        elif prev_b in ("adv_0x2a", "ha_esphome_adv_0x2a") and self._has_any_gatt():
                            retry_bearer = "gatt"
                    r_ok, r_detail = await self._send_any_mesh_pdus_targeted(
                        r_pdus,
                        prefer_mac=d.mac,
                        target_did=d.did,
                        allow_on_demand=True,
                        prefer_bearer=retry_bearer,
                        retry_attempt=attempt,
                    )
                    if r_ok:
                        _LOGGER.debug(
                            "Mesh command verify retry %d/%d for %s (%d:%d=%r) via %s",
                            attempt,
                            entry.max_retries,
                            d.name or entry.did,
                            entry.siid,
                            entry.piid,
                            entry.target,
                            r_detail,
                        )
                    return r_ok

            async def _send_get(entry: PendingCommandVerify) -> bool:
                lock = self._write_locks.setdefault(entry.did, asyncio.Lock())
                async with lock:
                    if (
                        not self._running
                        or entry.key in self._coalesced_writes
                        or entry.cancelled
                        or self._cmd_verifier.pending.get(entry.key) is not entry
                        or entry.matched
                    ):
                        return False
                    rec_cur = self._health_tracker.get(entry.did)
                    if self._health_monitor_enabled and rec_cur is not None and rec_cur.probe_inflight:
                        return False
                    d = self.mesh.devices_by_did.get(entry.did)
                    if d is None or d.pri_address <= 0 or d.is_group:
                        return False
                    g_pdus = self.mesh.build_get_property_pdus(
                        entry.did, entry.siid, entry.piid, dual_fallback=True
                    )
                    if not g_pdus:
                        return False
                    q_ok, _ = await self._send_any_mesh_pdus_targeted(
                        g_pdus, prefer_mac=d.mac, target_did=d.did, allow_on_demand=False
                    )
                    return q_ok

            def _on_mismatch(entry: PendingCommandVerify) -> None:
                d = self.mesh.devices_by_did.get(entry.did)
                if d is not None:
                    d.last_values[(entry.siid, entry.piid)] = entry.last_reported
                    self._notify_listeners(did=entry.did, discover=False)
                _LOGGER.warning(
                    "Mesh command %s (%d:%d=%r) unconfirmed after %d retries; device reported %r",
                    d.name if d is not None else entry.did,
                    entry.siid,
                    entry.piid,
                    entry.target,
                    entry.max_retries,
                    entry.last_reported,
                )

            def _on_unacked(entry: PendingCommandVerify) -> None:
                d = self.mesh.devices_by_did.get(entry.did)
                if (
                    d is not None
                    and d.pri_address > 0
                    and not d.is_group
                    and not is_sleepy_mesh_device(d.model, d.category, d.urn)
                ):
                    if self._health_monitor_enabled:
                        self._register_health_device(d)
                        if self._health_tracker.submit_suspect_evidence(
                            entry.did, reason="verify_unacked"
                        ):
                            self._probe_scheduler.wake()
                    else:
                        self._unreachable_dids.add(entry.did)
                _LOGGER.warning(
                    "Mesh command %s (%d:%d=%r) received no ACK or GET reply",
                    d.name if d is not None else entry.did,
                    entry.siid,
                    entry.piid,
                    entry.target,
                )
                self._notify_hub_listeners()

            self._cmd_verifier.activate(
                pending,
                create_task=lambda coro: self._spawn_bg_task(
                    coro, name=f"esphome_xiaomi_mesh_verify_{did}_{siid}_{piid}"
                ),
                ack_timeout_s=self._cmd_verify_wait_s,
                get_wait_s=self._cmd_verify_get_wait_s,
                send_retry=_send_retry,
                send_get=_send_get,
                is_device_active=lambda: (
                    self._running
                    and key not in self._coalesced_writes
                    and (d := self.mesh.devices_by_did.get(did)) is not None
                    and d.pri_address > 0
                    and not d.is_group
                ),
                on_mismatch=_on_mismatch,
                on_unacked=_on_unacked,
            )
        elif pending is not None:
            self._cmd_verifier.discard(pending)
        return True, detail

    async def async_set_property_detailed(
        self, did: str, siid: int, piid: int, value: object
    ) -> tuple[bool, str]:
        """Send an encrypted Mesh property write with per-device serialization & write coalescing."""
        if not self.mesh.keys_ready:
            return False, "Mesh NetKey/AppKey not configured"
        dev = self.mesh.devices_by_did.get(did)
        if dev is None:
            return False, f"device {did} not registered"
        if dev.factory_reset_pending and did not in self._restoring_dids:
            return False, f"{dev.name or did} is pending factory-reset recovery"
        if dev.pri_address <= 0 and not self._try_bind_mac_from_seen(dev):
            return (
                False,
                f"{dev.name or did} has no Mesh unicast address yet — press the physical switch once to auto-bind or set Primary Unicast Address in Configure",
            )

        lock = self._write_locks.setdefault(did, asyncio.Lock())
        # Fast uncontended path: execute immediately with zero extra task overhead
        if not lock.locked():
            async with lock:
                self._active_health_controls += 1
                try:
                    return await self._exec_set_property_detailed(did, siid, piid, value)
                finally:
                    self._active_health_controls -= 1

        # Contended path: coalesce rapid slider/control writes per (did, siid, piid) to latest value
        key = (did, siid, piid)
        fut: asyncio.Future[tuple[bool, str]] = self.hass.loop.create_future()
        pending = self._coalesced_writes.get(key)
        if pending is not None:
            pending[0] = value
            pending[1].append(fut)
            return await fut

        pending = [value, [fut]]
        self._coalesced_writes[key] = pending

        async def _flush_coalesced() -> None:
            try:
                async with lock:
                    cur = self._coalesced_writes.pop(key, None)
                    if cur is None:
                        return
                    val_to_send, waiters = cur
                    if all(w.cancelled() for w in waiters):
                        return
                    self._active_health_controls += 1
                    try:
                        res = await self._exec_set_property_detailed(did, siid, piid, val_to_send)
                    finally:
                        self._active_health_controls -= 1
                    for w in waiters:
                        if not w.done():
                            w.set_result(res)
            except BaseException as exc:
                cur = self._coalesced_writes.pop(key, None)
                waiters = cur[1] if cur is not None else pending[1]
                for w in waiters:
                    if not w.done():
                        w.set_exception(exc)

        self._spawn_bg_task(_flush_coalesced(), name=f"esphome_xiaomi_mesh_tx_{did}_{siid}_{piid}")
        return await fut

    async def async_send_miot_set(
        self, did: str, siid: int, piid: int, value: object
    ) -> tuple[bool, str]:
        """Alias for `async_set_property_detailed` supporting both unicast and group Mesh devices."""
        return await self.async_set_property_detailed(did, siid, piid, value)

    async def async_send_group_command_detailed(
        self,
        group_addr: int,
        *,
        siid: int = 2,
        piid: int = 1,
        value: Any = True,
        props: list[tuple[int, int, Any]] | None = None,
        onoff: bool | None = None,
        brightness_pct: int | None = None,
        color_temp_k: int | None = None,
        rgb_color: tuple[int, int, int] | Sequence[int] | None = None,
    ) -> tuple[bool, str]:
        """Send unacknowledged AppKey-encrypted Mesh group multicast PDUs (`0xC000..0xFEFF`)."""
        if not self.mesh.keys_ready:
            return False, "Mesh NetKey/AppKey not configured"
        try:
            addr = int(group_addr)
        except (TypeError, ValueError):
            return False, f"invalid Mesh group address: {group_addr!r}"
        if not is_group_address(addr):
            return False, f"invalid Mesh group address: 0x{addr:04X} (expected 0xC000..0xFEFF)"
        rgb_u32: int | None = None
        if rgb_color is not None:
            if isinstance(rgb_color, (str, bytes)) or len(rgb_color) != 3:
                return False, f"invalid rgb_color: {rgb_color!r}"
            try:
                r, g, b = (max(0, min(255, int(c))) for c in rgb_color)
            except (TypeError, ValueError):
                return False, f"invalid rgb_color: {rgb_color!r}"
            rgb_u32 = (r << 16) | (g << 8) | b
        sig_hsl = bool(
            rgb_u32 is not None
            and any(
                d.pri_address == addr and d.category == "rgb_light" and d.proto != "miot"
                for d in self.mesh.devices_by_did.values()
            )
        )
        pdus = self.mesh.build_group_command_pdus(
            addr,
            siid=siid,
            piid=piid,
            value=value,
            props=props,
            onoff=onoff,
            brightness_pct=brightness_pct,
            color_temp_k=color_temp_k,
            rgb_u32=rgb_u32,
            sig_hsl=sig_hsl,
        )
        if not pdus:
            return False, f"unable to build Mesh group command for 0x{addr:04X}"
        ok, detail = await self._send_any_mesh_pdus(pdus, allow_on_demand=True)
        if ok:
            now = time.monotonic()
            member_dids: set[str] = set()
            for dev in self.mesh.devices_by_did.values():
                if dev.pri_address == addr and dev.is_group and dev.member_dids:
                    member_dids.update(dev.member_dids)
            for dev in list(self.mesh.devices_by_did.values()):
                if dev.pri_address != addr and dev.did not in member_dids:
                    continue
                self.mesh.apply_group_command_state(
                    dev,
                    now=now,
                    siid=siid,
                    piid=piid,
                    value=value,
                    props=props,
                    onoff=onoff,
                    brightness_pct=brightness_pct,
                    color_temp_k=color_temp_k,
                    rgb_u32=rgb_u32,
                )
                self._notify_listeners(did=dev.did, discover=False)
        return ok, detail

    async def async_send_group_command(
        self,
        group_addr: int,
        *,
        siid: int = 2,
        piid: int = 1,
        value: Any = True,
        props: list[tuple[int, int, Any]] | None = None,
        onoff: bool | None = None,
        brightness_pct: int | None = None,
        color_temp_k: int | None = None,
        rgb_color: tuple[int, int, int] | Sequence[int] | None = None,
    ) -> bool:
        """Send unacknowledged Mesh group multicast command (`0xC000..0xFEFF`); returns True on TX success."""
        ok, _detail = await self.async_send_group_command_detailed(
            group_addr,
            siid=siid,
            piid=piid,
            value=value,
            props=props,
            onoff=onoff,
            brightness_pct=brightness_pct,
            color_temp_k=color_temp_k,
            rgb_color=rgb_color,
        )
        return ok

    async def async_query_device_state(self, did: str) -> bool:
        """Send `GET` queries for a device's primary properties, aborting early if GATT drops."""
        dev = self.mesh.devices_by_did.get(did)
        if (
            dev is None
            or not self.mesh.keys_ready
            or dev.pri_address <= 0
            or dev.is_group
            or is_sleepy_mesh_device(dev.model, dev.category, dev.urn)
        ):
            return False
        props = query_props_for_device(dev)
        sent_any = False
        for siid, piid in props:
            if not self._running:
                break
            pdus = self.mesh.build_get_property_pdus(did, siid, piid, dual_fallback=True)
            ok, _detail = await self._send_any_mesh_pdus_targeted(
                pdus, prefer_mac=dev.mac, target_did=dev.did, allow_on_demand=False
            )
            if ok:
                sent_any = True
            elif not self._has_any_gatt():
                break
        return sent_any

