"""Unified single-process daemon tying ESPHome proxies, Mesh engine, PB-GATT provisioner, MiBeacon, MQTT & Web UI."""
from __future__ import annotations

import asyncio
import collections
import contextlib
import hashlib
import json
import logging
import os
import queue
import sys
import threading
import time
from datetime import datetime
from pathlib import Path
from types import SimpleNamespace
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from .mi_cloud import MiCloudQrManager

from . import __version__
from .ble_bleak import LocalBleakBackend, has_bleak
from .esphome_pool import (
    ActiveGattSession,
    EspHomeProxyPool,
    ProxyConfig,
    discover_esphome_mdns,
    proxy_seeds_within_epsilon,
    put_lru,
)
from .ha_mqtt import (
    HaMqttBridge,
    climate_specs_for_dev,
    curtain_specs_for_dev,
    default_curtain_spec,
    light_ranges,
    light_specs_for_dev,
)
from .key_store import (
    KeyStore,
    _clamp_ele_num,
    _norm_category,
    _norm_proto,
    atomic_write_json,
    normalize_mac,
    parse_address,
)
from .mesh_crypto import (
    AsyncCommandVerifier,
    MeshDevice,
    MeshEngine,
    PendingCommandVerify,
    is_group_address,
    normalize_single_light_sig_rules,
)
from .mesh_provisioner import ProvisioningError, configure_provisioned_node
from .mesh_self_heal import (
    PENDING_WATCHDOG_INTERVAL_S,
    WATCHDOG_INTERVAL_S,
    MeshSelfHealCoordinator,
    build_restore_writes,
    find_default_power_on_prop,
    find_switch_flex_prop,
    maybe_update_restore_prefs,
    redact_gateway_list,
    update_device_restore_prefs,
)
from .mibeacon import (
    MiBeaconCounterTracker,
    ParsedBleAdv,
    decode_mibeacon_payload,
    decode_multi_brand_passive_adv,
    decrypt_mibeacon,
    extract_mibeacon_frame_counter,
    is_placeholder_beaconkey,
    parse_mibeacon,
    parse_mibeacon_objects,
)
from .miot_spec import MiotSpecRegistry, is_sleepy_mesh_device, query_props_for_device
from .proximity_room import (
    PeerRoomSample,
    canonicalize_room_name,
    infer_nearest_room,
    infer_proxy_room_from_peers,
)
from .web_ui import create_web_server, start_web_thread

_LOGGER = logging.getLogger(__name__)
_SEQ_STARTUP_STRIDE = 64
_SEQ_BLOCK_RESERVE = 4096
_MISSING = object()


def _etag_matches(header_val: str, etag: str) -> bool:
    if not header_val:
        return False
    norm = etag.removeprefix("W/").strip()
    for part in header_val.split(","):
        tok = part.strip()
        if tok == "*" or tok == etag or tok.removeprefix("W/").strip() == norm:
            return True
    return False


def _merge_nearby_lists(base: list[dict], extra: list[dict]) -> list[dict]:
    """Merge proxy/local BLE nearby discovery lists by MAC, keeping stronger RSSI."""
    if not extra:
        return base
    by_mac: dict[str, dict] = {}
    for item in base:
        mac = str(item.get("mac") or "")
        if mac:
            by_mac[mac] = dict(item)
    for item in extra:
        mac = str(item.get("mac") or "")
        if not mac:
            continue
        cur = by_mac.get(mac)
        if cur is None or int(item.get("rssi", -127)) > int(cur.get("rssi", -127)):
            by_mac[mac] = dict(item)
    merged = list(by_mac.values())
    merged.sort(key=lambda x: int(x.get("rssi", -127)), reverse=True)
    return merged


class BridgeApp:
    """Main runtime coordinator for standalone / Docker / HAOS Add-on mode."""

    def __init__(self, config_path: str | Path) -> None:
        self.store = KeyStore(config_path)
        self.mesh = MeshEngine()
        self.spec_registry = MiotSpecRegistry()
        self._spec_cache_path = Path(config_path).with_name("miot_specs_cache.json")
        self._mesh_state_path = Path(config_path).with_name("mesh_state.json")
        self.spec_registry.load_cache_file(self._spec_cache_path)
        self._loop: asyncio.AbstractEventLoop | None = None
        self.pool = EspHomeProxyPool(
            self.mesh,
            on_mesh_event=self._on_mesh_event,
            on_mibeacon_adv=self._on_mibeacon_adv,
            on_gatt_connected=self._on_gatt_connected,
        )
        self.self_healer = MeshSelfHealCoordinator()
        self._loaded_reset_pending_dids: set[str] = set()
        self._last_saved_mesh_state_digest: bytes | None = None
        self._last_saved_proxy_seeds: dict[str, dict[str, float]] | None = None
        self._load_mesh_state()
        self.local_ble: LocalBleakBackend | None = None
        self.local_ble_error: str = ""
        self._cloud_qr: MiCloudQrManager | None = None
        self.mqtt = HaMqttBridge(
            self.store.config["mqtt"],
            on_mesh_command=self._on_mqtt_command,
            on_connect=self._on_mqtt_connect,
        )
        self._web_server = None
        self._recent_events: collections.deque[dict] = collections.deque(maxlen=80)
        self._mb_counter = MiBeaconCounterTracker(max_entries=512)
        self._mb_readings: collections.OrderedDict[str, dict[str, object]] = collections.OrderedDict()
        self._mb_meta: collections.OrderedDict[str, dict[str, Any]] = collections.OrderedDict()
        self._last_net_id: bytes = b""
        self._persisted_seq: int = int(self.store.config["mesh"].get("seq", 1))
        self._reserved_seq: int = 0
        self._persisted_iv: int = int(self.store.config["mesh"].get("iv_index", 0))
        self._last_persist_ts: float = 0.0
        self._last_meta_save_ts: float = 0.0
        self._sync_task: asyncio.Task | None = None
        self._spec_task: asyncio.Task | None = None
        self._self_heal_task: asyncio.Task | None = None
        self._self_heal_watchdog_task: asyncio.Task | None = None
        self._restore_tasks: set[asyncio.Task] = set()
        self._trim_handle: asyncio.TimerHandle | None = None
        self._sse_lock = threading.Lock()
        self._sse_subs: set[queue.Queue[tuple[str, dict[str, Any]] | None]] = set()
        self._stopping: bool = False
        self._learn_until: float = 0.0
        self._learn_target_did: str = ""
        self._learn_hits: collections.deque[dict] = collections.deque(maxlen=200)
        self._rev: int = 1
        self._event_seq: int = 0
        self._status_cache: tuple[tuple, str, bytes] | None = None
        self._cmd_verify_enabled: bool = True
        self._cmd_verify_retries: int = 2
        self._cmd_verify_wait_s: float = 0.85
        self._cmd_verify_get_wait_s: float = 1.2
        self._cmd_verifier = AsyncCommandVerifier()
        self._cmd_verify_stats = self._cmd_verifier.stats
        self._unreachable_dids: set[str] = set()
        self._restoring_dids: set[str] = set()
        self._self_heal_run_lock = asyncio.Lock()
        self._last_tx_meta: collections.OrderedDict[str, tuple[float, str, str]] = collections.OrderedDict()

        # Crash-safe startup SEQ stride bump so an abrupt reboot never triggers SIG Mesh replay drops
        if self.store.config["mesh"].get("net_key") and self.store.config["mesh"].get("app_key"):
            confirmed_seq = self.store.advance_seq_stride(_SEQ_STARTUP_STRIDE)
            self._persisted_seq = confirmed_seq
            self._persisted_iv = int(self.store.config["mesh"].get("iv_index", 0))

        self.reload_mesh_config()

    @property
    def cloud_qr(self) -> MiCloudQrManager:
        if self._cloud_qr is None:
            from .mi_cloud import MiCloudQrManager

            self._cloud_qr = MiCloudQrManager()
        return self._cloud_qr

    def subscribe_sse(self) -> queue.Queue[tuple[str, dict[str, Any]]] | None:
        """Register and return a bounded queue for real-time SSE updates, or None if full/stopping."""
        q: queue.Queue[tuple[str, dict[str, Any]] | None] = queue.Queue(maxsize=64)
        with self._sse_lock:
            if self._stopping or len(self._sse_subs) >= 64:
                return None
            self._sse_subs.add(q)
        return q  # type: ignore[return-value]

    def unsubscribe_sse(self, q: queue.Queue[tuple[str, dict[str, Any]]]) -> None:
        """Remove an SSE subscriber queue."""
        with self._sse_lock:
            self._sse_subs.discard(q)  # type: ignore[arg-type]

    def _broadcast_sse(self, ev_name: str, payload: dict[str, Any]) -> None:
        with self._sse_lock:
            subs = list(self._sse_subs)
        if not subs:
            return
        msg = (ev_name, payload)
        for q in subs:
            if ev_name == "status_dirty":
                replaced = False
                with q.mutex:
                    for idx in range(len(q.queue) - 1, -1, -1):
                        queued = q.queue[idx]
                        if queued is not None and isinstance(queued, tuple) and queued[0] == "status_dirty":
                            q.queue[idx] = msg
                            replaced = True
                            break
                if replaced:
                    continue
            try:
                q.put_nowait(msg)
            except queue.Full:
                with contextlib.suppress(queue.Empty):
                    q.get_nowait()
                with contextlib.suppress(queue.Full):
                    q.put_nowait(msg)

    def bump_rev(self) -> int:
        self._rev += 1
        self._status_cache = None
        self._broadcast_sse("status_dirty", {"rev": self._rev})
        return self._rev

    def _log_event(self, kind: str, summary: str) -> None:
        self._event_seq += 1
        ts = datetime.now().strftime("%H:%M:%S")
        evt_dict = {"id": self._event_seq, "ts": ts, "kind": kind, "summary": summary}
        self._recent_events.append(evt_dict)
        self._broadcast_sse("event", evt_dict)
        self.bump_rev()

    def _load_mesh_state(self) -> None:
        if not self._mesh_state_path.is_file() or self._mesh_state_path.is_symlink():
            return
        try:
            raw = self._mesh_state_path.read_bytes()
            if not raw or len(raw) > 256 * 1024:
                return
            data = json.loads(raw.decode("utf-8"))
        except (OSError, UnicodeDecodeError, json.JSONDecodeError):
            return
        if not isinstance(data, dict):
            return
        seeds = data.get("proxy_seeds")
        if isinstance(seeds, dict):
            imp_fn = getattr(self.pool, "import_health_seeds", None)
            if callable(imp_fn):
                with contextlib.suppress(Exception):
                    imp_fn(seeds)
            self._last_saved_proxy_seeds = {
                str(k): dict(v) for k, v in seeds.items() if isinstance(v, dict)
            }
        raw_reset = data.get("reset_pending_dids")
        if isinstance(raw_reset, list):
            self._loaded_reset_pending_dids = {str(x).strip() for x in raw_reset if str(x or "").strip()}
        self.self_healer.import_state(data.get("self_heal"))

    def _save_mesh_state(self, *, fsync: bool = True) -> None:
        exp_fn = getattr(self.pool, "export_health_seeds", None)
        seeds: dict[str, dict[str, float]] = {}
        if callable(exp_fn):
            try:
                raw_seeds = exp_fn()
                if isinstance(raw_seeds, dict):
                    seeds = raw_seeds
            except Exception:
                seeds = {}
        if seeds and self._last_saved_proxy_seeds is not None and proxy_seeds_within_epsilon(
            seeds, self._last_saved_proxy_seeds
        ):
            seeds_out = {str(k): dict(v) for k, v in self._last_saved_proxy_seeds.items()}
        else:
            seeds_out = {str(k): dict(v) for k, v in seeds.items() if isinstance(v, dict)}
        pending_dids = sorted(
            d.did for d in self.mesh.devices_by_did.values() if d.saved and d.factory_reset_pending
        )
        sh_state = self.self_healer.export_state()
        if not seeds_out and not pending_dids and not sh_state.get("frozen_prefs") and not sh_state.get("history"):
            return
        payload = {
            "proxy_seeds": seeds_out,
            "reset_pending_dids": pending_dids,
            "self_heal": sh_state,
        }
        digest = hashlib.blake2b(
            json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8"),
            digest_size=16,
        ).digest()
        now = time.monotonic()
        if not fsync and digest == self._last_saved_mesh_state_digest:
            return
        if not fsync and (now - self._last_meta_save_ts) < 60.0 and self._last_saved_mesh_state_digest is not None:
            return
        with contextlib.suppress(OSError):
            atomic_write_json(self._mesh_state_path, payload, mode=0o600, fsync=fsync)
            self._last_saved_mesh_state_digest = digest
            self._last_meta_save_ts = now
            if seeds_out:
                self._last_saved_proxy_seeds = {str(k): dict(v) for k, v in seeds_out.items()}

    def _commit_mesh_seq_iv(
        self,
        *,
        target_seq: int,
        target_iv: int,
        target_reserved: int | None = None,
        reset_reserved: bool = False,
        fsync: bool = False,
        propagate_error: bool = False,
    ) -> bool:
        """Persist SEQ/IV to disk and update confirmed watermarks ONLY on write success."""
        try:
            self.store.persist_seq_iv(target_seq, target_iv, fsync=fsync)
        except OSError as exc:
            if propagate_error:
                raise
            _LOGGER.warning("Failed to persist Mesh SEQ/IV (seq=%s iv=%s): %s", target_seq, target_iv, exc)
            return False
        if target_reserved is not None:
            self._reserved_seq = (
                target_reserved if reset_reserved else max(self._reserved_seq, target_reserved)
            )
        self._persisted_seq = target_seq
        self._persisted_iv = target_iv
        self._last_persist_ts = time.monotonic()
        return True

    def _maybe_persist_mesh_state(self, *, force: bool = False) -> None:
        if force:
            self._save_mesh_state(fsync=True)
        if not self.mesh.keys_ready:
            return
        seq_exhausted = self.mesh.seq > self._reserved_seq or self._reserved_seq <= 0
        iv_changed = self.mesh.iv_index != self._persisted_iv
        seq_unconfirmed = self.mesh.seq > self._persisted_seq
        if not force and not iv_changed and not seq_exhausted and not seq_unconfirmed:
            return
        target_reserved = (
            min(0xFFFFFF, self.mesh.seq + _SEQ_BLOCK_RESERVE)
            if (seq_exhausted or self._reserved_seq <= 0)
            else self._reserved_seq
        )
        target_seq = self.mesh.seq if self._stopping else max(self.mesh.seq, target_reserved)
        if not self._commit_mesh_seq_iv(
            target_seq=target_seq,
            target_iv=self.mesh.iv_index,
            target_reserved=target_reserved,
            fsync=force or seq_exhausted or iv_changed or seq_unconfirmed,
        ):
            return
        if not force:
            self._save_mesh_state(fsync=False)

    def update_mqtt_config(self, cfg: dict[str, Any]) -> dict[str, Any]:
        """Validate, persist, and apply updated MQTT bridge settings."""
        new_mq = self.store.set_mqtt(cfg)
        self.mqtt.update_config(new_mq)
        for dev in list(self.mesh.devices_by_did.values()):
            if dev.saved:
                self.mqtt.register_mesh_device(dev, force=True)
        self._republish_all_mqtt()
        self.bump_rev()
        return new_mq

    def _republish_all_mqtt(self) -> None:
        for dev in list(self.mesh.devices_by_did.values()):
            if not dev.saved or dev.pri_address <= 0:
                continue
            self.mqtt.register_mesh_device(dev, force=False)
            for (siid, piid), val in list(dev.last_values.items()):
                self.mqtt.publish_mesh_state(dev, siid, piid, val)
        saved_mb = self.store.mibeacon_keys_by_mac()
        for mac, bucket in list(self._mb_readings.items()):
            if not bucket:
                continue
            meta_rec = self._mb_meta.get(mac) or {}
            saved_row = saved_mb.get(mac)
            did = (
                str(saved_row.get("did") or "") if saved_row else ""
            ) or str(meta_rec.get("did") or f"ble_{mac.replace(':', '').lower()}")
            name = (
                str(saved_row.get("name") or "") if saved_row else ""
            ) or str(meta_rec.get("name") or f"MiBeacon {mac[-5:]}")
            model = (
                str(saved_row.get("model") or "") if saved_row else ""
            ) or str(meta_rec.get("model") or "Xiaomi MiBeacon")
            room = str(saved_row.get("room") or "") if saved_row else ""
            key_specs = meta_rec.get("key_specs") or {}
            for key, val in list(bucket.items()):
                if key == "action":
                    continue
                comp, meta = key_specs.get(key, ("sensor", {}))
                self.mqtt.publish_mibeacon_reading(did, name, key, val, comp, meta, model=model, room=room)

    def _on_mqtt_connect(self) -> None:
        if self._loop is not None and self._loop.is_running():
            try:
                self._loop.call_soon_threadsafe(self._republish_all_mqtt)
                return
            except RuntimeError:
                pass
        self._republish_all_mqtt()

    def reload_mesh_config(self, *, force_mqtt: bool = False) -> bool:
        m = self.store.config["mesh"]
        self._cmd_verify_enabled = bool(m.get("command_verify", True))
        try:
            self._cmd_verify_retries = max(0, min(3, int(m.get("command_retries", 2))))
        except (ValueError, TypeError):
            self._cmd_verify_retries = 2
        prev_unsaved = [d for d in self.mesh.devices_by_did.values() if not d.saved]
        prev_state = {
            did: (
                dict(d.last_values),
                d.last_seen,
                d.last_event,
                d.learned_proto,
                d.sig_lightness_scale,
                dict(d.learned_rules),
                d.last_rssi,
                d.last_bearer,
                d.last_proxy,
                d.factory_reset_pending,
                d.factory_reset_at,
                dict(d.restore_prefs),
            )
            for did, d in self.mesh.devices_by_did.items()
        }
        prev_net_id = self._last_net_id

        self.mesh.devices_by_did.clear()
        self.mesh.devices_by_mac.clear()
        self.mesh.addr_to_dev.clear()
        self.mesh.dev_keys_by_addr.clear()
        self.mesh._registered_spans.clear()
        ok = False
        if m.get("net_key") and m.get("app_key"):
            cur_live_seq = self.mesh.seq if (self.mesh.keys_ready and self._reserved_seq > 0) else 1
            eff_seq = max(1, int(m.get("seq", 1)), cur_live_seq if cur_live_seq <= self._reserved_seq else 1)
            ok = self.mesh.configure(
                net_key_hex=str(m["net_key"]),
                app_key_hex=str(m["app_key"]),
                iv_index=int(m.get("iv_index", 0)),
                unicast_address=int(m.get("unicast_address", 1)),
                seq=eff_seq,
            )
            if ok:
                new_net = self.mesh.network_id != prev_net_id
                if new_net:
                    self._reserved_seq = 0
                if (
                    self._reserved_seq <= 0
                    or new_net
                    or self.mesh.seq > self._reserved_seq
                    or self.mesh.iv_index != self._persisted_iv
                ):
                    target_reserved = min(0xFFFFFF, self.mesh.seq + _SEQ_BLOCK_RESERVE)
                    target_seq = self.mesh.seq if self._stopping else max(self.mesh.seq, target_reserved)
                    self._commit_mesh_seq_iv(
                        target_seq=target_seq,
                        target_iv=self.mesh.iv_index,
                        target_reserved=target_reserved,
                        reset_reserved=new_net,
                        fsync=False,
                    )
        else:
            self.mesh.keys_ready = False
            self._reserved_seq = 0

        new_net_id = self.mesh.network_id if self.mesh.keys_ready else b""
        network_changed = new_net_id != prev_net_id
        self._last_net_id = new_net_id

        needs_spec_fetch = False
        for dev in self.store.mesh_devices():
            if not network_changed and dev.did in prev_state:
                (
                    dev.last_values,
                    dev.last_seen,
                    dev.last_event,
                    dev.learned_proto,
                    dev.sig_lightness_scale,
                    dev.learned_rules,
                    dev.last_rssi,
                    dev.last_bearer,
                    dev.last_proxy,
                    dev.factory_reset_pending,
                    dev.factory_reset_at,
                    prev_rprefs,
                ) = prev_state[dev.did]
                if not dev.restore_prefs and prev_rprefs:
                    dev.restore_prefs = prev_rprefs
            if dev.model or dev.urn:
                sp = self.spec_registry.get_cached_spec(model=dev.model, urn=dev.urn)
                if sp is not None:
                    dev.spec = sp
                    if not dev.urn and sp.urn:
                        dev.urn = sp.urn
                else:
                    needs_spec_fetch = True
            if dev.did in self._loaded_reset_pending_dids and not dev.factory_reset_pending:
                dev.factory_reset_pending = True
                if dev.factory_reset_at <= 0.0:
                    dev.factory_reset_at = time.monotonic()
            self.mesh.register_device(dev)
            self.mqtt.register_mesh_device(dev, force=force_mqtt)
        self._loaded_reset_pending_dids.clear()

        if (
            needs_spec_fetch
            and self._loop is not None
            and self._loop.is_running()
            and (self._spec_task is None or self._spec_task.done())
        ):
            self._spec_task = self._loop.create_task(self.sync_missing_specs(), name="miot-spec-sync")

        # Keep unsaved auto-discovered devices if we are still on the same Mesh network
        if not network_changed:
            for udev in prev_unsaved:
                if self.mesh.is_provisioner_address(udev.pri_address):
                    continue
                if udev.pri_address not in self.mesh.addr_to_dev and udev.did not in self.mesh.devices_by_did:
                    if udev.mac and (owner := self.mesh.devices_by_mac.get(udev.mac)) is not None and owner.saved:
                        udev.mac = ""
                    self.mesh.register_device(udev)

        if network_changed:
            self.mesh.rx_adv_unmatched = 0
            self.pool.recheck_nearby_network_matches()
            if self.local_ble is not None:
                self.local_ble.reset_network()
        self.bump_rev()
        return ok

    async def sync_missing_specs(self) -> int:
        """Resolve MIoT-Spec definitions for any device with `model`/`urn` not yet in offline catalog."""
        targets = [
            dev
            for dev in list(self.mesh.devices_by_did.values())
            if dev.spec is None and (dev.model or dev.urn)
        ]
        resolved = 0
        for dev in targets:
            try:
                sp = await asyncio.to_thread(
                    self.spec_registry.fetch_spec,
                    model=dev.model,
                    urn=dev.urn,
                    timeout=8.0,
                )
            except asyncio.CancelledError:
                return resolved
            except Exception:
                sp = None
            if sp is not None:
                dev.spec = sp
                normalize_single_light_sig_rules(dev)
                if not dev.urn and sp.urn:
                    dev.urn = sp.urn
                if dev.saved:
                    self.mqtt.register_mesh_device(dev, force=True)
                resolved += 1
        if resolved and self.spec_registry.dirty:
            self.spec_registry.save_cache_file(self._spec_cache_path)
        if resolved:
            self.bump_rev()
        return resolved

    async def reload_proxies(self) -> None:
        proxies = [
            ProxyConfig(
                host=str(p.get("host") or ""),
                port=int(p.get("port") or 6053),
                noise_psk=str(p.get("noise_psk") or ""),
                name=str(p.get("name") or ""),
                enabled=bool(p.get("enabled", True)),
                room=str(p.get("room") or ""),
            )
            for p in self.store.config.get("proxies", [])
            if isinstance(p, dict)
        ]
        self.pool.set_proxies(proxies)
        self.bump_rev()

    def _on_gatt_connected(self, sess: ActiveGattSession) -> None:
        self._maybe_persist_mesh_state()
        self._log_event("gatt", f"GATT Proxy 已连接 {sess.ble_mac} (via {sess.proxy_key}, MTU {sess.mtu})")
        if self._loop is not None and self.mesh.devices_by_did:
            if self._sync_task is not None and not self._sync_task.done():
                self._sync_task.cancel()
            self._sync_task = self._loop.create_task(self._initial_state_sync(), name="mesh-initial-sync")

    async def _initial_state_sync(self) -> None:
        await asyncio.sleep(0.5)
        try:
            await self.query_all_devices(stagger_s=0.15)
        except asyncio.CancelledError:
            return
        except Exception:
            pass

    def start_learn_mode(self, *, duration_s: float = 45.0, target_did: str = "") -> dict:
        """Start interactive switch-press Learn Mode to identify devices without knowing unicast addresses."""
        self._learn_hits.clear()
        self._learn_target_did = target_did.strip()
        self._learn_until = time.monotonic() + max(5.0, min(120.0, float(duration_s)))
        label = f"（目标设备 {self._learn_target_did}）" if self._learn_target_did else ""
        self._log_event("learn", f"已开启按键识别模式{label}，请在 {int(duration_s)} 秒内按一下实体开关或在米家操作一次")
        return self.learn_snapshot()

    def stop_learn_mode(self) -> dict:
        self._learn_until = 0.0
        self._learn_target_did = ""
        self.bump_rev()
        return self.learn_snapshot()

    def learn_snapshot(self) -> dict:
        now = time.monotonic()
        rem = max(0.0, self._learn_until - now)
        active = rem > 0.0
        suggested: dict | None = None
        if self._learn_hits:
            last = self._learn_hits[-1]
            anchor = int(last["src"])
            anchor_mac = str(last.get("mac") or "")
            # Prefer hits from the same BLE MAC if available; fall back to tight address window
            scoped_hits = (
                [h for h in self._learn_hits if not h.get("mac") or h.get("mac") == anchor_mac]
                if anchor_mac
                else list(self._learn_hits)
            )
            srcs = sorted({int(h["src"]) for h in scoped_hits})
            cluster = [s for s in srcs if abs(s - anchor) <= 3]
            while cluster and (max(cluster) - min(cluster) > 3):
                # Trim whichever end is farther from anchor
                if abs(cluster[0] - anchor) >= abs(cluster[-1] - anchor):
                    cluster.pop(0)
                else:
                    cluster.pop()
            if cluster:
                lo, hi = min(cluster), max(cluster)
                mac = anchor_mac
                cat = str(last.get("category") or "switch")
                cluster_hits = [h for h in scoped_hits if lo <= int(h["src"]) <= hi]
                miot_gangs = 1
                saw_miot = False
                saw_sig = False
                for h in reversed(cluster_hits):
                    if not mac and h.get("mac"):
                        mac = str(h["mac"])
                    if h.get("category") in ("cct_light", "light", "sensor"):
                        cat = str(h["category"])
                    if h.get("kind") == "miot_status":
                        saw_miot = True
                    elif h.get("kind") == "gen_onoff_status":
                        saw_sig = True
                    for s_id in h.get("siids") or ():
                        if isinstance(s_id, int) and 2 <= s_id <= 9:
                            miot_gangs = max(miot_gangs, s_id - 1)
                # Keep 'auto' for hybrid switches (both SIG + MIoT) so per-property learning controls every gang!
                if saw_miot and saw_sig:
                    proto = "auto"
                elif saw_miot:
                    proto = "miot"
                elif saw_sig:
                    proto = "sig"
                else:
                    proto = "auto"
                suggested = {
                    "pri_address": lo,
                    "pri_address_hex": f"0x{lo:04X}",
                    "ele_num": max(1, hi - lo + 1, miot_gangs if cat == "switch" else 1),
                    "mac": mac,
                    "category": cat,
                    "proto": proto,
                    "channels_seen": [f"0x{s:04X}" for s in cluster],
                }
        candidates = self.mesh.recent_onboarding_candidates(now)
        return {
            "active": active,
            "remaining_s": round(rem, 1),
            "target_did": self._learn_target_did,
            "hits": list(self._learn_hits)[-20:],
            "suggested": suggested,
            "candidates": candidates,
        }

    def _on_mesh_event(self, evt: dict) -> None:
        kind = str(evt.get("kind") or "")
        bearer = str(evt.get("bearer") or "mesh")
        proxy = str(evt.get("proxy") or evt.get("proxy_key") or "")
        if not proxy and bearer == "gatt_proxy":
            sess = self.pool.active_session
            if sess is not None:
                proxy = sess.proxy_key
        if proxy and not evt.get("proxy"):
            evt["proxy"] = proxy
        if proxy == "local_ble":
            waiters = getattr(self.pool, "_event_waiters", None)
            if waiters:
                w_src_val = evt.get("src")
                for waiter in list(waiters):
                    w_kind, w_src, fut = waiter
                    if fut.done():
                        waiters.discard(waiter)
                    elif (not w_kind or w_kind == kind) and (w_src == 0 or w_src == w_src_val):
                        fut.set_result(evt)
                        waiters.discard(waiter)
        if kind in ("mesh_beacon", "proxy_filter_status"):
            self._maybe_persist_mesh_state()
            self._log_event("mesh", f"{kind} via {proxy}: {evt}")
            return
        if kind.startswith("cfg_"):
            self._log_event("cfg", f"{kind} src=0x{int(evt.get('src', 0)):04X} status={evt.get('status', '')}")
            return
        if kind == "unprov_sig":
            rmac = str(evt.get("mac") or "").strip().upper()
            if rmac:
                has_pb = bool(evt.get("pb_gatt", False))
                self._observe_known_device_reset(
                    rmac,
                    kind="sig_1827" if has_pb else "sig_2b",
                    pb_gatt=has_pb,
                    proxy_key=proxy,
                )
            return
        if kind == "self_heal_rebind":
            reb_dev = self.mesh.devices_by_did.get(str(evt.get("did") or ""))
            if reb_dev is not None and reb_dev.saved:
                self._finalize_healed_device(
                    reb_dev,
                    old_pri=int(evt.get("old_pri") or 0),
                    path="node_identity",
                    proxy=proxy,
                    removed_orphans=evt.get("removed_orphans") or (),
                )
            return
        now = time.monotonic()
        src = evt.get("src")
        adv_mac = str(evt.get("adv_mac") or "").strip().upper()
        existed = src in self.mesh.addr_to_dev
        pending_mac_dev = self.mesh.devices_by_mac.get(adv_mac) if adv_mac else None
        was_addr_dev = self.mesh.addr_to_dev[src][0] if (isinstance(src, int) and src in self.mesh.addr_to_dev) else None
        was_pending_mac = bool(pending_mac_dev is not None and pending_mac_dev.pri_address == 0)
        was_reset_pending = bool(
            (pending_mac_dev is not None and pending_mac_dev.factory_reset_pending)
            or (was_addr_dev is not None and was_addr_dev.factory_reset_pending)
        )
        prev_mac_pri = pending_mac_dev.pri_address if pending_mac_dev is not None else 0
        prev_mac_ele = pending_mac_dev.ele_num if pending_mac_dev is not None else 0

        dev, props, ev_out, meta_changed, removed_orphans = self.mesh.resolve_decoded_event_with_meta(evt, now)
        if dev is None:
            return
        if dev.did in self._unreachable_dids:
            self._unreachable_dids.discard(dev.did)
            self.bump_rev()
        rebinds = self.mesh.pop_pending_rebinds()

        # Persist automatic MAC -> pri_address binding OR multi-gang lower-bound alignment for saved devices
        addr_aligned = bool(
            pending_mac_dev is dev
            and dev.saved
            and dev.pri_address > 0
            and (dev.pri_address != prev_mac_pri or dev.ele_num != prev_mac_ele)
        )
        if dev.saved and (rebinds or (was_reset_pending and not dev.factory_reset_pending)):
            reb_old_pri = int(rebinds[-1]["old_pri"]) if rebinds else prev_mac_pri
            self._finalize_healed_device(
                dev,
                old_pri=reb_old_pri,
                path="mesh_rebind" if rebinds else "mesh_rejoin",
                proxy=proxy,
                removed_orphans=removed_orphans,
            )
        elif (was_pending_mac or addr_aligned) and dev.saved and dev.pri_address > 0:
            try:
                self.store.upsert_mesh_device(
                    {
                        "did": dev.did,
                        "name": dev.name,
                        "mac": dev.mac,
                        "pri_address": dev.pri_address,
                        "ele_num": dev.ele_num,
                        "category": dev.category,
                        "proto": dev.proto,
                        "room": dev.room,
                    },
                    fsync=False,
                )
                self.mqtt.register_mesh_device(dev)
                if was_pending_mac:
                    self._log_event("bind", f"已自动将 MAC {dev.mac} 绑定到设备地址 0x{dev.pri_address:04X}")
                else:
                    self._log_event(
                        "bind",
                        f"已自动对齐多键开关地址：{dev.name} -> 0x{dev.pri_address:04X} ({dev.ele_num} 路)",
                    )
            except Exception as exc:
                _LOGGER.debug("auto-bind persist failed: %s", exc)
            self.pool.recheck_node_identity_matches()
        elif meta_changed and dev.saved:
            self.mqtt.register_mesh_device(dev, force=True)
        elif not existed:
            mac_txt = f" MAC={dev.mac}" if dev.mac else ""
            proto_txt = f", {dev.learned_proto.upper()}" if dev.learned_proto else ""
            self._log_event(
                "discover",
                f"自动发现同网设备{mac_txt} (0x{dev.pri_address:04X}, {dev.category}{proto_txt}) via {proxy} — 可一键保存",
            )
            self.pool.recheck_node_identity_matches()

        # Record hit when interactive Learn Mode is active
        if now < self._learn_until and isinstance(src, int):
            if kind == "light_hsl_status":
                inferred_cat = "rgb_light"
            elif kind in ("ctl_status", "ctl_temp_status"):
                inferred_cat = "cct_light"
            elif kind == "lightness_status":
                inferred_cat = "light"
            else:
                inferred_cat = dev.category or "switch"
            prop_txt = ", ".join(f"{p['siid']}:{p['piid']}={p['value']}" for p in props) if props else kind
            hit_siids = [int(p["siid"]) for p in props if int(p.get("piid", 0)) == 1]
            self._learn_hits.append(
                {
                    "ts": datetime.now().strftime("%H:%M:%S"),
                    "src": src,
                    "src_hex": f"0x{src:04X}",
                    "mac": adv_mac or dev.mac,
                    "kind": kind,
                    "category": inferred_cat,
                    "siids": hit_siids,
                    "summary": prop_txt,
                    "bearer": bearer,
                }
            )
            # If user explicitly clicked "按键绑定" for a specific MAC-only device, bind safely without hijacking!
            if self._learn_target_did:
                target = self.mesh.devices_by_did.get(self._learn_target_did)
                sug = self.learn_snapshot().get("suggested")
                hit_mac = adv_mac or dev.mac
                mac_compatible = bool(
                    target is not None
                    and (not target.mac or not hit_mac or target.mac == hit_mac)
                )
                if target is not None and sug is not None and mac_compatible:
                    try:
                        self.store.upsert_mesh_device(
                            {
                                "did": target.did,
                                "name": target.name,
                                "mac": target.mac or str(sug.get("mac") or ""),
                                "pri_address": int(sug["pri_address"]),
                                "ele_num": max(target.ele_num, int(sug["ele_num"])),
                                "category": target.category,
                                "proto": target.proto,
                            }
                        )
                        self.reload_mesh_config(force_mqtt=True)
                        self._log_event(
                            "bind",
                            f"按键绑定成功：{target.name} ({target.mac or target.did}) -> 0x{int(sug['pri_address']):04X}",
                        )
                        self._learn_target_did = ""
                    except Exception as exc:
                        _LOGGER.debug("learn target bind failed: %s", exc)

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
                self.pool.record_device_ack(
                    dev.did,
                    (time.monotonic() - tx_ts) * 1000.0,
                    proxy_key=tx_proxy,
                    bearer=tx_bearer,
                )
        else:
            self._cmd_verifier.observe_properties(dev.did, props)
        prop_parts: list[str] = []
        for prop in props:
            p_siid = int(prop["siid"])
            p_piid = int(prop["piid"])
            p_val = prop["value"]
            if dev.saved:
                self.mqtt.publish_mesh_state(dev, p_siid, p_piid, p_val)
            prop_parts.append(f"{p_siid}:{p_piid}={p_val}")
        if prop_parts:
            if dev.saved and maybe_update_restore_prefs(dev, self.self_healer):
                with contextlib.suppress(Exception):
                    self.store.upsert_mesh_device(
                        {
                            "did": dev.did,
                            "name": dev.name,
                            "mac": dev.mac,
                            "pri_address": dev.pri_address,
                            "restore_prefs": dev.restore_prefs,
                        },
                        fsync=False,
                    )
            if not dev.is_group and any(int(p.get("siid", 0)) == 2 and int(p.get("piid", 0)) == 1 for p in props):
                self._sync_group_state_from_member(dev.did, now)
            self._log_event(
                bearer,
                f"{dev.name} ({dev.mac or f'0x{dev.pri_address:04X}'}) {', '.join(prop_parts)} via {proxy}",
            )
        if ev_out is not None:
            ev_siid = int(ev_out["siid"])
            ev_eiid = int(ev_out["eiid"])
            ev_slug = str(ev_out.get("event_slug") or "")
            ev_label = str(ev_out.get("event_name") or "")
            ev_data_hex = str(ev_out.get("data_hex") or "")
            if dev.saved:
                self.mqtt.publish_mesh_event(
                    dev,
                    ev_siid,
                    ev_eiid,
                    ev_data_hex,
                    label=ev_label,
                    event_slug=ev_slug,
                )
            ev_desc = ev_label or f"{ev_siid}:{ev_eiid}"
            self._log_event(
                bearer,
                f"{dev.name} event {ev_desc}"
                + (f" ({ev_data_hex})" if ev_data_hex else "")
                + f" via {proxy}",
            )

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
                if grp.saved:
                    self.mqtt.publish_mesh_state(grp, 2, 1, any_on)

    def _evict_passive_lru_if_needed(self, exclude_mac: str) -> None:
        if len(self._mb_meta) <= 512 and len(self._mb_readings) <= 512:
            return
        for store_map in (self._mb_meta, self._mb_readings):
            if len(store_map) <= 512:
                continue
            for cand_mac in list(store_map.keys()):
                if len(store_map) <= 512:
                    break
                if cand_mac != exclude_mac and self.store.mibeacon_entry_for_mac(cand_mac) is None:
                    self._mb_meta.pop(cand_mac, None)
                    self._mb_readings.pop(cand_mac, None)
            while len(store_map) > 512:
                ev_mac, _ = store_map.popitem(last=False)
                self._mb_meta.pop(ev_mac, None)
                self._mb_readings.pop(ev_mac, None)

    def discard_mibeacon_state(self, mac: str) -> None:
        self._mb_readings.pop(mac, None)
        self._mb_meta.pop(mac, None)
        self._mb_counter.discard(mac)

    def _update_mb_meta(
        self,
        mac: str,
        *,
        did: str = "",
        name: str = "",
        model: str = "",
        brand: str = "",
        protocol: str = "",
        encrypted: bool | None = None,
        local_name: str = "",
        rssi: int | None = None,
        proxy: str = "",
        now: float = 0.0,
    ) -> dict[str, Any]:
        meta_rec = self._mb_meta.get(mac)
        if meta_rec is None:
            meta_rec = {}
            self._mb_meta[mac] = meta_rec
        self._mb_meta.move_to_end(mac)
        self._evict_passive_lru_if_needed(mac)
        if did:
            meta_rec["did"] = did
        if name:
            meta_rec["name"] = name
        if model:
            meta_rec["model"] = model
        if brand:
            meta_rec["brand"] = brand
        if protocol:
            meta_rec["protocol"] = protocol
        if encrypted is not None:
            meta_rec["encrypted"] = bool(encrypted)
        if local_name:
            meta_rec["local_name"] = local_name
        if isinstance(rssi, int):
            meta_rec["rssi"] = rssi
        if proxy:
            meta_rec["proxy"] = proxy
        if now > 0.0:
            meta_rec["last_seen"] = now
        return meta_rec

    def _build_room_context(
        self,
        pool_snap: dict | None = None,
    ) -> tuple[dict[str, str], dict[str, dict[str, float]], list[PeerRoomSample], list[str]]:
        """Collect proxy->room map, per-device proxy RSSI map, labeled peer samples, and known rooms."""
        snap = pool_snap if pool_snap is not None else self.pool.snapshot()
        proxies_list = snap.get("proxies") or []
        proxy_rooms: dict[str, str] = {}
        known_rooms: list[str] = []
        for p in self.store.config.get("proxies", []):
            if not isinstance(p, dict):
                continue
            r = str(p.get("room") or "").strip()
            if r:
                known_rooms.append(r)
                host = str(p.get("host") or "").strip()
                port = int(p.get("port") or 6053)
                if host:
                    proxy_rooms[f"{host}:{port}"] = r
        for p in proxies_list:
            if not isinstance(p, dict):
                continue
            pkey = str(p.get("key") or "")
            pr = str(p.get("room") or "").strip()
            if pkey and pr:
                proxy_rooms[pkey] = pr
                known_rooms.append(pr)

        raw_rssi = snap.get("device_rssi")
        dev_rssi: dict[str, dict[str, float]] = {}
        if isinstance(raw_rssi, dict):
            for k, pmap in raw_rssi.items():
                if not isinstance(pmap, dict):
                    continue
                scores: dict[str, float] = {}
                for pkey, sample in pmap.items():
                    if not isinstance(sample, dict):
                        continue
                    rv = sample.get("ema_rssi")
                    if not isinstance(rv, (int, float)):
                        rv = sample.get("last_rssi")
                    if isinstance(rv, (int, float)):
                        scores[str(pkey)] = float(rv)
                if scores:
                    dev_rssi[str(k)] = scores

        peers: list[PeerRoomSample] = []
        for dev in self.mesh.devices_by_did.values():
            if not dev.room:
                continue
            known_rooms.append(dev.room)
            combined: dict[str, float] = {}
            if dev.mac and dev.mac in dev_rssi:
                combined.update(dev_rssi[dev.mac])
            if dev.did in dev_rssi:
                combined.update(dev_rssi[dev.did])
            if dev.last_proxy and isinstance(dev.last_rssi, (int, float)):
                combined.setdefault(str(dev.last_proxy), float(dev.last_rssi))
            if combined:
                peers.append(PeerRoomSample(key=dev.mac or dev.did, room=dev.room, proxy_rssi=combined))

        for mb in self.store.config.get("mibeacon", {}).get("devices", []):
            if not isinstance(mb, dict):
                continue
            r = str(mb.get("room") or "").strip()
            if not r:
                continue
            known_rooms.append(r)
            mac = normalize_mac(str(mb.get("mac") or ""))
            did = str(mb.get("did") or (f"ble_{mac.replace(':', '').lower()}" if mac else ""))
            combined_mb: dict[str, float] = {}
            if mac and mac in dev_rssi:
                combined_mb.update(dev_rssi[mac])
            if did and did in dev_rssi:
                combined_mb.update(dev_rssi[did])
            meta_info = self._mb_meta.get(mac) or {}
            if meta_info.get("proxy") and isinstance(meta_info.get("rssi"), (int, float)):
                combined_mb.setdefault(str(meta_info["proxy"]), float(meta_info["rssi"]))
            if combined_mb:
                peers.append(PeerRoomSample(key=mac or did, room=r, proxy_rssi=combined_mb))

        for p in proxies_list:
            if not isinstance(p, dict):
                continue
            pkey = str(p.get("key") or "")
            if not pkey or pkey in proxy_rooms:
                continue
            aliases = [pkey, str(p.get("name") or ""), str(p.get("host") or "")]
            inferred_p = infer_proxy_room_from_peers(aliases, peers, known_rooms=known_rooms)
            if inferred_p is not None:
                proxy_rooms[pkey] = inferred_p[0]
                known_rooms.append(inferred_p[0])

        return proxy_rooms, dev_rssi, peers, known_rooms

    def _predict_room_with_ctx(
        self,
        ctx: tuple[dict[str, str], dict[str, dict[str, float]], list[PeerRoomSample], list[str]],
        *,
        did: str = "",
        mac: str = "",
        proxy_key: str = "",
        rssi: int | float | None = None,
    ) -> tuple[str, str] | None:
        proxy_rooms, dev_rssi, peers, known_rooms = ctx
        norm_mac = normalize_mac(mac) if mac else ""
        scores: dict[str, float] = {}
        if norm_mac and norm_mac in dev_rssi:
            scores.update(dev_rssi[norm_mac])
        if did and did in dev_rssi:
            scores.update(dev_rssi[did])
        if did and did in self.mesh.devices_by_did:
            dev = self.mesh.devices_by_did[did]
            if dev.mac and dev.mac in dev_rssi:
                scores.update(dev_rssi[dev.mac])
            if not scores and dev.last_proxy and isinstance(dev.last_rssi, (int, float)) and not isinstance(dev.last_rssi, bool):
                scores[str(dev.last_proxy)] = float(dev.last_rssi)
        if not scores and norm_mac and norm_mac in self._mb_meta:
            mrec = self._mb_meta[norm_mac]
            if mrec.get("proxy") and isinstance(mrec.get("rssi"), (int, float)) and not isinstance(mrec.get("rssi"), bool):
                scores[str(mrec["proxy"])] = float(mrec["rssi"])
        if proxy_key and isinstance(rssi, (int, float)) and not isinstance(rssi, bool):
            scores.setdefault(str(proxy_key), float(rssi))
        if not scores:
            return None
        return infer_nearest_room(
            target_key=norm_mac or did,
            proxy_scores=scores,
            proxy_rooms=proxy_rooms,
            peers=peers,
            known_rooms=known_rooms,
        )

    def predict_room_for(
        self,
        *,
        did: str = "",
        mac: str = "",
        proxy_key: str = "",
        rssi: int | float | None = None,
    ) -> tuple[str, str] | None:
        """Predict the nearest room `(room, reason)` for a device from ESPHome proxy RSSI & peers."""
        return self._predict_room_with_ctx(
            self._build_room_context(),
            did=did,
            mac=mac,
            proxy_key=proxy_key,
            rssi=rssi,
        )

    def auto_assign_rooms(self) -> int:
        """Infer and persist nearest rooms for saved Mesh & passive BLE devices lacking a room."""
        ctx = self._build_room_context()
        _, _, _, known_rooms = ctx
        assigned = 0
        mesh_updates: dict[str, str] = {}
        mb_updates: dict[str, str] = {}

        for dev in list(self.mesh.devices_by_did.values()):
            if not dev.saved or dev.room or dev.is_group or is_group_address(dev.pri_address):
                continue
            pred = self._predict_room_with_ctx(ctx, did=dev.did, mac=dev.mac)
            if pred is not None:
                room_name = canonicalize_room_name(pred[0], known_rooms) or pred[0]
                if room_name:
                    mesh_updates[dev.did] = room_name

        for mb in self.store.config.get("mibeacon", {}).get("devices", []):
            if not isinstance(mb, dict) or str(mb.get("room") or "").strip():
                continue
            nmac = normalize_mac(str(mb.get("mac") or ""))
            did = str(mb.get("did") or (f"ble_{nmac.replace(':', '').lower()}" if nmac else ""))
            pred = self._predict_room_with_ctx(ctx, did=did, mac=nmac)
            if pred is not None and nmac:
                room_name = canonicalize_room_name(pred[0], known_rooms) or pred[0]
                if room_name:
                    mb_updates[nmac] = room_name

        if not mesh_updates and not mb_updates:
            return 0

        with self.store._lock:
            for d in self.store.config.get("mesh", {}).get("devices", []):
                if not isinstance(d, dict):
                    continue
                did = str(d.get("did") or "")
                if did in mesh_updates and not str(d.get("room") or "").strip():
                    d["room"] = mesh_updates[did]
                    assigned += 1
            for d in self.store.config.get("mibeacon", {}).get("devices", []):
                if not isinstance(d, dict):
                    continue
                nmac = normalize_mac(str(d.get("mac") or ""))
                if nmac in mb_updates and not str(d.get("room") or "").strip():
                    d["room"] = mb_updates[nmac]
                    assigned += 1
            if assigned > 0:
                self.store._mb_cache = None
                self.store.save(fsync=True)

        if assigned > 0:
            for did, rname in mesh_updates.items():
                dev = self.mesh.devices_by_did.get(did)
                if dev is not None:
                    dev.room = rname
                    self.mqtt.register_mesh_device(dev, force=True)
            if mb_updates:
                self._republish_all_mqtt()
            self._log_event("discover", f"已为 {assigned} 台未分配房间设备自动匹配最近房间")
            self.bump_rev()
        return assigned

    def _maybe_auto_discover_ble(
        self,
        *,
        mac: str,
        did: str,
        name: str,
        model: str,
        encrypted: bool,
        has_items: bool,
        rssi: int,
        proxy_key: str,
    ) -> str:
        """Auto-save an unencrypted passive BLE sensor when `auto_discover_ble` is enabled."""
        if encrypted or not has_items or rssi < -75:
            return ""
        mb_cfg = self.store.config.get("mibeacon", {})
        if not bool(mb_cfg.get("auto_discover_ble", False)):
            return ""
        nmac = normalize_mac(mac)
        if not nmac:
            return ""
        if nmac in self.store.suppressed_mibeacon_macs() or self.store.mibeacon_entry_for_mac(nmac) is not None:
            return ""
        pred_room = ""
        if bool(self.store.config.get("mesh", {}).get("auto_assign_room", True)):
            pred = self.predict_room_for(did=did, mac=nmac, proxy_key=proxy_key, rssi=rssi)
            if pred is not None:
                pred_room = pred[0]
        self.store.upsert_mibeacon_device(
            nmac,
            name=name[:64],
            model=model[:64],
            room=pred_room,
        )
        room_note = f" -> 房间 {pred_room}" if pred_room else ""
        self._log_event("discover", f"自动免密发现并加入 BLE 传感器: {name} ({nmac}) via {proxy_key}{room_note}")
        self.bump_rev()
        return pred_room

    def _record_passive_items(
        self,
        *,
        did: str,
        name: str,
        mac: str,
        model: str,
        brand: str = "",
        room: str = "",
        proxy_key: str,
        protocol: str,
        encrypted: bool = False,
        local_name: str = "",
        rssi: int = -75,
        now: float = 0.0,
        items: list[tuple[str, object, str, dict]],
    ) -> None:
        bucket = self._mb_readings.get(mac)
        if bucket is None:
            bucket = {}
            self._mb_readings[mac] = bucket
        self._mb_readings.move_to_end(mac)
        self._evict_passive_lru_if_needed(mac)

        meta_rec = self._update_mb_meta(
            mac,
            did=did,
            name=name,
            model=model,
            brand=brand,
            protocol=protocol,
            encrypted=encrypted,
            local_name=local_name,
            rssi=rssi,
            proxy=proxy_key,
            now=now or time.monotonic(),
        )
        key_specs: dict[str, tuple[str, Any]] = meta_rec.setdefault("key_specs", {})

        changed_parts: list[str] = []
        for key, val, comp, meta in items:
            prev_val = bucket.get(key, _MISSING)
            unchanged = (
                key != "action"
                and prev_val is not _MISSING
                and type(prev_val) is type(val)
                and prev_val == val
            )
            bucket[key] = val
            key_specs[key] = (comp, meta)
            self.mqtt.publish_mibeacon_reading(did, name, key, val, comp, meta, model=model, room=room)
            if not unchanged:
                changed_parts.append(f"{key}={val}")
        if changed_parts:
            self._log_event("mibeacon", f"{name} ({mac}) {protocol} {' '.join(changed_parts)} via {proxy_key}")

    def _on_mibeacon_adv(self, proxy_key: str, adv: ParsedBleAdv) -> None:
        now = time.monotonic()
        has_proxy_1828 = (0x1828 in adv.service_data_16) or (0x1828 in adv.service_uuids_16)
        if has_proxy_1828 and adv.mac:
            self.mesh.note_registered_seen(adv.mac, now=now)
        frame = (
            parse_mibeacon(adv.mibeacon_raw, rssi=adv.rssi, fallback_mac=adv.mac)
            if adv.mibeacon_raw is not None
            else None
        )
        fe95_prov = False
        if frame is not None:
            if frame.is_registered or frame.is_encrypted or (frame.is_mesh and frame.version == 5 and not frame.is_unprov and frame.mesh_ver > 0):
                fe95_prov = True
                self.mesh.note_registered_seen(frame.mac, now=now)
        if adv.is_sig_unprovisioned and adv.mac and not has_proxy_1828 and not fe95_prov:
            has_pb_gatt = (0x1827 in adv.service_data_16) or (0x1827 in adv.service_uuids_16)
            self._observe_known_device_reset(
                adv.mac,
                kind="sig_1827" if has_pb_gatt else "sig_2b",
                pb_gatt=has_pb_gatt,
                proxy_key=proxy_key,
            )
        if not adv.has_passive_ble:
            return

        if adv.mibeacon_raw is not None:
            if frame is not None:
                if frame.is_mesh and frame.is_unprov and not has_proxy_1828:
                    self._observe_known_device_reset(
                        frame.mac,
                        kind="xiaomi_fe95",
                        pb_gatt=False,
                        proxy_key=proxy_key,
                    )
                entry = self.store.mibeacon_entry_for_mac(frame.mac)
                known = entry[0] if entry is not None else None
                bkey = entry[1] if entry is not None else b""
                name = str(known.get("name")) if known else f"MiBeacon {frame.mac[-5:]}"
                did = str(known.get("did")) if known else f"ble_{frame.mac.replace(':', '').lower()}"
                model = str(known.get("model", "")) if known else f"pdid_{frame.pdid}"
                self._update_mb_meta(
                    frame.mac,
                    did=did,
                    name=name,
                    model=model,
                    brand="Xiaomi",
                    protocol="mibeacon",
                    encrypted=bool(frame.is_encrypted),
                    local_name=adv.local_name,
                    rssi=adv.rssi,
                    proxy=proxy_key,
                    now=now,
                )
                if frame.has_object and not ((frame.is_encrypted and not bkey) or (not frame.is_encrypted and bkey)):
                    strict_v4 = bool(frame.is_encrypted and frame.version >= 4)
                    peek_cnt = extract_mibeacon_frame_counter(frame)
                    if peek_cnt is not None and self._mb_counter.should_decrypt(
                        frame.mac, peek_cnt, now, strict_v4=strict_v4
                    ):
                        dec = decrypt_mibeacon(frame, bkey)
                        if dec is not None:
                            plaintext, full_cnt = dec
                            if self._mb_counter.commit(frame.mac, full_cnt, now, strict_v4=strict_v4):
                                items = decode_mibeacon_payload(plaintext, model=model)
                                if not items and plaintext:
                                    for obj in parse_mibeacon_objects(plaintext):
                                        self._log_event(
                                            "mibeacon",
                                            f"{name} ({frame.mac}) raw eid=0x{obj.eid:04X} data={obj.edata.hex()} via {proxy_key}",
                                        )
                                if items:
                                        known_room = str(known.get("room") or "") if known is not None else self._maybe_auto_discover_ble(
                                            mac=frame.mac,
                                            did=did,
                                            name=name,
                                            model=model,
                                            encrypted=bool(frame.is_encrypted),
                                            has_items=True,
                                            rssi=adv.rssi,
                                            proxy_key=proxy_key,
                                        )
                                        self._record_passive_items(
                                            did=did,
                                            name=name,
                                            mac=frame.mac,
                                            model=model,
                                            brand="Xiaomi",
                                            room=known_room,
                                            proxy_key=proxy_key,
                                            protocol="mibeacon",
                                            encrypted=bool(frame.is_encrypted),
                                            local_name=adv.local_name,
                                            rssi=adv.rssi,
                                            now=now,
                                            items=items,
                                        )

        if adv.passive_ble_raw is not None:
            norm_mac = normalize_mac(adv.mac)
            entry = self.store.mibeacon_entry_for_mac(norm_mac) if norm_mac else None
            known = entry[0] if entry is not None else None
            bkey = entry[1] if entry is not None else b""
            res = decode_multi_brand_passive_adv(adv, bindkey=bkey, counter_tracker=self._mb_counter, now=now)
            if res is None:
                return
            name = str(known.get("name")) if known else f"{res.brand} {res.mac[-5:]}"
            did = str(known.get("did")) if known else f"ble_{res.mac.replace(':', '').lower()}"
            model = str(known.get("model", "")) if known else res.model
            self._update_mb_meta(
                res.mac,
                did=did,
                name=name,
                model=model,
                brand=res.brand,
                protocol=res.protocol,
                encrypted=bool(res.encrypted),
                local_name=adv.local_name,
                rssi=adv.rssi,
                proxy=proxy_key,
                now=now,
            )
            if res.items:
                known_room = str(known.get("room") or "") if known is not None else self._maybe_auto_discover_ble(
                    mac=res.mac,
                    did=did,
                    name=name,
                    model=model,
                    encrypted=bool(res.encrypted),
                    has_items=True,
                    rssi=adv.rssi,
                    proxy_key=proxy_key,
                )
                self._record_passive_items(
                    did=did,
                    name=name,
                    mac=res.mac,
                    model=model,
                    brand=res.brand,
                    room=known_room,
                    proxy_key=proxy_key,
                    protocol=res.protocol,
                    encrypted=bool(res.encrypted),
                    local_name=adv.local_name,
                    rssi=adv.rssi,
                    now=now,
                    items=res.items,
                )

    async def start_cloud_qr(
        self,
        region: str = "cn",
        *,
        account_base: str | None = None,
        api_base: str | None = None,
        home_id: str | None = None,
    ) -> dict:
        """Start a one-time Mi Home QR login flow (tokens stay in RAM only)."""
        known_bindkeys: dict[str, str] = {}
        for mac, meta in self.store.mibeacon_keys_by_mac().items():
            bk = str(meta.get("beaconkey") or "")
            if bk:
                known_bindkeys[mac] = bk
                if meta.get("did"):
                    known_bindkeys[str(meta["did"])] = bk
        sess = await asyncio.to_thread(
            self.cloud_qr.start_session,
            region,
            account_base=account_base,
            api_base=api_base,
            home_id=home_id,
            known_bindkeys=known_bindkeys or None,
        )
        return {
            "flow_id": sess.flow_id,
            "region": sess.region,
            "qr_image_url": sess.qr_image_url,
            "qr_data_uri": sess.qr_data_uri,
            "login_url": sess.login_url,
        }

    async def poll_cloud_qr(self, flow_id: str, *, poll_timeout: float = 3.0) -> dict:
        """Poll Mi Home QR flow and import extracted Mesh keys & devices on confirmation."""
        res = await asyncio.to_thread(self.cloud_qr.poll_and_extract, flow_id, poll_timeout=poll_timeout)
        state = str(res.get("state") or "")
        if state != "done":
            return res

        bundle = dict(res["bundle"])
        # Preserve already-rotated controller unicast address if not at default 1
        cur_uni = int(self.store.config["mesh"].get("unicast_address", 1) or 1)
        if cur_uni != 1 and isinstance(bundle.get("mesh"), dict):
            bundle["mesh"] = {**bundle["mesh"], "unicast_address": cur_uni}

        self.store.import_bundle(bundle)
        if int(self.store.config["mesh"].get("unicast_address", 1) or 1) == 1:
            with contextlib.suppress(ValueError):
                self.store.rotate_controller_address(None, extra_used=set(self.mesh.addr_to_dev.keys()))
        self.reload_mesh_config(force_mqtt=True)
        self._ensure_self_heal_watchdog()
        summary = dict(res.get("summary") or {})
        if self.mesh.keys_ready and not summary.get("network_id"):
            summary["network_id"] = self.mesh.network_id.hex()
        nid_note = f"（NetworkID: {summary['network_id']}）" if summary.get("network_id") else ""
        self._log_event(
            "cloud",
            f"已通过米家扫码（{summary.get('region', 'cn')} 区）提取配置：Mesh 设备 {summary.get('mesh_devices', 0)} 台、"
            f"MiBeacon {summary.get('mibeacon_devices', 0)} 台{nid_note}",
        )
        return {"state": "done", "summary": summary}

    def _on_mqtt_command(self, did: str, siid: int, piid: int, value: object) -> None:
        if self._loop is None or not self._loop.is_running():
            return
        asyncio.run_coroutine_threadsafe(self.send_mesh_property(did, siid, piid, value), self._loop)

    async def async_send_group_command(
        self,
        group_addr: int | str,
        *,
        siid: int = 2,
        piid: int = 1,
        value: object = True,
        props: list[tuple[int, int, object]] | None = None,
        onoff: bool | None = None,
        brightness_pct: int | None = None,
        color_temp_k: int | None = None,
        rgb_color: tuple[int, int, int] | list[int] | None = None,
    ) -> dict:
        """Send an unacknowledged `AppKey` Mesh group multicast command (`0xC000..0xFEFF`)."""
        addr = parse_address(group_addr)
        if not is_group_address(addr):
            raise ValueError(f"group_addr must be in 0xC000..0xFEFF, got 0x{addr:04X}")
        rgb_u32: int | None = None
        if rgb_color is not None:
            if not isinstance(rgb_color, (tuple, list)) or len(rgb_color) != 3:
                raise ValueError("rgb_color must be a 3-element [r, g, b] sequence")
            r_c, g_c, b_c = (max(0, min(255, int(c))) for c in rgb_color)
            rgb_u32 = ((r_c & 0xFF) << 16) | ((g_c & 0xFF) << 8) | (b_c & 0xFF)
        if not self.mesh.keys_ready:
            return {
                "sent": False,
                "bearer": "none",
                "detail": "Mesh 密钥尚未就绪，请先配置 NetKey / AppKey",
                "dst": f"0x{addr:04X}",
                "group_address": addr,
                "pdu_count": 0,
            }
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
        )
        if not pdus:
            return {
                "sent": False,
                "bearer": "none",
                "detail": f"无法编码组控指令 (0x{addr:04X})",
                "dst": f"0x{addr:04X}",
                "group_address": addr,
                "pdu_count": 0,
            }

        grp_dev = next((d for d in self.mesh.devices_by_did.values() if d.pri_address == addr), None)
        sent, bearer, detail = await self._dispatch_mesh_pdus(
            pdus,
            target_did=grp_dev.did if grp_dev is not None else "",
            target_mac=grp_dev.mac if grp_dev is not None else "",
        )

        last_seq = max(1, (self.mesh.seq - 1) & 0xFFFFFF)
        if sent:
            self._maybe_persist_mesh_state()
            now_mono = time.monotonic()
            member_dids: set[str] = set()
            for dev in self.mesh.devices_by_did.values():
                if dev.pri_address == addr and dev.is_group and dev.member_dids:
                    member_dids.update(dev.member_dids)
            for dev in list(self.mesh.devices_by_did.values()):
                if dev.pri_address != addr and dev.did not in member_dids:
                    continue
                color_piid: int | None = None
                if rgb_u32 is not None and dev.spec is not None:
                    lspecs = light_specs_for_dev(dev)
                    for ls in lspecs:
                        if ls["siid"] == siid and ls.get("color_piid") is not None:
                            color_piid = int(ls["color_piid"])
                            break
                    if color_piid is None and lspecs and lspecs[0].get("color_piid") is not None:
                        color_piid = int(lspecs[0]["color_piid"])
                updates = self.mesh.apply_group_command_state(
                    dev,
                    now=now_mono,
                    siid=siid,
                    piid=piid,
                    value=value,
                    props=props,
                    onoff=onoff,
                    brightness_pct=brightness_pct,
                    color_temp_k=color_temp_k,
                    rgb_u32=rgb_u32,
                    color_piid=color_piid,
                )
                if dev.saved:
                    for u_siid, u_piid, u_val in updates:
                        self.mqtt.publish_mesh_state(dev, u_siid, u_piid, u_val)
            self._log_event(
                "tx",
                f"group 0x{addr:04X} [GROUP-UNACK] via {bearer} "
                f"(src=0x{self.mesh.unicast_address:04X} seq={last_seq}, {len(pdus)} PDU)",
            )
        else:
            self._log_event("tx_err", f"组控下发失败 0x{addr:04X}: {detail}")

        return {
            "sent": bool(sent),
            "bearer": bearer,
            "detail": detail,
            "proto": "GROUP-UNACK",
            "src": f"0x{self.mesh.unicast_address:04X}",
            "dst": f"0x{addr:04X}",
            "group_address": addr,
            "seq": last_seq,
            "pdu_count": len(pdus),
        }

    async def _send_pdus_any_bearer(
        self,
        pdus: list[bytes],
        *,
        target_did: str = "",
        target_mac: str = "",
        prefer_bearer: str = "",
        retry_attempt: int = 0,
    ) -> tuple[bool, str, str]:
        sent, bearer, detail = await self.pool.send_mesh_pdus_detailed(
            pdus,
            target_did=target_did,
            target_mac=target_mac,
            prefer_bearer=prefer_bearer,
            retry_attempt=retry_attempt,
        )
        if not sent and self.local_ble is not None and await self.local_ble.send_mesh_pdus(pdus):
            sent, bearer, detail = True, "local_ble", "Local Bleak GATT Proxy"
        return sent, bearer, detail

    async def _dispatch_mesh_pdus(
        self,
        pdus: list[bytes],
        *,
        target_did: str = "",
        target_mac: str = "",
        prefer_bearer: str = "",
        retry_attempt: int = 0,
    ) -> tuple[bool, str, str]:
        if "_send_pdus_any_bearer" in self.__dict__:
            try:
                return await self._send_pdus_any_bearer(
                    pdus,
                    target_did=target_did,
                    target_mac=target_mac,
                    prefer_bearer=prefer_bearer,
                    retry_attempt=retry_attempt,
                )
            except TypeError:
                try:
                    return await self._send_pdus_any_bearer(pdus, target_did=target_did, target_mac=target_mac)
                except TypeError:
                    return await self._send_pdus_any_bearer(pdus)
        return await self._send_pdus_any_bearer(
            pdus,
            target_did=target_did,
            target_mac=target_mac,
            prefer_bearer=prefer_bearer,
            retry_attempt=retry_attempt,
        )

    async def send_mesh_property_detailed(
        self, did: str, siid: int, piid: int, value: object
    ) -> dict:
        """Send a Mesh SET command (auto-learning SIG/MIoT + dual-protocol fallback or group multicast)."""
        if not self.mesh.keys_ready:
            return {"sent": False, "bearer": "none", "detail": "Mesh 密钥尚未就绪，请先配置 NetKey / AppKey"}
        dev = self.mesh.devices_by_did.get(did)
        if dev is None:
            return {"sent": False, "bearer": "none", "detail": f"未找到设备: {did}"}
        if dev.factory_reset_pending and did not in self._restoring_dids:
            return {"sent": False, "bearer": "none", "detail": "设备正在等待误重置自愈恢复"}
        if dev.pri_address <= 0:
            return {
                "sent": False,
                "bearer": "none",
                "detail": "该设备尚未绑定底层单播地址，请先按一下实体开关或点「按键绑定」",
            }
        self._cmd_verifier.cancel(did, siid, piid)
        pending: PendingCommandVerify | None = None
        if dev.is_group:
            onoff_arg: bool | None = None
            bri_arg: int | None = None
            ct_arg: int | None = None
            rgb_arg: int | None = None
            ls_match: dict[str, Any] | None = None
            lspecs = (
                light_specs_for_dev(dev)
                if dev.category in ("light", "dimmer", "cct_light", "rgb_light")
                else []
            )
            for ls_item in lspecs:
                if int(ls_item["siid"]) == siid:
                    ls_match = ls_item
                    break
            if ls_match is None and lspecs and siid == 2:
                ls_match = lspecs[0]
            grp_prop_val = value
            if dev.proto != "miot":
                if ls_match is not None:
                    on_p = ls_match.get("on_piid")
                    bri_p = ls_match.get("brightness_piid")
                    ct_p = ls_match.get("color_temp_piid")
                    col_p = ls_match.get("color_piid")
                    if on_p is not None and piid == int(on_p):
                        onoff_arg = bool(value)
                    elif bri_p is not None and piid == int(bri_p):
                        raw_lo, raw_hi = ls_match.get("raw_brightness_range", (1, 100))
                        _eff_lo, eff_hi = self.mesh.effective_brightness_range(
                            dev, siid, piid, (raw_lo, raw_hi)
                        )
                        with contextlib.suppress(ValueError, TypeError):
                            fval = float(value)  # type: ignore[arg-type]
                            bri_arg = max(0, min(100, round(fval * 100.0 / max(1, eff_hi))))
                            if eff_hi == 100 and raw_hi > 100:
                                if fval <= 0.0:
                                    grp_prop_val = 0
                                elif raw_lo >= 1:
                                    pct = max(1.0, min(100.0, fval))
                                    grp_prop_val = max(
                                        raw_lo,
                                        min(raw_hi, round(raw_lo + (pct - 1.0) * (raw_hi - raw_lo) / 99.0)),
                                    )
                                else:
                                    grp_prop_val = max(0, min(raw_hi, round(fval * raw_hi / 100.0)))
                    elif ct_p is not None and piid == int(ct_p):
                        with contextlib.suppress(ValueError, TypeError):
                            ct_arg = round(float(value))  # type: ignore[arg-type]
                    elif col_p is not None and piid == int(col_p):
                        with contextlib.suppress(ValueError, TypeError):
                            rgb_arg = int(value)  # type: ignore[arg-type]
                elif dev.category in ("switch", "plug") and siid == 2 and piid == 1:
                    onoff_arg = bool(value)
            has_sig_grp = any(x is not None for x in (onoff_arg, bri_arg, ct_arg, rgb_arg))
            grp_props = [(siid, piid, grp_prop_val)] if (has_sig_grp and dev.proto == "auto") else None
            pdus = self.mesh.build_group_command_pdus(
                dev.pri_address,
                siid=siid,
                piid=piid,
                value=value,
                props=grp_props,
                onoff=onoff_arg,
                brightness_pct=bri_arg,
                color_temp_k=ct_arg,
                rgb_u32=rgb_arg,
                color_piid=int(ls_match["color_piid"]) if (ls_match and ls_match.get("color_piid") is not None) else None,
                sig_hsl=(dev.category == "rgb_light" and rgb_arg is not None),
            )
            proto_label = "GROUP-UNACK"
        else:
            if self._cmd_verify_enabled:
                pending = self._cmd_verifier.prepare(
                    did,
                    siid,
                    piid,
                    category=dev.category,
                    target=value,
                    max_retries=self._cmd_verify_retries,
                )
            pdus = self.mesh.build_set_property_pdus(did, siid, piid, value, ack=True, dual_fallback=True)
            if dev.proto in ("sig", "miot"):
                proto_label = dev.proto.upper()
            elif dev.learned_proto:
                proto_label = f"auto→{dev.learned_proto.upper()}"
            else:
                proto_label = "SIG+MIoT 双协议"

        if not pdus:
            self._cmd_verifier.discard(pending)
            return {"sent": False, "bearer": "none", "detail": f"无法编码控制指令 ({siid}:{piid}={value})"}

        try:
            sent, bearer, detail = await self._dispatch_mesh_pdus(pdus, target_did=dev.did, target_mac=dev.mac)
        except BaseException:
            self._cmd_verifier.discard(pending)
            raise

        last_seq = max(1, (self.mesh.seq - 1) & 0xFFFFFF)
        if sent:
            if not dev.is_group:
                put_lru(self._last_tx_meta, dev.did, (time.monotonic(), bearer, ""), 256)
            self._maybe_persist_mesh_state()
            already_matched = bool(pending is not None and pending.matched)
            if not already_matched:
                if dev.is_group:
                    updates = self.mesh.apply_group_command_state(dev, siid=siid, piid=piid, value=value)
                    if dev.saved:
                        for u_siid, u_piid, u_val in updates:
                            self.mqtt.publish_mesh_state(dev, u_siid, u_piid, u_val)
                    if dev.member_dids:
                        now_grp = time.monotonic()
                        for mdid in dev.member_dids:
                            mdev = self.mesh.devices_by_did.get(mdid)
                            if mdev is not None and not mdev.is_group:
                                mdev.last_values[(siid, piid)] = value
                                mdev.last_seen = now_grp
                                if mdev.saved:
                                    self.mqtt.publish_mesh_state(mdev, siid, piid, value)
                else:
                    dev.last_values[(siid, piid)] = value
                    self.mqtt.publish_mesh_state(dev, siid, piid, value)
                    if siid == 2 and piid == 1:
                        self._sync_group_state_from_member(dev.did, time.monotonic())
            if pending is not None:
                def _dev_active() -> MeshDevice | None:
                    d = self.mesh.devices_by_did.get(did)
                    if d is None or d.pri_address <= 0 or d.is_group:
                        return None
                    return d

                async def _send_retry(entry: PendingCommandVerify, attempt: int) -> bool | None:
                    d = _dev_active()
                    if d is None:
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
                        if prev_b in ("gatt_proxy", "local_ble") and self.pool.has_adv_tx:
                            retry_bearer = "adv_0x2a"
                        elif prev_b == "adv_0x2a" and self.pool.has_active_gatt:
                            retry_bearer = "gatt"
                    ok, r_bearer, _ = await self._dispatch_mesh_pdus(
                        r_pdus,
                        target_did=d.did,
                        target_mac=d.mac,
                        prefer_bearer=retry_bearer,
                        retry_attempt=attempt,
                    )
                    if ok:
                        put_lru(self._last_tx_meta, d.did, (time.monotonic(), r_bearer, ""), 256)
                        self._maybe_persist_mesh_state()
                        self._log_event(
                            "tx_retry",
                            f"未收到回执，自动补发 ({attempt}/{entry.max_retries}) "
                            f"{d.name} {entry.siid}:{entry.piid}={entry.target} via {r_bearer}",
                        )
                    return ok

                async def _send_get(entry: PendingCommandVerify) -> bool:
                    d_cur = _dev_active()
                    if d_cur is None:
                        return False
                    g_pdus = self.mesh.build_get_property_pdus(
                        entry.did, entry.siid, entry.piid, dual_fallback=True
                    )
                    if not g_pdus:
                        return False
                    q_ok, _, _ = await self._dispatch_mesh_pdus(
                        g_pdus, target_did=d_cur.did, target_mac=d_cur.mac
                    )
                    if q_ok:
                        self._maybe_persist_mesh_state()
                    return q_ok

                def _on_mismatch(entry: PendingCommandVerify) -> None:
                    d = self.mesh.devices_by_did.get(entry.did)
                    if d is not None:
                        d.last_values[(entry.siid, entry.piid)] = entry.last_reported
                        if d.saved:
                            self.mqtt.publish_mesh_state(d, entry.siid, entry.piid, entry.last_reported)
                    self._log_event(
                        "tx_warn",
                        f"状态回查不一致: {d.name if d is not None else entry.did} "
                        f"{entry.siid}:{entry.piid} 目标={entry.target}，实际返回={entry.last_reported}",
                    )

                def _on_unacked(entry: PendingCommandVerify) -> None:
                    self._unreachable_dids.add(entry.did)
                    d = self.mesh.devices_by_did.get(entry.did)
                    self._log_event(
                        "tx_warn",
                        f"指令未收到回执: {d.name if d is not None else entry.did} "
                        f"{entry.siid}:{entry.piid}={entry.target}",
                    )
                    self.bump_rev()

                self._cmd_verifier.activate(
                    pending,
                    create_task=lambda coro: asyncio.get_running_loop().create_task(
                        coro, name=f"bridge_cmd_verify_{did}_{siid}_{piid}"
                    ),
                    ack_timeout_s=self._cmd_verify_wait_s,
                    get_wait_s=self._cmd_verify_get_wait_s,
                    send_retry=_send_retry,
                    send_get=_send_get,
                    is_device_active=lambda: _dev_active() is not None,
                    on_mismatch=_on_mismatch,
                    on_unacked=_on_unacked,
                )
            self._log_event(
                "tx",
                f"set {dev.name} (0x{dev.pri_address:04X}) {siid}:{piid}={value} "
                f"[{proto_label}] via {bearer} (src=0x{self.mesh.unicast_address:04X} seq={last_seq})",
            )
        else:
            self._cmd_verifier.discard(pending)
            self._log_event("tx_err", f"下发失败 {dev.name} (0x{dev.pri_address:04X}): {detail}")

        return {
            "sent": bool(sent),
            "bearer": bearer,
            "detail": detail,
            "proto": proto_label,
            "src": f"0x{self.mesh.unicast_address:04X}",
            "dst": f"0x{dev.pri_address:04X}",
            "seq": last_seq,
            "pdu_count": len(pdus),
        }

    async def send_mesh_property(self, did: str, siid: int, piid: int, value: object) -> bool:
        res = await self.send_mesh_property_detailed(did, siid, piid, value)
        return bool(res["sent"])

    async def query_device_state(self, did: str) -> bool:
        """Send SIG Mesh / MIoT `GET` requests for a registered unicast device's queryable properties."""
        dev = self.mesh.devices_by_did.get(did)
        if (
            dev is None
            or not self.mesh.keys_ready
            or dev.pri_address <= 0
            or dev.is_group
            or is_sleepy_mesh_device(dev.model, dev.category, dev.urn)
        ):
            return False
        props_to_get = query_props_for_device(dev)

        sent_any = False
        for siid, piid in props_to_get:
            pdus = self.mesh.build_get_property_pdus(did, siid, piid, dual_fallback=True)
            if not pdus:
                continue
            ok = await self.pool.send_mesh_pdus(pdus, target_did=dev.did, target_mac=dev.mac)
            if not ok and self.local_ble is not None:
                ok = await self.local_ble.send_mesh_pdus(pdus)
            if ok:
                sent_any = True
                self._maybe_persist_mesh_state()
        if sent_any:
            self._log_event("tx", f"query state {dev.name} (0x{dev.pri_address:04X})")
        return sent_any

    async def query_all_devices(self, *, stagger_s: float = 0.15) -> int:
        count = 0
        for did in list(self.mesh.devices_by_did.keys()):
            if await self.query_device_state(did):
                count += 1
                if stagger_s > 0:
                    await asyncio.sleep(stagger_s)
        return count

    async def provision_sig_device(
        self,
        ble_mac: str,
        *,
        name: str = "",
        pri_address: object = None,
        category: str = "switch",
        proxy_key: str = "",
        auto_configure: bool = True,
        config_wait_s: float = 10.0,
    ) -> dict:
        """Provision a standard SIG Mesh `0x1827` device offline, persist it, and auto-bind AppKey/Models."""
        if not self.mesh.keys_ready:
            raise ProvisioningError("Mesh NetKey / AppKey 未就绪，请先点击「生成本地离线密钥」或导入密钥")
        mac = normalize_mac(ble_mac)
        if not mac:
            raise ProvisioningError(f"无效的 BLE MAC 地址: {ble_mac!r}")

        auto_addr = pri_address is None or str(pri_address).strip() == ""
        existing_dev = self.mesh.devices_by_mac.get(mac)
        existing_saved = (
            existing_dev if (existing_dev is not None and existing_dev.saved and not existing_dev.is_group) else None
        )
        exclude_did = existing_saved.did if existing_saved is not None else ""
        if auto_addr:
            if existing_saved is not None and 1 <= existing_saved.pri_address <= 0x7FFF:
                addr = existing_saved.pri_address
            else:
                addr = self.store.next_free_unicast_address(
                    exclude_did=exclude_did,
                    extra_used=set(self.mesh.addr_to_dev.keys()),
                )
        else:
            addr = parse_address(pri_address)
        if not (1 <= addr <= 0x7FFF):
            raise ProvisioningError(f"PB-GATT 配网仅支持单播地址 0x0001..0x7FFF，收到 0x{addr:04X}")
        conflict = self.store.find_address_conflict(addr, 1, exclude_did=exclude_did, allow_group=False)
        if conflict:
            raise ProvisioningError(conflict)

        def _resolve_addr(requested: int, num_elements: int) -> int:
            err = self.store.find_address_conflict(
                requested, num_elements, exclude_did=exclude_did, allow_group=False
            )
            if not err:
                return requested
            if not auto_addr:
                raise ProvisioningError(err)
            chosen = self.store.next_free_unicast_address(
                start=requested,
                ele_num=num_elements,
                exclude_did=exclude_did,
                extra_used=set(self.mesh.addr_to_dev.keys()),
            )
            err2 = self.store.find_address_conflict(
                chosen, num_elements, exclude_did=exclude_did, allow_group=False
            )
            if err2:
                raise ProvisioningError(err2)
            return chosen

        self._log_event("prov", f"开始 PB-GATT 离线配网 {mac} -> 分配单播地址 0x{addr:04X}")
        used_local_ble = False
        if not self.pool.connected_proxy_keys and self.local_ble is not None and self.local_ble._running:
            res = await self.local_ble.provision_pb_gatt(
                mac,
                net_key=self.mesh.net_key,
                iv_index=self.mesh.iv_index,
                flags=0x02 if self.mesh.iv_update_in_progress else 0x00,
                pri_address=addr,
                resolve_address=_resolve_addr,
            )
            used_local_ble = True
        else:
            try:
                res = await self.pool.provision_pb_gatt(
                    mac,
                    pri_address=addr,
                    proxy_key=proxy_key,
                    resolve_address=_resolve_addr,
                )
            except ProvisioningError:
                if self.local_ble is not None and self.local_ble._running and not proxy_key:
                    res = await self.local_ble.provision_pb_gatt(
                        mac,
                        net_key=self.mesh.net_key,
                        iv_index=self.mesh.iv_index,
                        flags=0x02 if self.mesh.iv_update_in_progress else 0x00,
                        pri_address=addr,
                        resolve_address=_resolve_addr,
                    )
                    used_local_ble = True
                else:
                    raise
        dev_key_hex = res.device_key.hex()
        did = existing_saved.did if existing_saved is not None else f"mesh_{res.pri_address:04x}"
        dev_name = (
            name.strip()
            or (existing_saved.name if existing_saved is not None else "")
            or f"SIG Mesh 0x{res.pri_address:04X}"
        )
        cat = (
            (category.strip().lower() if category else "")
            or (existing_saved.category if existing_saved is not None else "")
            or "switch"
        )
        save_payload: dict[str, Any] = {
            "did": did,
            "name": dev_name,
            "mac": mac,
            "pri_address": res.pri_address,
            "ele_num": res.ele_num,
            "category": cat,
            "dev_key": dev_key_hex,
        }
        if existing_saved is not None:
            if existing_saved.room:
                save_payload["room"] = existing_saved.room
            if existing_saved.model:
                save_payload["model"] = existing_saved.model
            if existing_saved.urn:
                save_payload["urn"] = existing_saved.urn
            if existing_saved.pdid:
                save_payload["pdid"] = existing_saved.pdid
            if existing_saved.proto:
                save_payload["proto"] = existing_saved.proto
            if existing_saved.restore_prefs:
                save_payload["restore_prefs"] = existing_saved.restore_prefs

        self.mesh.purge_replay_cache_for_addrs(range(res.pri_address, res.pri_address + res.ele_num))
        if existing_saved is not None and 1 <= existing_saved.pri_address <= 0x7FFF:
            self.mesh.purge_replay_cache_for_addrs(
                range(existing_saved.pri_address, existing_saved.pri_address + max(1, existing_saved.ele_num))
            )
        rec = self.store.upsert_mesh_device(save_payload)
        self.reload_mesh_config(force_mqtt=True)
        live_dev = self.mesh.devices_by_did.get(did)
        if live_dev is not None:
            self.mesh.clear_device_factory_reset(live_dev)
        self.pool.recheck_node_identity_matches()
        self._log_event("prov", f"PB-GATT 入网完成: {dev_name} (0x{res.pri_address:04X}, {res.ele_num} 路)")

        cfg_res: dict = {
            "configured": False,
            "ele_num": res.ele_num,
            "inferred_category": cat,
            "models_bound": [],
            "steps": [],
        }
        if auto_configure:
            gatt_ok = await self.pool.wait_for_gatt_ready(
                timeout=config_wait_s,
                prefer_mac=mac,
                fail_fast_if_empty=bool(used_local_ble and not self.pool.connected_proxy_keys),
            )
            if not gatt_ok and used_local_ble and self.local_ble is not None:
                deadline_lb = time.monotonic() + min(4.0, config_wait_s)
                while time.monotonic() < deadline_lb and not self.local_ble.connected:
                    await asyncio.sleep(0.25)
                gatt_ok = self.local_ble.connected
            send_cfg_fn = (
                self.pool.send_mesh_pdus
                if self.pool.has_active_gatt or not (self.local_ble and self.local_ble.connected)
                else self.local_ble.send_mesh_pdus
            )
            if gatt_ok:
                cfg_res = await configure_provisioned_node(
                    self.mesh,
                    pri_address=res.pri_address,
                    dev_key=res.device_key,
                    ele_num=res.ele_num,
                    category=cat,
                    send_pdus=send_cfg_fn,
                    wait_event=self.pool.wait_mesh_event,
                )
                self._maybe_persist_mesh_state(force=True)
                if cfg_res.get("inferred_category") != cat or cfg_res.get("ele_num") != res.ele_num:
                    rec = self.store.upsert_mesh_device(
                        {
                            **rec,
                            "category": str(cfg_res.get("inferred_category") or cat),
                            "ele_num": int(cfg_res.get("ele_num") or res.ele_num),
                        }
                    )
                    self.reload_mesh_config()
                self._log_event(
                    "prov",
                    f"自动配置{'成功' if cfg_res['configured'] else '未完成'}: {dev_name} "
                    f"(已绑定 {len(cfg_res.get('models_bound', []))} 个模型)",
                )
            else:
                cfg_res["steps"].append("等待设备重启进入 0x1828 GATT Proxy 超时；设备已保存，稍后可点击「下发 AppKey」重试")
                self._log_event("prov", f"{dev_name} 已入网，等待 0x1828 Proxy 重连超时（可稍后重试下发 AppKey）")

        safe_rec = {k: v for k, v in rec.items() if k != "dev_key"}
        safe_rec["has_dev_key"] = True
        return {
            "ok": True,
            "device": safe_rec,
            "configured": bool(cfg_res.get("configured")),
            "models_bound": list(cfg_res.get("models_bound") or []),
            "steps": list(res.steps) + list(cfg_res.get("steps") or []),
        }

    async def configure_device_models(self, did: str) -> dict:
        """Re-run Foundation Config (`AppKey Add` + `Model App Bind`) for a device with a saved `dev_key`."""
        dev = self.mesh.devices_by_did.get(did)
        if dev is None:
            raise ProvisioningError(f"未找到设备: {did}")
        dkey = self.mesh.dev_keys_by_addr.get(dev.pri_address)
        if not dkey:
            raise ProvisioningError("该设备没有保存 DeviceKey（仅通过 PB-GATT 本地离线配网的设备支持自动下发 AppKey）")
        gatt_ok = await self.pool.wait_for_gatt_ready(timeout=8.0, prefer_mac=dev.mac)
        if not gatt_ok:
            raise ProvisioningError("当前未连接到 0x1828 GATT Proxy，无法下发 AppKey")
        cfg_res = await configure_provisioned_node(
            self.mesh,
            pri_address=dev.pri_address,
            dev_key=dkey,
            ele_num=dev.ele_num,
            category=dev.category,
            send_pdus=self.pool.send_mesh_pdus,
            wait_event=self.pool.wait_mesh_event,
        )
        self._maybe_persist_mesh_state(force=True)
        return {"ok": True, **cfg_res}

    def discover_esphome(self, timeout: float = 2.0) -> list[dict]:
        return [
            {"name": d.name, "host": d.host, "port": d.port, "mac": d.mac, "board": d.board}
            for d in discover_esphome_mdns(timeout=timeout)
        ]

    def _build_diagnostics(self, pool_snap: dict) -> list[dict]:
        items: list[dict] = []
        proxies = pool_snap.get("proxies") or []
        online = [p for p in proxies if p.get("connected")]
        local_ble_active = self.local_ble is not None
        has_local_ble_gatt = bool(self.local_ble is not None and self.local_ble.connected)
        if not proxies and not local_ble_active:
            if self.local_ble_error:
                items.append(
                    {
                        "level": "warn",
                        "code": "local_ble_unavailable",
                        "message": (
                            f"本机蓝牙暂不可用（{self.local_ble_error}），且尚未添加 ESPHome 蓝牙代理；"
                            "若在 Docker 使用本机蓝牙请挂载 /run/dbus，或点击「mDNS 扫描」添加 ESP32 代理。"
                        ),
                    }
                )
            else:
                items.append(
                    {
                        "level": "warn",
                        "code": "no_proxies",
                        "message": "尚未添加 ESPHome 蓝牙代理：请点击「mDNS 扫描」或填写 ESP32 的 IP 与 Noise 密钥。",
                    }
                )
        elif proxies and not online and not local_ble_active:
            items.append(
                {
                    "level": "warn",
                    "code": "proxies_offline",
                    "message": "所有 ESPHome 蓝牙代理当前均未连上，请检查 IP、6053 端口与 Noise 加密密钥是否正确。",
                }
            )
        conflict_proxies = [
            str(p.get("name") or p.get("host") or "")
            for p in proxies
            if isinstance(p, dict) and p.get("subscription_conflict")
        ]
        if conflict_proxies:
            items.append(
                {
                    "level": "warn",
                    "code": "subscription_conflict",
                    "message": (
                        f"蓝牙广播订阅冲突（{', '.join(conflict_proxies[:3])}）：ESPHome 蓝牙代理同一时间仅允许一个客户端订阅原始广播。"
                        "若该 ESP32 已接入 Home Assistant 内置 ESPHome 集成，请勿同时添加到本工具的直连代理池（HACS 集成会自动复用 HA 蓝牙栈）。"
                    ),
                }
            )
        if not self.mesh.keys_ready:
            items.append(
                {
                    "level": "warn",
                    "code": "keys_missing",
                    "message": "尚未配置 Mesh 密钥：现有小米设备请粘贴导入 NetKey/AppKey；纯离线标准 SIG Mesh 设备请点「生成本地离线密钥」。",
                }
            )
        else:
            mismatched = pool_snap.get("mismatched_network_ids") or []
            nearby_proxies = (pool_snap.get("nearby") or {}).get("mesh_proxies") or []
            own_mismatched_proxies = [
                p
                for p in nearby_proxies
                if isinstance(p, dict)
                and p.get("is_saved_device")
                and not p.get("matches_network")
                and p.get("network_id")
            ]
            stats = pool_snap.get("stats") or {}
            mesh_adv_rx = int(stats.get("mesh_adv_rx", 0))
            mesh_adv_unmatched = int(stats.get("mesh_adv_rx_unmatched", 0))
            foreign_nid = int(getattr(self.mesh, "rx_adv_foreign_nid", 0))
            mic_failed = int(getattr(self.mesh, "rx_adv_mic_failed", 0))
            app_failed = int(getattr(self.mesh, "rx_adv_app_failed", 0))
            detected_iv = getattr(self.mesh, "detected_iv_index", None)
            suggested_iv = getattr(self.mesh, "suggested_iv_index", None)
            candidates = int(pool_snap.get("candidates", 0))
            has_gatt = pool_snap.get("gatt_session") is not None or has_local_ble_gatt
            has_adv_tx = any(bool(p.get("supports_adv_tx")) for p in online)
            has_any_proxy = bool(online) or local_ble_active
            last_gatt_err = str(pool_snap.get("last_gatt_error") or "")
            own_nid = self.mesh.network_id.hex()

            if detected_iv is not None:
                items.append(
                    {
                        "level": "ok",
                        "code": "iv_index_auto_recovered",
                        "message": f"已从 0x2A Mesh 广播自动探测并同步网络 IV Index = {detected_iv}。",
                    }
                )
            if suggested_iv is not None:
                items.append(
                    {
                        "level": "warn",
                        "code": "iv_index_too_high",
                        "message": (
                            f"当前配置的 IV Index ({self.mesh.iv_index}) 高于广播探测到的网络值 ({suggested_iv})，"
                            f"请在「Mesh 网络密钥」中手动调整 IV Index 为 {suggested_iv}。"
                        ),
                    }
                )
            if app_failed > 0:
                items.append(
                    {
                        "level": "warn",
                        "code": "adv_app_key_mismatch",
                        "message": (
                            f"已有 {app_failed} 条同网 0x2A 包通过 NetKey 解密但 AppKey 解密失败"
                            f"（AID=0x{self.mesh.aid:02X} 不匹配），请核对 AppKey 是否来自当前家庭网络。"
                        ),
                    }
                )

            if mismatched and not has_gatt and candidates == 0 and mesh_adv_rx == 0:
                if own_mismatched_proxies:
                    dev_desc = "、".join(
                        f"{p.get('saved_name') or p.get('mac')} ({p.get('mac')}, NetworkID: {p.get('network_id')})"
                        for p in own_mismatched_proxies[:2]
                    )
                    msg = (
                        f"已检测到您自己的 Mesh 设备 {dev_desc} 正在广播 0x1828，"
                        f"但其与当前配置的 NetKey（NetworkID: {own_nid}）不匹配！"
                        "若扫码账号属于共享家庭成员，请改用家庭创建者（房主）账号重新扫码提取，或手动导入该家庭真实的 NetKey/AppKey（切勿点击「生成本地离线密钥」）。"
                    )
                else:
                    msg = (
                        f"已扫描到附近 0x1828 Mesh 代理节点（NetworkID: {', '.join(mismatched[:3])}），"
                        f"与当前配置的 NetKey（NetworkID: {own_nid}）不匹配。"
                        "常见原因：① 尚未导入真实家庭 NetKey/AppKey（或误点了「生成本地离线密钥」）；"
                        "② 当前扫码的是共享家庭成员账号而非家庭创建者（房主）；"
                        "③ 该 0x1828 节点属于邻居/其他网络设备（请对照下方「已入网 Mesh 节点」MAC 核对是否为您自己的设备；若确认是邻居节点且自家开关不广播 0x1828，需接入 1 个同网 0x1828 常电节点或给 ESP32 刷入 xiaomi_mesh_adv）。"
                    )
                items.append({"level": "err", "code": "network_id_mismatch", "message": msg})
            elif mesh_adv_unmatched > 0 and mesh_adv_rx == 0 and not has_gatt:
                if mic_failed > 0:
                    items.append(
                        {
                            "level": "warn",
                            "code": "adv_mic_failed",
                            "message": (
                                f"已收到 {mic_failed} 条同 NID（0x{self.mesh.nid:02X}）0x2A 广播，但 NetKey/IV Index 校验失败"
                                + (f"（另有 {foreign_nid} 条异网 NID 广播）" if foreign_nid > 0 else "")
                                + "。请核对 NetKey 与 IV Index 是否来自当前家庭网络。"
                            ),
                        }
                    )
                else:
                    items.append(
                        {
                            "level": "warn",
                            "code": "adv_foreign_nid",
                            "message": (
                                f"已收到 {foreign_nid or mesh_adv_unmatched} 条异网 0x2A Mesh 广播（NID=0x{self.mesh.nid:02X} 不匹配），"
                                "可能是邻居设备，或当前导入的 NetKey 与家庭网络不一致。"
                            ),
                        }
                    )
            elif has_any_proxy and not has_gatt and not has_adv_tx:
                if candidates > 0 and last_gatt_err:
                    items.append(
                        {
                            "level": "warn",
                            "code": "gatt_connect_error",
                            "message": (
                                f"已发现 {candidates} 个同网 0x1828 GATT Proxy 节点，但连接失败（{last_gatt_err}）。"
                                "请确认 ESPHome 代理仍有空闲 BLE 连接槽、信号强度足够，且未被手机/其他网关占满。"
                            ),
                        }
                    )
                elif candidates == 0 and (mesh_adv_rx > 0 or len(self.mesh.devices_by_did) > 0):
                    extra_note = (
                        f"（当前 NetKey NetworkID: {own_nid} 已正常解密 0x2A 状态；附近扫到的 0x1828 {', '.join(mismatched[:3])} 属于邻居或其他网络，并非密钥错误。）"
                        if (mismatched and mesh_adv_rx > 0)
                        else ""
                    )
                    items.append(
                        {
                            "level": "err",
                            "code": "no_tx_channel",
                            "message": (
                                "已通过标准 ESPHome 代理被动收到 0x2A 设备状态，但当前没有可用的发送（控制）通道："
                                "附近未扫到广播 0x1828 GATT Proxy 的常电节点，且 ESP32 未刷入 xiaomi_mesh_adv 组件，"
                                "因此「能看状态但不能控制」。解决（二选一）：① 附近接入至少 1 个广播 0x1828 的常电 Mesh 设备；"
                                f"② 给 1 台 ESP32 刷入 esphome/components/xiaomi_mesh_adv 直接发 0x2A 广播控全屋。{extra_note}"
                            ),
                        }
                    )
            elif has_any_proxy and (has_gatt or has_adv_tx):
                if has_local_ble_gatt and pool_snap.get("gatt_session") is None:
                    tx_desc = f"本机 BLE GATT Proxy ({self.local_ble.connected_mac})"  # type: ignore[union-attr]
                elif has_gatt:
                    tx_desc = "GATT Proxy (0x1828)"
                else:
                    tx_desc = "ESPHome 0x2A ADV TX"
                items.append(
                    {
                        "level": "ok",
                        "code": "ready",
                        "message": (
                            f"Mesh 双向控制通道已就绪（{tx_desc} · NetworkID: {self.mesh.network_id.hex()}）。"
                            "如果还没添加设备，实体按一下开关或在米家操作一次即可自动发现。"
                        ),
                    }
                )

            if (
                self.mesh.unicast_address == 1
                and self.mesh.seq < 5000
                and (mesh_adv_rx > 0 or has_gatt or has_adv_tx)
            ):
                items.append(
                    {
                        "level": "warn",
                        "code": "replay_addr_risk",
                        "message": (
                            f"防重放提醒：当前控制端地址为 0x0001 且本机 SEQ 较低（{self.mesh.seq}）。"
                            "若密钥是从正在运行的小米网关（同样占用 0x0001）导出的，Mesh 开关会把低 SEQ 控制包当成重放攻击直接丢弃"
                            "（表现为能看状态、点控制无反应）。建议在「Mesh 网络密钥」点击「切换独立控制地址 (防重放)」。"
                        ),
                    }
                )

            device_rssi = pool_snap.get("device_rssi") or {}
            if isinstance(device_rssi, dict) and device_rssi:
                saved_mb = self.store.mibeacon_keys_by_mac()
                weak_devs: list[tuple[float, str, str]] = []
                for dev_key, pmap in device_rssi.items():
                    if not isinstance(pmap, dict) or not pmap:
                        continue
                    best_pk = ""
                    best_rssi = -999.0
                    for pk, sample in pmap.items():
                        if not isinstance(sample, dict):
                            continue
                        rv = sample.get("ema_rssi")
                        if not isinstance(rv, (int, float)):
                            rv = sample.get("last_rssi")
                        if isinstance(rv, (int, float)) and float(rv) > best_rssi:
                            best_rssi = float(rv)
                            best_pk = str(pk)
                    if best_pk and best_rssi <= -88.0:
                        dev_obj = self.mesh.devices_by_did.get(dev_key) or self.mesh.devices_by_mac.get(dev_key)
                        if dev_obj is not None:
                            if not dev_obj.saved:
                                continue
                            label = dev_obj.name or dev_obj.did
                        else:
                            mb_row = saved_mb.get(dev_key)
                            if mb_row is not None:
                                label = str(mb_row.get("name") or dev_key)
                            else:
                                label = str((self._mb_meta.get(dev_key) or {}).get("name") or dev_key)
                        weak_devs.append((best_rssi, label, best_pk))
                if weak_devs:
                    weak_devs.sort(key=lambda item: item[0])
                    desc = "、".join(f"{lbl} ({rssi:.0f} dBm via {pk})" for rssi, lbl, pk in weak_devs[:3])
                    more = f" 等 {len(weak_devs)} 台设备" if len(weak_devs) > 3 else ""
                    items.append(
                        {
                            "level": "warn",
                            "code": "weak_device_rssi",
                            "message": (
                                f"部分设备蓝牙信号较弱（<= -88 dBm）：{desc}{more}，"
                                "建议将就近 ESPHome 代理靠近设备或增设代理节点。"
                            ),
                        }
                    )
        reset_pending_devs = [
            d for d in self.mesh.devices_by_did.values() if d.saved and not d.is_group and d.factory_reset_pending
        ]
        if reset_pending_devs:
            reset_labels = "、".join(f"{d.name or d.did} ({d.mac or d.did})" for d in reset_pending_devs[:4])
            has_gws = bool(self.store.config.get("mesh_gateways"))
            items.append(
                {
                    "level": "warn",
                    "code": "factory_reset_detected",
                    "message": (
                        f"检测到已保存设备疑似误重置：{reset_labels}。"
                        + (
                            "系统已触发局域网自愈重绑，正在等待设备重新上线并恢复凌动开关 / 上电状态。"
                            if has_gws
                            else "标准 0x1827 设备会自动重新配网恢复；若为 0xFE95 私有开关，可在「Mesh 网络密钥 -> 局域网小米网关自愈」填入网关 IP 与 Token，或在米家重新绑定（保持同网密钥将自动无感接回原实体）。"
                        )
                    ),
                }
            )
        return items

    def _status_fingerprint(self) -> tuple:
        now = time.monotonic()
        pool = self.pool
        proxies_sig = tuple(
            (
                key,
                bool(c and c.connected),
                c.connections_free if c else 0,
                c.last_error if c else "",
                bool(getattr(c, "subscription_conflict", False)) if c else False,
            )
            for key, c in ((k, pool._clients.get(k)) for k in pool._configs)
        )
        has_nearby = bool(
            pool._nearby_proxies
            or pool._nearby_unprov_sig
            or pool._nearby_unprov_xiaomi
            or pool._nearby_mibeacon
            or (
                self.local_ble is not None
                and (
                    self.local_ble._nearby_proxies
                    or self.local_ble._nearby_unprov_sig
                    or self.local_ble._nearby_unprov_xiaomi
                    or self.local_ble._nearby_mibeacon
                )
            )
        )
        learn_rem = int(max(0.0, self._learn_until - now)) if self._learn_until > now else 0
        dev_sig = tuple(
            (
                d.did,
                d.name,
                d.category,
                d.pri_address,
                d.saved,
                d.factory_reset_pending,
                d.last_seen,
                d.last_event,
                id(d.spec),
                tuple(d.last_values.items()),
            )
            for d in self.mesh.devices_by_did.values()
        )
        return (
            self._rev,
            self.mesh.keys_ready,
            self.mesh.seq,
            self.mesh.iv_index,
            self.mesh.unicast_address,
            self.mesh.rx_adv_unmatched,
            getattr(self.mesh, "rx_adv_foreign_nid", 0),
            getattr(self.mesh, "rx_adv_mic_failed", 0),
            getattr(self.mesh, "rx_adv_app_failed", 0),
            getattr(self.mesh, "detected_iv_index", None),
            getattr(self.mesh, "suggested_iv_index", None),
            dev_sig,
            len(self.store.config["mibeacon"].get("devices", [])),
            len(self.mesh.recent_unknown_sources),
            proxies_sig,
            id(pool._session),
            pool._cluster_epoch,
            pool._cluster_primary,
            pool._cluster_secondary,
            tuple(sorted(pool._cluster_roles.items())),
            len(pool._candidates),
            pool.last_gatt_error,
            pool._provisioning,
            pool.mesh_adv_total,
            pool.mesh_gatt_rx_total,
            pool.mesh_tx_total,
            int(now // 15) if has_nearby else 0,
            self.mqtt.connected,
            self.mqtt.published,
            self.mqtt.commands_rx,
            self.mqtt.last_error,
            bool(self.local_ble),
            bool(self.local_ble and self.local_ble.connected),
            self.local_ble.connected_mac if self.local_ble is not None else "",
            self.local_ble.candidate_count if self.local_ble is not None else 0,
            len(self.local_ble._nearby_proxies) if self.local_ble is not None else 0,
            self.local_ble_error,
            str(self.store.config.get("local_ble", {}).get("adapter") or ""),
            bool(self.store.config.get("local_ble", {}).get("enabled", True)),
            learn_rem,
            self._learn_target_did,
            len(self._learn_hits),
            self._event_seq,
            len(self.self_healer.history),
            len(self.store.config.get("mesh_gateways", [])),
            bool(self.store.config["mesh"].get("auto_self_heal", True)),
            tuple(sorted(self._unreachable_dids)),
        )

    def status_payload(self, if_none_match: str = "") -> tuple[str, bytes | None]:
        """Return `(etag, json_bytes | None)` for `/api/status`, returning `None` on ETag match (HTTP 304)."""
        fp = self._status_fingerprint()
        cached = self._status_cache
        if cached is not None and cached[0] == fp:
            etag, raw = cached[1], cached[2]
            return (etag, None) if _etag_matches(if_none_match, etag) else (etag, raw)
        snap = self.status_snapshot()
        raw = json.dumps(snap, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
        etag = f'W/"{self._rev}-{hashlib.blake2b(raw, digest_size=6).hexdigest()}"'
        self._status_cache = (fp, etag, raw)
        return (etag, None) if _etag_matches(if_none_match, etag) else (etag, raw)

    def status_snapshot(self) -> dict:
        pool_snap = self.pool.snapshot()
        proxies_list = pool_snap.get("proxies") or []
        if any(isinstance(p, dict) and "subscription_conflict" not in p for p in proxies_list):
            status_by_key: dict[str, dict] = {}
            proxy_status_fn = getattr(self.pool, "proxy_status", None)
            if callable(proxy_status_fn):
                raw_ps = proxy_status_fn()
                if isinstance(raw_ps, list):
                    for item in raw_ps:
                        if isinstance(item, dict) and item.get("key"):
                            status_by_key[str(item["key"])] = item
                elif isinstance(raw_ps, dict):
                    for k, item in raw_ps.items():
                        if isinstance(item, dict):
                            status_by_key[str(k)] = item
            for p in proxies_list:
                if not isinstance(p, dict) or "subscription_conflict" in p:
                    continue
                pkey = str(p.get("key") or "")
                ps_item = status_by_key.get(pkey)
                client = self.pool._clients.get(pkey)
                if ps_item is not None and "subscription_conflict" in ps_item:
                    p["subscription_conflict"] = bool(ps_item["subscription_conflict"])
                else:
                    p["subscription_conflict"] = bool(getattr(client, "subscription_conflict", False))

        if self.local_ble is not None:
            nearby = pool_snap.setdefault("nearby", {})
            nearby["mesh_proxies"] = _merge_nearby_lists(
                nearby.get("mesh_proxies") or [],
                self.local_ble.get_nearby_mesh_proxies(),
            )
            nearby["unprov_sig"] = _merge_nearby_lists(
                nearby.get("unprov_sig") or [],
                self.local_ble.get_nearby_unprovisioned(),
            )
            nearby["unprov_xiaomi"] = _merge_nearby_lists(
                nearby.get("unprov_xiaomi") or [],
                self.local_ble.get_nearby_unprovisioned_xiaomi(),
            )
            nearby["mibeacon"] = _merge_nearby_lists(
                nearby.get("mibeacon") or [],
                self.local_ble.get_nearby_mibeacon(),
            )
            pool_snap["candidates"] = int(pool_snap.get("candidates", 0)) + self.local_ble.candidate_count

        own_nid = self.mesh.network_id.hex() if self.mesh.keys_ready else ""
        merged_proxies = (pool_snap.get("nearby") or {}).get("mesh_proxies") or []
        mismatched_set = set(pool_snap.get("mismatched_network_ids") or [])
        for p in merged_proxies:
            if not isinstance(p, dict):
                continue
            mac = str(p.get("mac") or "").strip().upper()
            dev = self.mesh.devices_by_mac.get(mac) if mac else None
            p["is_saved_device"] = bool(dev is not None and dev.saved)
            p["saved_name"] = dev.name if (dev is not None and dev.saved) else ""
            nid_s = str(p.get("network_id") or "")
            if nid_s and not p.get("matches_network") and (not own_nid or nid_s != own_nid):
                mismatched_set.add(nid_s)
        pool_snap["mismatched_network_ids"] = sorted(mismatched_set)

        redacted = self.store.redacted_config(include_devices=False, include_mibeacon_devices=True)
        saved_mb = self.store.mibeacon_keys_by_mac()
        room_ctx = self._build_room_context(pool_snap)
        now_mono = time.monotonic()
        nearby_mb_list = pool_snap.get("nearby", {}).get("mibeacon", [])
        nearby_mb_by_mac: dict[str, dict] = {}
        for nb in nearby_mb_list:
            if not isinstance(nb, dict):
                continue
            mac = str(nb.get("mac") or "")
            if mac:
                nearby_mb_by_mac[mac] = nb
            meta = saved_mb.get(mac)
            meta_info = self._mb_meta.get(mac) or {}
            raw_bk = meta.get("beaconkey") if meta else ""
            nb["saved"] = meta is not None
            nb["has_beaconkey"] = bool(raw_bk) and not is_placeholder_beaconkey(raw_bk)
            nb["placeholder_beaconkey"] = is_placeholder_beaconkey(raw_bk)
            nb["saved_name"] = str(meta.get("name") or "") if meta else ""
            nb["room"] = str(meta.get("room") or "") if meta else ""
            if not nb["room"]:
                pred_mb = self._predict_room_with_ctx(
                    room_ctx,
                    did=str(nb.get("did") or meta_info.get("did") or ""),
                    mac=mac,
                    proxy_key=str(nb.get("proxy") or meta_info.get("proxy") or ""),
                    rssi=nb.get("rssi") if isinstance(nb.get("rssi"), (int, float)) else meta_info.get("rssi"),
                )
                nb["predicted_room"] = pred_mb[0] if pred_mb else ""
            else:
                nb["predicted_room"] = ""
            nb["readings"] = dict(self._mb_readings.get(mac, {}))
            nb["brand"] = str(nb.get("brand") or meta_info.get("brand") or "")
            nb["protocol"] = str(nb.get("protocol") or meta_info.get("protocol") or "")
            nb["encrypted"] = bool(nb.get("encrypted") or meta_info.get("encrypted", False))
            nb["local_name"] = str(nb.get("local_name") or meta_info.get("local_name") or "")
            if "rssi" not in nb and "rssi" in meta_info:
                nb["rssi"] = meta_info["rssi"]
            if "proxy" not in nb and "proxy" in meta_info:
                nb["proxy"] = meta_info["proxy"]
            if "age_s" not in nb and meta_info.get("last_seen"):
                nb["age_s"] = round(max(0.0, now_mono - float(meta_info["last_seen"])), 1)

        mb_cfg_devs = redacted.get("mibeacon", {}).get("devices", []) if isinstance(redacted.get("mibeacon"), dict) else []
        mb_list = []
        for d in mb_cfg_devs:
            item = dict(d)
            mac = str(item.get("mac") or "")
            nb_row = nearby_mb_by_mac.get(mac)
            meta_info = self._mb_meta.get(mac) or {}
            item["readings"] = dict(self._mb_readings.get(mac, {}))
            if nb_row is not None:
                item["rssi"] = nb_row.get("rssi")
                item["age_s"] = nb_row.get("age_s")
                item["proxy"] = str(nb_row.get("proxy") or "")
                item["local_name"] = str(nb_row.get("local_name") or meta_info.get("local_name") or "")
                item["encrypted"] = bool(nb_row.get("encrypted") or meta_info.get("encrypted", False))
            else:
                item["rssi"] = meta_info.get("rssi")
                item["age_s"] = (
                    round(max(0.0, now_mono - float(meta_info["last_seen"])), 1)
                    if meta_info.get("last_seen")
                    else None
                )
                item["proxy"] = str(meta_info.get("proxy") or "")
                item["local_name"] = str(meta_info.get("local_name") or "")
                item["encrypted"] = bool(meta_info.get("encrypted", bool(item.get("has_beaconkey"))))
            item["brand"] = str(meta_info.get("brand") or "")
            item["protocol"] = str(meta_info.get("protocol") or "")
            mb_list.append(item)

        # Omit duplicated device arrays from config while preserving mqtt and key-presence flags
        if isinstance(redacted.get("mesh"), dict):
            redacted["mesh"].pop("devices", None)
        if isinstance(redacted.get("mibeacon"), dict):
            redacted["mibeacon"].pop("devices", None)

        device_rssi_map = pool_snap.get("device_rssi") or {}
        adv_tx_proxies = {
            str(p["key"])
            for p in proxies_list
            if isinstance(p, dict) and p.get("connected") and p.get("supports_adv_tx")
        }

        mesh_devs_out = []
        for dev in sorted(
            self.mesh.devices_by_did.values(),
            key=lambda x: (not x.saved, x.pri_address == 0, x.pri_address),
        ):
            d_dict = dev.to_dict()
            d_dict.setdefault("is_group", dev.is_group)
            d_dict["unreachable"] = dev.did in self._unreachable_dids
            pmap: dict[str, dict[str, Any]] = {}
            if isinstance(device_rssi_map, dict):
                if dev.mac and isinstance(device_rssi_map.get(dev.mac), dict):
                    pmap.update({k: dict(v) for k, v in device_rssi_map[dev.mac].items() if isinstance(v, dict)})
                if isinstance(device_rssi_map.get(dev.did), dict):
                    pmap.update({k: dict(v) for k, v in device_rssi_map[dev.did].items() if isinstance(v, dict)})
            best_proxy = ""
            best_rssi = -999.0
            best_adv_tx_proxy = ""
            best_adv_tx_rssi = -999.0
            for pkey, sample in pmap.items():
                rv = sample.get("ema_rssi")
                if not isinstance(rv, (int, float)):
                    rv = sample.get("last_rssi")
                if not isinstance(rv, (int, float)):
                    continue
                f_rssi = float(rv)
                if f_rssi > best_rssi:
                    best_rssi = f_rssi
                    best_proxy = str(pkey)
                if str(pkey) in adv_tx_proxies and f_rssi > best_adv_tx_rssi:
                    best_adv_tx_rssi = f_rssi
                    best_adv_tx_proxy = str(pkey)
            d_dict["proxy_rssi"] = pmap
            d_dict["best_proxy"] = best_proxy
            d_dict["best_adv_tx_proxy"] = best_adv_tx_proxy
            if not d_dict.get("room") and not dev.is_group and not is_group_address(dev.pri_address):
                pred_mesh = self._predict_room_with_ctx(
                    room_ctx,
                    did=dev.did,
                    mac=dev.mac,
                    proxy_key=best_proxy or dev.last_proxy,
                    rssi=dev.last_rssi,
                )
                d_dict["predicted_room"] = pred_mesh[0] if pred_mesh else ""
            else:
                d_dict["predicted_room"] = ""

            spec_obj = d_dict.get("spec") if isinstance(d_dict.get("spec"), dict) else None
            if dev.category in ("light", "dimmer", "cct_light", "rgb_light"):
                ls_spec_items = light_specs_for_dev(dev)
                if spec_obj is None:
                    spec_obj = {}
                    d_dict["spec"] = spec_obj
                existing_lights = spec_obj.get("lights")
                src_lights = existing_lights if isinstance(existing_lights, list) and existing_lights else ls_spec_items
                eff_lights: list[dict[str, Any]] = []
                for idx, ls in enumerate(src_lights):
                    if not isinstance(ls, dict):
                        continue
                    ls_siid = int(ls.get("siid", 2))
                    bri_piid_raw = ls.get("brightness_piid")
                    bri_piid_int = int(bri_piid_raw) if bri_piid_raw is not None else None
                    raw_pair = ls.get("raw_brightness_range") or ls.get("brightness_range")
                    if (
                        isinstance(raw_pair, (list, tuple))
                        and len(raw_pair) >= 2
                        and int(raw_pair[1]) >= 1
                    ):
                        raw_bri_tuple = (max(0, int(raw_pair[0])), int(raw_pair[1]))
                    elif idx < len(ls_spec_items):
                        raw_bri_tuple = ls_spec_items[idx].get("raw_brightness_range", (1, 100))
                    else:
                        raw_bri_tuple = (1, 100)
                    eff_bri = list(
                        self.mesh.effective_brightness_range(dev, ls_siid, bri_piid_int, raw_bri_tuple)
                    )
                    effects_raw = ls.get("effects") or ()
                    effects_norm = [
                        eff if isinstance(eff, dict) else {"value": eff[0], "label": eff[1]}
                        for eff in effects_raw
                    ]
                    cr_raw = ls.get("color_temp_range")
                    ct_list = (
                        [int(cr_raw[0]), int(cr_raw[1])]
                        if isinstance(cr_raw, (list, tuple)) and len(cr_raw) >= 2
                        else [2700, 6500]
                    )
                    item = {
                        k: v
                        for k, v in ls.items()
                        if k not in ("raw_brightness_range", "effective_brightness_range")
                    }
                    item.update(
                        {
                            "siid": ls_siid,
                            "on_piid": ls.get("on_piid"),
                            "brightness_piid": bri_piid_raw,
                            "color_temp_piid": ls.get("color_temp_piid"),
                            "color_piid": ls.get("color_piid"),
                            "mode_piid": ls.get("mode_piid"),
                            "brightness_range": eff_bri,
                            "color_temp_range": ct_list,
                            "effects": effects_norm,
                        }
                    )
                    eff_lights.append(item)
                if eff_lights:
                    spec_obj["lights"] = eff_lights
                    spec_obj["brightness_range"] = list(eff_lights[0]["brightness_range"])
                    spec_obj.setdefault("color_temp_range", list(eff_lights[0]["color_temp_range"]))
                else:
                    bri_lo, bri_hi, ct_lo, ct_hi = light_ranges(dev)
                    spec_obj["brightness_range"] = list(
                        self.mesh.effective_brightness_range(dev, 2, 2, (bri_lo, bri_hi))
                    )
                    spec_obj.setdefault("color_temp_range", [ct_lo, ct_hi])
            if dev.category == "curtain":
                curtains_summary = curtain_specs_for_dev(dev)
                curtain_summary = curtains_summary[0] if curtains_summary else default_curtain_spec()
                if spec_obj is None:
                    spec_obj = {}
                    d_dict["spec"] = spec_obj
                spec_obj.setdefault("curtain", curtain_summary)
                spec_obj.setdefault("curtains", curtains_summary)
                d_dict.setdefault("curtain", curtain_summary)
            if dev.category == "climate":
                if spec_obj is None:
                    spec_obj = {}
                    d_dict["spec"] = spec_obj
                if "climates" not in spec_obj:
                    spec_obj["climates"] = [
                        {
                            "siid": cl["siid"],
                            "on_piid": cl["on_piid"],
                            "mode_piid": cl["mode_piid"],
                            "target_temp_piid": cl["target_temp_piid"],
                            "current_temp_siid": cl["current_temp_siid"],
                            "current_temp_piid": cl["current_temp_piid"],
                            "fan_siid": cl["fan_siid"],
                            "fan_piid": cl["fan_piid"],
                            "temp_range": list(cl["temp_range"]),
                            "hvac_modes": [{"value": v, "mode": lbl} for v, lbl in cl["hvac_modes"]],
                            "fan_modes": [{"value": v, "mode": lbl} for v, lbl in cl["fan_modes"]],
                        }
                        for cl in climate_specs_for_dev(dev)
                    ]
            mesh_devs_out.append(d_dict)

        next_addr = self.store.next_free_unicast_address(extra_used=set(self.mesh.addr_to_dev.keys()))
        learn_snap = self.learn_snapshot()
        for cand in learn_snap.get("candidates") or []:
            if isinstance(cand, dict) and not cand.get("room"):
                pred_c = self._predict_room_with_ctx(
                    room_ctx,
                    did=str(cand.get("did") or ""),
                    mac=str(cand.get("mac") or ""),
                    proxy_key=str(cand.get("proxy") or ""),
                    rssi=cand.get("rssi"),
                )
                cand["predicted_room"] = pred_c[0] if pred_c else ""
        return {
            "version": __version__,
            "rev": self._rev,
            "config": redacted,
            "pool": pool_snap,
            "diagnostics": self._build_diagnostics(pool_snap),
            "mesh": {
                "keys_ready": self.mesh.keys_ready,
                "network_id": self.mesh.network_id.hex() if self.mesh.keys_ready else "",
                "nid": self.mesh.nid,
                "aid": self.mesh.aid,
                "iv_index": self.mesh.iv_index,
                "unicast_address": self.mesh.unicast_address,
                "seq": self.mesh.seq,
                "next_free_address": next_addr,
                "next_free_address_hex": f"0x{next_addr:04X}",
                "rx_adv_foreign_nid": getattr(self.mesh, "rx_adv_foreign_nid", 0),
                "rx_adv_mic_failed": getattr(self.mesh, "rx_adv_mic_failed", 0),
                "rx_adv_app_failed": getattr(self.mesh, "rx_adv_app_failed", 0),
                "detected_iv_index": getattr(self.mesh, "detected_iv_index", None),
                "suggested_iv_index": getattr(self.mesh, "suggested_iv_index", None),
                "command_verify": self._cmd_verify_enabled,
                "command_retries": self._cmd_verify_retries,
                "command_verify_stats": dict(self._cmd_verify_stats),
                "unreachable_dids": sorted(self._unreachable_dids),
                "learn": learn_snap,
                "devices": mesh_devs_out,
            },
            "mibeacon": mb_list,
            "local_ble": self._local_ble_status_dict(),
            "mqtt": {
                "connected": self.mqtt.connected,
                "published": self.mqtt.published,
                "commands_rx": self.mqtt.commands_rx,
                "last_error": self.mqtt.last_error,
            },
            "miot_spec": {
                "catalog_models": self.spec_registry.catalog_model_count,
                "bundled_specs": self.spec_registry.bundled_spec_count,
            },
            "self_heal": {
                "enabled": bool(self.store.config["mesh"].get("auto_self_heal", True)),
                "gateway_count": len(self.store.config.get("mesh_gateways", [])),
                "gateways": redact_gateway_list(self.store.config.get("mesh_gateways", [])),
                "pending_dids": [
                    d.did for d in self.mesh.devices_by_did.values() if d.saved and d.factory_reset_pending
                ],
                "history": list(self.self_healer.history),
            },
            "recent_events": list(self._recent_events),
        }

    async def batch_save_discovered(
        self,
        *,
        mesh_dids: list[str] | None = None,
        mibeacon_macs: list[str] | None = None,
    ) -> dict[str, Any]:
        """Save selected or all unsaved auto-discovered Mesh & passive BLE devices in one atomic pass."""
        want_mesh_dids = {str(x).strip() for x in mesh_dids if str(x).strip()} if mesh_dids is not None else None
        mesh_candidates = [
            dev
            for dev in list(self.mesh.devices_by_did.values())
            if not dev.saved
            and dev.pri_address > 0
            and not self.mesh.is_provisioner_address(dev.pri_address)
            and (want_mesh_dids is None or dev.did in want_mesh_dids)
        ]

        pool_snap = self.pool.snapshot()
        nearby_mb_list = list((pool_snap.get("nearby") or {}).get("mibeacon") or [])
        if self.local_ble is not None:
            nearby_mb_list = _merge_nearby_lists(nearby_mb_list, self.local_ble.get_nearby_mibeacon())
        nearby_by_mac: dict[str, dict[str, Any]] = {}
        for nb in nearby_mb_list:
            if isinstance(nb, dict):
                nmac = normalize_mac(str(nb.get("mac") or ""))
                if nmac:
                    nearby_by_mac[nmac] = nb

        saved_mb = self.store.mibeacon_keys_by_mac()
        target_mb_macs: list[str] = []
        seen_target_macs: set[str] = set()
        if mibeacon_macs is None:
            cand_macs = sorted(set(nearby_by_mac) | set(self._mb_readings) | set(self._mb_meta))
            for nmac in cand_macs:
                if nmac in saved_mb or nmac in seen_target_macs:
                    continue
                nb_row = nearby_by_mac.get(nmac) or {}
                meta_rec = self._mb_meta.get(nmac) or {}
                if bool(meta_rec.get("encrypted", nb_row.get("encrypted", False))):
                    continue
                seen_target_macs.add(nmac)
                target_mb_macs.append(nmac)
        else:
            for raw_m in mibeacon_macs:
                nmac = normalize_mac(str(raw_m or ""))
                if not nmac or nmac in saved_mb or nmac in seen_target_macs:
                    continue
                seen_target_macs.add(nmac)
                target_mb_macs.append(nmac)

        saved_mesh = 0
        saved_mibeacon = 0
        auto_assign = bool(self.store.config.get("mesh", {}).get("auto_assign_room", True))
        room_ctx = self._build_room_context(pool_snap) if auto_assign else None

        with self.store._lock:
            mesh_devs = [dict(d) for d in self.store.config["mesh"].get("devices", []) if isinstance(d, dict)]
            mb_devs = [dict(d) for d in self.store.config["mibeacon"].get("devices", []) if isinstance(d, dict)]

            existing_dids = {str(d.get("did") or "") for d in mesh_devs}
            existing_mesh_macs = {
                normalize_mac(str(d.get("mac") or "")) for d in mesh_devs if normalize_mac(str(d.get("mac") or ""))
            }
            used_spans: list[tuple[int, int]] = []
            for d in mesh_devs:
                dp = int(d.get("pri_address") or 0)
                if 1 <= dp <= 0x7FFF:
                    dn = _clamp_ele_num(d.get("ele_num"), 1)
                    used_spans.append((dp, dp + dn - 1))

            for dev in mesh_candidates:
                pri = int(dev.pri_address)
                ele_num = 1 if is_group_address(pri) else _clamp_ele_num(dev.ele_num, 1)
                mac = normalize_mac(dev.mac)
                if dev.did in existing_dids or (mac and mac in existing_mesh_macs):
                    continue
                if 1 <= pri <= 0x7FFF:
                    span_hi = pri + ele_num - 1
                    if span_hi > 0x7FFF or any(not (span_hi < u_lo or pri > u_hi) for u_lo, u_hi in used_spans):
                        continue
                    used_spans.append((pri, span_hi))
                dev_room = str(dev.room or "").strip()
                if not dev_room and room_ctx is not None and not is_group_address(pri):
                    pred_m = self._predict_room_with_ctx(
                        room_ctx,
                        did=dev.did,
                        mac=mac,
                        proxy_key=dev.last_proxy,
                        rssi=dev.last_rssi,
                    )
                    if pred_m is not None:
                        dev_room = pred_m[0]
                rec: dict[str, Any] = {
                    "did": dev.did,
                    "name": (dev.name or (f"Mesh {mac[-5:]}" if mac else f"Mesh 0x{pri:04X}")).strip()[:64],
                    "mac": mac,
                    "pdid": max(0, int(dev.pdid or 0)),
                    "model": str(dev.model or "").strip()[:64],
                    "urn": str(dev.urn or "").strip()[:128],
                    "pri_address": pri,
                    "ele_num": ele_num,
                    "mesh_type": max(0, int(dev.mesh_type or 0)),
                    "category": _norm_category(dev.category, "switch"),
                    "proto": _norm_proto(dev.proto, "auto"),
                    "dev_key": "",
                    "room": dev_room,
                }
                mesh_devs.append(rec)
                existing_dids.add(dev.did)
                if mac:
                    existing_mesh_macs.add(mac)
                saved_mesh += 1

            existing_mb_macs = {
                normalize_mac(str(d.get("mac") or "")) for d in mb_devs if normalize_mac(str(d.get("mac") or ""))
            }
            for nmac in target_mb_macs:
                if nmac in existing_mb_macs:
                    continue
                nb_row = nearby_by_mac.get(nmac) or {}
                meta_rec = self._mb_meta.get(nmac) or {}
                brand = str(meta_rec.get("brand") or "").strip()
                raw_name = str(meta_rec.get("name") or nb_row.get("local_name") or "").strip()
                if not raw_name:
                    raw_name = f"{brand} {nmac[-5:]}" if brand else f"MiBeacon {nmac[-5:]}"
                raw_model = str(meta_rec.get("model") or "").strip()
                mb_room = ""
                if room_ctx is not None:
                    pred_b = self._predict_room_with_ctx(
                        room_ctx,
                        did=f"ble_{nmac.replace(':', '').lower()}",
                        mac=nmac,
                        proxy_key=str(nb_row.get("proxy") or meta_rec.get("proxy") or ""),
                        rssi=nb_row.get("rssi") if isinstance(nb_row.get("rssi"), (int, float)) else meta_rec.get("rssi"),
                    )
                    if pred_b is not None:
                        mb_room = pred_b[0]
                mb_devs.append(
                    {
                        "mac": nmac,
                        "did": f"ble_{nmac.replace(':', '').lower()}",
                        "name": raw_name[:64],
                        "beaconkey": "",
                        "model": raw_model[:64],
                        "room": mb_room,
                    }
                )
                existing_mb_macs.add(nmac)
                saved_mibeacon += 1

            if saved_mesh > 0 or saved_mibeacon > 0:
                self.store.config["mesh"]["devices"] = mesh_devs
                self.store.config["mibeacon"]["devices"] = mb_devs
                self.store._mb_cache = None

        if saved_mesh > 0 or saved_mibeacon > 0:
            self.store.save(fsync=True)
            if saved_mesh > 0:
                self.reload_mesh_config(force_mqtt=True)
                self.pool.recheck_node_identity_matches()
            if saved_mibeacon > 0:
                self._republish_all_mqtt()
            self._log_event(
                "discover",
                f"批量接入保存完成：Mesh {saved_mesh} 台、BLE/MiBeacon {saved_mibeacon} 台",
            )

        return {
            "ok": True,
            "saved_mesh": saved_mesh,
            "saved_mibeacon": saved_mibeacon,
            "total_saved": saved_mesh + saved_mibeacon,
            "mesh_saved": saved_mesh,
            "mibeacon_saved": saved_mibeacon,
        }

    async def run_proxy_tx_test(
        self,
        *,
        proxy_key: str = "",
        target_did: str = "",
        timeout: float = 2.5,
    ) -> dict[str, Any]:
        """Run a live proxy TX & RF loopback diagnostic test via the ESPHome pool."""
        res = await self.pool.run_tx_self_test(
            proxy_key=proxy_key,
            target_did=target_did,
            timeout=timeout,
        )
        self._maybe_persist_mesh_state()
        return res

    def _finalize_healed_device(
        self,
        dev: MeshDevice,
        *,
        old_pri: int = 0,
        path: str = "mesh_rebind",
        gateway: str = "",
        proxy: str = "",
        removed_orphans: Any = (),
    ) -> None:
        for odid in removed_orphans or ():
            self.mqtt.unregister_mesh_device(str(odid))
        save_rec: dict[str, Any] = {
            "did": dev.did,
            "name": dev.name,
            "mac": dev.mac,
            "pri_address": dev.pri_address,
            "ele_num": dev.ele_num,
            "category": dev.category,
            "proto": dev.proto,
            "room": dev.room,
        }
        if dev.restore_prefs:
            save_rec["restore_prefs"] = dev.restore_prefs
        with contextlib.suppress(Exception):
            self.store.upsert_mesh_device(save_rec, fsync=False)
        self.mqtt.register_mesh_device(dev, force=True)
        self.pool.recheck_node_identity_matches()
        self.self_healer.reset_mac_backoff(dev.mac)
        self.self_healer.record_recovery(
            did=dev.did,
            mac=dev.mac,
            name=dev.name,
            path=path,
            gateway=gateway or proxy,
            old_pri=old_pri,
            new_pri=dev.pri_address,
        )
        addr_note = f"0x{old_pri:04X} -> 0x{dev.pri_address:04X}" if old_pri > 0 else f"0x{dev.pri_address:04X}"
        self._log_event("heal", f"设备重置后已自动接回原实体：{dev.name} ({dev.mac or dev.did}, {addr_note})")
        self._schedule_restore_switch_settings(dev.did, delay_s=0.8)

    def _observe_known_device_reset(
        self,
        mac: str,
        *,
        kind: str,
        pb_gatt: bool,
        proxy_key: str = "",
    ) -> None:
        if self.mesh.has_fresh_registered(mac):
            return
        self.mesh.note_unprovisioned_seen(mac)
        dev, newly_marked = self.mesh.mark_device_factory_reset(mac)
        if dev is None:
            return
        if newly_marked:
            self.self_healer.reset_mac_backoff(dev.mac)
        snap_prefs = update_device_restore_prefs(
            dev.spec,
            dev.last_values,
            model=dev.model,
            prev_prefs=dev.restore_prefs,
            frozen=False,
        )
        if snap_prefs:
            dev.restore_prefs = snap_prefs
        self.self_healer.freeze_device_prefs(dev.did, snap_prefs)
        if newly_marked:
            self._log_event(
                "heal",
                f"检测到已保存设备疑似误重置：{dev.name} ({dev.mac}, {kind}) via {proxy_key or 'ble'}",
            )
            self._save_mesh_state(fsync=False)
            self.bump_rev()
        self._ensure_self_heal_watchdog()
        if bool(self.store.config["mesh"].get("auto_self_heal", True)):
            self._schedule_self_heal(target_mac=dev.mac, pb_gatt=pb_gatt, delay_s=1.5)

    def _schedule_self_heal(self, *, target_mac: str = "", pb_gatt: bool = False, delay_s: float = 1.5) -> None:
        if self._loop is None or not self._loop.is_running():
            return
        if self._self_heal_task is not None and not self._self_heal_task.done():
            return

        async def _debounced() -> None:
            try:
                await asyncio.sleep(max(0.05, float(delay_s)))
                await self.async_run_self_heal(target_mac=target_mac, pb_gatt=pb_gatt, force=False)
            except asyncio.CancelledError:
                return
            except Exception as exc:
                _LOGGER.debug("debounced self-heal failed: %s", exc)
            finally:
                self._self_heal_task = None

        self._self_heal_task = self._loop.create_task(_debounced(), name="mesh-self-heal")

    def _schedule_restore_switch_settings(self, did: str, *, delay_s: float = 0.8) -> None:
        if self._loop is None or not self._loop.is_running() or not did:
            return

        async def _runner() -> None:
            try:
                if delay_s > 0:
                    await asyncio.sleep(float(delay_s))
                await self._restore_switch_settings(did)
            except asyncio.CancelledError:
                return
            except Exception as exc:
                _LOGGER.debug("restore switch settings failed for %s: %s", did, exc)

        task = self._loop.create_task(_runner(), name=f"mesh-heal-restore-{did}")
        self._restore_tasks.add(task)
        task.add_done_callback(self._restore_tasks.discard)

    async def _restore_switch_settings(self, did: str) -> dict[str, Any]:
        """Restore saved Flex Mode (`凌动开关`) and `default-power-on-state` onto *did*."""
        dev = self.mesh.devices_by_did.get(did)
        if dev is None or not dev.saved or dev.is_group:
            self.self_healer.pop_frozen_prefs(did)
            return {"ok": False, "writes": 0}
        prefs = self.self_healer.peek_frozen_prefs(did) or dict(dev.restore_prefs)
        if dev.spec is None and (dev.model or dev.urn):
            sp = self.spec_registry.get_cached_spec(model=dev.model, urn=dev.urn)
            if sp is None:
                with contextlib.suppress(Exception):
                    sp = await asyncio.to_thread(
                        self.spec_registry.fetch_spec,
                        model=dev.model,
                        urn=dev.urn,
                        timeout=6.0,
                    )
            if sp is not None:
                dev.spec = sp
        writes = build_restore_writes(prefs, dev.spec, dev.model)
        if not writes:
            self.self_healer.pop_frozen_prefs(did)
            self._save_mesh_state(fsync=False)
            return {"ok": True, "writes": 0, "restored_flex": False, "restored_power_on": False}

        restored_flex = False
        restored_pon = False
        all_ok = True
        flex_siid = prefs.get("flex_siid")
        flex_piid = prefs.get("flex_piid")
        pon_siid = prefs.get("power_on_siid")
        pon_piid = prefs.get("power_on_piid")
        flex_prop = find_switch_flex_prop(dev.spec, dev.model)
        pon_prop = find_default_power_on_prop(dev.spec)
        eff_flex_key = (
            (int(flex_siid), int(flex_piid))
            if isinstance(flex_siid, int) and isinstance(flex_piid, int)
            else ((flex_prop[0], flex_prop[1]) if flex_prop is not None else None)
        )
        eff_pon_key = (
            (int(pon_siid), int(pon_piid))
            if isinstance(pon_siid, int) and isinstance(pon_piid, int)
            else pon_prop
        )
        self._restoring_dids.add(did)
        try:
            for siid, piid, val in writes:
                sent_ok = False
                for attempt in range(2):
                    res = await self.send_mesh_property_detailed(did, siid, piid, val)
                    if res.get("sent"):
                        sent_ok = True
                        break
                    if attempt == 0:
                        await asyncio.sleep(2.0)
                if sent_ok:
                    if eff_flex_key is not None and (siid, piid) == eff_flex_key:
                        restored_flex = True
                    elif eff_pon_key is not None and (siid, piid) == eff_pon_key:
                        restored_pon = True
                else:
                    all_ok = False
        finally:
            self._restoring_dids.discard(did)
        if all_ok:
            self.self_healer.pop_frozen_prefs(did)
            self._save_mesh_state(fsync=False)
        if prefs:
            dev.restore_prefs = dict(prefs)
            with contextlib.suppress(Exception):
                self.store.upsert_mesh_device(
                    {
                        "did": dev.did,
                        "name": dev.name,
                        "mac": dev.mac,
                        "pri_address": dev.pri_address,
                        "restore_prefs": dev.restore_prefs,
                    },
                    fsync=False,
                )
        for item in reversed(self.self_healer.history):
            if item.get("did") == did:
                item["restored_flex"] = bool(item.get("restored_flex") or restored_flex)
                item["restored_power_on"] = bool(item.get("restored_power_on") or restored_pon)
                break
        if restored_flex or restored_pon:
            parts = []
            if restored_flex:
                parts.append("凌动开关")
            if restored_pon:
                parts.append("上电状态")
            self._log_event("heal", f"已自动恢复 {dev.name} 的{'与'.join(parts)}设置")
        return {
            "ok": True,
            "writes": len(writes),
            "restored_flex": restored_flex,
            "restored_power_on": restored_pon,
        }

    async def async_run_self_heal(
        self,
        *,
        target_mac: str = "",
        pb_gatt: bool = False,
        force: bool = False,
    ) -> dict[str, Any]:
        """Execute dual-path BLE Mesh self-healing (`0x1827` PB-GATT + LAN gateway `miIO` UDP)."""
        async with self._self_heal_run_lock:
            norm_target = normalize_mac(target_mac) if target_mac else ""
            pb_healed: list[dict[str, Any]] = []

            # Path 1: Standard SIG 0x1827 PB-GATT in-place re-provisioning (zero Xiaomi gateway required)
            nearby_sig = list(self.pool.get_nearby_unprov_sig().values())
            if self.local_ble is not None:
                nearby_sig = _merge_nearby_lists(nearby_sig, self.local_ble.get_nearby_unprovisioned())
            sig_by_mac = {
                normalize_mac(str(u.get("mac") or "")): u
                for u in nearby_sig
                if isinstance(u, dict) and u.get("mac")
            }
            pb_targets = [
                dev
                for dev in list(self.mesh.devices_by_did.values())
                if dev.saved
                and not dev.is_group
                and dev.mac
                and (dev.factory_reset_pending or (norm_target and dev.mac == norm_target and pb_gatt))
                and (not norm_target or dev.mac == norm_target)
                and dev.mac in sig_by_mac
                and not self.mesh.has_fresh_registered(dev.mac)
                and self.self_healer.can_attempt_mac(dev.mac, kind="pb", force=force)
            ]
            for dev in pb_targets:
                old_pri = dev.pri_address
                self.self_healer.record_mac_attempt(dev.mac, kind="pb")
                self.self_healer.freeze_device_prefs(
                    dev.did,
                    update_device_restore_prefs(
                        dev.spec,
                        dev.last_values,
                        model=dev.model,
                        prev_prefs=dev.restore_prefs,
                        frozen=False,
                    ),
                )
                try:
                    prov_res = await self.provision_sig_device(
                        dev.mac,
                        name=dev.name,
                        pri_address=dev.pri_address if dev.pri_address > 0 else None,
                        category=dev.category,
                        config_wait_s=8.0,
                    )
                    live_dev = self.mesh.devices_by_did.get(dev.did)
                    self.self_healer.reset_mac_backoff(dev.mac)
                    new_pri = int(prov_res.get("device", {}).get("pri_address") or dev.pri_address)
                    self.self_healer.record_recovery(
                        did=dev.did,
                        mac=dev.mac,
                        name=dev.name,
                        path="pb_gatt",
                        gateway="esphome_pb_gatt",
                        old_pri=old_pri,
                        new_pri=new_pri,
                    )
                    self._log_event("heal", f"PB-GATT 自动自愈完成：{dev.name} ({dev.mac} -> 0x{new_pri:04X})")
                    await self._restore_switch_settings(live_dev.did if live_dev is not None else dev.did)
                    pb_healed.append({"did": dev.did, "mac": dev.mac, "pri_address": new_pri})
                except Exception as exc:
                    _LOGGER.debug("PB-GATT self-heal failed for %s: %s", dev.mac, exc)

            # Path 2: LAN Xiaomi BLE Mesh Gateway miIO UDP :54321 re-bind (0xFE95 / Mesh 2.0)
            gateways = self.store.config.get("mesh_gateways", [])
            gw_res: dict[str, Any] = {"ok": True, "scanned_gateways": 0, "matched_macs": [], "bound": []}
            if gateways:
                known_by_mac: dict[str, MeshDevice] = {}
                for dev in self.mesh.devices_by_did.values():
                    if not dev.saved or dev.is_group or not dev.mac:
                        continue
                    if norm_target and dev.mac != norm_target:
                        continue
                    if force or dev.factory_reset_pending or self.store.config["mesh"].get("auto_self_heal", True):
                        known_by_mac[dev.mac] = dev
                if known_by_mac:
                    gw_res = await self.self_healer.async_scan_and_bind(
                        gateways,
                        known_by_mac,
                        target_mac=norm_target,
                        force=force,
                    )
                    for b in gw_res.get("bound", []):
                        bmac = str(b.get("mac") or "")
                        bdev, _ = self.mesh.mark_device_factory_reset(bmac)
                        if bdev is not None:
                            snap_p = update_device_restore_prefs(
                                bdev.spec,
                                bdev.last_values,
                                model=bdev.model,
                                prev_prefs=bdev.restore_prefs,
                                frozen=False,
                            )
                            if snap_p:
                                bdev.restore_prefs = snap_p
                            self.self_healer.freeze_device_prefs(bdev.did, snap_p)
                            self._log_event(
                                "heal",
                                f"已通过局域网小米网关「{b.get('gateway_name') or b.get('gateway_ip')}」重绑误重置开关 {bdev.name} ({bmac})，等待新单播地址上线",
                            )
            self.bump_rev()
            return {
                "ok": True,
                "pb_gatt_healed": pb_healed,
                "gateway_bound": gw_res.get("bound", []),
                "scanned_gateways": int(gw_res.get("scanned_gateways", 0)),
                "history": list(self.self_healer.history),
            }

    def upsert_mesh_gateway(
        self,
        ip: str,
        token: str = "",
        *,
        name: str = "",
        did: str = "",
        model: str = "",
        enabled: bool = True,
    ) -> dict[str, Any]:
        """Add or update a LAN Xiaomi BLE Mesh gateway and start watchdog if needed."""
        entry = self.store.upsert_mesh_gateway(ip, token, name=name, did=did, model=model, enabled=enabled)
        self._ensure_self_heal_watchdog()
        self.bump_rev()
        return entry

    def remove_mesh_gateway(self, ip_or_did: str) -> bool:
        """Remove a LAN Xiaomi BLE Mesh gateway by IP or DID."""
        ok = self.store.remove_mesh_gateway(ip_or_did)
        if ok:
            self.bump_rev()
        return ok

    def _has_pending_reset_devices(self) -> bool:
        return any(
            d.saved and not d.is_group and d.mac and d.factory_reset_pending
            for d in self.mesh.devices_by_did.values()
        )

    def _ensure_self_heal_watchdog(self) -> None:
        if (
            self._loop is None
            or not self._loop.is_running()
            or not bool(self.store.config["mesh"].get("auto_self_heal", True))
            or (not self.store.config.get("mesh_gateways") and not self._has_pending_reset_devices())
        ):
            return
        if self._self_heal_watchdog_task is None or self._self_heal_watchdog_task.done():
            self._self_heal_watchdog_task = self._loop.create_task(
                self._self_heal_watchdog_loop(),
                name="mesh-self-heal-watchdog",
            )

    async def _self_heal_watchdog_loop(self) -> None:
        try:
            while True:
                interval = PENDING_WATCHDOG_INTERVAL_S if self._has_pending_reset_devices() else WATCHDOG_INTERVAL_S
                await asyncio.sleep(interval)
                if not bool(self.store.config["mesh"].get("auto_self_heal", True)):
                    continue
                if not self.store.config.get("mesh_gateways") and not self._has_pending_reset_devices():
                    continue
                if not any(d.saved and not d.is_group and d.mac for d in self.mesh.devices_by_did.values()):
                    continue
                if (
                    not self._has_pending_reset_devices()
                    and not self.pool.get_nearby_unprov_xiaomi()
                    and not self.pool.get_nearby_unprov_sig()
                    and not self._unreachable_dids
                    and not (self.local_ble is not None and self.local_ble.get_nearby_unprovisioned())
                ):
                    continue
                with contextlib.suppress(Exception):
                    await self.async_run_self_heal(force=False)
        except asyncio.CancelledError:
            return

    def _local_ble_status_dict(self) -> dict[str, object]:
        cfg = self.store.config.get("local_ble", {})
        err = self.local_ble_error or (self.local_ble.last_error if self.local_ble is not None else "")
        return {
            "enabled": bool(cfg.get("enabled", True)),
            "adapter": str(cfg.get("adapter") or ""),
            "active": self.local_ble is not None,
            "connected": bool(self.local_ble is not None and self.local_ble.connected),
            "ble_mac": self.local_ble.connected_mac if self.local_ble is not None else "",
            "error": err,
        }

    async def apply_local_ble_config(
        self,
        *,
        enabled: bool,
        adapter: str = "",
        persist: bool = True,
    ) -> dict[str, object]:
        """Apply and optionally persist host Bluetooth adapter settings cleanly without failing headless hosts."""
        clean_adapter = "".join(ch for ch in str(adapter or "").strip() if ch.isalnum() or ch in "-_:.")[:32]
        if persist:
            self.store.set_local_ble(enabled=bool(enabled), adapter=clean_adapter)
        else:
            self.store.config["local_ble"] = {"enabled": bool(enabled), "adapter": clean_adapter}

        prev = self.local_ble
        if prev is not None:
            self.local_ble = None
            with contextlib.suppress(Exception):
                await prev.stop()

        if not enabled:
            self.local_ble_error = ""
            self.bump_rev()
            return self._local_ble_status_dict()

        if not has_bleak():
            self.local_ble_error = "未安装 bleak（独立版请使用 :ble 蓝牙镜像或 pip install '.[ble]'）"
            _LOGGER.info("Local BLE skipped (bleak not installed); continuing with ESPHome proxies")
            self.bump_rev()
            return self._local_ble_status_dict()

        ble = LocalBleakBackend(
            self.mesh,
            adapter=clean_adapter,
            on_mesh_event=self._on_mesh_event,
            on_mibeacon_adv=self._on_mibeacon_adv,
            on_gatt_connected=lambda mac, mtu: self._on_gatt_connected(
                SimpleNamespace(ble_mac=mac, proxy_key="local_ble", mtu=mtu)  # type: ignore[arg-type]
            ),
            has_external_gatt=lambda: self.pool.has_active_gatt,
        )
        try:
            if await ble.start():
                self.local_ble = ble
                self.local_ble_error = ""
            else:
                self.local_ble = None
                self.local_ble_error = "未安装 bleak（独立版请使用 :ble 蓝牙镜像或 pip install '.[ble]'）"
                _LOGGER.info("Local BLE skipped (bleak unavailable); continuing with ESPHome proxies")
        except Exception as exc:
            self.local_ble = None
            self.local_ble_error = f"本机蓝牙不可用: {exc}"
            _LOGGER.info("Local BLE adapter unavailable (%s); continuing with ESPHome proxies", exc)
        self.bump_rev()
        return self._local_ble_status_dict()

    async def start(self, *, enable_web: bool = True, enable_local_ble: bool | None = None) -> None:
        self._loop = asyncio.get_running_loop()
        await self.reload_proxies()
        await self.pool.start()

        local_cfg = self.store.config.get("local_ble", {})
        want_local_ble = bool(local_cfg.get("enabled", True)) if enable_local_ble is None else bool(enable_local_ble)
        in_test_harness = enable_local_ble is None and (
            "unittest" in sys.modules or bool(os.environ.get("PYTEST_CURRENT_TEST"))
        )
        if want_local_ble and not in_test_harness:
            await self.apply_local_ble_config(
                enabled=True,
                adapter=str(local_cfg.get("adapter") or ""),
                persist=False,
            )

        self.mqtt.start()
        if any(d.spec is None and (d.model or d.urn) for d in self.mesh.devices_by_did.values()):
            self._spec_task = self._loop.create_task(self.sync_missing_specs(), name="miot-spec-sync")
        in_test_env = "unittest" in sys.modules or bool(os.environ.get("PYTEST_CURRENT_TEST"))
        if not in_test_env:
            self._ensure_self_heal_watchdog()
        if self._trim_handle is not None:
            self._trim_handle.cancel()
        self._trim_handle = self._loop.call_later(45.0, self._on_trim_idle_caches)

        if enable_web:
            web_cfg = self.store.config.get("web", {})
            whost = str(web_cfg.get("host") or "127.0.0.1")
            wport = int(web_cfg.get("port") or 18090)
            self._web_server = create_web_server(self, self._loop, whost, wport)
            start_web_thread(self._web_server)
            _LOGGER.info("Web UI listening on http://%s:%d", whost, wport)
            tok_path = getattr(self._web_server, "auth_token_path", None)
            if tok_path is not None:
                _LOGGER.info(
                    "Web UI auth token file: %s (mode 0600; enter token in login prompt or Bearer header)",
                    tok_path,
                )
            trusted = getattr(self._web_server, "trusted_proxies", ())
            if not getattr(self._web_server, "allow_lan", True):
                _LOGGER.info(
                    "Web UI LAN access disabled: only loopback and trusted proxies (%s) are accepted",
                    ", ".join(str(n) for n in trusted) or "none",
                )
            elif trusted:
                _LOGGER.info(
                    "Web UI trusting HA Ingress requests from proxy networks: %s",
                    ", ".join(str(n) for n in trusted),
                )

    def _on_trim_idle_caches(self) -> None:
        self._trim_handle = None
        with contextlib.suppress(Exception):
            self.spec_registry.trim_idle_caches()

    async def stop(self) -> None:
        self._stopping = True
        try:
            if self._trim_handle is not None:
                self._trim_handle.cancel()
                self._trim_handle = None
            if self._web_server is not None:
                evt = getattr(self._web_server, "_sse_shutdown_evt", None)
                if evt is not None:
                    evt.set()
            with self._sse_lock:
                sse_subs = list(self._sse_subs)
                self._sse_subs.clear()
            for q in sse_subs:
                with contextlib.suppress(Exception):
                    with q.mutex:
                        q.queue.clear()
                    q.put_nowait(None)
            verify_tasks = list(self._cmd_verifier.tasks)
            self._cmd_verifier.clear()
            if verify_tasks:
                await asyncio.gather(*verify_tasks, return_exceptions=True)
            for task_attr in ("_spec_task", "_sync_task", "_self_heal_task", "_self_heal_watchdog_task"):
                task = getattr(self, task_attr, None)
                if task is not None:
                    setattr(self, task_attr, None)
                    if not task.done():
                        task.cancel()
                    with contextlib.suppress(asyncio.CancelledError, Exception):
                        await task
            for rtask in list(self._restore_tasks):
                if not rtask.done():
                    rtask.cancel()
            if self._restore_tasks:
                await asyncio.gather(*list(self._restore_tasks), return_exceptions=True)
            self._restore_tasks.clear()
            if self._web_server is not None:
                srv = self._web_server
                self._web_server = None
                with contextlib.suppress(Exception):
                    await asyncio.wait_for(asyncio.to_thread(srv.shutdown), timeout=3.0)
                with contextlib.suppress(Exception):
                    srv.server_close()
            with contextlib.suppress(Exception):
                await asyncio.to_thread(self.mqtt.stop)
            if self.local_ble is not None:
                ble = self.local_ble
                self.local_ble = None
                with contextlib.suppress(Exception):
                    await ble.stop()
            with contextlib.suppress(Exception):
                if self._cloud_qr is not None:
                    self._cloud_qr.clear()
                await self.pool.stop()
        finally:
            self._maybe_persist_mesh_state(force=True)
