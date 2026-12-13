"""Optional local BlueZ / CoreBluetooth adapter backend via `bleak`.

Allows users with a local USB Bluetooth dongle, Raspberry Pi, or macOS host
to scan `0xFE95` / `0x1828` and connect to a Xiaomi Mesh GATT Proxy (`0x1828`)
directly — either standalone without ESP32s or alongside ESPHome proxies.
"""
from __future__ import annotations

import asyncio
import contextlib
import functools
import logging
import re
import sys
import time
from collections import OrderedDict
from collections.abc import Awaitable, Callable
from typing import Any

from .esphome_api import finish_cleanup
from .esphome_pool import ConnectionBackoff, put_lru
from .mesh_crypto import (
    GATT_PROV_DATA_IN_UUID,
    GATT_PROV_DATA_OUT_UUID,
    GATT_PROXY_DATA_IN_UUID,
    GATT_PROXY_DATA_OUT_UUID,
    PROXY_MSG_NETWORK,
    PROXY_MSG_PROV,
    MeshEngine,
    ProxySarAssembler,
    normalize_mac,
    sar_encode,
)
from .mesh_provisioner import (
    PbGattProvisioner,
    ProvisioningError,
    ProvisioningResult,
    frame_prov_pdu,
    make_prov_sar_assembler,
)
from .mibeacon import ParsedBleAdv, mac_int_to_str, parse_mibeacon

_LOGGER = logging.getLogger(__name__)
_CANDIDATE_TTL_S = 45.0
_NEARBY_TTL_S = 120.0
_MAX_BACKOFF_ENTRIES = 256
_MAX_NEARBY_ENTRIES = 64
_SEEN_DEVICES_MAX = 256
_UUID_META_TTL_S = 60.0
_CB_SEEN_TRIM_CADENCE = 100
_GATT_WRITE_TIMEOUT_S = 6.0
_DISCONNECT_TIMEOUT_S = 4.0
_EMPTY_BYTES_MAP: dict[int, bytes] = {}
_MAC_STR_RE = re.compile(r"^[0-9A-F]{2}(:[0-9A-F]{2}){5}$")

_MACOS_ARP_CHECKED = False
_MACOS_ARP_FN = None
_CB_UUIDS_CHECKED = False
_CB_SD_UUIDS: tuple[object, ...] | None = None
_CB_MESH_UUIDS: tuple[object, object] | None = None
_CB_SCAN_UUID16_MAP = {
    "0000fe95": 0xFE95,
    "0000fcd2": 0xFCD2,
    "0000fdcd": 0xFDCD,
    "0000181a": 0x181A,
    "0000181b": 0x181B,
    "0000181c": 0x181C,
    "0000181d": 0x181D,
    "0000181e": 0x181E,
    "0000fd3d": 0xFD3D,
    "0000fd50": 0xFD50,
    "00001828": 0x1828,
    "00001827": 0x1827,
}


@functools.lru_cache(maxsize=128)
def _parse_mibeacon_cached(raw: bytes, fallback_mac: str):
    return parse_mibeacon(raw, fallback_mac=fallback_mac)


def _macos_autorelease_pool():
    global _MACOS_ARP_CHECKED, _MACOS_ARP_FN
    if sys.platform != "darwin":
        return None
    if not _MACOS_ARP_CHECKED:
        _MACOS_ARP_CHECKED = True
        try:
            import objc  # type: ignore[import-not-found]

            _MACOS_ARP_FN = getattr(objc, "autorelease_pool", None)
        except Exception:
            _MACOS_ARP_FN = None
    return _MACOS_ARP_FN


def _install_macos_autorelease_loop(loop: asyncio.AbstractEventLoop) -> bool:
    """Drain PyObjC's thread-local @autoreleasepool on every asyncio loop turn on macOS."""
    arp = _macos_autorelease_pool()
    run_once = getattr(loop, "_run_once", None)
    if arp is None or not callable(run_once) or getattr(loop, "_exm_arp_installed", False):
        return False

    def _wrapped_run_once(_orig=run_once, _pool=arp):
        with _pool():
            return _orig()

    try:
        loop._run_once = _wrapped_run_once  # type: ignore[method-assign]
        loop._exm_arp_installed = True  # type: ignore[attr-defined]
        return True
    except Exception:
        return False


def _cb_target_uuids() -> tuple[tuple[object, ...], tuple[object, object]] | None:
    global _CB_UUIDS_CHECKED, _CB_SD_UUIDS, _CB_MESH_UUIDS
    if sys.platform != "darwin":
        return None
    if not _CB_UUIDS_CHECKED:
        _CB_UUIDS_CHECKED = True
        try:
            from CoreBluetooth import CBUUID  # type: ignore[import-not-found]

            u1828 = CBUUID.UUIDWithString_("1828")
            u1827 = CBUUID.UUIDWithString_("1827")
            _CB_MESH_UUIDS = (u1828, u1827)
            _CB_SD_UUIDS = (
                CBUUID.UUIDWithString_("FE95"),
                CBUUID.UUIDWithString_("FCD2"),
                CBUUID.UUIDWithString_("FDCD"),
                CBUUID.UUIDWithString_("181A"),
                CBUUID.UUIDWithString_("181B"),
                CBUUID.UUIDWithString_("181C"),
                CBUUID.UUIDWithString_("181D"),
                CBUUID.UUIDWithString_("181E"),
                CBUUID.UUIDWithString_("FD3D"),
                CBUUID.UUIDWithString_("FD50"),
                u1828,
                u1827,
            )
        except Exception:
            _CB_SD_UUIDS = None
            _CB_MESH_UUIDS = None
    if _CB_SD_UUIDS is None or _CB_MESH_UUIDS is None:
        return None
    return _CB_SD_UUIDS, _CB_MESH_UUIDS


def _install_cb_service_data_filter(scanner: object) -> None:
    """Drop non-telemetry/non-Mesh advertisements in O(1) and drain PyObjC autorelease pool."""
    backend = getattr(scanner, "_backend", None)
    manager = getattr(backend, "_manager", None)
    cb_map = getattr(manager, "callbacks", None)
    if not isinstance(cb_map, dict) or not cb_map:
        return
    arp = _macos_autorelease_pool()
    targets = _cb_target_uuids()
    sd_uuids, mesh_uuids = targets if targets is not None else ((), ())
    for key, orig_cb in list(cb_map.items()):
        if callable(orig_cb) and not getattr(orig_cb, "_exm_sd_filtered", False):
            if arp is not None:

                def _filtered(
                    p,
                    a,
                    r,
                    _orig=orig_cb,
                    _pool=arp,
                    _sd_uuids=sd_uuids,
                    _mesh_uuids=mesh_uuids,
                ):
                    with _pool():
                        obj_for_key = getattr(a, "objectForKey_", None)
                        if obj_for_key is not None:
                            sd = obj_for_key("kCBAdvDataServiceData")
                            su = obj_for_key("kCBAdvDataServiceUUIDs")
                            md = obj_for_key("kCBAdvDataManufacturerData")
                            matched = False
                            if sd and _sd_uuids:
                                sd_get = getattr(sd, "objectForKey_", None)
                                matched = any(sd_get(u) is not None for u in _sd_uuids) if sd_get is not None else True
                            elif sd:
                                matched = True
                            if not matched and md:
                                raw_md = None
                                with contextlib.suppress(Exception):
                                    raw_md = bytes(md)
                                if raw_md is not None and len(raw_md) >= 2 and raw_md[:2] == b"\x69\x09":
                                    matched = True
                                elif raw_md is None:
                                    # Fallback when manufacturer blob type cannot be inspected directly
                                    matched = True
                            if not matched and su and _mesh_uuids:
                                contains = getattr(su, "containsObject_", None)
                                matched = (
                                    bool(contains(_mesh_uuids[0]) or contains(_mesh_uuids[1]))
                                    if contains is not None
                                    else True
                                )
                            if not matched:
                                return
                            _orig(p, a, r)
                        elif a.get("kCBAdvDataServiceData") or a.get("kCBAdvDataServiceUUIDs") or a.get("kCBAdvDataManufacturerData"):
                            _orig(p, a, r)

            else:

                def _filtered(p, a, r, _orig=orig_cb):
                    if a.get("kCBAdvDataServiceData") or a.get("kCBAdvDataServiceUUIDs") or a.get("kCBAdvDataManufacturerData"):
                        _orig(p, a, r)

            _filtered._exm_sd_filtered = True  # type: ignore[attr-defined]
            cb_map[key] = _filtered


def _trim_seen_devices(scanner: object, *, min_len: int = _SEEN_DEVICES_MAX) -> int:
    """Clear bleak's cached `seen_devices` once it grows past `min_len`."""
    backend = getattr(scanner, "_backend", None)
    seen = getattr(backend, "seen_devices", None)
    if not isinstance(seen, dict):
        return 0
    n = len(seen)
    if n <= min_len:
        return 0
    seen.clear()
    return n


def has_bleak() -> bool:
    try:
        import bleak  # noqa: F401

        return True
    except Exception:
        return False


class LocalBleakBackend:
    """Optional local Bluetooth adapter scanner + GATT Proxy client using `bleak`."""

    def __init__(
        self,
        mesh_engine: MeshEngine,
        *,
        adapter: str = "",
        on_mesh_event: Callable[[dict], None] | None = None,
        on_mibeacon_adv: Callable[[str, ParsedBleAdv], None] | None = None,
        on_gatt_connected: Callable[[str, int], None] | None = None,
        has_external_gatt: Callable[[], bool] | None = None,
    ) -> None:
        self.mesh = mesh_engine
        self.adapter = adapter.strip()
        self._on_mesh_event = on_mesh_event
        self._on_mibeacon_adv = on_mibeacon_adv
        self._on_gatt_connected = on_gatt_connected
        self._has_external_gatt = has_external_gatt
        self._running = False
        self._scanner = None
        self._client = None
        self._connected_mac: str = ""
        self.last_error: str = ""
        self._candidates: OrderedDict[str, tuple[int, float]] = OrderedDict()  # mac -> (rssi, last_seen)
        self._cand_backoff: dict[str, tuple[int, float]] = {}  # mac -> (fails, retry_at)
        self._nearby_proxies: OrderedDict[str, dict] = OrderedDict()
        self._nearby_unprov_sig: OrderedDict[str, dict] = OrderedDict()
        self._nearby_unprov_xiaomi: OrderedDict[str, dict] = OrderedDict()
        self._nearby_mibeacon: OrderedDict[str, dict] = OrderedDict()
        self._uuid_to_mac: OrderedDict[str, str] = OrderedDict()
        self._uuid_meta: OrderedDict[str, tuple[str, int, float]] = OrderedDict()
        self._mac_to_connect_addr: OrderedDict[str, str] = OrderedDict()
        self._tx_lock = asyncio.Lock()
        self._prov_lock = asyncio.Lock()
        self._wake: asyncio.Event | None = None
        self._task: asyncio.Task | None = None
        self._bg_tasks: set[asyncio.Task] = set()
        self._pending_disc_tasks: set[asyncio.Task] = set()
        self._network_gen: int = 0

    @property
    def connected(self) -> bool:
        return bool(self._client is not None and getattr(self._client, "is_connected", False))

    @property
    def connected_mac(self) -> str:
        return self._connected_mac if self.connected else ""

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

    @property
    def candidate_count(self) -> int:
        now = time.monotonic()
        cutoff = now - _CANDIDATE_TTL_S
        return sum(1 for _rssi, ts in self._candidates.values() if ts >= cutoff)

    def get_mismatched_network_ids(self) -> set[str]:
        if not self.mesh.keys_ready:
            return set()
        own = self.mesh.network_id.hex()
        out: set[str] = set()
        for rec in self._nearby_proxies.values():
            nid = str(rec.get("network_id") or "")
            if nid and not rec.get("matches_network") and nid != own:
                out.add(nid)
        return out

    def _wake_loop(self) -> None:
        if self._wake is not None:
            self._wake.set()

    def recheck_nearby_network_matches(self) -> None:
        """Re-evaluate cached nearby `0x1828` advertisements after NetKey/AppKey updates."""
        now = time.monotonic()
        self._candidates.clear()
        self._cand_backoff.clear()
        for mac, rec in list(self._nearby_proxies.items()):
            raw_svc = rec.get("_raw_svc")
            if isinstance(raw_svc, bytes) and self.mesh.keys_ready and raw_svc:
                matched, matched_addr = self.mesh.match_proxy_adv(raw_svc, adv_mac=mac)
            else:
                matched, matched_addr = False, None
            rec["matches_network"] = bool(matched)
            rec["matched_addr"] = matched_addr
            if matched:
                if self._on_mesh_event is not None:
                    for reb in self.mesh.pop_pending_rebinds():
                        with contextlib.suppress(Exception):
                            self._on_mesh_event({"kind": "self_heal_rebind", "proxy": "local_ble", **reb})
                self.mesh.bind_node_identity_mac(matched_addr, mac)
                ts = float(rec.get("last_seen", now))
                if mac and (now - ts) <= _CANDIDATE_TTL_S:
                    put_lru(self._candidates, mac, (int(rec.get("rssi", -75)), ts), limit=128)
        self._wake_loop()

    def reset_network(self) -> None:
        """Clear active GATT session and re-evaluate cached `0x1828` nodes after key rotation."""
        self._network_gen += 1
        self.recheck_nearby_network_matches()
        client = self._client
        self._client = None
        self._connected_mac = ""
        if client is not None:
            try:
                loop = asyncio.get_running_loop()
            except RuntimeError:
                loop = None
            if loop is not None:
                task = loop.create_task(self._disconnect_and_wake(client), name="local-bleak-disc")
                self._pending_disc_tasks.add(task)

                def _done(t: asyncio.Task) -> None:
                    self._pending_disc_tasks.discard(t)
                    if not t.cancelled():
                        with contextlib.suppress(BaseException):
                            t.exception()

                task.add_done_callback(_done)
                return
        self._wake_loop()

    async def _disconnect_and_wake(self, client: object) -> None:
        try:
            await self._safe_disconnect(client)
        finally:
            self._wake_loop()

    @staticmethod
    def _fresh_nearby(store: OrderedDict[str, dict], now: float) -> list[dict]:
        cutoff = now - _NEARBY_TTL_S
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

    def get_nearby_mesh_proxies(self) -> list[dict]:
        return self._fresh_nearby(self._nearby_proxies, time.monotonic())

    def get_nearby_unprovisioned(self) -> list[dict]:
        now = time.monotonic()
        return self._fresh_nearby(self._nearby_unprov_sig, now)

    def get_nearby_unprovisioned_xiaomi(self) -> list[dict]:
        return self._fresh_nearby(self._nearby_unprov_xiaomi, time.monotonic())

    def get_nearby_mibeacon(self) -> list[dict]:
        return self._fresh_nearby(self._nearby_mibeacon, time.monotonic())

    @staticmethod
    def _upsert_local_nearby(
        store: OrderedDict[str, dict],
        mac: str,
        rssi: int,
        now: float,
        fields: dict[str, object],
        *,
        local_name: str = "",
    ) -> None:
        prev = store.get(mac)
        if prev is not None:
            prev.update(fields)
            prev["proxy"] = "local_ble"
            prev["rssi"] = rssi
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
                    "proxy": "local_ble",
                    "rssi": rssi,
                    "last_seen": now,
                    "local_name": local_name,
                    **fields,
                },
                limit=_MAX_NEARBY_ENTRIES,
            )

    def process_adv(self, parsed: ParsedBleAdv) -> None:
        """Ingest one parsed local BLE advertisement for passive telemetry, Mesh Proxy, and provisioning."""
        now = time.monotonic()
        mac = parsed.mac
        rssi = parsed.rssi

        if parsed.mesh_proxy_data or (0x1828 in parsed.service_uuids_16):
            raw_svc = parsed.mesh_proxy_data or b""
            matched, matched_addr = (
                self.mesh.match_proxy_adv(raw_svc, adv_mac=mac) if (self.mesh.keys_ready and raw_svc) else (False, None)
            )
            if matched:
                if self._on_mesh_event is not None:
                    for reb in self.mesh.pop_pending_rebinds():
                        with contextlib.suppress(Exception):
                            self._on_mesh_event({"kind": "self_heal_rebind", "proxy": "local_ble", **reb})
                self.mesh.bind_node_identity_mac(matched_addr, mac)
                if mac:
                    is_new_cand = mac not in self._candidates
                    put_lru(self._candidates, mac, (rssi, now), limit=128)
                    if is_new_cand and not self.connected:
                        self._wake_loop()
            if mac:
                prev_p = self._nearby_proxies.get(mac)
                fields: dict[str, object] = {
                    "address_type": parsed.address_type,
                    "matches_network": bool(matched),
                    "matched_addr": matched_addr,
                }
                if parsed.mesh_proxy_id_type is not None or prev_p is None:
                    fields["id_type"] = parsed.mesh_proxy_id_type
                if parsed.mesh_proxy_network_id or prev_p is None:
                    fields["network_id"] = parsed.mesh_proxy_network_id
                if raw_svc or prev_p is None:
                    fields["_raw_svc"] = raw_svc
                self._upsert_local_nearby(self._nearby_proxies, mac, rssi, now, fields)

        if parsed.is_sig_unprovisioned and mac:
            prev_u = self._nearby_unprov_sig.get(mac)
            sig_fields: dict[str, object] = {"address_type": parsed.address_type}
            if parsed.mesh_prov_uuid or prev_u is None:
                sig_fields["uuid"] = parsed.mesh_prov_uuid
            self._upsert_local_nearby(
                self._nearby_unprov_sig,
                mac,
                rssi,
                now,
                sig_fields,
                local_name=parsed.local_name,
            )
            if mac in self.mesh.devices_by_mac and self._on_mesh_event is not None:
                with contextlib.suppress(Exception):
                    self._on_mesh_event(
                        {
                            "kind": "unprov_sig",
                            "mac": mac,
                            "proxy": "local_ble",
                            "pb_gatt": bool(
                                (0x1827 in parsed.service_data_16) or (0x1827 in parsed.service_uuids_16)
                            ),
                        }
                    )

        if parsed.has_passive_ble:
            if parsed.mibeacon_raw is not None:
                raw_mb = parsed.mibeacon_raw
                cache_mac = "" if (len(raw_mb) >= 5 and (raw_mb[0] & 0x10)) else mac
                frame = _parse_mibeacon_cached(raw_mb, cache_mac)
                if frame is not None:
                    if frame.is_registered:
                        self.mesh.note_registered_seen(frame.mac, now=now)
                    if frame.is_mesh and frame.is_unprov:
                        self._upsert_local_nearby(
                            self._nearby_unprov_xiaomi,
                            frame.mac,
                            rssi,
                            now,
                            {"pdid": frame.pdid, "mesh_ver": frame.mesh_ver, "pb_type": frame.pb_type},
                            local_name=parsed.local_name,
                        )
                    else:
                        self._upsert_local_nearby(
                            self._nearby_mibeacon,
                            frame.mac,
                            rssi,
                            now,
                            {
                                "pdid": frame.pdid,
                                "version": frame.version,
                                "encrypted": frame.is_encrypted,
                                "has_object": frame.has_object,
                            },
                            local_name=parsed.local_name,
                        )
            elif mac:
                passive = parsed.passive_ble_raw
                self._upsert_local_nearby(
                    self._nearby_mibeacon,
                    mac,
                    rssi,
                    now,
                    {
                        "pdid": passive[0] if passive is not None else 0,
                        "version": 0,
                        "encrypted": False,
                        "has_object": True,
                    },
                    local_name=parsed.local_name,
                )
            if self._on_mibeacon_adv is not None:
                with contextlib.suppress(Exception):
                    self._on_mibeacon_adv("local_ble", parsed)

    @staticmethod
    async def _safe_disconnect(client) -> None:
        with contextlib.suppress(Exception):
            await asyncio.wait_for(client.disconnect(), timeout=_DISCONNECT_TIMEOUT_S)

    def _record_failure(self, mac: str) -> None:
        now = time.monotonic()
        fails, _ = self._cand_backoff.get(mac, (0, 0.0))
        fails += 1
        self._cand_backoff[mac] = (fails, now + max(15.0, ConnectionBackoff.cand_delay(fails)))
        if len(self._cand_backoff) > _MAX_BACKOFF_ENTRIES:
            for k in [bk for bk, (_f, ra) in self._cand_backoff.items() if ra <= now]:
                self._cand_backoff.pop(k, None)
            if len(self._cand_backoff) > _MAX_BACKOFF_ENTRIES:
                oldest = sorted(self._cand_backoff.items(), key=lambda kv: kv[1][1])
                for bk, _ in oldest[: len(self._cand_backoff) - _MAX_BACKOFF_ENTRIES]:
                    self._cand_backoff.pop(bk, None)

    def _pick_candidate(self) -> str:
        now = time.monotonic()
        cutoff = now - _CANDIDATE_TTL_S
        best_mac = ""
        best_rssi = -999
        for mac, (rssi, ts) in list(self._candidates.items()):
            if ts < cutoff:
                self._candidates.pop(mac, None)
                continue
            bo = self._cand_backoff.get(mac)
            if bo is not None and bo[1] > now:
                continue
            if rssi > best_rssi:
                best_rssi = rssi
                best_mac = mac
        return best_mac

    async def start(self) -> bool:
        if not has_bleak():
            return False
        from bleak import BleakScanner

        self._running = True
        self._wake = asyncio.Event()
        kwargs = {"adapter": self.adapter} if self.adapter else {}

        detect_count = 0
        scanner_ref: list[object | None] = [None]

        def _cb(device, adv_data) -> None:
            nonlocal detect_count
            detect_count += 1
            if detect_count % _CB_SEEN_TRIM_CADENCE == 0 and scanner_ref[0] is not None:
                _trim_seen_devices(scanner_ref[0], min_len=64)
            raw_sd = getattr(adv_data, "service_data", None)
            raw_uu = getattr(adv_data, "service_uuids", None)
            raw_md = getattr(adv_data, "manufacturer_data", None)
            svc16: dict[int, bytes] | None = None
            if raw_sd:
                for uuid_str, data in raw_sd.items():
                    u = uuid_str.lower()
                    u16 = _CB_SCAN_UUID16_MAP.get(u[:8] if len(u) >= 8 else f"0000{u}")
                    if u16 is not None:
                        if svc16 is None:
                            svc16 = {}
                        svc16[u16] = bytes(data)
            mfr_data: dict[int, bytes] | None = None
            if isinstance(raw_md, dict) and raw_md:
                raw_0969 = raw_md.get(0x0969)
                if raw_0969 is not None:
                    mfr_data = {0x0969: bytes(raw_0969)}
                else:
                    for cid, data in raw_md.items():
                        if (int(cid) & 0xFFFF) == 0x0969:
                            mfr_data = {0x0969: bytes(data)}
                            break
            svc_uuids_16: list[int] | None = None
            if raw_uu:
                for uuid_str in raw_uu:
                    u = uuid_str.lower()
                    if u.startswith("00001828"):
                        if svc_uuids_16 is None:
                            svc_uuids_16 = []
                        svc_uuids_16.append(0x1828)
                    elif u.startswith("00001827"):
                        if svc_uuids_16 is None:
                            svc_uuids_16 = []
                        svc_uuids_16.append(0x1827)
            if not svc16 and not mfr_data and not svc_uuids_16:
                return
            raw_addr = str(getattr(device, "address", "") or "").upper()
            if not raw_addr:
                return
            mac = raw_addr
            if not _MAC_STR_RE.fullmatch(raw_addr):
                resolved_mac = ""
                raw_fe95 = svc16.get(0xFE95) if svc16 else None
                if raw_fe95 and len(raw_fe95) >= 11 and (raw_fe95[0] & 0x10):
                    resolved_mac = mac_int_to_str(int.from_bytes(raw_fe95[5:11], "little"))
                else:
                    now_ts = time.monotonic()
                    meta = self._uuid_meta.get(raw_addr)
                    if meta is not None:
                        if (now_ts - meta[2]) <= _UUID_META_TTL_S:
                            resolved_mac = meta[0]
                        else:
                            self._uuid_meta.pop(raw_addr, None)
                            self._uuid_to_mac.pop(raw_addr, None)
                    elif raw_addr in self._uuid_to_mac:
                        resolved_mac = self._uuid_to_mac[raw_addr]
                if resolved_mac:
                    now_ts = time.monotonic()
                    put_lru(self._uuid_to_mac, raw_addr, resolved_mac, limit=_SEEN_DEVICES_MAX * 2)
                    put_lru(self._uuid_meta, raw_addr, (resolved_mac, 0, now_ts), limit=_SEEN_DEVICES_MAX * 2)
                    put_lru(self._mac_to_connect_addr, resolved_mac, raw_addr, limit=_SEEN_DEVICES_MAX * 2)
                    mac = resolved_mac
                elif svc16 and 0x1827 in svc16 and 0xFE95 not in svc16 and not (svc_uuids_16 and 0x1828 in svc_uuids_16):
                    # CoreBluetooth UUID-only 0x1827 without cached real MAC yet
                    return
            raw_rssi = getattr(adv_data, "rssi", None)
            rssi = -75 if raw_rssi is None else int(raw_rssi)
            parsed = ParsedBleAdv(
                mac=mac,
                rssi=rssi,
                local_name=str(getattr(adv_data, "local_name", "") or ""),
                service_data_16=svc16 if svc16 is not None else _EMPTY_BYTES_MAP,
                service_uuids_16=tuple(svc_uuids_16) if svc_uuids_16 is not None else (),
                manufacturer_data=mfr_data if mfr_data is not None else _EMPTY_BYTES_MAP,
            )
            self.process_adv(parsed)

        _install_macos_autorelease_loop(asyncio.get_running_loop())
        scanner = None
        for scan_kw in ({"scanning_mode": "passive", **kwargs}, dict(kwargs)):
            try:
                scanner = BleakScanner(detection_callback=_cb, **scan_kw)
                await scanner.start()
                break
            except Exception as exc:
                if scanner is not None:
                    with contextlib.suppress(BaseException):
                        await finish_cleanup(scanner.stop(), grace=1.5)
                    _trim_seen_devices(scanner, min_len=0)
                    scanner = None
                if "scanning_mode" in scan_kw:
                    _LOGGER.debug("Passive BleakScanner mode unavailable (%s); falling back", exc)
                    continue
                self._running = False
                self._scanner = None
                raise
        scanner_ref[0] = scanner
        if scanner is not None:
            _install_cb_service_data_filter(scanner)
        self._scanner = scanner
        self._task = asyncio.create_task(self._maintain_gatt(), name="local-bleak-gatt")
        return True

    async def _maintain_gatt(self) -> None:
        from bleak import BleakClient

        wake = self._wake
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
            except asyncio.CancelledError:
                return
            if not self._running:
                return
            if self._scanner is not None:
                _trim_seen_devices(self._scanner)
            if self._has_external_gatt is not None and self._has_external_gatt():
                if self._client is not None:
                    client = self._client
                    self._client = None
                    self._connected_mac = ""
                    await self._safe_disconnect(client)
                wait_s = 30.0
                continue
            if self._pending_disc_tasks:
                await asyncio.gather(*list(self._pending_disc_tasks), return_exceptions=True)
            if not self._running or not self.mesh.keys_ready or self.connected:
                wait_s = 60.0
                continue
            target = self._pick_candidate()
            if not target:
                now = time.monotonic()
                next_bo = [ra - now for _f, ra in self._cand_backoff.values() if ra > now]
                wait_s = max(1.0, min(30.0, min(next_bo))) if next_bo else 30.0
                continue
            client = None
            connect_gen = self._network_gen
            try:
                kwargs = {"adapter": self.adapter} if self.adapter else {}
                sar = ProxySarAssembler()

                def _on_disc(cl, mac: str = target) -> None:
                    if self._client is cl:
                        self._client = None
                        self._connected_mac = ""
                        self._wake_loop()
                        _LOGGER.info("Local BLE GATT Proxy %s disconnected", mac)

                connect_addr = self._mac_to_connect_addr.get(target, target)
                client = BleakClient(connect_addr, disconnected_callback=_on_disc, **kwargs)
                await client.connect(timeout=6.0)

                def _on_notify(_sender, data: bytearray, assembler: ProxySarAssembler = sar) -> None:
                    self._ingest_notify(assembler, data)

                await asyncio.wait_for(
                    client.start_notify(GATT_PROXY_DATA_OUT_UUID, _on_notify),
                    timeout=_GATT_WRITE_TIMEOUT_S,
                )
                mtu = int(getattr(client, "mtu_size", 23) or 23)
                async with self._tx_lock:
                    filter_chunks = self.mesh.build_proxy_set_filter_blacklist(mtu=mtu)
                    for idx, chunk in enumerate(filter_chunks):
                        if idx > 0 and filter_chunks[idx - 1] and (filter_chunks[idx - 1][0] >> 6) in (1, 2):
                            await asyncio.sleep(0.012)
                        await asyncio.wait_for(
                            client.write_gatt_char(GATT_PROXY_DATA_IN_UUID, chunk, response=False),
                            timeout=_GATT_WRITE_TIMEOUT_S,
                        )
                if (
                    not self._running
                    or not self.mesh.keys_ready
                    or connect_gen != self._network_gen
                    or not getattr(client, "is_connected", True)
                ):
                    await self._safe_disconnect(client)
                    wait_s = 0.2
                    continue
                self._client = client
                self._connected_mac = target
                self.last_error = ""
                self._cand_backoff.pop(target, None)
                wait_s = 60.0
                _LOGGER.info("Local BLE GATT Proxy connected to %s (MTU %d)", target, mtu)
                if self._on_gatt_connected is not None:
                    with contextlib.suppress(Exception):
                        self._on_gatt_connected(target, mtu)
            except asyncio.CancelledError:
                if client is not None:
                    with contextlib.suppress(BaseException):
                        await finish_cleanup(self._safe_disconnect(client), grace=3.0)
                return
            except Exception as exc:
                self.last_error = str(exc)
                _LOGGER.debug("Local BLE GATT connect to %s failed: %s", target, exc)
                self._record_failure(target)
                wait_s = 5.0
                if client is not None:
                    await self._safe_disconnect(client)

    def _ingest_notify(self, assembler: ProxySarAssembler, data: bytes | bytearray) -> None:
        assembled = assembler.feed(data)
        if assembled is None:
            return
        mtype, payload = assembled
        for evt in self.mesh.ingest_proxy_pdu(mtype, payload):
            evt["proxy"] = "local_ble"
            if self._on_mesh_event is not None:
                with contextlib.suppress(Exception):
                    self._on_mesh_event(evt)
        if self.mesh.has_pending_segment_acks():
            acks = self.mesh.pop_pending_segment_acks()
            if acks:
                self._spawn_bg(self.send_mesh_pdus(acks), name="local-bleak-seg-ack")

    async def send_mesh_pdus(self, net_pdus: list[bytes]) -> bool:
        if not net_pdus or not self.connected or self._client is None:
            return False
        failed_client = None
        async with self._tx_lock:
            client = self._client
            if client is None or not getattr(client, "is_connected", False):
                return False
            try:
                mtu = int(getattr(client, "mtu_size", 23) or 23)
                first = True
                for net_pdu in net_pdus:
                    for chunk in sar_encode(PROXY_MSG_NETWORK, net_pdu, mtu=mtu):
                        if not first:
                            await asyncio.sleep(0.012)
                        first = False
                        await asyncio.wait_for(
                            client.write_gatt_char(GATT_PROXY_DATA_IN_UUID, chunk, response=False),
                            timeout=_GATT_WRITE_TIMEOUT_S,
                        )
                return True
            except Exception as exc:
                _LOGGER.warning("Local BLE GATT write failed: %s", exc)
                if self._client is client:
                    mac = self._connected_mac
                    self._client = None
                    self._connected_mac = ""
                    if mac:
                        self._record_failure(mac)
                self._wake_loop()
                failed_client = client
        if failed_client is not None:
            await self._safe_disconnect(failed_client)
        return False

    async def provision_pb_gatt(
        self,
        mac: str,
        *,
        net_key: bytes,
        iv_index: int,
        flags: int = 0,
        pri_address: int,
        resolve_address: Callable[[int, int], int] | None = None,
    ) -> ProvisioningResult:
        """Provision a nearby `0x1827` PB-GATT device directly via local host Bluetooth (`bleak`)."""
        from bleak import BleakClient

        norm_mac = normalize_mac(mac)
        if not norm_mac:
            raise ProvisioningError(f"invalid MAC address: {mac!r}")
        connect_addr = self._mac_to_connect_addr.get(norm_mac, norm_mac)
        kwargs = {"adapter": self.adapter} if self.adapter else {}
        loop = asyncio.get_running_loop()

        async with self._prov_lock:
            q: asyncio.Queue[bytes] = asyncio.Queue(maxsize=32)

            def _on_disc(_cl: Any) -> None:
                def _sig() -> None:
                    with contextlib.suppress(asyncio.QueueFull):
                        q.put_nowait(b"")

                with contextlib.suppress(RuntimeError):
                    loop.call_soon_threadsafe(_sig)

            client = None
            try:
                client = BleakClient(connect_addr, disconnected_callback=_on_disc, **kwargs)
                await client.connect(timeout=8.0)
                asm = make_prov_sar_assembler()

                def _on_notify(_sender: Any, data: bytearray) -> None:
                    assembled = asm.feed(bytes(data))
                    if assembled is not None and assembled[0] == PROXY_MSG_PROV:
                        def _put(item: bytes = assembled[1]) -> None:
                            with contextlib.suppress(asyncio.QueueFull):
                                q.put_nowait(item)

                        with contextlib.suppress(RuntimeError):
                            loop.call_soon_threadsafe(_put)

                await asyncio.wait_for(
                    client.start_notify(GATT_PROV_DATA_OUT_UUID, _on_notify),
                    timeout=_GATT_WRITE_TIMEOUT_S,
                )
                mtu = int(getattr(client, "mtu_size", 23) or 23)

                async def _write_pdu(pdu: bytes) -> None:
                    prov_chunks = frame_prov_pdu(pdu, mtu=mtu)
                    for idx, chunk in enumerate(prov_chunks):
                        if idx > 0:
                            await asyncio.sleep(0.012)
                        await asyncio.wait_for(
                            client.write_gatt_char(GATT_PROV_DATA_IN_UUID, chunk, response=False),
                            timeout=_GATT_WRITE_TIMEOUT_S,
                        )

                async def _recv_pdu(tmo: float) -> bytes:
                    try:
                        data = await asyncio.wait_for(q.get(), timeout=tmo)
                    except TimeoutError as exc:
                        raise ProvisioningError(f"PB-GATT timeout ({tmo:.0f}s)") from exc
                    if not data:
                        raise ProvisioningError("PB-GATT disconnected during provisioning")
                    return data

                prov = PbGattProvisioner(
                    net_key=net_key,
                    iv_index=iv_index,
                    pri_address=pri_address,
                    flags=flags,
                    resolve_address=resolve_address,
                )
                return await prov.run(_write_pdu, _recv_pdu)
            finally:
                if client is not None:
                    with contextlib.suppress(BaseException):
                        await finish_cleanup(self._safe_disconnect(client), grace=3.0)

    async def stop(self) -> None:
        self._running = False
        self._wake_loop()
        tasks: list[asyncio.Task] = []
        if self._task is not None:
            self._task.cancel()
            tasks.append(self._task)
            self._task = None
        if self._pending_disc_tasks:
            disc_list = [t for t in self._pending_disc_tasks if not t.done()]
            if disc_list:
                with contextlib.suppress(BaseException):
                    await asyncio.wait_for(asyncio.gather(*disc_list, return_exceptions=True), timeout=2.0)
        for bg in list(self._bg_tasks) + list(self._pending_disc_tasks):
            if not bg.done():
                bg.cancel()
            tasks.append(bg)
        self._bg_tasks.clear()
        self._pending_disc_tasks.clear()
        if tasks:
            await asyncio.gather(*tasks, return_exceptions=True)
        if self._client is not None:
            client = self._client
            self._client = None
            self._connected_mac = ""
            await self._safe_disconnect(client)
        if self._scanner is not None:
            with contextlib.suppress(Exception):
                await asyncio.wait_for(self._scanner.stop(), timeout=_DISCONNECT_TIMEOUT_S)
            self._scanner = None
