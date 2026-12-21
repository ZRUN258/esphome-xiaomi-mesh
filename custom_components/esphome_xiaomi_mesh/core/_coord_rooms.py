"""RSSI proximity room inference, HA AreaRegistry sync, and auto-discovered passive BLE mixin."""
from __future__ import annotations

import asyncio
import contextlib
import logging
import sys
from collections.abc import Mapping
from typing import Any

from homeassistant.core import HomeAssistant, callback
from homeassistant.helpers import device_registry as dr

try:
    from homeassistant.helpers import area_registry as ar
except ImportError:  # minimal stubbed test runners without area_registry
    ar = None  # type: ignore[assignment]

from ..const import DOMAIN
from ..esphome._esphome_pool import put_lru
from ..mesh import (
    PeerRoomSample,
    canonicalize_room_name,
    infer_nearest_room,
    infer_proxy_room_from_peers,
    normalize_proxy_key,
    normalize_room_key,
)
from ..mesh._mesh_crypto import is_group_address, normalize_mac

_LOGGER = logging.getLogger(__name__)


class CoordinatorRoomProximityMixin:
    """Domain mixin for RSSI-based nearest-room inference and passive BLE hot-joining."""

    @staticmethod
    def _iter_dev_registry_entries(hass: HomeAssistant, dev_reg: Any) -> list[Any]:
        entries: list[Any] = []
        seen_ids: set[str] = set()
        raw_devs = getattr(dev_reg, "devices", None)
        if isinstance(raw_devs, Mapping):
            for entry in raw_devs.values():
                eid = str(getattr(entry, "id", "") or id(entry))
                if eid not in seen_ids:
                    seen_ids.add(eid)
                    entries.append(entry)
            return entries
        ce_mgr = getattr(hass, "config_entries", None)
        async_entries_fn = getattr(ce_mgr, "async_entries", None) if ce_mgr is not None else None
        entries_for_ce = getattr(dr, "async_entries_for_config_entry", None)
        if callable(async_entries_fn) and callable(entries_for_ce):
            with contextlib.suppress(Exception):
                for ce in async_entries_fn():
                    for entry in entries_for_ce(dev_reg, ce.entry_id):
                        eid = str(getattr(entry, "id", "") or id(entry))
                        if eid not in seen_ids:
                            seen_ids.add(eid)
                            entries.append(entry)
        return entries

    def _collect_room_context(
        self,
    ) -> tuple[dict[str, str], dict[str, dict[str, float]], list[PeerRoomSample], list[str], Any, Any, dict[str, str]]:
        proxy_rooms: dict[str, str] = {}
        known_rooms: list[str] = []
        for cfg in self._proxy_configs:
            if cfg.room:
                proxy_rooms[cfg.key] = cfg.room
                known_rooms.append(cfg.room)

        area_reg = None
        if ar is not None:
            with contextlib.suppress(Exception):
                area_reg = ar.async_get(self.hass)
        dev_reg = None
        with contextlib.suppress(Exception):
            dev_reg = dr.async_get(self.hass)

        area_by_id: dict[str, str] = {}
        if area_reg is not None:
            list_areas = getattr(area_reg, "async_list_areas", None)
            if callable(list_areas):
                with contextlib.suppress(Exception):
                    for area in list_areas():
                        aid = getattr(area, "id", None)
                        aname = str(getattr(area, "name", "") or "").strip()
                        if aid and aname:
                            area_by_id[str(aid)] = aname
                            known_rooms.append(aname)
            raw_areas = getattr(area_reg, "areas", None)
            if isinstance(raw_areas, Mapping):
                for area in raw_areas.values():
                    aid = getattr(area, "id", None)
                    aname = str(getattr(area, "name", "") or "").strip()
                    if aid and aname and str(aid) not in area_by_id:
                        area_by_id[str(aid)] = aname
                        known_rooms.append(aname)

        conn_area_map: dict[str, str | None] = {}
        ident_area_map: dict[str, str | None] = {}
        name_area_map: dict[str, str | None] = {}

        def _record_area_key(bucket: dict[str, str | None], key: str, aname: str) -> None:
            if not key:
                return
            if key not in bucket:
                bucket[key] = aname
            elif bucket[key] != aname:
                bucket[key] = None

        if dev_reg is not None and area_by_id:
            for dentry in self._iter_dev_registry_entries(self.hass, dev_reg):
                aid = str(getattr(dentry, "area_id", "") or "")
                aname = area_by_id.get(aid)
                if not aname:
                    continue
                for c_pair in getattr(dentry, "connections", ()) or ():
                    if isinstance(c_pair, (tuple, list)) and len(c_pair) >= 2:
                        ctype = str(c_pair[0] or "").strip().lower()
                        if ctype in ("mac", "bluetooth"):
                            cmac = normalize_mac(str(c_pair[1] or ""))
                            _record_area_key(conn_area_map, cmac, aname)
                for ident in getattr(dentry, "identifiers", ()) or ():
                    if isinstance(ident, (tuple, list)) and len(ident) >= 2:
                        idom = str(ident[0] or "").strip().lower()
                        ival = str(ident[1] or "").strip()
                        if idom == "esphome" and ival:
                            imac = normalize_mac(ival)
                            if imac:
                                _record_area_key(ident_area_map, imac, aname)
                            _record_area_key(ident_area_map, normalize_proxy_key(ival), aname)
                            _record_area_key(ident_area_map, self._norm_slug_token(ival), aname)
                for dname_raw in (getattr(dentry, "name_by_user", None), getattr(dentry, "name", None)):
                    name_s = str(dname_raw or "")
                    _record_area_key(name_area_map, normalize_proxy_key(name_s), aname)
                    _record_area_key(name_area_map, self._norm_slug_token(name_s), aname)

        def _lookup_unique(bucket: dict[str, str | None], raw: str, *, slug: bool = False) -> str:
            if not raw:
                return ""
            pk = normalize_proxy_key(raw)
            if pk in bucket:
                return bucket[pk] or ""
            if slug:
                sk = self._norm_slug_token(raw)
                if sk in bucket:
                    return bucket[sk] or ""
            return ""

        def _area_for_mac_lookup(mac_val: str) -> str:
            nmac = normalize_mac(mac_val)
            if not nmac:
                return ""
            if nmac in conn_area_map:
                return conn_area_map[nmac] or ""
            if nmac in ident_area_map:
                return ident_area_map[nmac] or ""
            if dev_reg is not None and area_by_id:
                with contextlib.suppress(Exception, TypeError):
                    dentry = dev_reg.async_get_device(
                        connections={
                            ("mac", nmac.lower()),
                            ("bluetooth", nmac.lower()),
                            ("mac", nmac),
                            ("bluetooth", nmac),
                        }
                    )
                    if dentry is not None:
                        aid = str(getattr(dentry, "area_id", "") or "")
                        return area_by_id.get(aid, "")
            return ""

        unresolved_proxies: list[str] = []
        for src_map in self._ha_source_rssi.values():
            for ha_src in src_map:
                if ha_src in proxy_rooms:
                    continue
                matched_area = (
                    _area_for_mac_lookup(ha_src)
                    or _lookup_unique(ident_area_map, ha_src, slug=True)
                    or _lookup_unique(name_area_map, ha_src, slug=True)
                )
                if matched_area:
                    proxy_rooms[ha_src] = matched_area
                    known_rooms.append(matched_area)
                elif ha_src not in unresolved_proxies:
                    unresolved_proxies.append(ha_src)

        client_dinfo_by_key: dict[str, Any] = {}
        for ckey, cl in getattr(self.pool, "_clients", {}).items():
            dinfo = getattr(cl, "device_info", None)
            if dinfo is not None:
                client_dinfo_by_key[str(ckey)] = (dinfo, getattr(cl, "name", ""))

        proxy_status_fn = getattr(self.pool, "proxy_status", None)
        if callable(proxy_status_fn):
            with contextlib.suppress(Exception):
                for ps in proxy_status_fn():
                    pkey = str(ps.get("key") or "")
                    if not pkey:
                        continue
                    proom = str(ps.get("room") or "").strip()
                    if not proom:
                        dinfo_pair = client_dinfo_by_key.get(pkey)
                        dinfo = dinfo_pair[0] if dinfo_pair is not None else None
                        cname = str(dinfo_pair[1] or "") if dinfo_pair is not None else ""
                        proom = (
                            _area_for_mac_lookup(str(ps.get("bluetooth_mac_address") or ""))
                            or _area_for_mac_lookup(str(ps.get("mac_address") or ""))
                            or _area_for_mac_lookup(str(getattr(dinfo, "bluetooth_mac_address", "") or ""))
                            or _area_for_mac_lookup(str(getattr(dinfo, "mac_address", "") or ""))
                            or _lookup_unique(ident_area_map, str(ps.get("name") or ""), slug=True)
                            or _lookup_unique(name_area_map, str(ps.get("name") or ""), slug=True)
                            or _lookup_unique(name_area_map, cname, slug=True)
                            or _lookup_unique(name_area_map, str(ps.get("host") or ""), slug=True)
                        )
                    if proom and pkey not in proxy_rooms:
                        proxy_rooms[pkey] = proom
                        known_rooms.append(proom)
                    elif not proom and pkey not in unresolved_proxies:
                        unresolved_proxies.append(pkey)

        pool_snap = self.pool.snapshot()
        raw_pool_rssi = pool_snap.get("device_rssi")
        dev_rssi: dict[str, dict[str, float]] = {}
        if isinstance(raw_pool_rssi, dict):
            for k, pmap in raw_pool_rssi.items():
                if not isinstance(pmap, dict):
                    continue
                scores = dev_rssi.setdefault(str(k), {})
                for pkey, sample in pmap.items():
                    if not isinstance(sample, dict):
                        continue
                    rv = sample.get("ema_rssi")
                    if not isinstance(rv, (int, float)):
                        rv = sample.get("last_rssi")
                    if isinstance(rv, (int, float)):
                        scores[str(pkey)] = float(rv)
        for mac_k, src_map in self._ha_source_rssi.items():
            scores = dev_rssi.setdefault(mac_k, {})
            for ha_src, rssi_val in src_map.items():
                scores[ha_src] = float(rssi_val)

        peers: list[PeerRoomSample] = []
        for dev in self.mesh.devices_by_did.values():
            room_name = dev.room
            if not room_name and dev_reg is not None and area_by_id:
                with contextlib.suppress(Exception):
                    dentry = dev_reg.async_get_device(identifiers={(DOMAIN, dev.did)})
                    if dentry is not None and getattr(dentry, "area_id", None):
                        room_name = area_by_id.get(str(dentry.area_id), "")
            if not room_name:
                continue
            known_rooms.append(room_name)
            combined: dict[str, float] = {}
            if dev.mac and dev.mac in dev_rssi:
                combined.update(dev_rssi[dev.mac])
            if dev.did in dev_rssi:
                combined.update(dev_rssi[dev.did])
            if dev.last_proxy and isinstance(dev.last_rssi, (int, float)):
                combined.setdefault(str(dev.last_proxy), float(dev.last_rssi))
            if combined:
                peers.append(PeerRoomSample(key=dev.mac or dev.did, room=room_name, proxy_rssi=combined))

        for mac, meta in self._mibeacon_keys.items():
            room_name = str(meta.get("room") or "").strip() if isinstance(meta, dict) else ""
            ident = f"ble_{mac.replace(':', '').lower()}"
            if not room_name and dev_reg is not None and area_by_id:
                with contextlib.suppress(Exception):
                    dentry = dev_reg.async_get_device(identifiers={(DOMAIN, ident)})
                    if dentry is not None and getattr(dentry, "area_id", None):
                        room_name = area_by_id.get(str(dentry.area_id), "")
            if not room_name:
                continue
            known_rooms.append(room_name)
            combined_mb: dict[str, float] = {}
            if mac in dev_rssi:
                combined_mb.update(dev_rssi[mac])
            if ident in dev_rssi:
                combined_mb.update(dev_rssi[ident])
            if combined_mb:
                peers.append(PeerRoomSample(key=mac, room=room_name, proxy_rssi=combined_mb))

        for pkey in unresolved_proxies:
            if pkey in proxy_rooms:
                continue
            inferred_proxy = infer_proxy_room_from_peers((pkey,), peers, known_rooms=known_rooms)
            if inferred_proxy is not None:
                proxy_rooms[pkey] = inferred_proxy[0]
                known_rooms.append(inferred_proxy[0])

        return proxy_rooms, dev_rssi, peers, known_rooms, area_reg, dev_reg, area_by_id

    def _predict_with_ctx(
        self,
        ctx: tuple[dict[str, str], dict[str, dict[str, float]], list[PeerRoomSample], list[str], Any, Any, dict[str, str]],
        *,
        did: str = "",
        mac: str = "",
        fallback_proxy: str = "",
        fallback_rssi: int | float | None = None,
    ) -> tuple[str, str] | None:
        proxy_rooms, dev_rssi, peers, known_rooms, _ar, _dr, _areas = ctx
        norm_mac = normalize_mac(mac) if mac else ""
        scores: dict[str, float] = {}
        if norm_mac and norm_mac in dev_rssi:
            scores.update(dev_rssi[norm_mac])
        if did and did in dev_rssi:
            scores.update(dev_rssi[did])
        if not scores and fallback_proxy and isinstance(fallback_rssi, (int, float)):
            scores[str(fallback_proxy)] = float(fallback_rssi)
        if not scores:
            return None
        return infer_nearest_room(
            target_key=norm_mac or did,
            proxy_scores=scores,
            proxy_rooms=proxy_rooms,
            peers=peers,
            known_rooms=known_rooms,
        )

    def predict_nearest_room(
        self,
        *,
        did: str = "",
        mac: str = "",
        fallback_proxy: str = "",
        fallback_rssi: int | float | None = None,
    ) -> tuple[str, str] | None:
        """Predict nearest `(room, reason)` from ESPHome/HA proxy RSSI and labeled peers."""
        ctx = self._collect_room_context()
        if not fallback_proxy and did and did in self.mesh.devices_by_did:
            dev = self.mesh.devices_by_did[did]
            fallback_proxy = dev.last_proxy
            fallback_rssi = dev.last_rssi
        return self._predict_with_ctx(
            ctx,
            did=did,
            mac=mac,
            fallback_proxy=fallback_proxy,
            fallback_rssi=fallback_rssi,
        )

    async def async_assign_device_rooms(self) -> int:
        """Assign HA Area / room for exposed Mesh & MiBeacon devices without overwriting existing areas."""
        if not self.auto_assign_room:
            return 0
        ctx = self._collect_room_context()
        _, _, _, known_rooms, area_reg, dev_reg, area_by_id = ctx
        area_entries_by_norm: dict[str, Any] = {}
        if area_reg is not None:
            list_fn = getattr(area_reg, "async_list_areas", None)
            raw_list = list_fn() if callable(list_fn) else getattr(area_reg, "areas", {}).values()
            for area_obj in raw_list or ():
                aname = str(getattr(area_obj, "name", "") or "").strip()
                nkey = normalize_room_key(aname)
                if nkey:
                    area_entries_by_norm.setdefault(nkey, area_obj)

        def _ensure_area_id(room_name: str) -> str | None:
            if area_reg is None or not room_name:
                return None
            canon = canonicalize_room_name(room_name, known_rooms) or room_name.strip()
            get_by_name = getattr(area_reg, "async_get_area_by_name", None)
            area_entry = get_by_name(canon) if callable(get_by_name) else None
            if area_entry is None:
                area_entry = area_entries_by_norm.get(normalize_room_key(canon))
            if area_entry is None:
                get_or_create = getattr(area_reg, "async_get_or_create", None)
                if callable(get_or_create):
                    with contextlib.suppress(Exception):
                        area_entry = get_or_create(canon)
                        if area_entry is not None:
                            area_entries_by_norm[normalize_room_key(canon)] = area_entry
            aid = getattr(area_entry, "id", None) if area_entry is not None else None
            return str(aid) if aid else None

        assigned = 0
        for dev in list(self.mesh.devices_by_did.values()):
            if not self.is_device_exposed(dev) or dev.is_group or is_group_address(dev.pri_address):
                continue
            dentry = None
            if dev_reg is not None:
                with contextlib.suppress(Exception):
                    dentry = dev_reg.async_get_device(identifiers={(DOMAIN, dev.did)})
            if dentry is not None and getattr(dentry, "area_id", None):
                existing_area_name = area_by_id.get(str(dentry.area_id), "")
                if existing_area_name and not dev.room:
                    dev.room = existing_area_name
                    self._runtime_dirty = True
                continue
            target_room = dev.room
            if not target_room:
                pred = self._predict_with_ctx(
                    ctx,
                    did=dev.did,
                    mac=dev.mac,
                    fallback_proxy=dev.last_proxy,
                    fallback_rssi=dev.last_rssi,
                )
                if pred is not None:
                    target_room = pred[0]
                    dev.room = target_room
                    self._runtime_dirty = True
            if target_room and dentry is not None and dev_reg is not None and area_reg is not None:
                aid = _ensure_area_id(target_room)
                update_fn = getattr(dev_reg, "async_update_device", None)
                if aid and callable(update_fn):
                    with contextlib.suppress(Exception):
                        update_fn(dentry.id, area_id=aid)
                        assigned += 1

        for mac, meta in list(self._mibeacon_keys.items()):
            ident = f"ble_{mac.replace(':', '').lower()}"
            dentry = None
            if dev_reg is not None:
                with contextlib.suppress(Exception):
                    dentry = dev_reg.async_get_device(identifiers={(DOMAIN, ident)})
            if dentry is not None and getattr(dentry, "area_id", None):
                existing_area_name = area_by_id.get(str(dentry.area_id), "")
                if existing_area_name and isinstance(meta, dict) and not meta.get("room"):
                    meta["room"] = existing_area_name
                    self._runtime_dirty = True
                continue
            target_room = str(meta.get("room") or "").strip() if isinstance(meta, dict) else ""
            if not target_room:
                pred_mb = self._predict_with_ctx(ctx, did=ident, mac=mac)
                if pred_mb is not None:
                    target_room = pred_mb[0]
                    if isinstance(meta, dict):
                        meta["room"] = target_room
                    self._runtime_dirty = True
            if target_room and dentry is not None and dev_reg is not None and area_reg is not None:
                aid = _ensure_area_id(target_room)
                update_fn = getattr(dev_reg, "async_update_device", None)
                if aid and callable(update_fn):
                    with contextlib.suppress(Exception):
                        update_fn(dentry.id, area_id=aid)
                        assigned += 1

        if self._runtime_dirty:
            self._schedule_runtime_save()
        return assigned

    @callback
    def _schedule_room_assignment(self, *, delay_s: float = 1.5) -> None:
        if not self._running or not self.auto_assign_room:
            return
        if self._room_assign_task is not None and not self._room_assign_task.done():
            return

        async def _debounced() -> None:
            try:
                await asyncio.sleep(max(0.1, float(delay_s)))
                if self._running:
                    await self.async_assign_device_rooms()
            except asyncio.CancelledError:
                return
            finally:
                self._room_assign_task = None

        self._room_assign_task = self.hass.async_create_background_task(
            _debounced(),
            name=f"esphome_xiaomi_mesh_rooms_{self.entry.entry_id}",
        )

    def _auto_register_passive_ble(
        self,
        mac: str,
        *,
        name: str,
        model: str,
        rssi: int,
    ) -> bool:
        """Auto-register an unencrypted decoded passive BLE sensor when enabled."""
        norm = normalize_mac(mac)
        if (
            not self.auto_discover_ble
            or not norm
            or rssi < -75
            or norm in self._mibeacon_keys
            or norm in self.suppressed_mibeacon_macs
            or len(self._auto_mibeacon_macs) >= self._get_max_auto_mibeacon()
        ):
            return False
        pred_room = ""
        if self.auto_assign_room:
            pred = self.predict_nearest_room(did=f"ble_{norm.replace(':', '').lower()}", mac=norm)
            if pred is not None:
                pred_room = pred[0]
        rec: dict[str, Any] = {
            "mac": norm,
            "did": f"ble_{norm.replace(':', '').lower()}",
            "name": (name or f"MiBeacon {norm[-5:]}").strip()[:64],
            "beaconkey": "",
        }
        if model:
            rec["model"] = model.strip()[:64]
        if pred_room:
            rec["room"] = pred_room
        self._mibeacon_keys[norm] = rec
        self._auto_mibeacon_macs.add(norm)
        self._watch_raw_adv_mac(norm)
        self._sync_rust_runtime()
        self._runtime_dirty = True
        self._schedule_runtime_save()
        self._schedule_room_assignment(delay_s=0.5)
        return True
