"""SIG Mesh PB-GATT provisioning, device CRUD, switch learning, and dual-path self-heal mixin."""
from __future__ import annotations

import asyncio
import contextlib
import logging
import sys
import time
from collections.abc import Mapping, Sequence
from typing import Any

import bleak_retry_connector
from bleak_retry_connector import BleakClientWithServiceCache as _BleakClientCls
from homeassistant.core import callback
from homeassistant.helpers import device_registry as dr

from ..const import (
    CONF_DEVICES,
    CONF_MIBEACON_DEVICES,
    DOMAIN,
)
from ..esphome._esphome_api import finish_cleanup
from ..mesh import (
    GATT_PROV_DATA_IN_UUID,
    GATT_PROV_DATA_OUT_UUID,
    PENDING_WATCHDOG_INTERVAL_S,
    PROXY_MSG_PROV,
    WATCHDOG_INTERVAL_S,
    MeshDevice,
    PbGattProvisioner,
    ProvisioningError,
    build_restore_writes,
    configure_provisioned_node,
    find_default_power_on_prop,
    find_switch_flex_prop,
    frame_prov_pdu,
    is_placeholder_beaconkey,
    make_prov_sar_assembler,
    sar_encode,
    update_device_restore_prefs,
    validate_device_unicast_span,
)
from ..mesh._mesh_crypto import is_group_address, normalize_mac, parse_mesh_address
from ._bundle import HEX24_OR_32_RE, VALID_CATEGORIES, _norm_split_names
from ._entity_base import strip_device_identifiers_from_config, update_config_entry_data

_LOGGER = logging.getLogger(__name__)
_GATT_WRITE_TIMEOUT_S = 6.0
_DISCONNECT_TIMEOUT_S = 4.0


class CoordinatorProvisioningSelfHealMixin:
    """Domain mixin for device lifecycle CRUD, PB-GATT provisioning, and reset self-healing."""

    async def async_remove_device_identifiers(self, identifiers: set[str]) -> None:
        """Remove Mesh (`did`) or MiBeacon (`ble_<mac>`) devices from runtime, Store, and ConfigEntry."""
        mesh_dids = {ident for ident in identifiers if ident and not ident.startswith("ble_")}
        mibeacon_ids = {ident.lower() for ident in identifiers if ident.startswith("ble_")}
        candidate_macs: set[str] = set()

        for did in mesh_dids:
            dev_obj = self.mesh.devices_by_did.get(did)
            dev_mac = dev_obj.mac if dev_obj is not None else ""
            if dev_mac:
                candidate_macs.add(dev_mac)
            self._cancel_device_verifies(did)
            self.self_healer.forget_device(did=did, mac=dev_mac)
            self._unreachable_dids.discard(did)
            self.mesh.remove_device(did)
            self.suppressed_dids.add(did)
            self._entry_pri_map.pop(did, None)
            self._last_tx_meta.pop(did, None)
            lk = self._write_locks.get(did)
            if lk is not None and not lk.locked():
                self._write_locks.pop(did, None)
            self._did_listeners.pop(did, None)

        removed_macs = [
            mac
            for mac in list(self._mibeacon_keys.keys())
            if f"ble_{mac.replace(':', '').lower()}" in mibeacon_ids
        ]
        for ident_low in mibeacon_ids:
            hex12 = ident_low.removeprefix("ble_")
            if len(hex12) == 12:
                norm_ident = normalize_mac(hex12)
                if norm_ident:
                    candidate_macs.add(norm_ident)
                    self.suppressed_mibeacon_macs.add(norm_ident)
                    self._auto_mibeacon_macs.discard(norm_ident)
            self._last_tx_meta.pop(ident_low, None)
        for mac in removed_macs:
            candidate_macs.add(mac)
            self.suppressed_mibeacon_macs.add(mac)
            self._auto_mibeacon_macs.discard(mac)
            self._mibeacon_keys.pop(mac, None)
            self._mibeacon_key_bytes.pop(mac, None)
            self._mibeacon_placeholder_macs.discard(mac)
            self._mibeacon_counters.discard(mac)
            self.mibeacon_states.pop(mac, None)
            self.mibeacon_seen_keys.pop(mac, None)
            self._mibeacon_last_cnt.pop(mac, None)
            self._mac_listeners.pop(mac, None)
            self._mibeacon_action_listeners.pop(mac, None)

        for mac in candidate_macs:
            if mac not in self._mibeacon_keys and mac not in self.mesh.devices_by_mac:
                unsub = self._adv_mac_unsubs.pop(mac, None)
                if unsub is not None:
                    with contextlib.suppress(Exception):
                        unsub()
                self._last_watched_info.pop(mac, None)

        self._sync_rust_runtime()

        new_data = strip_device_identifiers_from_config(dict(self.entry.data), mesh_dids, mibeacon_ids)
        new_options = strip_device_identifiers_from_config(dict(self.entry.options), mesh_dids, mibeacon_ids)

        self._suppress_reload = True
        try:
            update_config_entry_data(self.hass, self.entry, new_data, new_options)
        finally:
            self._suppress_reload = False

        if mibeacon_ids:
            self._runtime_dirty = True
        if self.mesh.keys_ready or removed_macs or mibeacon_ids:
            await self.async_save_runtime_state()
        self._notify_listeners()

    async def async_update_mesh_device(self, did: str, updates: Mapping[str, Any]) -> bool:
        """Update an existing Mesh device's metadata/address in runtime state and ConfigEntry."""
        dev = self.mesh.devices_by_did.get(did)
        if dev is None or not isinstance(updates, Mapping):
            return False

        valid_cats = VALID_CATEGORIES
        valid_protos = {"auto", "sig", "miot"}

        new_name = str(updates.get("name", dev.name)).strip() or dev.name
        new_cat = str(updates.get("category", dev.category)).strip().lower()
        if "category" in updates and new_cat not in valid_cats:
            return False
        new_proto = str(updates.get("proto", dev.proto)).strip().lower()
        if "proto" in updates and new_proto not in valid_protos:
            return False

        new_pri = dev.pri_address
        if "pri_address" in updates:
            raw_pri = updates["pri_address"]
            if raw_pri in ("", None, 0):
                new_pri = 0
            else:
                parsed_pri = parse_mesh_address(raw_pri, allow_group=True)
                if parsed_pri == 0:
                    return False
                new_pri = parsed_pri

        raw_ele = updates.get("ele_num", updates.get("channels", dev.ele_num))
        try:
            new_ele = max(1, min(16, int(raw_ele)))
        except (TypeError, ValueError):
            return False
        if is_group_address(new_pri):
            new_ele = 1

        new_mac = dev.mac
        if "mac" in updates:
            raw_mac = str(updates["mac"] or "").strip()
            if raw_mac:
                norm = normalize_mac(raw_mac)
                if not norm:
                    return False
                new_mac = norm
            else:
                new_mac = ""

        if new_pri == 0 and not new_mac:
            return False

        if new_pri != 0 and not is_group_address(new_pri):
            if (
                validate_device_unicast_span(
                    new_pri,
                    new_ele,
                    controller_addr=self.mesh.unicast_address,
                )
                is not None
            ):
                return False
            for off in range(new_ele):
                addr = new_pri + off
                occ = self.mesh.addr_to_dev.get(addr)
                if occ is not None and occ[0].did != dev.did:
                    return False

        new_model = str(updates.get("model", dev.model)).strip()[:64]
        new_urn = str(updates.get("urn", dev.urn)).strip()[:128]
        new_room = str(updates.get("room", dev.room) or "").strip()[:64]
        model_changed = new_model != dev.model or new_urn != dev.urn

        dev.name = new_name[:64]
        dev.category = new_cat if new_cat in valid_cats else dev.category
        dev.proto = new_proto if new_proto in valid_protos else dev.proto
        dev.pri_address = new_pri
        dev.ele_num = new_ele
        dev.mac = new_mac
        dev.model = new_model
        dev.urn = new_urn
        dev.room = new_room
        dev.saved = True
        self.suppressed_dids.discard(did)
        self.mesh.register_device(dev)
        self._sync_rust_runtime()
        if model_changed:
            dev.spec = None
            self._attach_cached_spec(dev)
        if dev.mac:
            self._watch_raw_adv_mac(dev.mac)

        if "split_names" in updates:
            s_names = _norm_split_names(updates.get("split_names"))
            if s_names:
                self._device_split_names[did] = s_names
            else:
                self._device_split_names.pop(did, None)

        new_data = dict(self.entry.data)
        new_options = dict(self.entry.options)
        target_cfg = new_options if isinstance(new_options.get(CONF_DEVICES), list) else new_data
        existing_list = [dict(d) for d in (target_cfg.get(CONF_DEVICES) or []) if isinstance(d, dict)]
        updated_item = {
            "did": dev.did,
            "name": dev.name,
            "mac": dev.mac,
            "pdid": dev.pdid,
            "model": dev.model,
            "urn": dev.urn,
            "pri_address": dev.pri_address,
            "category": dev.category,
            "ele_num": dev.ele_num,
            "mesh_type": dev.mesh_type,
            "proto": dev.proto,
            "dev_key": dev.dev_key,
            "room": dev.room,
        }
        if did in self._device_split_names:
            updated_item["split_names"] = dict(self._device_split_names[did])
        replaced = False
        for idx, item in enumerate(existing_list):
            if str(item.get("did") or "") == did:
                existing_list[idx] = {**item, **updated_item}
                replaced = True
                break
        if not replaced:
            existing_list.append(updated_item)
        if target_cfg is new_data and not isinstance(new_data.get(CONF_DEVICES), list):
            new_options[CONF_DEVICES] = existing_list
        else:
            target_cfg[CONF_DEVICES] = existing_list

        self._suppress_reload = True
        try:
            update_config_entry_data(self.hass, self.entry, new_data, new_options)
        finally:
            self._suppress_reload = False

        if self.mesh.keys_ready:
            await self.async_save_runtime_state()
        self._schedule_room_assignment(delay_s=0.5)
        self._notify_listeners(did=did)
        return True

    async def async_learn_mesh_switch(self, *, window_s: float = 45.0) -> list[dict[str, Any]]:
        """Refresh HA Bluetooth cache and return recent press-detected Mesh switch candidates."""
        self._refresh_bt_discovered(include_raw=True)
        now = time.monotonic()
        cands = self.mesh.recent_onboarding_candidates(now, window_s=window_s)
        if cands:
            return cands
        # Fall back to unsaved auto-discovered devices seen inside the window
        fallback: list[dict[str, Any]] = []
        win = max(1.0, float(window_s))
        for dev in self.discovered_unsaved_devices:
            if dev.pri_address <= 0 or dev.is_group:
                continue
            if dev.last_seen > 0.0 and (now - dev.last_seen) > win:
                continue
            fallback.append(
                {
                    "did": dev.did,
                    "pri_address": dev.pri_address,
                    "pri_address_hex": f"0x{dev.pri_address:04X}",
                    "ele_num": max(1, dev.ele_num),
                    "mac": dev.mac,
                    "category": dev.category,
                    "proto": dev.learned_proto or dev.proto or "auto",
                    "channels_seen": [f"0x{dev.pri_address:04X}"],
                    "last_seen": dev.last_seen,
                    "age_s": round(max(0.0, now - dev.last_seen), 1) if dev.last_seen > 0 else 0.0,
                    "rssi": dev.last_rssi,
                    "bearer": dev.last_bearer,
                    "proxy": dev.last_proxy,
                    "summary": dev.last_event or "",
                }
            )
        return fallback

    async def async_batch_add_mibeacon(
        self,
        entries: Sequence[Mapping[str, Any]],
        *,
        update_entry: bool = True,
    ) -> list[dict[str, Any]]:
        """Validate and add or update multiple passive BLE / MiBeacon sensors at once."""
        cur = self._merged_entry_config()
        existing_list = [dict(d) for d in cur.get(CONF_MIBEACON_DEVICES, []) if isinstance(d, dict) and d.get("mac")]
        by_mac: dict[str, dict[str, Any]] = {str(d["mac"]).strip().upper(): d for d in existing_list}

        for raw in entries:
            if not isinstance(raw, Mapping):
                continue
            mac = normalize_mac(str(raw.get("mac") or ""))
            if not mac:
                raise ValueError("invalid mac")
            prev = by_mac.get(mac)
            raw_bkey = str(raw.get("beaconkey") or "").strip().lower()
            if raw_bkey and not HEX24_OR_32_RE.fullmatch(raw_bkey):
                raise ValueError("invalid beaconkey")
            if is_placeholder_beaconkey(raw_bkey):
                raise ValueError("placeholder beaconkey")
            bkey = raw_bkey
            if not bkey and prev is not None:
                prev_bk = str(prev.get("beaconkey") or "").strip().lower()
                if prev_bk and not is_placeholder_beaconkey(prev_bk):
                    bkey = prev_bk

            nearby_meta = self.all_nearby_mibeacon.get(mac, {})
            name = (
                str(raw.get("device_name") or raw.get("name") or "").strip()
                or (str(prev.get("name") or "") if prev else "")
                or str(nearby_meta.get("local_name") or "").strip()
                or f"MiBeacon {mac[-5:]}"
            )[:64]
            model = (
                str(raw.get("model") or "").strip()
                or (str(prev.get("model") or "") if prev else "")
                or str(nearby_meta.get("brand") or "").strip()
            )[:64]
            room = (
                str(raw.get("room") or "").strip()
                or (str(prev.get("room") or "").strip() if prev else "")
            )[:64]
            if not room and self.auto_assign_room:
                pred_mb = self.predict_nearest_room(did=f"ble_{mac.replace(':', '').lower()}", mac=mac)
                if pred_mb is not None:
                    room = pred_mb[0][:64]

            item: dict[str, Any] = {
                "mac": mac,
                "did": f"ble_{mac.replace(':', '').lower()}",
                "name": name,
                "beaconkey": bkey,
            }
            if model:
                item["model"] = model
            if room:
                item["room"] = room
            by_mac[mac] = item

            self.suppressed_mibeacon_macs.discard(mac)
            self._auto_mibeacon_macs.discard(mac)
            self._mibeacon_keys[mac] = item
            if bkey:
                with contextlib.suppress(ValueError):
                    self._mibeacon_key_bytes[mac] = bytes.fromhex(bkey)
                self._mibeacon_placeholder_macs.discard(mac)
            else:
                self._mibeacon_key_bytes.pop(mac, None)
            self._watch_raw_adv_mac(mac)

        result = list(by_mac.values())
        self._sync_rust_runtime()
        if update_entry:
            new_data = dict(self.entry.data)
            new_options = dict(self.entry.options)
            target_cfg = new_options if isinstance(new_options.get(CONF_MIBEACON_DEVICES), list) else new_data
            if target_cfg is new_data and not isinstance(new_data.get(CONF_MIBEACON_DEVICES), list):
                new_options[CONF_MIBEACON_DEVICES] = result
            else:
                target_cfg[CONF_MIBEACON_DEVICES] = result
            self._suppress_reload = True
            try:
                update_config_entry_data(self.hass, self.entry, new_data, new_options)
            finally:
                self._suppress_reload = False
            self._runtime_dirty = True
            await self.async_save_runtime_state()
            self._schedule_room_assignment(delay_s=0.5)
            self._notify_listeners()
        return result

    @callback
    def _persist_provisioned_device_to_entry(
        self,
        dev: MeshDevice,
        *,
        dev_key_hex: str,
        provisioning_pending: bool,
    ) -> None:
        """Atomically persist (create or update) a provisioned Mesh device and DeviceKey onto `ConfigEntry`."""
        self._entry_pri_map[dev.did] = dev.pri_address
        new_data = dict(self.entry.data)
        new_options = dict(self.entry.options)
        target = new_options if isinstance(new_options.get(CONF_DEVICES), list) else new_data
        raw_devs = target.get(CONF_DEVICES)
        updated_devs: list[Any] = list(raw_devs) if isinstance(raw_devs, list) else []
        matched = False
        for idx, item in enumerate(updated_devs):
            if not isinstance(item, dict):
                continue
            item_did = str(item.get("did") or "")
            item_mac = normalize_mac(str(item.get("mac") or ""))
            if item_did == dev.did or (dev.mac and item_mac == dev.mac):
                copy_d = dict(item)
                copy_d["did"] = dev.did
                if dev.name:
                    copy_d["name"] = dev.name
                if dev.mac:
                    copy_d["mac"] = dev.mac
                copy_d["pri_address"] = dev.pri_address
                copy_d["ele_num"] = dev.ele_num
                copy_d["category"] = dev.category
                copy_d["dev_key"] = dev_key_hex
                if provisioning_pending:
                    copy_d["provisioning_pending"] = True
                else:
                    copy_d.pop("provisioning_pending", None)
                updated_devs[idx] = copy_d
                matched = True
                break
        if not matched:
            rec: dict[str, Any] = {
                "did": dev.did,
                "name": dev.name or f"SIG Mesh 0x{dev.pri_address:04X}",
                "mac": dev.mac,
                "pri_address": dev.pri_address,
                "ele_num": dev.ele_num,
                "category": dev.category,
                "proto": dev.proto or "auto",
                "dev_key": dev_key_hex,
            }
            if provisioning_pending:
                rec["provisioning_pending"] = True
            updated_devs.append(rec)
        target[CONF_DEVICES] = updated_devs
        self._suppress_reload = True
        try:
            update_config_entry_data(self.hass, self.entry, new_data, new_options)
        finally:
            self._suppress_reload = False

    def _persist_rebound_device_to_entry(self, dev: MeshDevice, *, dev_key_hex: str = "") -> None:
        """Persist updated `pri_address` / `restore_prefs` onto matching `ConfigEntry` device without changing `did`."""
        self._entry_pri_map[dev.did] = dev.pri_address
        new_data = dict(self.entry.data)
        new_options = dict(self.entry.options)
        target = new_options if isinstance(new_options.get(CONF_DEVICES), list) else new_data
        raw_devs = target.get(CONF_DEVICES)
        if not isinstance(raw_devs, list):
            return
        changed = False
        updated_devs: list[Any] = []
        for item in raw_devs:
            if not isinstance(item, dict):
                updated_devs.append(item)
                continue
            item_did = str(item.get("did") or "")
            item_mac = normalize_mac(str(item.get("mac") or ""))
            if item_did == dev.did or (dev.mac and item_mac == dev.mac):
                copy_d = dict(item)
                if dev.pri_address > 0 and int(copy_d.get("pri_address") or 0) != dev.pri_address:
                    copy_d["pri_address"] = dev.pri_address
                    changed = True
                if dev_key_hex and copy_d.get("dev_key") != dev_key_hex:
                    copy_d["dev_key"] = dev_key_hex
                    changed = True
                if dev.restore_prefs and copy_d.get("restore_prefs") != dev.restore_prefs:
                    copy_d["restore_prefs"] = dict(dev.restore_prefs)
                    changed = True
                updated_devs.append(copy_d)
            else:
                updated_devs.append(item)
        if not changed:
            return
        target[CONF_DEVICES] = updated_devs
        self._suppress_reload = True
        try:
            update_config_entry_data(self.hass, self.entry, new_data, new_options)
        finally:
            self._suppress_reload = False

    @callback
    def _finalize_healed_device(
        self,
        dev: MeshDevice,
        *,
        old_pri: int = 0,
        path: str = "mesh_rebind",
        gateway: str = "",
        removed_orphans: Sequence[str] = (),
    ) -> None:
        if removed_orphans:
            self._cleanup_stale_device_registry(tuple(removed_orphans))
        self._persist_rebound_device_to_entry(dev)
        self._sync_rust_runtime()
        self._runtime_dirty = True
        self._schedule_runtime_save()
        self._recheck_node_identity_matches()
        self.self_healer.reset_mac_backoff(dev.mac)
        if self.auto_assign_room and not dev.room and not dev.is_group:
            self._schedule_room_assignment()
        self.self_healer.record_recovery(
            did=dev.did,
            mac=dev.mac,
            name=dev.name,
            path=path,
            gateway=gateway,
            old_pri=old_pri,
            new_pri=dev.pri_address,
        )
        _LOGGER.info(
            "BLE Mesh switch %s (%s) recovered after factory reset (0x%04X -> 0x%04X, path=%s)",
            dev.name or dev.did,
            dev.mac or dev.did,
            old_pri,
            dev.pri_address,
            path,
        )
        self._notify_listeners(did=dev.did, discover=True)
        self._schedule_restore_switch_settings(dev.did, delay_s=0.8)

    @callback
    def _observe_known_device_reset(
        self,
        mac: str,
        *,
        kind: str,
        pb_gatt: bool,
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
            _LOGGER.warning(
                "Detected factory-reset beacon from saved Mesh device %s (%s, kind=%s)",
                dev.name or dev.did,
                dev.mac,
                kind,
            )
            self._runtime_dirty = True
            self._schedule_runtime_save()
            self._notify_listeners(did=dev.did, discover=True)
            self._notify_hub_listeners()
        self._ensure_self_heal_watchdog()
        if self.auto_self_heal and self._running:
            self._schedule_self_heal(target_mac=dev.mac, pb_gatt=pb_gatt, delay_s=1.5)

    @callback
    def _schedule_self_heal(self, *, target_mac: str = "", pb_gatt: bool = False, delay_s: float = 1.5) -> None:
        if not self._running:
            return
        if self._self_heal_task is not None and not self._self_heal_task.done():
            return

        async def _debounced() -> None:
            try:
                await asyncio.sleep(max(0.05, float(delay_s)))
                if self._running:
                    await self.async_run_self_heal(target_mac=target_mac, pb_gatt=pb_gatt, force=False)
            except asyncio.CancelledError:
                return
            except Exception as exc:
                _LOGGER.debug("HA self-heal failed: %s", exc)
            finally:
                self._self_heal_task = None

        self._self_heal_task = self.hass.async_create_background_task(
            _debounced(),
            name=f"esphome_xiaomi_mesh_self_heal_{self.entry.entry_id}",
        )

    @callback
    def _schedule_restore_switch_settings(self, did: str, *, delay_s: float = 0.8) -> None:
        if not self._running or not did:
            return

        async def _runner() -> None:
            try:
                if delay_s > 0:
                    await asyncio.sleep(float(delay_s))
                if self._running:
                    await self._async_restore_healed_switch(did)
            except asyncio.CancelledError:
                return
            except Exception as exc:
                _LOGGER.debug("HA restore healed switch failed for %s: %s", did, exc)

        task = self.hass.async_create_background_task(
            _runner(),
            name=f"esphome_xiaomi_mesh_restore_{did}",
        )
        self._restore_tasks.add(task)
        task.add_done_callback(self._restore_tasks.discard)

    async def _async_restore_healed_switch(self, did: str) -> dict[str, Any]:
        """Restore saved Flex Mode (`凌动开关`) and `default-power-on-state` onto *did*."""
        dev = self.mesh.devices_by_did.get(did)
        if dev is None or not dev.saved or dev.is_group:
            self.self_healer.pop_frozen_prefs(did)
            return {"ok": False, "writes": 0}
        prefs = self.self_healer.peek_frozen_prefs(did) or dict(dev.restore_prefs)
        if dev.spec is None and (dev.model or dev.urn):
            self._attach_cached_spec(dev)
        if dev.spec is None and (dev.model or dev.urn):
            with contextlib.suppress(Exception):
                sp = await self.hass.async_add_executor_job(
                    lambda m=dev.model, u=dev.urn: self.spec_registry.fetch_spec(model=m, urn=u, timeout=6.0)
                )
                if sp is not None:
                    dev.spec = sp
        writes = build_restore_writes(prefs, dev.spec, dev.model)
        if not writes:
            self.self_healer.pop_frozen_prefs(did)
            self._runtime_dirty = True
            self._schedule_runtime_save()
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
                    ok_tx, _detail = await self.async_set_property_detailed(did, siid, piid, val)
                    if ok_tx:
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

        if prefs:
            dev.restore_prefs = dict(prefs)
            self._persist_rebound_device_to_entry(dev)
            self._runtime_dirty = True
            self._schedule_runtime_save()
        for item in reversed(self.self_healer.history):
            if item.get("did") == did:
                item["restored_flex"] = bool(item.get("restored_flex") or restored_flex)
                item["restored_power_on"] = bool(item.get("restored_power_on") or restored_pon)
                break
        if restored_flex or restored_pon:
            _LOGGER.info(
                "Restored post-reset settings for %s (flex=%s, power_on=%s)",
                dev.name or did,
                restored_flex,
                restored_pon,
            )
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
        """Run dual-path self-healing (`0x1827` PB-GATT and LAN Xiaomi gateway `miIO` UDP)."""
        async with self._self_heal_run_lock:
            norm_target = normalize_mac(target_mac) if target_mac else ""
            pb_healed: list[dict[str, Any]] = []
            sig_by_mac = {
                normalize_mac(k): v
                for k, v in self.all_nearby_unprov_sig.items()
                if normalize_mac(k)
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
                    prov = await self.async_provision_sig_device(
                        dev.mac,
                        pri_address=dev.pri_address if dev.pri_address > 0 else self.suggest_next_unicast_address(),
                        category=dev.category,
                    )
                    live_dev = self.mesh.devices_by_did.get(dev.did) or dev
                    self.self_healer.reset_mac_backoff(live_dev.mac)
                    new_pri = int(prov.get("pri_address") or live_dev.pri_address)
                    self.self_healer.record_recovery(
                        did=live_dev.did,
                        mac=live_dev.mac,
                        name=live_dev.name,
                        path="pb_gatt",
                        gateway="ha_pb_gatt",
                        old_pri=old_pri,
                        new_pri=new_pri,
                    )
                    await self._async_restore_healed_switch(live_dev.did)
                    pb_healed.append({"did": live_dev.did, "mac": live_dev.mac, "pri_address": new_pri})
                except Exception as exc:
                    _LOGGER.debug("HA PB-GATT self-heal failed for %s: %s", dev.mac, exc)

            gw_res: dict[str, Any] = {"ok": True, "scanned_gateways": 0, "matched_macs": [], "bound": []}
            if self._mesh_gateways:
                known_by_mac: dict[str, MeshDevice] = {}
                for dev in self.mesh.devices_by_did.values():
                    if not dev.saved or dev.is_group or not dev.mac:
                        continue
                    if norm_target and dev.mac != norm_target:
                        continue
                    if force or dev.factory_reset_pending or self.auto_self_heal:
                        known_by_mac[dev.mac] = dev
                if known_by_mac:
                    gw_res = await self.self_healer.async_scan_and_bind(
                        self._mesh_gateways,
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
                            _LOGGER.info(
                                "Re-bound reset switch %s (%s) via LAN Xiaomi gateway %s",
                                bdev.name or bdev.did,
                                bmac,
                                b.get("gateway_name") or b.get("gateway_ip"),
                            )
            self._notify_hub_listeners()
            return {
                "ok": True,
                "pb_gatt_healed": pb_healed,
                "gateway_bound": gw_res.get("bound", []),
                "scanned_gateways": int(gw_res.get("scanned_gateways", 0)),
                "history": list(self.self_healer.history),
            }

    def _has_pending_reset_devices(self) -> bool:
        return any(
            d.saved and not d.is_group and d.mac and d.factory_reset_pending
            for d in self.mesh.devices_by_did.values()
        )

    def _ensure_self_heal_watchdog(self) -> None:
        if not self._running or not self.auto_self_heal:
            return
        if not self._mesh_gateways and not self._has_pending_reset_devices():
            return
        if self._self_heal_watchdog_task is None or self._self_heal_watchdog_task.done():
            self._self_heal_watchdog_task = self.hass.async_create_background_task(
                self._self_heal_watchdog_loop(),
                name=f"esphome_xiaomi_mesh_self_heal_wd_{self.entry.entry_id}",
            )

    async def _self_heal_watchdog_loop(self) -> None:
        try:
            while self._running:
                interval = PENDING_WATCHDOG_INTERVAL_S if self._has_pending_reset_devices() else WATCHDOG_INTERVAL_S
                await asyncio.sleep(interval)
                if not self._running or not self.auto_self_heal:
                    continue
                if not self._mesh_gateways and not self._has_pending_reset_devices():
                    continue
                if not any(d.saved and not d.is_group and d.mac for d in self.mesh.devices_by_did.values()):
                    continue
                if (
                    not self._has_pending_reset_devices()
                    and not self.all_nearby_unprov_xiaomi
                    and not self.all_nearby_unprov_sig
                    and not self._unreachable_dids
                ):
                    continue
                with contextlib.suppress(Exception):
                    await self.async_run_self_heal(force=False)
        except asyncio.CancelledError:
            return

    async def async_provision_sig_device(
        self,
        mac: str,
        *,
        pri_address: int,
        category: str = "switch",
        name: str = "",
    ) -> dict:
        """Provision a standard SIG Mesh `0x1827` PB-GATT device via HA Bluetooth or direct `:6053` proxies."""
        if not self.mesh.keys_ready:
            raise ProvisioningError("Mesh NetKey / AppKey not configured")
        norm_mac = mac.strip().upper()
        if norm_mac in self.all_nearby_unprov_xiaomi and norm_mac not in self.all_nearby_unprov_sig:
            raise ProvisioningError(
                f"{norm_mac} is broadcasting Xiaomi proprietary 0xFE95 unprovisioned Mesh, "
                "not standard SIG 0x1827 PB-GATT; pair once in Mi Home then import NetKey/AppKey"
            )
        ble_dev = self._bt_ble_device_from_address(norm_mac, connectable=True)
        if ble_dev is None and norm_mac in self.nearby_unprov_sig:
            ble_dev = self.nearby_unprov_sig[norm_mac].get("device")

        existing_dev = self.mesh.devices_by_mac.get(norm_mac)
        existing_saved = (
            existing_dev if (existing_dev is not None and existing_dev.saved and not existing_dev.is_group) else None
        )

        def _resolve_addr(requested: int, num_elements: int) -> int:
            def _slot_available(addr_val: int) -> bool:
                if self.mesh.is_provisioner_address(addr_val):
                    return False
                occ = self.mesh.addr_to_dev.get(addr_val)
                if occ is None:
                    return True
                return existing_saved is not None and occ[0] is existing_saved

            if (
                validate_device_unicast_span(
                    requested,
                    num_elements,
                    controller_addr=self.mesh.unicast_address,
                )
                is None
                and all(_slot_available(requested + off) for off in range(num_elements))
            ):
                return requested
            return self.mesh.suggest_next_unicast_address(start=requested, ele_num=num_elements)

        if ble_dev is None and self.pool.running:
            res = await self.pool.provision_pb_gatt(
                norm_mac,
                pri_address=pri_address,
                resolve_address=_resolve_addr,
            )
        elif ble_dev is None:
            raise ProvisioningError(
                f"BLE device {norm_mac} not currently visible via HA Bluetooth or direct ESPHome proxies"
            )
        else:
            async with self._prov_lock:
                self._provisioning = True
                try:
                    q: asyncio.Queue[bytes] = asyncio.Queue(maxsize=32)

                    def _on_prov_disc(_cl) -> None:
                        def _sig() -> None:
                            with contextlib.suppress(asyncio.QueueFull):
                                q.put_nowait(b"")

                        self.hass.loop.call_soon_threadsafe(_sig)

                    client = await bleak_retry_connector.establish_connection(
                        _BleakClientCls,
                        ble_dev,
                        f"sig_prov_{norm_mac}",
                        disconnected_callback=_on_prov_disc,
                    )
                    try:
                        asm = make_prov_sar_assembler()

                        def _on_prov_notify(_sender, data: bytearray) -> None:
                            assembled = asm.feed(bytes(data))
                            if assembled is not None and assembled[0] == PROXY_MSG_PROV:
                                def _put(item: bytes = assembled[1]) -> None:
                                    with contextlib.suppress(asyncio.QueueFull):
                                        q.put_nowait(item)

                                self.hass.loop.call_soon_threadsafe(_put)

                        await asyncio.wait_for(
                            client.start_notify(GATT_PROV_DATA_OUT_UUID, _on_prov_notify),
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
                            net_key=self.mesh.net_key,
                            iv_index=self.mesh.iv_index,
                            pri_address=pri_address,
                            flags=0x02 if self.mesh.iv_update_in_progress else 0x00,
                            resolve_address=_resolve_addr,
                        )
                        res = await prov.run(_write_pdu, _recv_pdu)
                    finally:
                        with contextlib.suppress(BaseException):
                            await finish_cleanup(self._safe_disconnect_client(client), grace=_DISCONNECT_TIMEOUT_S)
                finally:
                    self._provisioning = False

        self.nearby_unprov_sig.pop(norm_mac, None)
        self.mesh.purge_replay_cache_for_addrs(range(res.pri_address, res.pri_address + res.ele_num))
        dev_key_hex = res.device_key.hex()
        if existing_saved is not None:
            if existing_saved.pri_address != res.pri_address:
                self.mesh.rebind_device_unicast_in_place(existing_saved, res.pri_address)
            self.mesh.clear_device_factory_reset(existing_saved)
            existing_saved.dev_key = dev_key_hex
            existing_saved.ele_num = res.ele_num
            if name:
                existing_saved.name = name
            prov_dev = existing_saved
        else:
            prov_did = f"mesh_{res.pri_address:04x}"
            prov_dev = MeshDevice(
                did=prov_did,
                name=name or f"SIG Mesh 0x{res.pri_address:04X}",
                mac=norm_mac,
                pri_address=res.pri_address,
                ele_num=res.ele_num,
                category=category,
                proto="auto",
                dev_key=dev_key_hex,
                saved=True,
            )
            self.mesh.register_device(prov_dev)
        self.mesh.set_device_key(res.pri_address, res.device_key)
        # Immediately persist provisional device record + DeviceKey + recovery marker BEFORE optional config
        self._persist_provisioned_device_to_entry(
            prov_dev,
            dev_key_hex=dev_key_hex,
            provisioning_pending=True,
        )
        self._runtime_dirty = True
        await self.async_save_runtime_state(fsync=True)
        self._sync_rust_runtime()

        inferred_cat = category
        ele_num = res.ele_num
        configured = False
        if await self.async_ensure_gatt_connected(timeout=10.0, prefer_mac=norm_mac):
            async def _cfg_send(pdus: list[bytes]) -> bool:
                ok, _ = await self._send_any_mesh_pdus(pdus, prefer_mac=norm_mac, allow_on_demand=False)
                return ok

            host_mod = sys.modules.get(self.__class__.__module__)
            cfg_fn = getattr(host_mod, "configure_provisioned_node", configure_provisioned_node)
            cfg = await cfg_fn(
                self.mesh,
                pri_address=res.pri_address,
                dev_key=res.device_key,
                ele_num=res.ele_num,
                category=category,
                send_pdus=_cfg_send,
                wait_event=self._wait_mesh_event,
            )
            self._schedule_runtime_save(force=True)
            configured = bool(cfg.get("configured"))
            inferred_cat = str(cfg.get("inferred_category") or category)
            ele_num = int(cfg.get("ele_num") or res.ele_num)

        if configured:
            prov_dev.category = inferred_cat
            prov_dev.ele_num = ele_num
            self._persist_provisioned_device_to_entry(
                prov_dev,
                dev_key_hex=dev_key_hex,
                provisioning_pending=False,
            )
            self._runtime_dirty = True
            await self.async_save_runtime_state(fsync=True)

        return {
            "did": prov_dev.did,
            "pri_address": res.pri_address,
            "ele_num": ele_num,
            "dev_key": dev_key_hex,
            "category": inferred_cat,
            "configured": configured,
        }
