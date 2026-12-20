"""Native Home Assistant integration for Xiaomi BLE Mesh 1.0/2.0 & MiBeacon via ESPHome proxies."""
from __future__ import annotations

import asyncio
import contextlib
import logging
from typing import Any

from homeassistant.const import EVENT_HOMEASSISTANT_STOP, STATE_UNAVAILABLE, STATE_UNKNOWN
from homeassistant.core import Event, HomeAssistant, ServiceCall
from homeassistant.exceptions import HomeAssistantError
from homeassistant.helpers import (
    config_validation as cv,
    device_registry as dr,
    entity_registry as er,
    restore_state,
)
from homeassistant.helpers.storage import Store
import voluptuous as vol

from .const import DOMAIN, PLATFORMS, SERVICE_SEND_GROUP_COMMAND
from .core import (
    MeshSeqJournal,
    RUNTIME_STORE_VERSION,
    XiaomiMeshConfigEntry,
    XiaomiMeshCoordinator,
    runtime_store_key,
    strip_device_identifiers_from_config,
    update_config_entry_data,
)

CONFIG_SCHEMA = cv.config_entry_only_config_schema(DOMAIN)
_LOGGER = logging.getLogger(__name__)

_LEGACY_UNCONDITIONAL_MIBEACON_KEYS: frozenset[str] = frozenset(
    {
        "temperature",
        "humidity",
        "battery",
        "illuminance",
        "no_motion_seconds",
        "action",
        "occupancy",
        "opening",
        "light",
        "moisture",
        "smoke",
        "gas",
    }
)


async def _async_migrate_legacy_mibeacon_entities(
    hass: HomeAssistant,
    entry: XiaomiMeshConfigEntry,
    coordinator: XiaomiMeshCoordinator,
) -> None:
    """Seed observed MiBeacon keys and prune unused legacy `unknown` entities once."""
    if coordinator._mibeacon_dynamic_migrated:
        return
    try:
        ent_reg = er.async_get(hass)
    except Exception:
        return
    flat_to_mac = {mac.replace(":", "").lower(): mac for mac in coordinator.mibeacon_keys}
    if not flat_to_mac:
        coordinator._mibeacon_dynamic_migrated = True
        coordinator._runtime_dirty = True
        await coordinator.async_save_runtime_state()
        return

    try:
        rs_data = restore_state.async_get(hass)
    except Exception:
        rs_data = None

    uid_prefix = f"{DOMAIN}_"
    for ent_entry in list(er.async_entries_for_config_entry(ent_reg, entry.entry_id)):
        uid = str(ent_entry.unique_id or "")
        if not uid.startswith(uid_prefix):
            continue
        rest = uid[len(uid_prefix) :]
        if len(rest) <= 13 or rest[12] != "_":
            continue
        mac_flat = rest[:12].lower()
        key = rest[13:]
        if mac_flat not in flat_to_mac or key not in _LEGACY_UNCONDITIONAL_MIBEACON_KEYS:
            continue
        mac = flat_to_mac[mac_flat]
        has_real = coordinator.mibeacon_has_key(mac, key)
        if not has_real:
            st = hass.states.get(ent_entry.entity_id)
            if st is not None and str(st.state) not in (STATE_UNKNOWN, STATE_UNAVAILABLE, ""):
                has_real = True
        if not has_real and rs_data is not None:
            stored_st = rs_data.async_get_stored_state(ent_entry.entity_id)
            st_obj = stored_st.state if stored_st is not None else None
            if st_obj is not None and str(st_obj.state) not in (
                STATE_UNKNOWN,
                STATE_UNAVAILABLE,
                "",
            ):
                has_real = True
        if not has_real and (ent_entry.name is not None or ent_entry.icon is not None):
            has_real = True
        if has_real:
            coordinator.mibeacon_seen_keys.setdefault(mac, set()).add(key)
        else:
            ent_reg.async_remove(ent_entry.entity_id)

    coordinator._mibeacon_dynamic_migrated = True
    coordinator._runtime_dirty = True
    await coordinator.async_save_runtime_state()


async def _async_migrate_scoped_entity_unique_ids(
    hass: HomeAssistant,
    entry: XiaomiMeshConfigEntry,
) -> None:
    """Migrate legacy unscoped entity unique_ids to `<domain>_<entry_id>_<suffix>` in place."""
    try:
        ent_reg = er.async_get(hass)
    except Exception:
        return
    legacy_prefix = f"{DOMAIN}_"
    scoped_prefix = f"{DOMAIN}_{entry.entry_id}_"
    for ent_entry in list(er.async_entries_for_config_entry(ent_reg, entry.entry_id)):
        uid = str(ent_entry.unique_id or "")
        if not uid.startswith(legacy_prefix) or uid.startswith(scoped_prefix):
            continue
        suffix = uid[len(legacy_prefix) :]
        if not suffix:
            continue
        new_uid = f"{scoped_prefix}{suffix}"
        ent_domain = str(getattr(ent_entry, "domain", "") or "")
        if not ent_domain and "." in str(getattr(ent_entry, "entity_id", "")):
            ent_domain = str(ent_entry.entity_id).split(".", 1)[0]
        if ent_domain:
            existing_eid = ent_reg.async_get_entity_id(ent_domain, DOMAIN, new_uid)
            if existing_eid is not None and existing_eid != ent_entry.entity_id:
                _LOGGER.warning(
                    "Skipping unique_id migration for %s: %s already belongs to %s",
                    ent_entry.entity_id,
                    new_uid,
                    existing_eid,
                )
                continue
        ent_reg.async_update_entity(ent_entry.entity_id, new_unique_id=new_uid)


def _vol_invalid(msg: str) -> Exception:
    return vol.Invalid(msg)


def _parse_group_address(raw: object) -> int:
    if isinstance(raw, int) and not isinstance(raw, bool):
        val = raw
    elif isinstance(raw, str):
        s = raw.strip().lower()
        if not s:
            raise _vol_invalid("group_address is required")
        try:
            if s.startswith("0x") or any(ch in s for ch in "abcdef"):
                val = int(s, 16)
            else:
                val = int(s, 10)
        except ValueError as exc:
            raise _vol_invalid(f"Invalid group_address: {raw!r}") from exc
    else:
        raise _vol_invalid(f"Invalid group_address: {raw!r}")
    if not (0xC000 <= val <= 0xFEFF):
        raise _vol_invalid(f"group_address 0x{val:04X} out of valid Mesh group range 0xC000..0xFEFF")
    return val


def _parse_int_range(raw: object, *, name: str, lo: int, hi: int) -> int:
    if isinstance(raw, bool):
        raise _vol_invalid(f"{name} must be an integer between {lo} and {hi}")
    try:
        val = int(raw)  # type: ignore[arg-type]
    except (ValueError, TypeError) as exc:
        raise _vol_invalid(f"{name} must be an integer between {lo} and {hi}") from exc
    if not (lo <= val <= hi):
        raise _vol_invalid(f"{name} must be between {lo} and {hi}")
    return val


def _parse_siid(raw: object) -> int:
    return _parse_int_range(raw, name="siid", lo=1, hi=255)


def _parse_piid(raw: object) -> int:
    return _parse_int_range(raw, name="piid", lo=1, hi=255)


def _parse_brightness_pct(raw: object) -> int:
    return _parse_int_range(raw, name="brightness_pct", lo=1, hi=100)


def _parse_color_temp_k(raw: object) -> int:
    return _parse_int_range(raw, name="color_temp_k", lo=2000, hi=7000)


def _parse_rgb_color(raw: object) -> tuple[int, int, int]:
    if isinstance(raw, str):
        s = raw.strip()
        if s.startswith("#") and len(s) == 7:
            try:
                val = int(s[1:], 16)
                return ((val >> 16) & 0xFF, (val >> 8) & 0xFF, val & 0xFF)
            except ValueError as exc:
                raise _vol_invalid(f"Invalid rgb_color: {raw!r}") from exc
    if not isinstance(raw, (list, tuple)) or len(raw) != 3:
        raise _vol_invalid(f"rgb_color must be a [r, g, b] list of 3 integers 0..255: {raw!r}")
    return (
        _parse_int_range(raw[0], name="rgb_color[0]", lo=0, hi=255),
        _parse_int_range(raw[1], name="rgb_color[1]", lo=0, hi=255),
        _parse_int_range(raw[2], name="rgb_color[2]", lo=0, hi=255),
    )


def _parse_optional_bool(raw: object) -> bool:
    if isinstance(raw, bool):
        return raw
    if isinstance(raw, (int, float)) and not isinstance(raw, bool):
        return raw != 0
    if isinstance(raw, str):
        s = raw.strip().lower()
        if s in ("true", "1", "on", "yes"):
            return True
        if s in ("false", "0", "off", "no"):
            return False
    raise _vol_invalid(f"Invalid boolean value: {raw!r}")


_SEND_GROUP_COMMAND_SCHEMA = vol.Schema(
    {
        vol.Required("group_address"): _parse_group_address,
        vol.Optional("siid", default=2): _parse_siid,
        vol.Optional("piid", default=1): _parse_piid,
        vol.Optional("value"): object,
        vol.Optional("on"): _parse_optional_bool,
        vol.Optional("brightness_pct"): _parse_brightness_pct,
        vol.Optional("color_temp_k"): _parse_color_temp_k,
        vol.Optional("rgb_color"): _parse_rgb_color,
        vol.Optional("entry_id"): str,
    }
)


def _resolve_coordinator(hass: HomeAssistant, entry_id: str | None) -> XiaomiMeshCoordinator:
    loaded = hass.config_entries.async_loaded_entries(DOMAIN)
    if entry_id:
        for loaded_entry in loaded:
            rt = getattr(loaded_entry, "runtime_data", None)
            if loaded_entry.entry_id == entry_id and rt is not None:
                return rt
        raise HomeAssistantError(f"ESPHome Xiaomi BLE Mesh entry {entry_id!r} is not loaded")
    for loaded_entry in loaded:
        rt = getattr(loaded_entry, "runtime_data", None)
        if rt is not None:
            return rt
    raise HomeAssistantError("No active ESPHome Xiaomi BLE Mesh integration entry is loaded")


def _async_register_services(hass: HomeAssistant) -> None:
    if hass.services.has_service(DOMAIN, SERVICE_SEND_GROUP_COMMAND):
        return

    async def _async_handle_send_group_command(call: ServiceCall) -> None:
        data = call.data
        group_addr = _parse_group_address(data.get("group_address"))
        siid = _parse_siid(data.get("siid", 2))
        piid = _parse_piid(data.get("piid", 1))
        raw_on = data.get("on")
        onoff = _parse_optional_bool(raw_on) if raw_on is not None else None
        raw_bri = data.get("brightness_pct")
        brightness_pct = _parse_brightness_pct(raw_bri) if raw_bri is not None else None
        raw_ct = data.get("color_temp_k")
        color_temp_k = _parse_color_temp_k(raw_ct) if raw_ct is not None else None
        raw_rgb = data.get("rgb_color")
        rgb_color = _parse_rgb_color(raw_rgb) if raw_rgb is not None else None
        entry_id_raw = str(data.get("entry_id") or "").strip() or None
        value: Any = (
            data["value"]
            if ("value" in data and data["value"] is not None)
            else (onoff if onoff is not None else True)
        )

        coordinator = _resolve_coordinator(hass, entry_id_raw)
        extra_kwargs: dict[str, Any] = {}
        if rgb_color is not None:
            extra_kwargs["rgb_color"] = rgb_color
        ok = await coordinator.async_send_group_command(
            group_addr,
            siid=siid,
            piid=piid,
            value=value,
            onoff=onoff,
            brightness_pct=brightness_pct,
            color_temp_k=color_temp_k,
            **extra_kwargs,
        )
        if not ok:
            raise HomeAssistantError(f"Failed to send Mesh group command to 0x{group_addr:04X}")

    hass.services.async_register(
        DOMAIN,
        SERVICE_SEND_GROUP_COMMAND,
        _async_handle_send_group_command,
        schema=_SEND_GROUP_COMMAND_SCHEMA,
    )


async def async_setup_entry(hass: HomeAssistant, entry: XiaomiMeshConfigEntry) -> bool:
    """Set up ESPHome Xiaomi BLE Mesh from a config entry."""
    coordinator = XiaomiMeshCoordinator(hass, entry)
    try:
        await coordinator.async_start()
        await _async_migrate_legacy_mibeacon_entities(hass, entry, coordinator)
        await _async_migrate_scoped_entity_unique_ids(hass, entry)
        entry.runtime_data = coordinator

        async def _on_ha_stop(_event: Event) -> None:
            await coordinator.async_stop()

        entry.async_on_unload(hass.bus.async_listen_once(EVENT_HOMEASSISTANT_STOP, _on_ha_stop))
        await hass.config_entries.async_forward_entry_setups(entry, PLATFORMS)
    except BaseException:
        with contextlib.suppress(BaseException):
            await coordinator.async_stop()
        if getattr(entry, "runtime_data", None) is coordinator:
            entry.runtime_data = None
        raise
    _async_register_services(hass)
    entry.async_on_unload(entry.add_update_listener(_async_update_listener))
    return True


_RELOAD_LOCKS: dict[str, asyncio.Lock] = {}


async def _async_update_listener(hass: HomeAssistant, entry: XiaomiMeshConfigEntry) -> None:
    lock = _RELOAD_LOCKS.setdefault(entry.entry_id, asyncio.Lock())
    async with lock:
        coordinator = getattr(entry, "runtime_data", None)
        if coordinator is not None and coordinator._suppress_reload:
            return
        await hass.config_entries.async_reload(entry.entry_id)


async def async_unload_entry(hass: HomeAssistant, entry: XiaomiMeshConfigEntry) -> bool:
    """Unload a config entry."""
    unload_ok = await hass.config_entries.async_unload_platforms(entry, PLATFORMS)
    if unload_ok:
        coordinator = getattr(entry, "runtime_data", None)
        if coordinator is not None:
            await coordinator.async_stop()
        entry.runtime_data = None
        remaining = [
            loaded_entry
            for loaded_entry in hass.config_entries.async_loaded_entries(DOMAIN)
            if loaded_entry.entry_id != entry.entry_id
        ]
        if not remaining and hass.services.has_service(DOMAIN, SERVICE_SEND_GROUP_COMMAND):
            hass.services.async_remove(DOMAIN, SERVICE_SEND_GROUP_COMMAND)
    return unload_ok


async def async_remove_entry(hass: HomeAssistant, entry: XiaomiMeshConfigEntry) -> None:
    """Clean up runtime storage when the integration entry is deleted."""
    _RELOAD_LOCKS.pop(entry.entry_id, None)
    key = runtime_store_key(entry.entry_id)
    store: Store[dict] = Store(hass, RUNTIME_STORE_VERSION, key)
    await store.async_remove()
    await MeshSeqJournal(hass, key).async_remove()


async def async_remove_config_entry_device(
    hass: HomeAssistant,
    config_entry: XiaomiMeshConfigEntry,
    device_entry: dr.DeviceEntry,
) -> bool:
    """Remove a Mesh or MiBeacon device cleanly when deleted from the HA Device Registry."""
    idents = {ident for domain, ident in device_entry.identifiers if domain == DOMAIN and ident}
    coordinator = getattr(config_entry, "runtime_data", None)
    if coordinator is not None:
        if idents:
            await coordinator.async_remove_device_identifiers(idents)
        return True

    if idents:
        mesh_dids = {x for x in idents if not x.startswith("ble_")}
        mibeacon_ids = {x.lower() for x in idents if x.startswith("ble_")}
        new_data = strip_device_identifiers_from_config(dict(config_entry.data), mesh_dids, mibeacon_ids)
        new_opts = strip_device_identifiers_from_config(dict(config_entry.options), mesh_dids, mibeacon_ids)
        update_config_entry_data(hass, config_entry, new_data, new_opts)
    return True
