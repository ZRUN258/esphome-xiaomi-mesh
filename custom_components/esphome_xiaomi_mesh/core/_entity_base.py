"""Shared entity base mixins, platform discovery, DeviceInfo, state-restore, and ConfigEntry helpers."""
from __future__ import annotations

import asyncio
import math
import time
from collections.abc import Callable, Iterator, Sequence
from typing import TYPE_CHECKING, Any, TypeVar

from homeassistant.config_entries import ConfigEntry
from homeassistant.const import EntityCategory
from homeassistant.core import HomeAssistant, callback
from homeassistant.helpers.device_registry import DeviceInfo
from homeassistant.helpers.entity_platform import AddConfigEntryEntitiesCallback

from ..const import CONF_DEVICES, CONF_MIBEACON_DEVICES, DOMAIN
from ..mesh import MeshDevice, MiotSpecProperty, infer_brand_manufacturer
from ._native_loader import load_native

if TYPE_CHECKING:
    from .coordinator import XiaomiMeshCoordinator

_K = TypeVar("_K")
_UNSET = object()
_NUMERIC_SENSOR_COALESCE_S = 2.0
_DIAG_SENSOR_COALESCE_S = 5.0
_TELEMETRY_DEADBAND_WINDOW_S = 60.0
_NATIVE_SUPPRESS_JITTER = getattr(load_native(), "should_suppress_jitter", None)


def typed_state_snapshot(available: bool, value: Any) -> Any:
    """Return a type-strict immutable snapshot `(available, type, value)` for state dedup."""
    if isinstance(value, str) and len(value) == 255 and value.endswith("..."):
        return _UNSET
    return (bool(available), type(value), value)


def is_group_device(dev: MeshDevice) -> bool:
    """Return True when `dev` targets a SIG Mesh group multicast address (`0xC000..0xFEFF`)."""
    return bool(dev.is_group or (0xC000 <= int(dev.pri_address or 0) <= 0xFEFF))


def entity_unique_id(coordinator: Any, suffix: str) -> str:
    """Return a config-entry-scoped entity unique_id (`<domain>_<entry_id>_<suffix>`)."""
    entry = getattr(coordinator, "entry", None)
    entry_id = str(getattr(entry, "entry_id", "") or getattr(coordinator, "entry_id", "") or "").strip()
    if entry_id:
        return f"{DOMAIN}_{entry_id}_{suffix}"
    return f"{DOMAIN}_{suffix}"


def hub_device_info(entry_id: str) -> DeviceInfo:
    """Build Home Assistant `DeviceInfo` for the integration hub diagnostics device."""
    return DeviceInfo(
        identifiers={(DOMAIN, f"hub_{entry_id}")},
        name="ESPHome Xiaomi BLE Mesh",
        manufacturer="ESPHome Xiaomi Mesh",
        model="BLE Mesh Bridge",
    )


def mesh_device_info(dev: MeshDevice, *, default_model: str | None = None) -> DeviceInfo:
    """Build Home Assistant `DeviceInfo` for a BLE Mesh device."""
    kwargs: dict[str, Any] = {
        "identifiers": {(DOMAIN, dev.did)},
        "name": dev.name or dev.did,
        "manufacturer": infer_brand_manufacturer(
            dev.model, protocol=dev.proto or dev.learned_proto, is_group=dev.is_group
        ),
        "model": dev.model or default_model or f"BLE Mesh ({dev.category})",
    }
    if dev.room and not dev.is_group:
        kwargs["suggested_area"] = dev.room
    return DeviceInfo(**kwargs)


def mibeacon_device_info(
    mac: str,
    dev_name: str,
    *,
    model: str = "",
    suggested_area: str = "",
) -> DeviceInfo:
    """Build Home Assistant `DeviceInfo` for a passive BLE / MiBeacon device."""
    kwargs: dict[str, Any] = {
        "identifiers": {(DOMAIN, f"ble_{mac.replace(':', '').lower()}")},
        "name": dev_name,
        "manufacturer": infer_brand_manufacturer(model, protocol="mibeacon"),
        "model": model or "BLE Passive Sensor",
    }
    if suggested_area:
        kwargs["suggested_area"] = suggested_area
    return DeviceInfo(**kwargs)


def parse_restored_number(raw_state: str) -> int | float | str:
    """Parse a restored numeric sensor state string back to `int`, `float`, or raw `str`."""
    try:
        fval = float(raw_state)
        return int(fval) if fval.is_integer() and "." not in raw_state else fval
    except ValueError:
        return raw_state


def prune_unexposed_keys(
    coordinator: XiaomiMeshCoordinator,
    created: set[_K],
    get_did: Callable[[_K], str],
) -> None:
    """Discard tracked entity keys whose backing Mesh device was removed or unexposed."""
    for key in list(created):
        dev_cur = coordinator.mesh.devices_by_did.get(get_did(key))
        if dev_cur is None or not coordinator.is_device_exposed(dev_cur):
            created.discard(key)


def strip_device_identifiers_from_config(
    cfg: dict[str, Any],
    mesh_dids: set[str],
    mibeacon_ids: set[str],
) -> dict[str, Any]:
    """Return a shallow copy of a ConfigEntry data/options dict with deleted devices removed."""
    out = dict(cfg)
    if mesh_dids and isinstance(out.get(CONF_DEVICES), list):
        out[CONF_DEVICES] = [
            d
            for d in out[CONF_DEVICES]
            if not (isinstance(d, dict) and str(d.get("did") or "") in mesh_dids)
        ]
    if mibeacon_ids and isinstance(out.get(CONF_MIBEACON_DEVICES), list):
        out[CONF_MIBEACON_DEVICES] = [
            d
            for d in out[CONF_MIBEACON_DEVICES]
            if not (
                isinstance(d, dict)
                and (
                    str(d.get("did") or "").lower() in mibeacon_ids
                    or f"ble_{str(d.get('mac') or '').replace(':', '').lower()}" in mibeacon_ids
                )
            )
        ]
    return out


def update_config_entry_data(
    hass: HomeAssistant,
    entry: ConfigEntry[Any],
    data: dict[str, Any],
    options: dict[str, Any],
) -> None:
    """Update ConfigEntry `data` and `options` through Home Assistant's native API."""
    hass.config_entries.async_update_entry(entry, data=data, options=options)


def entity_category_from_spec(prop: MiotSpecProperty) -> EntityCategory | None:
    """Map a `MiotSpecProperty`'s category metadata to Home Assistant `EntityCategory`."""
    cat = getattr(prop, "entity_category", "")
    if cat == "config":
        return EntityCategory.CONFIG
    if cat == "diagnostic":
        return EntityCategory.DIAGNOSTIC
    return EntityCategory.CONFIG if prop.is_config else None


def iter_spec_properties(
    coordinator: XiaomiMeshCoordinator,
    entity_kind: str,
) -> Iterator[tuple[MeshDevice, MiotSpecProperty]]:
    """Yield `(device, spec_property)` pairs for all exposed devices matching `entity_kind`."""
    for dev in list(coordinator.mesh.devices_by_did.values()):
        if not coordinator.is_device_exposed(dev) or dev.spec is None:
            continue
        for prop in dev.spec.extended_properties:
            if prop.entity_kind == entity_kind:
                yield dev, prop


def register_coordinator_listener(
    coordinator: XiaomiMeshCoordinator,
    cb: Callable[[], None],
    *,
    did: str | None = None,
    mac: str | None = None,
) -> Callable[[], None]:
    """Subscribe to coordinator updates with optional `did`/`mac` filtering."""
    if did is not None or mac is not None:
        return coordinator.async_add_listener(cb, did=did, mac=mac)
    return coordinator.async_add_listener(cb)


def async_setup_mesh_platform(
    entry: ConfigEntry[Any],
    async_add_entities: AddConfigEntryEntitiesCallback,
    collect_new: Callable[[], Sequence[Any]],
    *,
    initial_entities: Sequence[Any] = (),
) -> None:
    """Register initial and dynamically discovered platform entities with cleanup on unload."""
    coordinator = entry.runtime_data
    first = list(initial_entities)
    first.extend(collect_new())
    if first:
        async_add_entities(first)

    @callback
    def _on_discover() -> None:
        added = collect_new()
        if added:
            async_add_entities(added)

    entry.async_on_unload(coordinator.async_add_discovery_listener(_on_discover))


def collect_new_spec_entities(
    coordinator: XiaomiMeshCoordinator,
    entity_kind: str,
    created: set[tuple[str, int, int]],
    factory: Callable[[XiaomiMeshCoordinator, MeshDevice, MiotSpecProperty], Any],
) -> list[Any]:
    """Prune unexposed keys and instantiate newly discovered MIoT-Spec entities of `entity_kind`."""
    prune_unexposed_keys(coordinator, created, lambda k: k[0])
    new_entities: list[Any] = []
    for dev, prop in iter_spec_properties(coordinator, entity_kind):
        key = (dev.did, prop.siid, prop.piid)
        if key in created:
            continue
        created.add(key)
        new_entities.append(factory(coordinator, dev, prop))
    return new_entities


class _CoalescedEntityMixin:
    """Shared listener snapshot-diff and numeric state-write coalescing."""

    _coalesce_window_s: float = 0.0
    _last_snapshot: Any = _UNSET
    _last_emitted_snap: Any = _UNSET
    _coalesce_handle: asyncio.TimerHandle | None = None
    _last_write_ts: float | None = None
    _removed: bool = False

    def _can_write_state(self) -> bool:
        """Return False once the entity is removed, aborted, detached, or disabled."""
        if getattr(self, "_removed", False) or (
            hasattr(self, "hass") and getattr(self, "hass", None) is None
        ):
            return False
        if getattr(self, "enabled", True) is False:
            return False
        reg_entry = getattr(self, "registry_entry", None)
        if reg_entry is not None and (
            getattr(reg_entry, "disabled", False)
            or getattr(reg_entry, "disabled_by", None) is not None
        ):
            return False
        return True

    async def async_will_remove_from_hass(self) -> None:
        self._removed = True
        self._cancel_coalesce()
        parent = getattr(super(), "async_will_remove_from_hass", None)
        if callable(parent):
            res = parent()
            if asyncio.iscoroutine(res):
                await res

    @callback
    def add_to_platform_abort(self) -> None:
        self._removed = True
        self._cancel_coalesce()
        parent = getattr(super(), "add_to_platform_abort", None)
        if callable(parent):
            parent()

    def _state_snapshot(self) -> Any:
        """Return an immutable snapshot token to skip redundant `async_write_ha_state` calls."""
        return _UNSET

    def _cancel_coalesce(self) -> None:
        handle = getattr(self, "_coalesce_handle", None)
        if handle is not None:
            handle.cancel()
            self._coalesce_handle = None

    def _emit_state_now(self, snap: Any) -> None:
        self._cancel_coalesce()
        if not self._can_write_state():
            return
        self._last_write_ts = time.monotonic()
        self._last_emitted_snap = snap
        self.async_write_ha_state()  # type: ignore[attr-defined]

    def _flush_coalesced_write(self) -> None:
        self._coalesce_handle = None
        if not self._can_write_state() or getattr(self, "hass", None) is None:
            return
        snap = self._state_snapshot()
        self._last_snapshot = snap
        if snap is not _UNSET and snap == self._last_emitted_snap:
            return
        self._last_write_ts = time.monotonic()
        self._last_emitted_snap = snap
        self.async_write_ha_state()  # type: ignore[attr-defined]

    @callback
    def _handle_coordinator_update(self) -> None:
        if not self._can_write_state():
            return
        snap = self._state_snapshot()
        if snap is not _UNSET and snap == self._last_snapshot:
            return
        prev_snap = self._last_snapshot
        self._last_snapshot = snap

        window = self._coalesce_window_s
        last_ts = getattr(self, "_last_write_ts", None)
        if (
            window <= 0.0
            or last_ts is None
            or prev_snap is _UNSET
            or snap is _UNSET
            or not isinstance(snap, tuple)
            or len(snap) != 3
            or not isinstance(prev_snap, tuple)
            or len(prev_snap) != 3
            or snap[0] != prev_snap[0]
            or snap[2] is None
            or prev_snap[2] is None
            or not (isinstance(snap[2], (int, float)) and not isinstance(snap[2], bool))
        ):
            self._emit_state_now(snap)
            return

        now = time.monotonic()
        elapsed = now - last_ts
        emitted_snap = getattr(self, "_last_emitted_snap", _UNSET)
        if (
            _NATIVE_SUPPRESS_JITTER is not None
            and getattr(self, "_coalesce_handle", None) is None
            and elapsed < _TELEMETRY_DEADBAND_WINDOW_S
            and isinstance(emitted_snap, tuple)
            and len(emitted_snap) == 3
            and emitted_snap[0] == snap[0]
            and isinstance(emitted_snap[2], (int, float))
            and not isinstance(emitted_snap[2], bool)
        ):
            raw_dc = getattr(self, "device_class", None) or getattr(
                getattr(self, "entity_description", None), "device_class", None
            )
            dc_str = str(getattr(raw_dc, "value", raw_dc) or "").strip().lower()
            prev_f = float(emitted_snap[2])
            new_f = float(snap[2])
            if (
                dc_str
                and math.isfinite(prev_f)
                and math.isfinite(new_f)
                and _NATIVE_SUPPRESS_JITTER(dc_str, prev_f, new_f, elapsed, _TELEMETRY_DEADBAND_WINDOW_S)
            ):
                return
        if elapsed >= window:
            self._emit_state_now(snap)
            return
        if getattr(self, "_coalesce_handle", None) is None:
            loop = getattr(getattr(self, "hass", None), "loop", None)
            call_later = getattr(loop, "call_later", None)
            if callable(call_later):
                self._coalesce_handle = call_later(
                    max(0.0, window - elapsed),
                    self._flush_coalesced_write,
                )
            else:
                self._emit_state_now(snap)


class XiaomiMeshEntityMixin(_CoalescedEntityMixin):
    """Shared device lookup, availability, targeted listener, and snapshot-diff update logic."""

    _attr_has_entity_name = True
    _attr_should_poll = False
    _unrecorded_attributes = frozenset(
        {"rssi", "seq", "nearest_proxy", "proxy_rssi", "last_seen", "adv_count"}
    )

    _coordinator: XiaomiMeshCoordinator
    _did: str

    @property
    def _dev(self) -> MeshDevice | None:
        return self._coordinator.mesh.devices_by_did.get(self._did)

    @property
    def available(self) -> bool:
        dev = self._dev
        offline_auth = getattr(self._coordinator, "is_device_offline_authoritative", None)
        return (
            dev is not None
            and not dev.factory_reset_pending
            and self._coordinator.is_device_exposed(dev)
            and not (callable(offline_auth) and bool(offline_auth(self._did)))
        )

    def _subscribe_mesh_updates(self) -> None:
        self._removed = False
        snap = self._state_snapshot()
        self._last_snapshot = snap
        self._last_emitted_snap = snap
        self.async_on_remove(self._cancel_coalesce)  # type: ignore[attr-defined]
        self.async_on_remove(  # type: ignore[attr-defined]
            register_coordinator_listener(
                self._coordinator,
                self._handle_coordinator_update,
                did=self._did,
            )
        )


class XiaomiMiBeaconEntityMixin(_CoalescedEntityMixin):
    """Shared availability, targeted MAC listener, and snapshot-diff logic for MiBeacon entities."""

    _attr_has_entity_name = True
    _attr_should_poll = False
    _unrecorded_attributes = frozenset(
        {"rssi", "seq", "nearest_proxy", "proxy_rssi", "last_seen", "adv_count"}
    )

    _coordinator: XiaomiMeshCoordinator
    _mac: str

    @property
    def available(self) -> bool:
        return self._mac in self._coordinator.mibeacon_keys

    def _subscribe_mibeacon_updates(self) -> None:
        self._removed = False
        snap = self._state_snapshot()
        self._last_snapshot = snap
        self._last_emitted_snap = snap
        self.async_on_remove(self._cancel_coalesce)  # type: ignore[attr-defined]
        self.async_on_remove(  # type: ignore[attr-defined]
            register_coordinator_listener(
                self._coordinator,
                self._handle_coordinator_update,
                mac=self._mac,
            )
        )
