"""Number entities for MIoT-Spec numeric settings (indicator brightness, radar distance, timers, etc.)."""
from __future__ import annotations

import math
from typing import Any

from homeassistant.components.number import (
    DEVICE_CLASS_UNITS,
    NumberDeviceClass,
    NumberEntity,
    NumberMode,
)
from homeassistant.const import STATE_UNAVAILABLE, STATE_UNKNOWN
from homeassistant.core import HomeAssistant
from homeassistant.exceptions import HomeAssistantError
from homeassistant.helpers.entity_platform import AddConfigEntryEntitiesCallback
from homeassistant.helpers.restore_state import RestoreEntity

from .core import XiaomiMeshConfigEntry, XiaomiMeshCoordinator, entity_unique_id, mesh_device_info
from .core._entity_base import (
    XiaomiMeshEntityMixin,
    async_setup_mesh_platform,
    collect_new_spec_entities,
    entity_category_from_spec,
)
from .mesh import MeshDevice, MiotSpecProperty

PARALLEL_UPDATES = 0

_NUMBER_DC_UNITS_SRC: Any = None
_NUMBER_DC_UNITS_CACHE: dict[Any, set[str | None]] = {}


def _allowed_number_units(dc: NumberDeviceClass) -> set[str | None] | None:
    global _NUMBER_DC_UNITS_SRC, _NUMBER_DC_UNITS_CACHE
    if DEVICE_CLASS_UNITS is not _NUMBER_DC_UNITS_SRC:
        _NUMBER_DC_UNITS_SRC = DEVICE_CLASS_UNITS
        _NUMBER_DC_UNITS_CACHE = {
            key: {str(x) if x is not None else None for x in vals}
            for key, vals in DEVICE_CLASS_UNITS.items()
        }
    return _NUMBER_DC_UNITS_CACHE.get(dc)


async def async_setup_entry(
    hass: HomeAssistant,
    entry: XiaomiMeshConfigEntry,
    async_add_entities: AddConfigEntryEntitiesCallback,
) -> None:
    coordinator = entry.runtime_data
    created: set[tuple[str, int, int]] = set()
    async_setup_mesh_platform(
        entry,
        async_add_entities,
        lambda: collect_new_spec_entities(coordinator, "number", created, XiaomiMeshSpecNumber),
    )


class XiaomiMeshSpecNumber(XiaomiMeshEntityMixin, RestoreEntity, NumberEntity):
    """Writable MIoT-Spec numeric property exposed as a Home Assistant `number` entity."""

    def __init__(
        self,
        coordinator: XiaomiMeshCoordinator,
        dev: MeshDevice,
        prop: MiotSpecProperty,
    ) -> None:
        self._coordinator = coordinator
        self._did = dev.did
        self._prop = prop
        self._restored: float | None = None
        self._attr_unique_id = entity_unique_id(
            coordinator, f"{dev.did}_spec_num_{prop.siid}_{prop.piid}"
        )
        self._attr_name = prop.name
        dvr = prop.display_value_range()
        if dvr is not None:
            self._attr_native_min_value = dvr[0]
            self._attr_native_max_value = dvr[1]
            self._attr_native_step = dvr[2]
        if prop.unit:
            self._attr_native_unit_of_measurement = prop.unit
        if prop.device_class:
            dc = getattr(NumberDeviceClass, prop.device_class.upper(), None)
            if dc is not None:
                allowed = _allowed_number_units(dc)
                if allowed is not None and (prop.unit or None) not in allowed:
                    dc = None
            if dc is not None:
                self._attr_device_class = dc
        if prop.number_mode:
            mode = getattr(NumberMode, prop.number_mode.upper(), None)
            if mode is not None:
                self._attr_mode = mode
        self._attr_entity_category = entity_category_from_spec(prop)
        if prop.icon:
            self._attr_icon = prop.icon
        self._attr_device_info = mesh_device_info(dev)

    @property
    def native_value(self) -> float | None:
        dev = self._dev
        key = (self._prop.siid, self._prop.piid)
        if dev is not None and key in dev.last_values:
            self._restored = None
            try:
                scaled = self._prop.apply_scale(dev.last_values[key])
                val = float(scaled)  # type: ignore[arg-type]
                return val if math.isfinite(val) else None
            except (ValueError, TypeError):
                return None
        return self._restored

    def _state_snapshot(self) -> tuple[bool, float | None]:
        return (self.available, self.native_value)

    async def async_added_to_hass(self) -> None:
        await super().async_added_to_hass()
        last = await self.async_get_last_state()
        if last is not None and last.state not in (STATE_UNKNOWN, STATE_UNAVAILABLE, ""):
            try:
                val = float(last.state)
                if math.isfinite(val):
                    self._restored = val
            except ValueError:
                pass
        self._subscribe_mesh_updates()

    async def async_set_native_value(self, value: float) -> None:
        try:
            wire_val = self._prop.to_wire_value(value)
        except (ValueError, TypeError) as exc:
            raise HomeAssistantError(f"Invalid value {value!r} for {self._attr_name}: {exc}") from exc
        ok, reason = await self._coordinator.async_set_property_detailed(
            self._did,
            self._prop.siid,
            self._prop.piid,
            wire_val,
        )
        if not ok:
            raise HomeAssistantError(f"Failed to set {self._attr_name} to {wire_val}: {reason}")
