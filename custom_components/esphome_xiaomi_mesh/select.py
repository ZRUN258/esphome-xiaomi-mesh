"""Select entities for MIoT-Spec enum settings (switch mode, power-on state, sensitivity, backlight, etc.)."""
from __future__ import annotations

from homeassistant.components.select import SelectEntity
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
        lambda: collect_new_spec_entities(coordinator, "select", created, XiaomiMeshSpecSelect),
    )


class XiaomiMeshSpecSelect(XiaomiMeshEntityMixin, RestoreEntity, SelectEntity):
    """Writable MIoT-Spec enum property exposed as a Home Assistant `select` entity."""

    def __init__(
        self,
        coordinator: XiaomiMeshCoordinator,
        dev: MeshDevice,
        prop: MiotSpecProperty,
    ) -> None:
        self._coordinator = coordinator
        self._did = dev.did
        self._prop = prop
        self._restored: str | None = None
        self._attr_unique_id = entity_unique_id(
            coordinator, f"{dev.did}_spec_sel_{prop.siid}_{prop.piid}"
        )
        self._attr_name = prop.name
        self._attr_options = prop.option_labels()
        self._attr_entity_category = entity_category_from_spec(prop)
        if prop.icon:
            self._attr_icon = prop.icon
        self._attr_device_info = mesh_device_info(dev)

    @property
    def current_option(self) -> str | None:
        dev = self._dev
        key = (self._prop.siid, self._prop.piid)
        if dev is not None and key in dev.last_values:
            self._restored = None
            return self._prop.label_for_value(dev.last_values[key])
        return self._restored

    def _state_snapshot(self) -> tuple[bool, str | None]:
        return (self.available, self.current_option)

    async def async_added_to_hass(self) -> None:
        await super().async_added_to_hass()
        last = await self.async_get_last_state()
        if (
            last is not None
            and last.state not in (STATE_UNKNOWN, STATE_UNAVAILABLE, "")
            and last.state in self._attr_options
        ):
            self._restored = last.state
        self._subscribe_mesh_updates()

    async def async_select_option(self, option: str) -> None:
        raw_val = self._prop.value_for_label(option)
        if raw_val is None:
            raise HomeAssistantError(f"Unsupported option {option!r} for {self._attr_name}")
        ok, reason = await self._coordinator.async_set_property_detailed(
            self._did,
            self._prop.siid,
            self._prop.piid,
            raw_val,
        )
        if not ok:
            raise HomeAssistantError(f"Failed to set {self._attr_name} to {option}: {reason}")
