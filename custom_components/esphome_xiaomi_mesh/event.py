"""Event entities for MIoT-Spec wireless button, motion & doorbell events."""
from __future__ import annotations

from datetime import UTC, datetime
from typing import Any

from homeassistant.components.event import EventDeviceClass, EventEntity
from homeassistant.core import HomeAssistant, callback
from homeassistant.helpers.entity_platform import AddConfigEntryEntitiesCallback

from .core import (
    XiaomiMeshConfigEntry,
    XiaomiMeshCoordinator,
    entity_unique_id,
    mesh_device_info,
    mibeacon_device_info,
    prune_unexposed_keys,
)
from .core._entity_base import (
    XiaomiMeshEntityMixin,
    XiaomiMiBeaconEntityMixin,
    async_setup_mesh_platform,
)
from .mesh import MeshDevice, MiotEventGroup

_IGNORED_EVENT_TYPES = frozenset({"", "na", "n_a", "n/a"})
_BASE_MIBEACON_BUTTON_EVENTS = ("single", "double", "long", "triple", "hold", "rotate")
PARALLEL_UPDATES = 0


async def async_setup_entry(
    hass: HomeAssistant,
    entry: XiaomiMeshConfigEntry,
    async_add_entities: AddConfigEntryEntitiesCallback,
) -> None:
    coordinator = entry.runtime_data
    created: set[tuple[str, int]] = set()
    created_mb_buttons: set[str] = set()

    def _collect_events() -> list[EventEntity]:
        prune_unexposed_keys(coordinator, created, lambda k: k[0])
        new_entities: list[EventEntity] = []
        for dev in list(coordinator.mesh.devices_by_did.values()):
            if not coordinator.is_device_exposed(dev) or dev.spec is None:
                continue
            for grp in dev.spec.event_groups:
                key = (dev.did, grp.siid)
                if key in created:
                    continue
                created.add(key)
                new_entities.append(XiaomiMeshEventEntity(coordinator, dev, grp))
        for mac in list(created_mb_buttons):
            if mac not in coordinator.mibeacon_keys:
                created_mb_buttons.discard(mac)
        for mac, meta in list(coordinator.mibeacon_keys.items()):
            if mac in created_mb_buttons:
                continue
            if not coordinator.mibeacon_has_key(mac, "action"):
                continue
            created_mb_buttons.add(mac)
            dev_name = str(meta.get("name") or f"MiBeacon {mac[-5:]}")
            dev_model = str(meta.get("model") or "")
            mb_state = coordinator.mibeacon_states.get(mac)
            init_act = str(mb_state.get("action") or "") if mb_state else ""
            new_entities.append(
                XiaomiMiBeaconButtonEventEntity(
                    coordinator,
                    mac,
                    dev_name,
                    initial_action=init_act,
                    model=dev_model,
                )
            )
        return new_entities

    async_setup_mesh_platform(entry, async_add_entities, _collect_events)


class XiaomiMeshEventEntity(XiaomiMeshEntityMixin, EventEntity):
    """Home Assistant `event` entity triggered on incoming MIoT `0xC8`/`0xCB` events."""

    _unrecorded_attributes = XiaomiMeshEntityMixin._unrecorded_attributes | frozenset(
        {"received_at", "data_hex"}
    )

    def __init__(
        self,
        coordinator: XiaomiMeshCoordinator,
        dev: MeshDevice,
        group: MiotEventGroup,
    ) -> None:
        self._coordinator = coordinator
        self._did = dev.did
        self._group = group
        self._eiid_to_event = {
            ev.eiid: ev
            for ev in group.events
            if ev.slug.strip().lower() not in _IGNORED_EVENT_TYPES
        }
        self._attr_unique_id = entity_unique_id(coordinator, f"{dev.did}_ev_{group.siid}")
        self._attr_name = group.name
        self._attr_event_types = [
            et for et in group.event_types if et.strip().lower() not in _IGNORED_EVENT_TYPES
        ]
        dc_name = getattr(group, "device_class", "")
        if not dc_name:
            for ev in group.events:
                if getattr(ev, "event_device_class", ""):
                    dc_name = ev.event_device_class
                    break
        if dc_name:
            dc = getattr(EventDeviceClass, dc_name.upper(), None)
            if dc is not None:
                self._attr_device_class = dc
        elif group.service_type in ("switch-sensor", "switch", "gateway"):
            self._attr_device_class = EventDeviceClass.BUTTON
        self._attr_device_info = mesh_device_info(dev)

    @callback
    def _on_mesh_event(self, did: str, siid: int, eiid: int, ev_out: dict[str, Any]) -> None:
        if did != self._did or siid != self._group.siid or not self._can_write_state():
            return
        ev_spec = self._eiid_to_event.get(eiid)
        if ev_spec is None:
            return
        attrs: dict[str, Any] = {
            "siid": siid,
            "eiid": eiid,
            "data_hex": str(ev_out.get("data_hex") or ""),
            "received_at": datetime.now(UTC).isoformat(),
        }
        raw_args = ev_out.get("arguments") or ev_out.get("args")
        if isinstance(raw_args, dict):
            for k, v in raw_args.items():
                attrs[f"arg_{k}"] = v
        elif isinstance(raw_args, (list, tuple)):
            for idx, item in enumerate(raw_args):
                if isinstance(item, dict) and "piid" in item and "value" in item:
                    attrs[f"arg_{item['piid']}"] = item["value"]
                elif idx < len(ev_spec.arguments):
                    attrs[f"arg_{ev_spec.arguments[idx]}"] = item
        self._trigger_event(ev_spec.slug, attrs)
        self.async_write_ha_state()

    async def async_added_to_hass(self) -> None:
        await super().async_added_to_hass()
        self._removed = False
        self.async_on_remove(
            self._coordinator.async_add_event_listener(self._on_mesh_event, did=self._did)
        )


class XiaomiMiBeaconButtonEventEntity(XiaomiMiBeaconEntityMixin, EventEntity):
    """Home Assistant `event` entity for MiBeacon wireless switches (`0x1001`/`0x4A0C`–`0x4E0E`)."""

    _attr_device_class = EventDeviceClass.BUTTON
    _attr_translation_key = "button"
    _unrecorded_attributes = XiaomiMiBeaconEntityMixin._unrecorded_attributes | frozenset({"received_at"})

    def __init__(
        self,
        coordinator: XiaomiMeshCoordinator,
        mac: str,
        dev_name: str,
        *,
        initial_action: str = "",
        model: str = "",
    ) -> None:
        self._coordinator = coordinator
        self._mac = mac
        self._initial_action = initial_action
        mac_flat = mac.replace(":", "").lower()
        self._attr_unique_id = entity_unique_id(coordinator, f"mb_{mac_flat}_button")
        room = str((coordinator.mibeacon_keys.get(mac) or {}).get("room") or "")
        self._attr_device_info = mibeacon_device_info(mac, dev_name, model=model, suggested_area=room)
        ev_types = list(_BASE_MIBEACON_BUTTON_EVENTS)
        if initial_action and initial_action not in ev_types:
            ev_types.append(initial_action)
        self._attr_event_types = ev_types

    @callback
    def _on_action(self, action: str) -> None:
        if not action or not self._can_write_state():
            return
        if action not in self._attr_event_types:
            self._attr_event_types = [*self._attr_event_types, action]
        self._trigger_event(
            action,
            {"action": action, "received_at": datetime.now(UTC).isoformat()},
        )
        self.async_write_ha_state()

    async def async_added_to_hass(self) -> None:
        await super().async_added_to_hass()
        self._removed = False
        self.async_on_remove(
            self._coordinator.async_add_mibeacon_action_listener(self._mac, self._on_action)
        )
        if self._initial_action:
            init_act = self._initial_action
            self._initial_action = ""
            self._on_action(init_act)
