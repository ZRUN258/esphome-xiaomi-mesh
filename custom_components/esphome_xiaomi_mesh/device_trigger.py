"""Device automation triggers for Xiaomi BLE Mesh button & motion `event` entities."""
from __future__ import annotations

from typing import Any

import voluptuous as vol

from homeassistant.components.device_automation import DEVICE_TRIGGER_BASE_SCHEMA
from homeassistant.components.event import ATTR_EVENT_TYPE, ATTR_EVENT_TYPES
from homeassistant.const import (
    CONF_DEVICE_ID,
    CONF_DOMAIN,
    CONF_ENTITY_ID,
    CONF_PLATFORM,
    CONF_TYPE,
    STATE_UNAVAILABLE,
    STATE_UNKNOWN,
    Platform,
)
from homeassistant.core import (
    CALLBACK_TYPE,
    Event,
    EventStateChangedData,
    HassJob,
    HomeAssistant,
    callback,
)
from homeassistant.helpers import config_validation as cv, entity_registry as er
from homeassistant.helpers.event import async_track_state_change_event
from homeassistant.helpers.trigger import TriggerActionType, TriggerInfo
from homeassistant.helpers.typing import ConfigType

from .const import DOMAIN

TRIGGER_EVENT_TRIGGERED = "event_triggered"
TRIGGER_CLICK = "click"
TRIGGER_DOUBLE_CLICK = "double_click"
TRIGGER_LONG_PRESS = "long_press"
TRIGGER_SINGLE = "single"
TRIGGER_DOUBLE = "double"
TRIGGER_LONG = "long"
TRIGGER_MOTION = "motion"

TRIGGER_TYPES: frozenset[str] = frozenset(
    {
        TRIGGER_EVENT_TRIGGERED,
        TRIGGER_CLICK,
        TRIGGER_DOUBLE_CLICK,
        TRIGGER_LONG_PRESS,
        TRIGGER_SINGLE,
        TRIGGER_DOUBLE,
        TRIGGER_LONG,
        TRIGGER_MOTION,
    }
)
_BUTTON_TRIGGER_PAIRS: tuple[tuple[str, str], ...] = (
    (TRIGGER_SINGLE, TRIGGER_CLICK),
    (TRIGGER_DOUBLE, TRIGGER_DOUBLE_CLICK),
    (TRIGGER_LONG, TRIGGER_LONG_PRESS),
)
_TRIGGER_EVENT_ALIASES: dict[str, frozenset[str]] = {
    TRIGGER_SINGLE: frozenset({TRIGGER_SINGLE, TRIGGER_CLICK}),
    TRIGGER_CLICK: frozenset({TRIGGER_CLICK, TRIGGER_SINGLE}),
    TRIGGER_DOUBLE: frozenset({TRIGGER_DOUBLE, TRIGGER_DOUBLE_CLICK}),
    TRIGGER_DOUBLE_CLICK: frozenset({TRIGGER_DOUBLE_CLICK, TRIGGER_DOUBLE}),
    TRIGGER_LONG: frozenset({TRIGGER_LONG, TRIGGER_LONG_PRESS}),
    TRIGGER_LONG_PRESS: frozenset({TRIGGER_LONG_PRESS, TRIGGER_LONG}),
}
_MOTION_EVENT_SLUGS: frozenset[str] = frozenset(
    {"motion", "motion_detected", "someone_appeared", "hasone", "ir_reaction"}
)

TRIGGER_SCHEMA = DEVICE_TRIGGER_BASE_SCHEMA.extend(
    {
        vol.Required(CONF_ENTITY_ID): cv.entity_id_or_uuid,
        vol.Required(CONF_TYPE): vol.In(TRIGGER_TYPES),
    }
)


def _matches_trigger_type(trigger_type: str, event_type: str) -> bool:
    if trigger_type == TRIGGER_EVENT_TRIGGERED:
        return True
    if trigger_type == TRIGGER_MOTION:
        return event_type in _MOTION_EVENT_SLUGS or event_type.startswith("motion_")
    aliases = _TRIGGER_EVENT_ALIASES.get(trigger_type)
    if aliases is not None:
        return event_type in aliases
    return event_type == trigger_type


def _trigger_types_for_entry(hass: HomeAssistant, entry: er.RegistryEntry) -> list[str]:
    types: list[str] = [TRIGGER_EVENT_TRIGGERED]
    state = hass.states.get(entry.entity_id)
    raw_types = state.attributes.get(ATTR_EVENT_TYPES) if state is not None else None
    if raw_types is None and isinstance(entry.capabilities, dict):
        raw_types = entry.capabilities.get(ATTR_EVENT_TYPES)

    if isinstance(raw_types, (list, tuple, set)):
        supported = {str(item).strip().lower() for item in raw_types if item}
        for native_slug, legacy_slug in _BUTTON_TRIGGER_PAIRS:
            if native_slug in supported:
                types.append(native_slug)
            elif legacy_slug in supported:
                types.append(legacy_slug)
        if any(_matches_trigger_type(TRIGGER_MOTION, slug) for slug in supported):
            types.append(TRIGGER_MOTION)
        return types

    dc = str(entry.device_class or entry.original_device_class or "").strip().lower()
    if dc == "motion":
        types.append(TRIGGER_MOTION)
    elif dc == "button":
        types.extend([TRIGGER_SINGLE, TRIGGER_DOUBLE, TRIGGER_LONG])
    else:
        types.extend([TRIGGER_SINGLE, TRIGGER_DOUBLE, TRIGGER_LONG, TRIGGER_MOTION])
    return types


async def async_get_triggers(
    hass: HomeAssistant,
    device_id: str,
) -> list[dict[str, Any]]:
    """List device triggers bound to Xiaomi BLE Mesh `event` entities for `device_id`."""
    registry = er.async_get(hass)
    triggers: list[dict[str, Any]] = []
    for entry in er.async_entries_for_device(registry, device_id):
        if entry.domain != Platform.EVENT.value or entry.platform != DOMAIN:
            continue
        triggers.extend(
            {
                CONF_PLATFORM: "device",
                CONF_DEVICE_ID: device_id,
                CONF_DOMAIN: DOMAIN,
                CONF_ENTITY_ID: entry.id,
                CONF_TYPE: trigger_type,
            }
            for trigger_type in _trigger_types_for_entry(hass, entry)
        )
    return triggers


async def async_attach_trigger(
    hass: HomeAssistant,
    config: ConfigType,
    action: TriggerActionType,
    trigger_info: TriggerInfo,
) -> CALLBACK_TYPE:
    """Attach a state-change trigger listening to matching `event.*` entities."""
    registry = er.async_get(hass)
    entity_ids = er.async_validate_entity_ids(
        registry, cv.entity_ids_or_uuids(config[CONF_ENTITY_ID])
    )
    trigger_type = str(config[CONF_TYPE])
    trigger_data = trigger_info["trigger_data"]
    job = HassJob(action, f"device trigger {trigger_info}")

    @callback
    def _on_event_entity_state_change(event: Event[EventStateChangedData]) -> None:
        entity_id = event.data["entity_id"]
        old_state = event.data["old_state"]
        new_state = event.data["new_state"]
        if new_state is None or new_state.state in (STATE_UNAVAILABLE, STATE_UNKNOWN):
            return
        if old_state is None or old_state.state == STATE_UNAVAILABLE:
            return
        if new_state.state == old_state.state:
            return
        ev_type = str(new_state.attributes.get(ATTR_EVENT_TYPE) or "").strip().lower()
        if not _matches_trigger_type(trigger_type, ev_type):
            return
        hass.async_run_hass_job(
            job,
            {
                "trigger": {
                    **trigger_data,
                    "platform": "device",
                    "domain": DOMAIN,
                    "device_id": config[CONF_DEVICE_ID],
                    "entity_id": entity_id,
                    "type": trigger_type,
                    "event_type": ev_type,
                    "from_state": old_state,
                    "to_state": new_state,
                    "description": f"{DOMAIN} {trigger_type} on {entity_id}",
                }
            },
            event.context,
        )

    return async_track_state_change_event(hass, entity_ids, _on_event_entity_state_change)
