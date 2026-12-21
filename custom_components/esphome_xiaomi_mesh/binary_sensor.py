"""Binary sensor entities for Xiaomi MiBeacon & BLE Mesh occupancy/presence/door/moisture/smoke/gas sensors."""
from __future__ import annotations

from homeassistant.components.binary_sensor import (
    BinarySensorDeviceClass,
    BinarySensorEntity,
    BinarySensorEntityDescription,
)
from homeassistant.const import STATE_OFF, STATE_ON, EntityCategory
from homeassistant.core import HomeAssistant
from homeassistant.helpers.entity_platform import AddConfigEntryEntitiesCallback
from homeassistant.helpers.restore_state import RestoreEntity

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
    collect_new_spec_entities,
    entity_category_from_spec,
)
from .mesh import MeshDevice, MiotSpecProperty, is_occupancy_sensor_device

PARALLEL_UPDATES = 0

_MIBEACON_BINARY_DESCRIPTIONS: tuple[BinarySensorEntityDescription, ...] = (
    BinarySensorEntityDescription(
        key="occupancy",
        translation_key="occupancy",
        device_class=BinarySensorDeviceClass.OCCUPANCY,
    ),
    BinarySensorEntityDescription(
        key="opening",
        translation_key="opening",
        device_class=BinarySensorDeviceClass.DOOR,
    ),
    BinarySensorEntityDescription(
        key="light",
        translation_key="light",
        device_class=BinarySensorDeviceClass.LIGHT,
    ),
    BinarySensorEntityDescription(
        key="moisture",
        translation_key="moisture",
        device_class=BinarySensorDeviceClass.MOISTURE,
    ),
    BinarySensorEntityDescription(
        key="smoke",
        translation_key="smoke",
        device_class=BinarySensorDeviceClass.SMOKE,
    ),
    BinarySensorEntityDescription(
        key="gas",
        translation_key="gas",
        device_class=BinarySensorDeviceClass.GAS,
    ),
)


_DYNAMIC_MIBEACON_BINARY_DESCRIPTIONS: tuple[tuple[BinarySensorEntityDescription, str, bool], ...] = (
    (
        BinarySensorEntityDescription(
            key="tamper",
            translation_key="tamper",
            device_class=BinarySensorDeviceClass.TAMPER,
        ),
        "tamper",
        False,
    ),
    (
        BinarySensorEntityDescription(
            key="locked",
            translation_key="lock",
            device_class=BinarySensorDeviceClass.LOCK,
        ),
        "lock",
        True,
    ),
    (
        BinarySensorEntityDescription(
            key="occupancy_close_range",
            translation_key="occupancy_close_range",
            device_class=BinarySensorDeviceClass.OCCUPANCY,
        ),
        "close_range",
        False,
    ),
    (
        BinarySensorEntityDescription(
            key="door_left_open",
            translation_key="door_left_open",
            device_class=BinarySensorDeviceClass.PROBLEM,
        ),
        "door_left_open",
        False,
    ),
    (
        BinarySensorEntityDescription(
            key="door_stuck",
            translation_key="door_stuck",
            device_class=BinarySensorDeviceClass.PROBLEM,
        ),
        "door_stuck",
        False,
    ),
    (
        BinarySensorEntityDescription(
            key="knock",
            translation_key="knock",
            device_class=BinarySensorDeviceClass.VIBRATION,
        ),
        "knock",
        False,
    ),
    (
        BinarySensorEntityDescription(
            key="armed",
            translation_key="armed",
        ),
        "armed",
        False,
    ),
    (
        BinarySensorEntityDescription(
            key="stabilized",
            translation_key="stabilized",
            icon="mdi:scale-bathroom",
        ),
        "stabilized",
        False,
    ),
    (
        BinarySensorEntityDescription(
            key="toothbrush",
            translation_key="toothbrush",
            device_class=BinarySensorDeviceClass.RUNNING,
        ),
        "toothbrush",
        False,
    ),
    (
        BinarySensorEntityDescription(
            key="power_switch",
            translation_key="power_switch",
            device_class=BinarySensorDeviceClass.POWER,
        ),
        "power_switch",
        False,
    ),
    (
        BinarySensorEntityDescription(
            key="battery_low",
            translation_key="battery_low",
            device_class=BinarySensorDeviceClass.BATTERY,
            entity_category=EntityCategory.DIAGNOSTIC,
        ),
        "battery_low",
        False,
    ),
    (
        BinarySensorEntityDescription(
            key="vibration",
            translation_key="vibration",
            device_class=BinarySensorDeviceClass.VIBRATION,
        ),
        "vibration",
        False,
    ),
    (
        BinarySensorEntityDescription(
            key="lock_open",
            translation_key="lock_open",
            device_class=BinarySensorDeviceClass.DOOR,
        ),
        "lock_open",
        False,
    ),
)


def _parse_mibeacon_bool(val: object) -> bool:
    if isinstance(val, bool):
        return val
    return str(val).strip().upper() in ("ON", "TRUE", "1")


async def async_setup_entry(
    hass: HomeAssistant,
    entry: XiaomiMeshConfigEntry,
    async_add_entities: AddConfigEntryEntitiesCallback,
) -> None:
    coordinator = entry.runtime_data
    created_mesh: set[str] = set()
    created_spec: set[tuple[str, int, int]] = set()
    created_dyn_mibeacon: set[tuple[str, str]] = set()

    def _collect_binary_sensors() -> list[BinarySensorEntity]:
        prune_unexposed_keys(coordinator, created_mesh, lambda did: did)
        new_entities: list[BinarySensorEntity] = []
        for dev in list(coordinator.mesh.devices_by_did.values()):
            if not coordinator.is_device_exposed(dev) or dev.category != "sensor" or dev.did in created_mesh:
                continue
            if not is_occupancy_sensor_device(model=dev.model, urn=dev.urn, spec=dev.spec):
                continue
            if dev.spec is not None and any(
                p.entity_kind == "binary_sensor"
                and (
                    (p.siid, p.piid) == (2, 1)
                    or p.device_class in ("occupancy", "motion")
                )
                for p in dev.spec.extended_properties
            ):
                continue
            created_mesh.add(dev.did)
            new_entities.append(XiaomiMeshOccupancyBinarySensor(coordinator, dev))
        new_entities.extend(
            collect_new_spec_entities(coordinator, "binary_sensor", created_spec, XiaomiMeshSpecBinarySensor)
        )
        for key in list(created_dyn_mibeacon):
            if key[0] not in coordinator.mibeacon_keys:
                created_dyn_mibeacon.discard(key)
        for mac, meta in list(coordinator.mibeacon_keys.items()):
            dev_name = str(meta.get("name") or f"MiBeacon {mac[-5:]}")
            dev_model = str(meta.get("model") or "")
            mac_flat = mac.replace(":", "").lower()
            for desc in _MIBEACON_BINARY_DESCRIPTIONS:
                if not coordinator.mibeacon_has_key(mac, desc.key):
                    continue
                dkey = (mac, desc.key)
                if dkey in created_dyn_mibeacon:
                    continue
                created_dyn_mibeacon.add(dkey)
                new_entities.append(
                    XiaomiMiBeaconBinarySensor(
                        coordinator,
                        mac,
                        dev_name,
                        desc,
                        model=dev_model,
                    )
                )
            for desc, uid_suffix, invert in _DYNAMIC_MIBEACON_BINARY_DESCRIPTIONS:
                if not coordinator.mibeacon_has_key(mac, desc.key):
                    continue
                dkey = (mac, desc.key)
                if dkey in created_dyn_mibeacon:
                    continue
                created_dyn_mibeacon.add(dkey)
                new_entities.append(
                    XiaomiMiBeaconBinarySensor(
                        coordinator,
                        mac,
                        dev_name,
                        desc,
                        unique_id=entity_unique_id(coordinator, f"mb_{mac_flat}_{uid_suffix}"),
                        invert=invert,
                        model=dev_model,
                    )
                )
        return new_entities

    async_setup_mesh_platform(entry, async_add_entities, _collect_binary_sensors)


class XiaomiMeshOccupancyBinarySensor(XiaomiMeshEntityMixin, RestoreEntity, BinarySensorEntity):
    """BLE Mesh presence/occupancy sensor (`category='sensor'`, primary property `2:1`)."""

    _attr_translation_key = "occupancy"
    _attr_device_class = BinarySensorDeviceClass.OCCUPANCY
    _unrecorded_attributes = XiaomiMeshEntityMixin._unrecorded_attributes | frozenset(
        {"values", "last_event"}
    )

    def __init__(self, coordinator: XiaomiMeshCoordinator, dev: MeshDevice) -> None:
        self._coordinator = coordinator
        self._did = dev.did
        self._attr_unique_id = entity_unique_id(coordinator, f"{dev.did}_occupancy")
        self._attr_device_info = mesh_device_info(dev, default_model="BLE Mesh Sensor")

    @property
    def is_on(self) -> bool | None:
        dev = self._dev
        if dev is None or (2, 1) not in dev.last_values:
            return None
        return bool(dev.last_values[(2, 1)])

    @property
    def extra_state_attributes(self) -> dict[str, object]:
        dev = self._dev
        if dev is None:
            return {}
        return {
            "values": {f"{s}:{p}": v for (s, p), v in dev.last_values.items()},
            "last_event": dev.last_event,
        }

    def _state_snapshot(self) -> tuple[bool, bool | None, str]:
        dev = self._dev
        return (self.available, self.is_on, dev.last_event if dev is not None else "")

    async def async_added_to_hass(self) -> None:
        await super().async_added_to_hass()
        dev = self._dev
        if dev is not None and (2, 1) not in dev.last_values:
            last = await self.async_get_last_state()
            if last is not None and last.state in (STATE_ON, STATE_OFF):
                dev.last_values[(2, 1)] = last.state == STATE_ON
        self._subscribe_mesh_updates()


class XiaomiMiBeaconBinarySensor(XiaomiMiBeaconEntityMixin, RestoreEntity, BinarySensorEntity):
    """Passive MiBeacon 0xFE95 binary sensor entity."""

    def __init__(
        self,
        coordinator: XiaomiMeshCoordinator,
        mac: str,
        dev_name: str,
        description: BinarySensorEntityDescription,
        *,
        unique_id: str | None = None,
        invert: bool = False,
        model: str = "",
    ) -> None:
        self._coordinator = coordinator
        self._mac = mac
        self.entity_description = description
        self._invert = invert
        self._restored: bool | None = None
        self._attr_unique_id = unique_id or entity_unique_id(
            coordinator, f"{mac.replace(':', '').lower()}_{description.key}"
        )
        room = str((coordinator.mibeacon_keys.get(mac) or {}).get("room") or "")
        self._attr_device_info = mibeacon_device_info(mac, dev_name, model=model, suggested_area=room)

    @property
    def is_on(self) -> bool | None:
        val = self._coordinator.mibeacon_states.get(self._mac, {}).get(self.entity_description.key)
        if val is not None:
            self._restored = None
            raw_on = _parse_mibeacon_bool(val)
            return (not raw_on) if self._invert else raw_on
        return self._restored

    def _state_snapshot(self) -> tuple[bool, bool | None]:
        return (self.available, self.is_on)

    async def async_added_to_hass(self) -> None:
        await super().async_added_to_hass()
        last = await self.async_get_last_state()
        if last is not None and last.state in (STATE_ON, STATE_OFF):
            self._restored = last.state == STATE_ON
        self._subscribe_mibeacon_updates()


class XiaomiMeshSpecBinarySensor(XiaomiMeshEntityMixin, RestoreEntity, BinarySensorEntity):
    """Read-only MIoT-Spec boolean sensor (occupancy, door/window, moisture, smoke, diagnostics)."""

    def __init__(
        self,
        coordinator: XiaomiMeshCoordinator,
        dev: MeshDevice,
        prop: MiotSpecProperty,
    ) -> None:
        self._coordinator = coordinator
        self._did = dev.did
        self._prop = prop
        self._restored: bool | None = None
        self._attr_unique_id = entity_unique_id(
            coordinator, f"{dev.did}_spec_bs_{prop.siid}_{prop.piid}"
        )
        self._attr_name = prop.name
        if prop.binary_device_class:
            dc = getattr(BinarySensorDeviceClass, prop.binary_device_class.upper(), None)
            if dc is not None:
                self._attr_device_class = dc
        self._attr_entity_category = entity_category_from_spec(prop)
        if prop.icon:
            self._attr_icon = prop.icon
        self._attr_device_info = mesh_device_info(dev)

    @property
    def is_on(self) -> bool | None:
        dev = self._dev
        key = (self._prop.siid, self._prop.piid)
        if dev is not None and key in dev.last_values:
            self._restored = None
            return bool(dev.last_values[key])
        return self._restored

    def _state_snapshot(self) -> tuple[bool, bool | None]:
        return (self.available, self.is_on)

    async def async_added_to_hass(self) -> None:
        await super().async_added_to_hass()
        last = await self.async_get_last_state()
        if last is not None and last.state in (STATE_ON, STATE_OFF):
            self._restored = last.state == STATE_ON
        self._subscribe_mesh_updates()
