"""Sensor entities for Xiaomi MiBeacon (0xFE95), BLE Mesh sensors & proxy status."""
from __future__ import annotations

import asyncio
import math
import time
from typing import Any

from homeassistant.components import sensor as ha_sensor
from homeassistant.components.sensor import (
    SensorDeviceClass,
    SensorEntity,
    SensorEntityDescription,
    SensorStateClass,
)
from homeassistant.const import (
    CONCENTRATION_MICROGRAMS_PER_CUBIC_METER,
    CONCENTRATION_MILLIGRAMS_PER_CUBIC_METER,
    LIGHT_LUX,
    PERCENTAGE,
    STATE_UNAVAILABLE,
    STATE_UNKNOWN,
    EntityCategory,
    UnitOfConductivity,
    UnitOfElectricPotential,
    UnitOfEnergy,
    UnitOfLength,
    UnitOfMass,
    UnitOfPower,
    UnitOfPressure,
    UnitOfRatio,
    UnitOfTemperature,
    UnitOfTime,
)
from homeassistant.core import HomeAssistant, callback
from homeassistant.helpers.entity_platform import AddConfigEntryEntitiesCallback
from homeassistant.helpers.restore_state import RestoreEntity

from .const import DOMAIN
from .core import (
    XiaomiMeshConfigEntry,
    XiaomiMeshCoordinator,
    entity_unique_id,
    hub_device_info,
    mesh_device_info,
    mibeacon_device_info,
    parse_restored_number,
    prune_unexposed_keys,
)
from .core._entity_base import (
    _DIAG_SENSOR_COALESCE_S,
    _NUMERIC_SENSOR_COALESCE_S,
    _UNSET,
    XiaomiMeshEntityMixin,
    XiaomiMiBeaconEntityMixin,
    async_setup_mesh_platform,
    collect_new_spec_entities,
    entity_category_from_spec,
    typed_state_snapshot,
)
from .mesh import MeshDevice, MiotSpecProperty, is_occupancy_sensor_device
from .mesh._miot_spec import clean_float

_MAX_STATE_LEN = 255
PARALLEL_UPDATES = 0

_SENSOR_DC_UNITS_SRC: Any = None
_SENSOR_DC_UNITS_CACHE: dict[Any, set[str | None]] = {}


def _allowed_sensor_units(dc: SensorDeviceClass) -> set[str | None] | None:
    global _SENSOR_DC_UNITS_SRC, _SENSOR_DC_UNITS_CACHE
    dc_map = ha_sensor.DEVICE_CLASS_UNITS
    if dc_map is not _SENSOR_DC_UNITS_SRC:
        _SENSOR_DC_UNITS_SRC = dc_map
        _SENSOR_DC_UNITS_CACHE = {
            key: {str(x) if x is not None else None for x in vals}
            for key, vals in dc_map.items()
        }
    return _SENSOR_DC_UNITS_CACHE.get(dc)

_UNIT_NORMALIZATIONS: dict[str, str] = {
    "ug/m3": CONCENTRATION_MICROGRAMS_PER_CUBIC_METER,
    "µg/m³": CONCENTRATION_MICROGRAMS_PER_CUBIC_METER,
    "µS/cm": "μS/cm",
    "uS/cm": "μS/cm",
}

_MIBEACON_SENSOR_DESCRIPTIONS: tuple[SensorEntityDescription, ...] = (
    SensorEntityDescription(
        key="temperature",
        translation_key="temperature",
        device_class=SensorDeviceClass.TEMPERATURE,
        native_unit_of_measurement=UnitOfTemperature.CELSIUS,
        state_class=SensorStateClass.MEASUREMENT,
    ),
    SensorEntityDescription(
        key="humidity",
        translation_key="humidity",
        device_class=SensorDeviceClass.HUMIDITY,
        native_unit_of_measurement=PERCENTAGE,
        state_class=SensorStateClass.MEASUREMENT,
    ),
    SensorEntityDescription(
        key="battery",
        translation_key="battery",
        device_class=SensorDeviceClass.BATTERY,
        native_unit_of_measurement=PERCENTAGE,
        state_class=SensorStateClass.MEASUREMENT,
        entity_category=EntityCategory.DIAGNOSTIC,
    ),
    SensorEntityDescription(
        key="illuminance",
        translation_key="illuminance",
        device_class=SensorDeviceClass.ILLUMINANCE,
        native_unit_of_measurement=LIGHT_LUX,
        state_class=SensorStateClass.MEASUREMENT,
    ),
    SensorEntityDescription(
        key="no_motion_seconds",
        translation_key="no_motion_seconds",
        device_class=SensorDeviceClass.DURATION,
        native_unit_of_measurement=UnitOfTime.SECONDS,
        state_class=SensorStateClass.MEASUREMENT,
    ),
    SensorEntityDescription(
        key="action",
        translation_key="action",
    ),
)

_DYNAMIC_MIBEACON_SENSOR_DESCRIPTIONS: tuple[tuple[SensorEntityDescription, str], ...] = (
    (
        SensorEntityDescription(
            key="co2",
            translation_key="co2",
            device_class=SensorDeviceClass.CO2,
            native_unit_of_measurement=UnitOfRatio.PARTS_PER_MILLION,
            state_class=SensorStateClass.MEASUREMENT,
        ),
        "co2",
    ),
    (
        SensorEntityDescription(
            key="pressure",
            translation_key="pressure",
            device_class=SensorDeviceClass.ATMOSPHERIC_PRESSURE,
            native_unit_of_measurement=UnitOfPressure.HPA,
            state_class=SensorStateClass.MEASUREMENT,
            suggested_display_precision=1,
        ),
        "pressure",
    ),
    (
        SensorEntityDescription(
            key="pm25",
            translation_key="pm25",
            device_class=SensorDeviceClass.PM25,
            native_unit_of_measurement=CONCENTRATION_MICROGRAMS_PER_CUBIC_METER,
            state_class=SensorStateClass.MEASUREMENT,
        ),
        "pm25",
    ),
    (
        SensorEntityDescription(
            key="pm10",
            translation_key="pm10",
            device_class=SensorDeviceClass.PM10,
            native_unit_of_measurement=CONCENTRATION_MICROGRAMS_PER_CUBIC_METER,
            state_class=SensorStateClass.MEASUREMENT,
        ),
        "pm10",
    ),
    (
        SensorEntityDescription(
            key="voltage",
            translation_key="voltage",
            device_class=SensorDeviceClass.VOLTAGE,
            native_unit_of_measurement=UnitOfElectricPotential.VOLT,
            state_class=SensorStateClass.MEASUREMENT,
            suggested_display_precision=3,
            entity_category=EntityCategory.DIAGNOSTIC,
        ),
        "voltage",
    ),
    (
        SensorEntityDescription(
            key="occupancy_distance_m",
            translation_key="distance",
            device_class=SensorDeviceClass.DISTANCE,
            native_unit_of_measurement=UnitOfLength.METERS,
            state_class=SensorStateClass.MEASUREMENT,
            suggested_display_precision=2,
        ),
        "distance",
    ),
    (
        SensorEntityDescription(
            key="has_someone_seconds",
            translation_key="has_someone_seconds",
            device_class=SensorDeviceClass.DURATION,
            native_unit_of_measurement=UnitOfTime.SECONDS,
            state_class=SensorStateClass.MEASUREMENT,
        ),
        "has_someone_seconds",
    ),
    (
        SensorEntityDescription(
            key="lock_action",
            translation_key="lock_action",
        ),
        "lock_action",
    ),
    (
        SensorEntityDescription(
            key="lock_method",
            translation_key="lock_method",
        ),
        "lock_method",
    ),
    (
        SensorEntityDescription(
            key="lock_key_id",
            translation_key="lock_key_id",
        ),
        "lock_key_id",
    ),
    (
        SensorEntityDescription(
            key="lock_position",
            translation_key="lock_position",
            icon="mdi:door",
        ),
        "lock_position",
    ),
    (
        SensorEntityDescription(
            key="lock_error",
            translation_key="lock_error",
            icon="mdi:lock-alert",
        ),
        "lock_error",
    ),
    (
        SensorEntityDescription(
            key="weight",
            translation_key="weight",
            device_class=SensorDeviceClass.WEIGHT,
            native_unit_of_measurement=UnitOfMass.KILOGRAMS,
            state_class=SensorStateClass.MEASUREMENT,
            suggested_display_precision=2,
        ),
        "weight",
    ),
    (
        SensorEntityDescription(
            key="weight_non_stabilized",
            translation_key="weight_non_stabilized",
            device_class=SensorDeviceClass.WEIGHT,
            native_unit_of_measurement=UnitOfMass.KILOGRAMS,
            state_class=SensorStateClass.MEASUREMENT,
            suggested_display_precision=2,
            entity_category=EntityCategory.DIAGNOSTIC,
        ),
        "weight_non_stabilized",
    ),
    (
        SensorEntityDescription(
            key="impedance",
            translation_key="impedance",
            native_unit_of_measurement="Ω",
            state_class=SensorStateClass.MEASUREMENT,
            suggested_display_precision=1,
            icon="mdi:omega",
        ),
        "impedance",
    ),
    (
        SensorEntityDescription(
            key="heart_rate",
            translation_key="heart_rate",
            native_unit_of_measurement="bpm",
            state_class=SensorStateClass.MEASUREMENT,
            icon="mdi:heart-pulse",
        ),
        "heart_rate",
    ),
    (
        SensorEntityDescription(
            key="soil_moisture",
            translation_key="soil_moisture",
            device_class=SensorDeviceClass.MOISTURE,
            native_unit_of_measurement=PERCENTAGE,
            state_class=SensorStateClass.MEASUREMENT,
        ),
        "soil_moisture",
    ),
    (
        SensorEntityDescription(
            key="conductivity",
            translation_key="conductivity",
            device_class=SensorDeviceClass.CONDUCTIVITY,
            native_unit_of_measurement=UnitOfConductivity.MICROSIEMENS_PER_CM,
            state_class=SensorStateClass.MEASUREMENT,
        ),
        "conductivity",
    ),
    (
        SensorEntityDescription(
            key="consumable",
            translation_key="consumable",
            native_unit_of_measurement=PERCENTAGE,
            state_class=SensorStateClass.MEASUREMENT,
            icon="mdi:percent",
        ),
        "consumable",
    ),
    (
        SensorEntityDescription(
            key="formaldehyde",
            translation_key="formaldehyde",
            native_unit_of_measurement=CONCENTRATION_MILLIGRAMS_PER_CUBIC_METER,
            state_class=SensorStateClass.MEASUREMENT,
            suggested_display_precision=3,
            icon="mdi:molecule",
        ),
        "formaldehyde",
    ),
    (
        SensorEntityDescription(
            key="toothbrush_score",
            translation_key="toothbrush_score",
            state_class=SensorStateClass.MEASUREMENT,
            icon="mdi:star-outline",
        ),
        "toothbrush_score",
    ),
    (
        SensorEntityDescription(
            key="toothbrush_counter",
            translation_key="toothbrush_counter",
            state_class=SensorStateClass.TOTAL_INCREASING,
            icon="mdi:counter",
        ),
        "toothbrush_counter",
    ),
    (
        SensorEntityDescription(
            key="power",
            translation_key="power",
            device_class=SensorDeviceClass.POWER,
            native_unit_of_measurement=UnitOfPower.WATT,
            state_class=SensorStateClass.MEASUREMENT,
            suggested_display_precision=2,
        ),
        "power",
    ),
    (
        SensorEntityDescription(
            key="energy",
            translation_key="energy",
            device_class=SensorDeviceClass.ENERGY,
            native_unit_of_measurement=UnitOfEnergy.KILO_WATT_HOUR,
            state_class=SensorStateClass.TOTAL_INCREASING,
            suggested_display_precision=3,
        ),
        "energy",
    ),
    (
        SensorEntityDescription(
            key="tvoc",
            translation_key="tvoc",
            device_class=SensorDeviceClass.VOLATILE_ORGANIC_COMPOUNDS,
            native_unit_of_measurement=CONCENTRATION_MICROGRAMS_PER_CUBIC_METER,
            state_class=SensorStateClass.MEASUREMENT,
        ),
        "tvoc",
    ),
    (
        SensorEntityDescription(
            key="dewpoint",
            translation_key="dewpoint",
            device_class=SensorDeviceClass.TEMPERATURE,
            native_unit_of_measurement=UnitOfTemperature.CELSIUS,
            state_class=SensorStateClass.MEASUREMENT,
            suggested_display_precision=1,
        ),
        "dewpoint",
    ),
)

_DEFAULT_MESH_SENSOR_PROPS: tuple[tuple[int, int, str], ...] = (
    (2, 2, "Prop 2:2"),
    (2, 3, "Prop 2:3"),
    (2, 4, "Prop 2:4"),
    (3, 1, "Prop 3:1"),
)


def _truncate_state(val: Any) -> Any:
    if isinstance(val, str) and len(val) > _MAX_STATE_LEN:
        return val[: _MAX_STATE_LEN - 3] + "..."
    return val


async def async_setup_entry(
    hass: HomeAssistant,
    entry: XiaomiMeshConfigEntry,
    async_add_entities: AddConfigEntryEntitiesCallback,
) -> None:
    coordinator = entry.runtime_data
    created_mesh_events: set[str] = set()
    created_mesh_props: set[tuple[str, int, int]] = set()
    created_spec_sensors: set[tuple[str, int, int]] = set()
    created_dyn_mibeacon: set[tuple[str, str]] = set()

    initial: list[SensorEntity] = [XiaomiMeshProxyStatusSensor(coordinator, entry.entry_id)]

    def _collect_mesh_sensors() -> list[SensorEntity]:
        prune_unexposed_keys(coordinator, created_mesh_events, lambda did: did)
        prune_unexposed_keys(coordinator, created_mesh_props, lambda k: k[0])
        target: list[SensorEntity] = []
        for dev in list(coordinator.mesh.devices_by_did.values()):
            if not coordinator.is_device_exposed(dev):
                continue
            has_spec_events = bool(dev.spec is not None and dev.spec.event_groups)
            if (dev.category == "sensor" or has_spec_events or dev.last_event) and dev.did not in created_mesh_events:
                created_mesh_events.add(dev.did)
                target.append(XiaomiMeshEventSensor(coordinator, dev))
            if dev.category != "sensor":
                continue
            spec_prop_keys = (
                {(p.siid, p.piid) for p in dev.spec.extended_properties}
                if dev.spec is not None
                else set()
            )
            if dev.spec is None:
                for siid, piid, label in _DEFAULT_MESH_SENSOR_PROPS:
                    if (dev.did, siid, piid) not in created_mesh_props:
                        created_mesh_props.add((dev.did, siid, piid))
                        target.append(XiaomiMeshPropertySensor(coordinator, dev, siid, piid, label))
            is_occ_dev = is_occupancy_sensor_device(model=dev.model, urn=dev.urn, spec=dev.spec)
            for siid, piid in list(dev.last_values.keys()):
                if (
                    ((siid, piid) == (2, 1) and is_occ_dev)
                    or (siid, piid) in spec_prop_keys
                    or (dev.did, siid, piid) in created_mesh_props
                ):
                    continue
                created_mesh_props.add((dev.did, siid, piid))
                target.append(XiaomiMeshPropertySensor(coordinator, dev, siid, piid, f"Prop {siid}:{piid}"))

        target.extend(
            collect_new_spec_entities(coordinator, "sensor", created_spec_sensors, XiaomiMeshSpecSensor)
        )
        for key in list(created_dyn_mibeacon):
            if key[0] not in coordinator.mibeacon_keys:
                created_dyn_mibeacon.discard(key)
        for mac, meta in list(coordinator.mibeacon_keys.items()):
            dev_name = str(meta.get("name") or f"MiBeacon {mac[-5:]}")
            dev_model = str(meta.get("model") or "")
            mac_flat = mac.replace(":", "").lower()
            for desc in _MIBEACON_SENSOR_DESCRIPTIONS:
                if not coordinator.mibeacon_has_key(mac, desc.key):
                    continue
                dkey = (mac, desc.key)
                if dkey in created_dyn_mibeacon:
                    continue
                created_dyn_mibeacon.add(dkey)
                target.append(
                    XiaomiMiBeaconSensor(
                        coordinator,
                        mac,
                        dev_name,
                        desc,
                        model=dev_model,
                    )
                )
            for desc, uid_suffix in _DYNAMIC_MIBEACON_SENSOR_DESCRIPTIONS:
                if not coordinator.mibeacon_has_key(mac, desc.key):
                    continue
                dkey = (mac, desc.key)
                if dkey in created_dyn_mibeacon:
                    continue
                created_dyn_mibeacon.add(dkey)
                target.append(
                    XiaomiMiBeaconSensor(
                        coordinator,
                        mac,
                        dev_name,
                        desc,
                        unique_id=entity_unique_id(coordinator, f"mb_{mac_flat}_{uid_suffix}"),
                        model=dev_model,
                    )
                )
        return target

    async_setup_mesh_platform(entry, async_add_entities, _collect_mesh_sensors, initial_entities=initial)


class XiaomiMeshEventSensor(XiaomiMeshEntityMixin, RestoreEntity, SensorEntity):
    """Exposes BLE Mesh MIoT events (`0xC8`/`0xCB`) and recent `siid:piid` readings."""

    _attr_force_update = True
    _attr_translation_key = "event"
    _attr_icon = "mdi:radar"
    _unrecorded_attributes = XiaomiMeshEntityMixin._unrecorded_attributes | frozenset(
        {"values", "address", "mac", "full_value"}
    )

    def __init__(self, coordinator: XiaomiMeshCoordinator, dev: MeshDevice) -> None:
        self._coordinator = coordinator
        self._did = dev.did
        self._restored: str | None = None
        self._attr_unique_id = entity_unique_id(coordinator, f"{dev.did}_event")
        self._attr_device_info = mesh_device_info(dev, default_model="BLE Mesh Sensor")

    def _raw_event(self) -> str | None:
        dev = self._dev
        if dev is not None and dev.last_event:
            self._restored = None
            return dev.last_event
        return self._restored

    @property
    def native_value(self) -> str | None:
        raw = self._raw_event()
        return _truncate_state(raw) if raw is not None else None

    @property
    def extra_state_attributes(self) -> dict[str, object]:
        dev = self._dev
        if dev is None:
            return {}
        attrs: dict[str, object] = {
            "values": {f"{s}:{p}": v for (s, p), v in dev.last_values.items()},
            "address": f"0x{dev.pri_address:04X}",
            "mac": dev.mac,
        }
        raw = self._raw_event()
        if isinstance(raw, str) and len(raw) > _MAX_STATE_LEN:
            attrs["full_value"] = raw
        return attrs

    def _state_snapshot(self) -> tuple[bool, str | None]:
        return (self.available, self.native_value)

    @callback
    def _on_mesh_event(self, did: str, _siid: int, _eiid: int, _evt: dict) -> None:
        if did == self._did and self._can_write_state():
            self._last_snapshot = self._state_snapshot()
            self.async_write_ha_state()

    async def async_added_to_hass(self) -> None:
        await super().async_added_to_hass()
        last = await self.async_get_last_state()
        if last is not None and last.state not in (STATE_UNKNOWN, STATE_UNAVAILABLE, ""):
            self._restored = str(last.attributes.get("full_value") or last.state)
        self._subscribe_mesh_updates()
        self.async_on_remove(
            self._coordinator.async_add_event_listener(self._on_mesh_event, did=self._did)
        )


class XiaomiMeshPropertySensor(XiaomiMeshEntityMixin, RestoreEntity, SensorEntity):
    """Numeric/raw MIoT `siid:piid` property sensor for BLE Mesh sensors without a bundled spec."""

    _coalesce_window_s = _NUMERIC_SENSOR_COALESCE_S
    _unrecorded_attributes = XiaomiMeshEntityMixin._unrecorded_attributes | frozenset({"full_value"})

    def __init__(self, coordinator: XiaomiMeshCoordinator, dev: MeshDevice, siid: int, piid: int, label: str) -> None:
        self._coordinator = coordinator
        self._did = dev.did
        self._siid = siid
        self._piid = piid
        self._restored: object = None
        self._attr_unique_id = entity_unique_id(coordinator, f"{dev.did}_p_{siid}_{piid}")
        self._attr_name = label
        self._attr_device_info = mesh_device_info(dev, default_model="BLE Mesh Sensor")

    def _raw_value(self) -> Any:
        dev = self._dev
        if dev is not None and (self._siid, self._piid) in dev.last_values:
            self._restored = None
            return dev.last_values[(self._siid, self._piid)]
        return self._restored

    @property
    def native_value(self) -> Any:
        val = self._raw_value()
        if isinstance(val, float) and not math.isfinite(val):
            return None
        return _truncate_state(clean_float(val))

    @property
    def extra_state_attributes(self) -> dict[str, Any] | None:
        val = self._raw_value()
        if isinstance(val, str) and len(val) > _MAX_STATE_LEN:
            return {"full_value": val}
        return None

    def _state_snapshot(self) -> Any:
        return typed_state_snapshot(self.available, self.native_value)

    async def async_added_to_hass(self) -> None:
        await super().async_added_to_hass()
        last = await self.async_get_last_state()
        if last is not None and last.state not in (STATE_UNKNOWN, STATE_UNAVAILABLE, ""):
            self._restored = parse_restored_number(str(last.attributes.get("full_value") or last.state))
        self._subscribe_mesh_updates()


class XiaomiMeshSpecSensor(XiaomiMeshEntityMixin, RestoreEntity, SensorEntity):
    """Read-only MIoT-Spec telemetry/enum sensor with HA-validated unit, device & state classes."""

    _coalesce_window_s = _NUMERIC_SENSOR_COALESCE_S
    _unrecorded_attributes = XiaomiMeshEntityMixin._unrecorded_attributes | frozenset({"full_value"})

    def __init__(
        self,
        coordinator: XiaomiMeshCoordinator,
        dev: MeshDevice,
        prop: MiotSpecProperty,
    ) -> None:
        self._coordinator = coordinator
        self._did = dev.did
        self._prop = prop
        self._is_enum = bool(prop.value_list)
        self._restored: object = None
        self._attr_unique_id = entity_unique_id(
            coordinator, f"{dev.did}_spec_s_{prop.siid}_{prop.piid}"
        )
        self._attr_name = prop.name
        self._attr_entity_category = entity_category_from_spec(prop)
        if prop.icon:
            self._attr_icon = prop.icon

        if self._is_enum:
            self._attr_device_class = SensorDeviceClass.ENUM
            self._attr_options = prop.option_labels()
            self._attr_native_unit_of_measurement = None
            self._attr_state_class = None
        else:
            raw_unit = prop.unit or None
            unit = _UNIT_NORMALIZATIONS.get(raw_unit, raw_unit) if raw_unit is not None else None
            dc = getattr(SensorDeviceClass, prop.device_class.upper(), None) if prop.device_class else None
            if dc is not None:
                allowed = _allowed_sensor_units(dc)
                if allowed is not None and unit not in allowed:
                    dc = None
            self._attr_device_class = dc
            self._attr_native_unit_of_measurement = unit
            if prop.suggested_display_precision is not None:
                self._attr_suggested_display_precision = prop.suggested_display_precision
            if prop.state_class and prop.device_class not in ("date", "timestamp", "enum"):
                sc = getattr(SensorStateClass, prop.state_class.upper(), None)
                if sc is not None:
                    self._attr_state_class = sc

        self._attr_device_info = mesh_device_info(
            dev, default_model="BLE Mesh Sensor" if dev.category == "sensor" else None
        )

    def _raw_live(self) -> tuple[bool, Any]:
        dev = self._dev
        key = (self._prop.siid, self._prop.piid)
        if dev is not None and key in dev.last_values:
            self._restored = None
            return True, dev.last_values[key]
        return False, None

    @property
    def native_value(self) -> Any:
        has_live, raw = self._raw_live()
        if not has_live:
            return self._restored
        if self._is_enum:
            # Return None for unmapped raw ints so HA Core ENUM validation never raises ValueError
            return self._prop.label_for_value(raw)
        if isinstance(raw, float) and not math.isfinite(raw):
            return None
        scaled = self._prop.apply_scale(raw)
        cleaned = clean_float(
            scaled,
            precision=self._prop.suggested_display_precision,
            device_class=self._prop.device_class,
        )
        return _truncate_state(cleaned)

    @property
    def extra_state_attributes(self) -> dict[str, Any] | None:
        has_live, raw = self._raw_live()
        val = raw if has_live else self._restored
        if isinstance(val, str) and len(val) > _MAX_STATE_LEN:
            return {"full_value": val}
        return None

    def _state_snapshot(self) -> Any:
        return typed_state_snapshot(self.available, self.native_value)

    async def async_added_to_hass(self) -> None:
        await super().async_added_to_hass()
        last = await self.async_get_last_state()
        if last is not None and last.state not in (STATE_UNKNOWN, STATE_UNAVAILABLE, ""):
            if self._is_enum:
                opts = getattr(self, "_attr_options", None) or self._prop.option_labels()
                if last.state in opts:
                    self._restored = last.state
            else:
                parsed = parse_restored_number(str(last.attributes.get("full_value") or last.state))
                if getattr(self, "_attr_state_class", None) is not None:
                    if isinstance(parsed, (int, float)) and not isinstance(parsed, bool) and math.isfinite(float(parsed)):
                        self._restored = clean_float(
                            parsed,
                            precision=self._prop.suggested_display_precision,
                            device_class=self._prop.device_class,
                        )
                else:
                    self._restored = parsed
        self._subscribe_mesh_updates()


class XiaomiMeshProxyStatusSensor(SensorEntity):
    """Shows currently connected Xiaomi Mesh GATT Proxy node MAC & compact link summary."""

    _attr_has_entity_name = True
    _attr_should_poll = False
    _attr_translation_key = "active_proxy"
    _attr_entity_category = EntityCategory.DIAGNOSTIC
    _attr_icon = "mdi:bluetooth-connect"
    _unrecorded_attributes = frozenset(
        {
            "rx_adv_pdus",
            "nearby_unprov_xiaomi_macs",
            "mismatched_network_ids",
            "last_gatt_error",
            "direct_proxies_online",
            "subscription_conflicts",
            "discovered_count",
            "adv_tx_proxies",
            "proxy_assignments_count",
            "avg_ack_ms",
            "gatt_sessions_count",
            "cluster_epoch",
        }
    )

    def __init__(self, coordinator: XiaomiMeshCoordinator, entry_id: str) -> None:
        self._coordinator = coordinator
        self._last_snapshot: Any = None
        self._last_core_snapshot: Any = None
        self._last_emitted_snapshot: Any = None
        self._coalesce_handle: asyncio.TimerHandle | None = None
        self._last_write_ts: float | None = None
        self._removed: bool = False
        self._attr_unique_id = f"{DOMAIN}_{entry_id}_active_proxy"
        self._attr_device_info = hub_device_info(entry_id)

    def _can_write_state(self) -> bool:
        if self._removed or (hasattr(self, "hass") and getattr(self, "hass", None) is None):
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

    def _cancel_coalesce(self) -> None:
        handle = self._coalesce_handle
        if handle is not None:
            handle.cancel()
            self._coalesce_handle = None

    def _link_telemetry(self) -> tuple[str, int, list[str], int, float | None, dict[str, Any]]:
        coord = self._coordinator
        has_gatt = coord._has_any_gatt()
        has_adv = coord.has_adv_tx_ready
        if has_gatt and has_adv:
            tx_mode = "gatt_and_adv_0x2a"
        elif has_gatt:
            tx_mode = "gatt"
        elif has_adv:
            tx_mode = "adv_0x2a"
        else:
            tx_mode = "none"
        gatt_sessions_count = (1 if coord._has_ha_bleak_gatt() else 0) + len(coord.pool.active_sessions)
        adv_tx_proxies = sorted(set(coord.pool.adv_tx_proxy_keys) | set(coord._ha_esphome_adv_services()))
        proxy_assignments_count = len(coord.pool._device_affinity) + len(coord._ha_adv_affinity)
        avg_ack_ms = round(coord.avg_ack_ms, 1) if coord.avg_ack_ms is not None else None
        cluster = coord.cluster_summary
        return tx_mode, gatt_sessions_count, adv_tx_proxies, proxy_assignments_count, avg_ack_ms, cluster

    @property
    def native_value(self) -> str:
        if self._coordinator.active_proxy_mac:
            return self._coordinator.active_proxy_mac
        if self._coordinator.has_adv_tx_ready:
            return "adv_0x2a_ready"
        return "disconnected"

    @property
    def extra_state_attributes(self) -> dict[str, object]:
        mesh = self._coordinator.mesh
        last_err = self._coordinator.last_gatt_error or self._coordinator.pool.last_gatt_error
        tx_mode, gatt_sessions_count, adv_tx_proxies, proxy_assignments_count, avg_ack_ms, cluster = (
            self._link_telemetry()
        )
        return {
            "keys_ready": mesh.keys_ready,
            "network_id": mesh.network_id.hex() if mesh.keys_ready else "",
            "unicast_address": f"0x{mesh.unicast_address:04X}",
            "active_proxy_source": self._coordinator.active_proxy_source or "none",
            "tx_mode": tx_mode,
            "gatt_sessions_count": gatt_sessions_count,
            "adv_tx_proxies": adv_tx_proxies,
            "proxy_assignments_count": proxy_assignments_count,
            "avg_ack_ms": avg_ack_ms,
            "cluster_primary": str(cluster.get("primary") or ""),
            "cluster_secondary": str(cluster.get("secondary") or ""),
            "cluster_epoch": int(cluster.get("epoch") or 0),
            "direct_proxies_online": self._coordinator.direct_proxies_online,
            "subscription_conflicts": self._coordinator.pool.subscription_conflicts,
            "auto_discover": self._coordinator.auto_discover,
            "mesh_device_count": len(mesh.devices_by_did),
            "mibeacon_device_count": len(self._coordinator.mibeacon_keys),
            "discovered_count": len(self._coordinator.discovered_unsaved_devices),
            "nearby_unprov_xiaomi_macs": sorted(self._coordinator.all_nearby_unprov_xiaomi.keys())[:8],
            "mismatched_network_ids": sorted(self._coordinator.all_mismatched_network_ids)[:6],
            "rx_adv_pdus": mesh.rx_adv_pdus,
            "last_gatt_error": last_err,
        }

    def _snapshot(self) -> tuple[tuple[object, ...], tuple[object, ...]]:
        mesh = self._coordinator.mesh
        last_err = self._coordinator.last_gatt_error or self._coordinator.pool.last_gatt_error
        tx_mode, gatt_sessions_count, adv_tx_proxies, proxy_assignments_count, avg_ack_ms, cluster = (
            self._link_telemetry()
        )
        core = (
            self.native_value,
            mesh.keys_ready,
            mesh.network_id if mesh.keys_ready else b"",
            mesh.unicast_address,
            self._coordinator.active_proxy_source,
            tx_mode,
            gatt_sessions_count,
            tuple(adv_tx_proxies),
            tuple(self._coordinator.direct_proxies_online),
            tuple(self._coordinator.pool.subscription_conflicts),
            self._coordinator.auto_discover,
            len(mesh.devices_by_did),
            len(self._coordinator.mibeacon_keys),
            len(self._coordinator.discovered_unsaved_devices),
            tuple(sorted(self._coordinator.all_mismatched_network_ids)[:6]),
            str(cluster.get("primary") or ""),
            str(cluster.get("secondary") or ""),
        )
        volatile = (
            proxy_assignments_count,
            avg_ack_ms,
            len(self._coordinator.all_nearby_unprov_xiaomi),
            last_err,
            int(cluster.get("epoch") or 0),
        )
        return (core, volatile)

    def _emit_snapshot_now(self, snap: tuple[tuple[object, ...], tuple[object, ...]]) -> None:
        self._cancel_coalesce()
        if not self._can_write_state():
            return
        self._last_write_ts = time.monotonic()
        self._last_emitted_snapshot = snap
        self._last_core_snapshot = snap[0]
        self.async_write_ha_state()

    def _flush_coalesced_write(self) -> None:
        self._coalesce_handle = None
        if not self._can_write_state() or getattr(self, "hass", None) is None:
            return
        snap = self._snapshot()
        self._last_snapshot = snap
        self._last_core_snapshot = snap[0]
        if snap == self._last_emitted_snapshot:
            return
        self._last_write_ts = time.monotonic()
        self._last_emitted_snapshot = snap
        self.async_write_ha_state()

    @callback
    def _on_update(self) -> None:
        if not self._can_write_state():
            return
        snap = self._snapshot()
        if snap == self._last_snapshot:
            return
        core_changed = snap[0] != self._last_core_snapshot
        self._last_snapshot = snap
        last_ts = self._last_write_ts
        if core_changed or last_ts is None:
            self._emit_snapshot_now(snap)
            return
        now = time.monotonic()
        elapsed = now - last_ts
        if elapsed >= _DIAG_SENSOR_COALESCE_S:
            self._emit_snapshot_now(snap)
            return
        if self._coalesce_handle is None:
            loop = getattr(getattr(self, "hass", None), "loop", None)
            call_later = getattr(loop, "call_later", None)
            if callable(call_later):
                self._coalesce_handle = call_later(
                    max(0.0, _DIAG_SENSOR_COALESCE_S - elapsed),
                    self._flush_coalesced_write,
                )
            else:
                self._emit_snapshot_now(snap)

    async def async_added_to_hass(self) -> None:
        self._removed = False
        snap = self._snapshot()
        self._last_snapshot = snap
        self._last_core_snapshot = snap[0]
        self._last_emitted_snapshot = snap
        self.async_on_remove(self._cancel_coalesce)
        add_disc = getattr(
            self._coordinator,
            "async_add_discovery_listener",
            self._coordinator.async_add_listener,
        )
        self.async_on_remove(add_disc(self._on_update))


class XiaomiMiBeaconSensor(XiaomiMiBeaconEntityMixin, RestoreEntity, SensorEntity):
    """Passive MiBeacon 0xFE95 sensor entity fed via ESPHome proxies."""

    _coalesce_window_s = _NUMERIC_SENSOR_COALESCE_S
    _unrecorded_attributes = XiaomiMiBeaconEntityMixin._unrecorded_attributes | frozenset({"full_value"})

    def __init__(
        self,
        coordinator: XiaomiMeshCoordinator,
        mac: str,
        dev_name: str,
        description: SensorEntityDescription,
        *,
        unique_id: str | None = None,
        model: str = "",
    ) -> None:
        self._coordinator = coordinator
        self._mac = mac
        self.entity_description = description
        self._restored: object = None
        if description.key == "action":
            self._attr_force_update = True
        self._attr_unique_id = unique_id or entity_unique_id(
            coordinator, f"{mac.replace(':', '').lower()}_{description.key}"
        )
        room = str((coordinator.mibeacon_keys.get(mac) or {}).get("room") or "")
        self._attr_device_info = mibeacon_device_info(mac, dev_name, model=model, suggested_area=room)

    def _raw_value(self) -> Any:
        val = self._coordinator.mibeacon_states.get(self._mac, {}).get(self.entity_description.key)
        if val is not None:
            self._restored = None
            return val
        return self._restored

    @property
    def native_value(self) -> Any:
        val = self._raw_value()
        if isinstance(val, float) and not math.isfinite(val):
            return None
        return _truncate_state(clean_float(val))

    @property
    def extra_state_attributes(self) -> dict[str, Any] | None:
        val = self._raw_value()
        if isinstance(val, str) and len(val) > _MAX_STATE_LEN:
            return {"full_value": val}
        return None

    def _state_snapshot(self) -> Any:
        if self.entity_description.key == "action":
            # Always emit action updates so repeated button presses are never suppressed
            return _UNSET
        return typed_state_snapshot(self.available, self.native_value)

    async def async_added_to_hass(self) -> None:
        await super().async_added_to_hass()
        if self.entity_description.key != "action":
            last = await self.async_get_last_state()
            if last is not None and last.state not in (STATE_UNKNOWN, STATE_UNAVAILABLE, ""):
                self._restored = parse_restored_number(str(last.attributes.get("full_value") or last.state))
        self._subscribe_mibeacon_updates()
