"""Import and runtime smoke tests for the native HACS Home Assistant integration.

Uses lightweight stdlib stubs for `homeassistant` and `voluptuous` so CI catches
broken imports (e.g. `Invalid handler specified`), ConfigFlow/OptionsFlow errors,
`Store` serialization/restoration bugs, and entity platform regressions even
without installing full Home Assistant Core.
"""
from __future__ import annotations

import asyncio
import importlib
import json
import struct
import sys
import time
import types
import unittest
from dataclasses import dataclass
from enum import IntFlag, StrEnum
from pathlib import Path
from types import SimpleNamespace
from typing import Any


def _install_ha_stubs() -> tuple[dict[str, Any], dict[str, dict[str, Any]]]:
    """Install minimal `homeassistant` and `voluptuous` modules into `sys.modules`."""
    saved: dict[str, Any] = {}
    store_backend: dict[str, dict[str, Any]] = {}

    def _reg(name: str, mod: types.ModuleType) -> types.ModuleType:
        if name not in saved:
            saved[name] = sys.modules.get(name)
        sys.modules[name] = mod
        return mod

    # voluptuous stub
    if "voluptuous" not in sys.modules:
        vol = types.ModuleType("voluptuous")

        class _Marker:
            def __init__(self, key: Any, default: Any = None) -> None:
                self.schema = key
                self.default = default

        class Schema:
            def __init__(self, schema: Any) -> None:
                self.schema = schema

            def __call__(self, data: Any) -> Any:
                return data

        vol.Schema = Schema  # type: ignore[attr-defined]
        vol.Required = _Marker  # type: ignore[attr-defined]
        vol.Optional = _Marker  # type: ignore[attr-defined]
        vol.In = lambda items: items  # type: ignore[attr-defined]
        vol.Invalid = ValueError  # type: ignore[attr-defined]
        _reg("voluptuous", vol)

    # homeassistant package hierarchy
    ha = _reg("homeassistant", types.ModuleType("homeassistant"))
    ha_const = _reg("homeassistant.const", types.ModuleType("homeassistant.const"))
    ha_const.EVENT_HOMEASSISTANT_STOP = "homeassistant_stop"  # type: ignore[attr-defined]
    ha_const.STATE_ON = "on"  # type: ignore[attr-defined]
    ha_const.STATE_OFF = "off"  # type: ignore[attr-defined]
    ha_const.STATE_UNKNOWN = "unknown"  # type: ignore[attr-defined]
    ha_const.STATE_UNAVAILABLE = "unavailable"  # type: ignore[attr-defined]
    ha_const.EntityCategory = SimpleNamespace(CONFIG="config", DIAGNOSTIC="diagnostic")  # type: ignore[attr-defined]
    ha_const.UnitOfLength = SimpleNamespace(METERS="m", CENTIMETERS="cm", MILLIMETERS="mm")  # type: ignore[attr-defined]
    ha_const.UnitOfRatio = SimpleNamespace(PARTS_PER_MILLION="ppm")  # type: ignore[attr-defined]
    ha_const.UnitOfTemperature = SimpleNamespace(CELSIUS="°C", FAHRENHEIT="°F", KELVIN="K")  # type: ignore[attr-defined]
    ha_const.UnitOfPressure = SimpleNamespace(HPA="hPa", PA="Pa", KPA="kPa", BAR="bar")  # type: ignore[attr-defined]
    ha_const.UnitOfElectricPotential = SimpleNamespace(VOLT="V", MILLIVOLT="mV")  # type: ignore[attr-defined]
    ha_const.UnitOfElectricCurrent = SimpleNamespace(AMPERE="A", MILLIAMPERE="mA")  # type: ignore[attr-defined]
    ha_const.UnitOfPower = SimpleNamespace(WATT="W", KILOWATT="kW")  # type: ignore[attr-defined]
    ha_const.UnitOfEnergy = SimpleNamespace(WATT_HOUR="Wh", KILO_WATT_HOUR="kWh")  # type: ignore[attr-defined]
    ha_const.UnitOfMass = SimpleNamespace(KILOGRAMS="kg", GRAMS="g")  # type: ignore[attr-defined]
    ha_const.UnitOfConductivity = SimpleNamespace(MICROSIEMENS_PER_CM="μS/cm")  # type: ignore[attr-defined]
    ha_const.UnitOfTime = SimpleNamespace(SECONDS="s", MINUTES="min", HOURS="h")  # type: ignore[attr-defined]
    ha_const.PERCENTAGE = "%"  # type: ignore[attr-defined]
    ha_const.LIGHT_LUX = "lx"  # type: ignore[attr-defined]
    ha_const.CONCENTRATION_MICROGRAMS_PER_CUBIC_METER = "μg/m³"  # type: ignore[attr-defined]
    ha_const.CONCENTRATION_MILLIGRAMS_PER_CUBIC_METER = "mg/m³"  # type: ignore[attr-defined]
    ha_const.CONCENTRATION_PARTS_PER_MILLION = "ppm"  # type: ignore[attr-defined]
    ha_const.ATTR_TEMPERATURE = "temperature"  # type: ignore[attr-defined]
    ha_const.CONF_DEVICE_ID = "device_id"  # type: ignore[attr-defined]
    ha_const.CONF_DOMAIN = "domain"  # type: ignore[attr-defined]
    ha_const.CONF_ENTITY_ID = "entity_id"  # type: ignore[attr-defined]
    ha_const.CONF_PLATFORM = "platform"  # type: ignore[attr-defined]
    ha_const.CONF_TYPE = "type"  # type: ignore[attr-defined]

    class Platform(StrEnum):
        BINARY_SENSOR = "binary_sensor"
        CLIMATE = "climate"
        COVER = "cover"
        EVENT = "event"
        LIGHT = "light"
        NUMBER = "number"
        SELECT = "select"
        SENSOR = "sensor"
        SWITCH = "switch"

    ha_const.Platform = Platform  # type: ignore[attr-defined]

    ha_exc = _reg("homeassistant.exceptions", types.ModuleType("homeassistant.exceptions"))

    class HomeAssistantError(Exception):
        pass

    class ConfigEntryError(HomeAssistantError):
        pass

    ha_exc.HomeAssistantError = HomeAssistantError  # type: ignore[attr-defined]
    ha_exc.ConfigEntryError = ConfigEntryError  # type: ignore[attr-defined]

    ha_core = _reg("homeassistant.core", types.ModuleType("homeassistant.core"))
    ha_core.HomeAssistant = object  # type: ignore[attr-defined]
    ha_core.Event = object  # type: ignore[attr-defined]
    ha_core.CALLBACK_TYPE = Any  # type: ignore[attr-defined]
    ha_core.EventStateChangedData = dict  # type: ignore[attr-defined]

    class HassJob:
        def __init__(self, target: Any, name: str = "") -> None:
            self.target = target
            self.name = name

    ha_core.HassJob = HassJob  # type: ignore[attr-defined]

    class ServiceCall:
        def __init__(self, domain: str, service: str, data: dict[str, Any] | None = None) -> None:
            self.domain = domain
            self.service = service
            self.data = dict(data or {})

    ha_core.ServiceCall = ServiceCall  # type: ignore[attr-defined]
    ha_core.callback = lambda fn: fn  # type: ignore[attr-defined]

    ha_ce = _reg("homeassistant.config_entries", types.ModuleType("homeassistant.config_entries"))

    class ConfigEntry:
        def __class_getitem__(cls, _item: Any) -> type:
            return cls

        def __init__(
            self,
            entry_id: str,
            data: dict[str, Any],
            options: dict[str, Any] | None = None,
            *,
            unique_id: str | None = None,
        ) -> None:
            self.entry_id = entry_id
            self.data = dict(data)
            self.options = dict(options or {})
            self.unique_id = unique_id
            self.runtime_data: Any = None
            self._unloads: list[Any] = []
            self._update_listeners: list[Any] = []

        def async_on_unload(self, fn: Any) -> None:
            self._unloads.append(fn)

        def add_update_listener(self, fn: Any) -> Any:
            self._update_listeners.append(fn)
            return lambda: None

    class ConfigFlow:
        hass: Any = None
        unique_id: str | None = None

        def __init_subclass__(cls, domain: str | None = None, **kwargs: Any) -> None:
            super().__init_subclass__(**kwargs)
            cls.DOMAIN = domain

        async def async_set_unique_id(self, unique_id: str | None = None, *, raise_on_progress: bool = True) -> Any:
            self.unique_id = unique_id
            return None

        def _abort_if_unique_id_configured(self, updates: dict[str, Any] | None = None) -> None:
            return None

        def async_abort(self, *, reason: str, description_placeholders: dict[str, str] | None = None) -> dict[str, Any]:
            res: dict[str, Any] = {"type": "abort", "reason": reason}
            if description_placeholders is not None:
                res["description_placeholders"] = description_placeholders
            return res

        def async_create_entry(
            self,
            *,
            title: str,
            data: dict[str, Any],
            description: str | None = None,
            description_placeholders: dict[str, str] | None = None,
        ) -> dict[str, Any]:
            res: dict[str, Any] = {"type": "create_entry", "title": title, "data": data}
            if description is not None:
                res["description"] = description
            if description_placeholders is not None:
                res["description_placeholders"] = description_placeholders
            return res

        def async_update_reload_and_abort(
            self,
            entry: Any,
            *,
            data_updates: dict[str, Any] | None = None,
            options: dict[str, Any] | None = None,
            reason: str = "reconfigure_successful",
        ) -> dict[str, Any]:
            if data_updates:
                entry.data = {**entry.data, **data_updates}
            if options is not None:
                entry.options = dict(options)
            return {"type": "abort", "reason": reason, "entry": entry}

        def _get_reconfigure_entry(self) -> Any:
            return self.hass.config_entries.async_get_known_entry(getattr(self, "_reconfigure_entry_id", ""))

        def async_show_form(
            self,
            *,
            step_id: str,
            data_schema: Any = None,
            errors: dict[str, str] | None = None,
            description_placeholders: dict[str, str] | None = None,
        ) -> dict[str, Any]:
            return {
                "type": "form",
                "step_id": step_id,
                "data_schema": data_schema,
                "errors": errors or {},
                "description_placeholders": description_placeholders or {},
            }

    class OptionsFlow:
        hass: Any = None
        handler: str = ""

        @property
        def config_entry(self) -> Any:
            return self.hass.config_entries.async_get_known_entry(self.handler)

        def async_show_menu(self, *, step_id: str, menu_options: list[str]) -> dict[str, Any]:
            return {"type": "menu", "step_id": step_id, "menu_options": list(menu_options)}

        def async_show_form(
            self,
            *,
            step_id: str,
            data_schema: Any = None,
            errors: dict[str, str] | None = None,
            description_placeholders: dict[str, str] | None = None,
        ) -> dict[str, Any]:
            return {
                "type": "form",
                "step_id": step_id,
                "data_schema": data_schema,
                "errors": errors or {},
                "description_placeholders": description_placeholders or {},
            }

        def async_create_entry(
            self,
            *,
            title: str,
            data: dict[str, Any],
            description: str | None = None,
            description_placeholders: dict[str, str] | None = None,
        ) -> dict[str, Any]:
            res: dict[str, Any] = {"type": "create_entry", "title": title, "data": data}
            if description is not None:
                res["description"] = description
            if description_placeholders is not None:
                res["description_placeholders"] = description_placeholders
            return res

        def async_update_reload_and_abort(
            self,
            entry: Any,
            *,
            data_updates: dict[str, Any] | None = None,
            options: dict[str, Any] | None = None,
            reason: str = "reconfigure_successful",
        ) -> dict[str, Any]:
            if data_updates:
                entry.data = {**entry.data, **data_updates}
            if options is not None:
                entry.options = dict(options)
            return {"type": "abort", "reason": reason, "entry": entry}

        def _get_reconfigure_entry(self) -> Any:
            return self.hass.config_entries.async_get_known_entry(getattr(self, "_reconfigure_entry_id", ""))

        def async_abort(self, *, reason: str, description_placeholders: dict[str, str] | None = None) -> dict[str, Any]:
            res: dict[str, Any] = {"type": "abort", "reason": reason}
            if description_placeholders is not None:
                res["description_placeholders"] = description_placeholders
            return res

    ha_ce.ConfigEntry = ConfigEntry  # type: ignore[attr-defined]
    ha_ce.ConfigFlow = ConfigFlow  # type: ignore[attr-defined]
    ha_ce.OptionsFlow = OptionsFlow  # type: ignore[attr-defined]
    ha_ce.ConfigFlowResult = dict  # type: ignore[attr-defined]
    ha.config_entries = ha_ce  # type: ignore[attr-defined]

    # homeassistant.helpers.*
    ha_helpers = _reg("homeassistant.helpers", types.ModuleType("homeassistant.helpers"))
    ha_dr = _reg("homeassistant.helpers.device_registry", types.ModuleType("homeassistant.helpers.device_registry"))

    class DeviceInfo(dict):
        pass

    class _FakeDevReg:
        def __init__(self) -> None:
            self.removed: list[str] = []
            self.devices: dict[str, Any] = {}
            self.updated: list[tuple[str, str | None]] = []

        def register(
            self,
            dev_id: str,
            *,
            identifiers: set[tuple[str, str]] | None = None,
            connections: set[tuple[str, str]] | None = None,
            name: str = "",
            area_id: str | None = None,
        ) -> Any:
            entry = SimpleNamespace(
                id=dev_id,
                identifiers=set(identifiers or ()),
                connections=set(connections or ()),
                name=name,
                name_by_user=None,
                area_id=area_id,
            )
            self.devices[dev_id] = entry
            return entry

        def async_get_device(
            self,
            *,
            identifiers: set[tuple[str, str]] | None = None,
            connections: set[tuple[str, str]] | None = None,
        ):
            if identifiers:
                for entry in self.devices.values():
                    if getattr(entry, "identifiers", set()) & identifiers:
                        return entry
                ident = next(iter(identifiers))
                return SimpleNamespace(
                    id=f"dev_{ident[1]}",
                    identifiers=identifiers,
                    connections=set(),
                    area_id=None,
                )
            if connections:
                low_conns = {(str(k), str(v).lower()) for k, v in connections}
                for entry in self.devices.values():
                    e_conns = {(str(k), str(v).lower()) for k, v in getattr(entry, "connections", ())}
                    if e_conns & low_conns:
                        return entry
            return None

        def async_update_device(self, dev_id: str, *, area_id: str | None = None) -> Any:
            entry = self.devices.get(dev_id)
            if entry is not None:
                entry.area_id = area_id
            self.updated.append((dev_id, area_id))
            return entry

        def async_remove_device(self, dev_id: str) -> None:
            self.removed.append(dev_id)
            self.devices.pop(dev_id, None)

    _fake_dr = _FakeDevReg()
    ha_dr.DeviceInfo = DeviceInfo  # type: ignore[attr-defined]
    ha_dr.DeviceEntry = object  # type: ignore[attr-defined]
    ha_dr.async_get = lambda _hass: _fake_dr  # type: ignore[attr-defined]
    ha_helpers.device_registry = ha_dr  # type: ignore[attr-defined]

    ha_ar = _reg("homeassistant.helpers.area_registry", types.ModuleType("homeassistant.helpers.area_registry"))

    class _FakeAreaReg:
        def __init__(self) -> None:
            self.areas: dict[str, Any] = {}

        def async_list_areas(self) -> list[Any]:
            return list(self.areas.values())

        def async_get_area(self, area_id: str) -> Any:
            return self.areas.get(area_id)

        def async_get_area_by_name(self, name: str) -> Any:
            low = name.strip().lower()
            for area in self.areas.values():
                if str(area.name).strip().lower() == low:
                    return area
            return None

        def async_get_or_create(self, name: str) -> Any:
            existing = self.async_get_area_by_name(name)
            if existing is not None:
                return existing
            aid = f"area_{len(self.areas) + 1}_{name.strip().lower().replace(' ', '_')}"
            entry = SimpleNamespace(id=aid, name=name.strip())
            self.areas[aid] = entry
            return entry

    _fake_ar = _FakeAreaReg()
    ha_ar.async_get = lambda _hass: _fake_ar  # type: ignore[attr-defined]
    ha_helpers.area_registry = ha_ar  # type: ignore[attr-defined]

    ha_ep = _reg("homeassistant.helpers.entity_platform", types.ModuleType("homeassistant.helpers.entity_platform"))
    ha_ep.AddEntitiesCallback = Any  # type: ignore[attr-defined]
    ha_ep.AddConfigEntryEntitiesCallback = Any  # type: ignore[attr-defined]
    ha_helpers.entity_platform = ha_ep  # type: ignore[attr-defined]

    ha_rs = _reg("homeassistant.helpers.restore_state", types.ModuleType("homeassistant.helpers.restore_state"))

    class RestoreEntity:
        _mock_last_state: Any = None

        async def async_added_to_hass(self) -> None:
            return None

        async def async_get_last_state(self) -> Any:
            return self._mock_last_state

        def async_on_remove(self, _fn: Any) -> None:
            return None

        def async_write_ha_state(self) -> None:
            return None

    _stored_states: dict[str, Any] = {}
    ha_rs.RestoreEntity = RestoreEntity  # type: ignore[attr-defined]
    ha_rs._stored_states = _stored_states  # type: ignore[attr-defined]
    ha_rs.async_get = lambda _hass: SimpleNamespace(  # type: ignore[attr-defined]
        async_get_stored_state=lambda eid: _stored_states.get(eid)
    )
    ha_helpers.restore_state = ha_rs  # type: ignore[attr-defined]

    ha_storage = _reg("homeassistant.helpers.storage", types.ModuleType("homeassistant.helpers.storage"))

    class Store:
        def __class_getitem__(cls, _item: Any) -> type:
            return cls

        def __init__(self, _hass: Any, _version: int, key: str) -> None:
            self.key = key

        async def async_load(self) -> Any:
            return store_backend.get(self.key)

        async def async_save(self, data: Any) -> None:
            store_backend[self.key] = data

        def async_delay_save(self, data_func: Any, delay: float = 0.0) -> None:
            del delay
            store_backend[self.key] = data_func()

        async def async_remove(self) -> None:
            store_backend.pop(self.key, None)

    ha_storage.Store = Store  # type: ignore[attr-defined]
    ha_helpers.storage = ha_storage  # type: ignore[attr-defined]

    ha_selector = _reg("homeassistant.helpers.selector", types.ModuleType("homeassistant.helpers.selector"))

    class _StubSelector:
        def __init__(self, config: Any = None) -> None:
            self.config = config

        def __call__(self, val: Any) -> Any:
            return val

    ha_selector.TextSelector = _StubSelector  # type: ignore[attr-defined]
    ha_selector.TextSelectorConfig = lambda **kw: SimpleNamespace(**kw)  # type: ignore[attr-defined]
    ha_selector.TextSelectorType = SimpleNamespace(PASSWORD="password", TEXT="text")  # type: ignore[attr-defined]
    ha_selector.SelectSelector = _StubSelector  # type: ignore[attr-defined]
    ha_selector.SelectSelectorConfig = lambda **kw: SimpleNamespace(**kw)  # type: ignore[attr-defined]
    ha_selector.SelectSelectorMode = SimpleNamespace(DROPDOWN="dropdown", LIST="list")  # type: ignore[attr-defined]
    ha_selector.SelectOptionDict = lambda **kw: dict(kw)  # type: ignore[attr-defined]
    ha_selector.ColorRGBSelector = _StubSelector  # type: ignore[attr-defined]
    ha_helpers.selector = ha_selector  # type: ignore[attr-defined]

    ha_ir = _reg("homeassistant.helpers.issue_registry", types.ModuleType("homeassistant.helpers.issue_registry"))
    ir_issues: dict[tuple[str, str], dict[str, Any]] = {}
    ha_ir.IssueSeverity = SimpleNamespace(WARNING="warning", ERROR="error", CRITICAL="critical")  # type: ignore[attr-defined]

    def _ir_create(_hass: Any, domain: str, issue_id: str, **kwargs: Any) -> None:
        ir_issues[(domain, issue_id)] = dict(kwargs)

    def _ir_delete(_hass: Any, domain: str, issue_id: str) -> None:
        ir_issues.pop((domain, issue_id), None)

    ha_ir.async_create_issue = _ir_create  # type: ignore[attr-defined]
    ha_ir.async_delete_issue = _ir_delete  # type: ignore[attr-defined]
    ha_ir._issues = ir_issues  # type: ignore[attr-defined]
    ha_helpers.issue_registry = ha_ir  # type: ignore[attr-defined]

    ha_cv_helper = _reg("homeassistant.helpers.config_validation", types.ModuleType("homeassistant.helpers.config_validation"))
    ha_cv_helper.entity_id_or_uuid = lambda v: str(v)  # type: ignore[attr-defined]
    ha_cv_helper.entity_ids_or_uuids = lambda v: [str(x) for x in (v if isinstance(v, (list, tuple)) else [v])]  # type: ignore[attr-defined]
    ha_cv_helper.config_entry_only_config_schema = lambda domain: (lambda cfg: cfg)  # type: ignore[attr-defined]
    ha_helpers.config_validation = ha_cv_helper  # type: ignore[attr-defined]

    ha_er = _reg("homeassistant.helpers.entity_registry", types.ModuleType("homeassistant.helpers.entity_registry"))

    class _FakeEntityRegistry:
        def __init__(self) -> None:
            self.entries: list[Any] = []

        def async_entries_for_device(self, device_id: str) -> list[Any]:
            return [e for e in self.entries if getattr(e, "device_id", "") == device_id]

        def async_entries_for_config_entry(self, config_entry_id: str) -> list[Any]:
            return [e for e in self.entries if getattr(e, "config_entry_id", "") == config_entry_id]

        def async_remove(self, entity_id: str) -> None:
            self.entries = [e for e in self.entries if getattr(e, "entity_id", "") != entity_id]

        def async_get_entity_id(self, domain: str, platform: str, unique_id: str) -> str | None:
            for e in self.entries:
                e_domain = getattr(e, "domain", "") or str(getattr(e, "entity_id", "")).split(".", 1)[0]
                e_plat = getattr(e, "platform", platform)
                if e_domain == domain and e_plat == platform and getattr(e, "unique_id", None) == unique_id:
                    return str(e.entity_id)
            return None

        def async_update_entity(self, entity_id: str, **kwargs: Any) -> Any:
            for e in self.entries:
                if getattr(e, "entity_id", "") == entity_id:
                    if "new_unique_id" in kwargs:
                        e.unique_id = kwargs["new_unique_id"]
                    if "name" in kwargs:
                        e.name = kwargs["name"]
                    if "icon" in kwargs:
                        e.icon = kwargs["icon"]
                    return e
            return None

        def async_validate_entity_ids(self, val: Any) -> list[str]:
            items = val if isinstance(val, (list, tuple)) else [val]
            by_id = {e.id: e.entity_id for e in self.entries if getattr(e, "id", None)}
            return [by_id.get(str(x), str(x)) for x in items]

    _fake_er = _FakeEntityRegistry()
    ha_er.RegistryEntry = object  # type: ignore[attr-defined]
    ha_er.async_get = lambda _hass: _fake_er  # type: ignore[attr-defined]
    ha_er.async_entries_for_device = lambda reg, dev_id: reg.async_entries_for_device(dev_id)  # type: ignore[attr-defined]
    ha_er.async_entries_for_config_entry = lambda reg, ce_id: reg.async_entries_for_config_entry(ce_id)  # type: ignore[attr-defined]
    ha_er.async_validate_entity_ids = lambda reg, val: reg.async_validate_entity_ids(val)  # type: ignore[attr-defined]
    ha_helpers.entity_registry = ha_er  # type: ignore[attr-defined]

    ha_hev = _reg("homeassistant.helpers.event", types.ModuleType("homeassistant.helpers.event"))
    state_listeners: dict[str, list[Any]] = {}

    def _track_state_change(_hass: Any, entity_ids: list[str], action_cb: Any) -> Any:
        for eid in entity_ids:
            state_listeners.setdefault(eid, []).append(action_cb)

        def _unsub() -> None:
            for eid in entity_ids:
                cbs = state_listeners.get(eid, [])
                if action_cb in cbs:
                    cbs.remove(action_cb)

        return _unsub

    ha_hev.async_track_state_change_event = _track_state_change  # type: ignore[attr-defined]
    ha_hev._listeners = state_listeners  # type: ignore[attr-defined]
    ha_helpers.event = ha_hev  # type: ignore[attr-defined]

    ha_trig = _reg("homeassistant.helpers.trigger", types.ModuleType("homeassistant.helpers.trigger"))
    ha_trig.TriggerActionType = Any  # type: ignore[attr-defined]
    ha_trig.TriggerInfo = dict  # type: ignore[attr-defined]
    ha_helpers.trigger = ha_trig  # type: ignore[attr-defined]

    ha_typ = _reg("homeassistant.helpers.typing", types.ModuleType("homeassistant.helpers.typing"))
    ha_typ.ConfigType = dict  # type: ignore[attr-defined]
    ha_helpers.typing = ha_typ  # type: ignore[attr-defined]

    ha_loader = _reg("homeassistant.loader", types.ModuleType("homeassistant.loader"))

    async def _async_get_integration(_hass: Any, _domain: str) -> Any:
        return SimpleNamespace(version="0.9.0")

    ha_loader.async_get_integration = _async_get_integration  # type: ignore[attr-defined]

    # homeassistant.components.*
    ha_comp = _reg("homeassistant.components", types.ModuleType("homeassistant.components"))
    ha_bt = _reg("homeassistant.components.bluetooth", types.ModuleType("homeassistant.components.bluetooth"))
    ha_bt.BluetoothServiceInfoBleak = object  # type: ignore[attr-defined]
    ha_bt.BluetoothChange = object  # type: ignore[attr-defined]
    ha_bt.BluetoothCallbackMatcher = lambda **kw: kw  # type: ignore[attr-defined]
    ha_bt.BluetoothScanningMode = SimpleNamespace(PASSIVE="passive")  # type: ignore[attr-defined]
    ha_bt.async_register_callback = lambda _hass, _cb, _m, _mode: (lambda: None)  # type: ignore[attr-defined]
    ha_bt.async_register_advertisement_callback = lambda _hass, _cb, _addr: (lambda: None)  # type: ignore[attr-defined]
    ha_bt.async_discovered_service_info = lambda _hass, connectable=True: ()  # type: ignore[attr-defined]
    ha_bt.async_scanner_count = lambda _hass, connectable=True: 1  # type: ignore[attr-defined]
    ha_bt.async_ble_device_from_address = lambda _hass, _mac, connectable=True: None  # type: ignore[attr-defined]
    ha_comp.bluetooth = ha_bt  # type: ignore[attr-defined]

    class _FakeBleakClient:
        pass

    bleak_mod = _reg("bleak", types.ModuleType("bleak"))
    bleak_mod.BleakClient = _FakeBleakClient  # type: ignore[attr-defined]

    brc_mod = _reg("bleak_retry_connector", types.ModuleType("bleak_retry_connector"))

    async def _default_establish_connection(_cls: Any, ble_dev: Any, _name: str, disconnected_callback: Any = None):
        raise RuntimeError(f"no stub BLE connection configured for {ble_dev}")

    brc_mod.establish_connection = _default_establish_connection  # type: ignore[attr-defined]
    brc_mod.BleakClientWithServiceCache = _FakeBleakClient  # type: ignore[attr-defined]

    class _BaseEntity:
        def async_on_remove(self, _fn: Any) -> None:
            return None

        def async_write_ha_state(self) -> None:
            return None

    ha_sw = _reg("homeassistant.components.switch", types.ModuleType("homeassistant.components.switch"))
    ha_sw.SwitchDeviceClass = SimpleNamespace(OUTLET="outlet", SWITCH="switch")  # type: ignore[attr-defined]
    ha_sw.SwitchEntity = _BaseEntity  # type: ignore[attr-defined]

    ha_lt = _reg("homeassistant.components.light", types.ModuleType("homeassistant.components.light"))
    ha_lt.ATTR_BRIGHTNESS = "brightness"  # type: ignore[attr-defined]
    ha_lt.ATTR_COLOR_TEMP_KELVIN = "color_temp_kelvin"  # type: ignore[attr-defined]
    ha_lt.ATTR_COLOR_MODE = "color_mode"  # type: ignore[attr-defined]
    ha_lt.ATTR_EFFECT = "effect"  # type: ignore[attr-defined]
    ha_lt.ATTR_HS_COLOR = "hs_color"  # type: ignore[attr-defined]
    ha_lt.ATTR_RGB_COLOR = "rgb_color"  # type: ignore[attr-defined]

    class LightEntityFeature(IntFlag):
        EFFECT = 4
        FLASH = 8
        TRANSITION = 32

    class ColorMode(StrEnum):
        UNKNOWN = "unknown"
        ONOFF = "onoff"
        BRIGHTNESS = "brightness"
        COLOR_TEMP = "color_temp"
        HS = "hs"
        RGB = "rgb"

    ha_lt.LightEntityFeature = LightEntityFeature  # type: ignore[attr-defined]
    ha_lt.ColorMode = ColorMode  # type: ignore[attr-defined]
    ha_lt.LightEntity = _BaseEntity  # type: ignore[attr-defined]

    ha_cl = _reg("homeassistant.components.climate", types.ModuleType("homeassistant.components.climate"))
    ha_cl.ATTR_CURRENT_TEMPERATURE = "current_temperature"  # type: ignore[attr-defined]
    ha_cl.ATTR_FAN_MODE = "fan_mode"  # type: ignore[attr-defined]
    ha_cl.ATTR_HVAC_MODE = "hvac_mode"  # type: ignore[attr-defined]

    class ClimateEntityFeature(IntFlag):
        TARGET_TEMPERATURE = 1
        FAN_MODE = 8
        TURN_OFF = 128
        TURN_ON = 256

    class HVACMode(StrEnum):
        OFF = "off"
        HEAT = "heat"
        COOL = "cool"
        HEAT_COOL = "heat_cool"
        AUTO = "auto"
        DRY = "dry"
        FAN_ONLY = "fan_only"

    ha_cl.ClimateEntityFeature = ClimateEntityFeature  # type: ignore[attr-defined]
    ha_cl.HVACMode = HVACMode  # type: ignore[attr-defined]
    ha_cl.ClimateEntity = _BaseEntity  # type: ignore[attr-defined]

    ha_da = _reg("homeassistant.components.device_automation", types.ModuleType("homeassistant.components.device_automation"))

    class _TriggerSchemaBase:
        def __init__(self, schema: dict[str, Any] | None = None) -> None:
            self.schema = dict(schema or {})

        def extend(self, extra: dict[Any, Any]) -> Any:
            return sys.modules["voluptuous"].Schema({**self.schema, **extra})

        def __call__(self, data: Any) -> Any:
            return data

    ha_da.DEVICE_TRIGGER_BASE_SCHEMA = _TriggerSchemaBase()  # type: ignore[attr-defined]
    ha_comp.device_automation = ha_da  # type: ignore[attr-defined]

    ha_cv = _reg("homeassistant.components.cover", types.ModuleType("homeassistant.components.cover"))
    ha_cv.ATTR_CURRENT_POSITION = "current_position"  # type: ignore[attr-defined]
    ha_cv.ATTR_POSITION = "position"  # type: ignore[attr-defined]
    ha_cv.CoverDeviceClass = SimpleNamespace(CURTAIN="curtain", WINDOW="window", BLIND="blind", SHADE="shade")  # type: ignore[attr-defined]

    class CoverEntityFeature(IntFlag):
        OPEN = 1
        CLOSE = 2
        SET_POSITION = 4
        STOP = 8

    ha_cv.CoverEntityFeature = CoverEntityFeature  # type: ignore[attr-defined]
    ha_cv.CoverEntity = _BaseEntity  # type: ignore[attr-defined]

    ha_sn = _reg("homeassistant.components.sensor", types.ModuleType("homeassistant.components.sensor"))
    ha_sn.SensorDeviceClass = SimpleNamespace(
        TEMPERATURE="temperature",
        HUMIDITY="humidity",
        BATTERY="battery",
        ILLUMINANCE="illuminance",
        DURATION="duration",
        DISTANCE="distance",
        CO2="carbon_dioxide",
        PM25="pm25",
        PM10="pm10",
        ATMOSPHERIC_PRESSURE="atmospheric_pressure",
        PRESSURE="pressure",
        POWER="power",
        VOLTAGE="voltage",
        ENERGY="energy",
        CURRENT="current",
        WEIGHT="weight",
        MOISTURE="moisture",
        CONDUCTIVITY="conductivity",
        VOLATILE_ORGANIC_COMPOUNDS="volatile_organic_compounds",
        VOLATILE_ORGANIC_COMPOUNDS_PARTS="volatile_organic_compounds_parts",
        ENUM="enum",
    )  # type: ignore[attr-defined]
    ha_sn.DEVICE_CLASS_UNITS = {  # type: ignore[attr-defined]
        "temperature": {"°C", "°F", "K"},
        "humidity": {"%"},
        "battery": {"%"},
        "illuminance": {"lx"},
        "duration": {"s", "min", "h"},
        "distance": {"m", "cm", "mm"},
        "carbon_dioxide": {"ppm"},
        "pm25": {"μg/m³"},
        "pm10": {"μg/m³"},
        "atmospheric_pressure": {"hPa", "Pa", "kPa", "bar"},
        "pressure": {"hPa", "Pa", "kPa", "bar"},
        "power": {"W", "kW"},
        "voltage": {"V", "mV"},
        "energy": {"Wh", "kWh"},
        "current": {"A", "mA"},
        "weight": {"kg", "g", "lb", "oz"},
        "moisture": {"%"},
        "conductivity": {"µS/cm", "μS/cm", "mS/cm"},
        "volatile_organic_compounds": {"μg/m³", "mg/m³"},
        "volatile_organic_compounds_parts": {"ppb", "ppm"},
    }
    ha_sn.SensorStateClass = SimpleNamespace(
        MEASUREMENT="measurement",
        TOTAL_INCREASING="total_increasing",
    )  # type: ignore[attr-defined]
    @dataclass(frozen=True)
    class SensorEntityDescription:
        key: str
        translation_key: str | None = None
        device_class: Any = None
        native_unit_of_measurement: str | None = None
        state_class: Any = None
        suggested_display_precision: int | None = None
        entity_category: Any = None
        icon: str | None = None

    ha_sn.SensorEntityDescription = SensorEntityDescription  # type: ignore[attr-defined]
    ha_sn.SensorEntity = _BaseEntity  # type: ignore[attr-defined]

    ha_bs = _reg("homeassistant.components.binary_sensor", types.ModuleType("homeassistant.components.binary_sensor"))
    ha_bs.BinarySensorDeviceClass = SimpleNamespace(
        OCCUPANCY="occupancy",
        DOOR="door",
        LIGHT="light",
        LOCK="lock",
        MOISTURE="moisture",
        PROBLEM="problem",
        SMOKE="smoke",
        TAMPER="tamper",
        VIBRATION="vibration",
        GAS="gas",
        BATTERY="battery",
        POWER="power",
        RUNNING="running",
    )  # type: ignore[attr-defined]

    @dataclass(frozen=True)
    class BinarySensorEntityDescription:
        key: str
        translation_key: str | None = None
        device_class: Any = None
        entity_category: Any = None
        icon: str | None = None

    ha_bs.BinarySensorEntityDescription = BinarySensorEntityDescription  # type: ignore[attr-defined]
    ha_bs.BinarySensorEntity = _BaseEntity  # type: ignore[attr-defined]

    ha_sel = _reg("homeassistant.components.select", types.ModuleType("homeassistant.components.select"))
    ha_sel.SelectEntity = _BaseEntity  # type: ignore[attr-defined]

    ha_num = _reg("homeassistant.components.number", types.ModuleType("homeassistant.components.number"))
    ha_num.NumberEntity = _BaseEntity  # type: ignore[attr-defined]
    ha_num.NumberDeviceClass = SimpleNamespace(
        DURATION="duration",
        DISTANCE="distance",
        TEMPERATURE="temperature",
        ILLUMINANCE="illuminance",
        POWER="power",
        VOLTAGE="voltage",
        CURRENT="current",
        ENERGY="energy",
        BATTERY="battery",
        HUMIDITY="humidity",
    )  # type: ignore[attr-defined]
    ha_num.NumberMode = SimpleNamespace(AUTO="auto", BOX="box", SLIDER="slider")  # type: ignore[attr-defined]
    ha_num.DEVICE_CLASS_UNITS = dict(ha_sn.DEVICE_CLASS_UNITS)  # type: ignore[attr-defined]

    ha_diag = _reg("homeassistant.components.diagnostics", types.ModuleType("homeassistant.components.diagnostics"))
    ha_diag.REDACTED = "**REDACTED**"  # type: ignore[attr-defined]

    def _stub_redact(data: Any, to_redact: Any) -> Any:
        if isinstance(data, dict):
            return {
                k: ("**REDACTED**" if (k in to_redact and v not in (None, "", [], {})) else _stub_redact(v, to_redact))
                for k, v in data.items()
            }
        if isinstance(data, list):
            return [_stub_redact(x, to_redact) for x in data]
        return data

    ha_diag.async_redact_data = _stub_redact  # type: ignore[attr-defined]
    ha_comp.diagnostics = ha_diag  # type: ignore[attr-defined]

    ha_sh = _reg("homeassistant.components.system_health", types.ModuleType("homeassistant.components.system_health"))
    ha_sh.SystemHealthRegistration = object  # type: ignore[attr-defined]
    ha_comp.system_health = ha_sh  # type: ignore[attr-defined]

    ha_ev = _reg("homeassistant.components.event", types.ModuleType("homeassistant.components.event"))

    class _FakeEventEntity(_BaseEntity):
        async def async_added_to_hass(self) -> None:
            return None

        def _trigger_event(self, event_type: str, event_attributes: dict[str, Any] | None = None) -> None:
            triggered = getattr(self, "triggered_events", None)
            if triggered is None:
                triggered = []
                self.triggered_events = triggered
            triggered.append((event_type, dict(event_attributes or {})))

    ha_ev.ATTR_EVENT_TYPE = "event_type"  # type: ignore[attr-defined]
    ha_ev.ATTR_EVENT_TYPES = "event_types"  # type: ignore[attr-defined]
    ha_ev.EventDeviceClass = SimpleNamespace(
        BUTTON="button",
        DOORBELL="doorbell",
        MOTION="motion",
    )  # type: ignore[attr-defined]
    ha_ev.EventEntity = _FakeEventEntity  # type: ignore[attr-defined]

    return saved, store_backend


def _restore_modules(saved: dict[str, Any]) -> None:
    for mod_name in list(sys.modules.keys()):
        if mod_name.startswith("custom_components.esphome_xiaomi_mesh"):
            sys.modules.pop(mod_name, None)
    for name, orig in saved.items():
        if orig is None:
            sys.modules.pop(name, None)
        else:
            sys.modules[name] = orig


class _FakeServices:
    def __init__(self) -> None:
        self.registered: dict[str, dict[str, Any]] = {}
        self._schemas: dict[tuple[str, str], Any] = {}
        self.calls: list[tuple[str, str, dict[str, Any], bool]] = []

    def async_services(self) -> dict[str, dict[str, Any]]:
        return self.registered

    def async_services_for_domain(self, domain: str) -> dict[str, Any]:
        return dict(self.registered.get(domain, {}))

    def has_service(self, domain: str, service: str) -> bool:
        return service in self.registered.get(domain, {})

    def async_register(
        self,
        domain: str,
        service: str,
        service_func: Any,
        schema: Any = None,
    ) -> None:
        self.registered.setdefault(domain, {})[service] = service_func
        if schema is not None:
            self._schemas[(domain, service)] = schema

    def async_remove(self, domain: str, service: str) -> None:
        dom = self.registered.get(domain)
        if dom is not None:
            dom.pop(service, None)
            if not dom:
                self.registered.pop(domain, None)
        self._schemas.pop((domain, service), None)

    async def async_call(
        self,
        domain: str,
        service: str,
        service_data: dict[str, Any] | None = None,
        blocking: bool = False,
        **_kwargs: Any,
    ) -> None:
        payload = dict(service_data or {})
        self.calls.append((domain, service, payload, bool(blocking)))
        handler = self.registered.get(domain, {}).get(service)
        if callable(handler):
            schema = self._schemas.get((domain, service))
            if callable(schema):
                payload = schema(payload)
            ha_core = sys.modules.get("homeassistant.core")
            sc_cls = getattr(ha_core, "ServiceCall", None)
            call_obj = sc_cls(domain, service, payload) if sc_cls is not None else SimpleNamespace(
                domain=domain, service=service, data=payload
            )
            res = handler(call_obj)
            if asyncio.iscoroutine(res):
                await res


class _FakeHass:
    def __init__(self, loop: asyncio.AbstractEventLoop) -> None:
        self.loop = loop
        self.data: dict[str, Any] = {}
        self.config = SimpleNamespace(components={"bluetooth"})
        self.fired_events: list[tuple[str, dict[str, Any]]] = []
        self.bus = SimpleNamespace(
            async_listen_once=lambda _ev, _cb: (lambda: None),
            async_fire=lambda ev_type, ev_data=None: self.fired_events.append((str(ev_type), dict(ev_data or {}))),
        )
        self.services = _FakeServices()
        self._entries: dict[str, Any] = {}
        self._loaded_entry_ids: set[str] = set()
        self.config_entries = SimpleNamespace(
            async_forward_entry_setups=self._forward_setups,
            async_unload_platforms=self._unload_platforms,
            async_reload=self._reload,
            async_update_entry=self._update_entry,
            async_get_known_entry=self._get_known_entry,
            async_entries=lambda _domain=None: list(self._entries.values()),
            async_loaded_entries=lambda _domain=None: [
                e for eid, e in self._entries.items() if eid in self._loaded_entry_ids
            ],
        )
        self.forwarded: list[str] = []
        self.reloaded: list[str] = []
        self.executor_jobs: list[Any] = []
        self._states: dict[str, Any] = {}
        self.states = SimpleNamespace(
            get=lambda eid: self._states.get(eid),
            set=lambda eid, st: self._states.__setitem__(eid, st),
        )

    def register_entry(self, entry: Any) -> None:
        self._entries[entry.entry_id] = entry

    def _get_known_entry(self, entry_id: str) -> Any:
        return self._entries[entry_id]

    async def _forward_setups(self, entry: Any, platforms: list[str]) -> None:
        self._entries[entry.entry_id] = entry
        self._loaded_entry_ids.add(entry.entry_id)
        self.forwarded = [str(p) for p in platforms]

    async def _unload_platforms(self, entry: Any, _platforms: list[str]) -> bool:
        self._loaded_entry_ids.discard(entry.entry_id)
        return True

    async def _reload(self, entry_id: str) -> None:
        self.reloaded.append(entry_id)

    def _update_entry(
        self,
        entry: Any,
        *,
        data: dict[str, Any] | None = None,
        options: dict[str, Any] | None = None,
        unique_id: Any = ...,
    ) -> bool:
        changed = False
        if data is not None and entry.data != data:
            entry.data = dict(data)
            changed = True
        if options is not None and entry.options != options:
            entry.options = dict(options)
            changed = True
        if unique_id is not ... and getattr(entry, "unique_id", None) != unique_id:
            entry.unique_id = unique_id
            changed = True
        if changed:
            for fn in list(getattr(entry, "_update_listeners", ())):
                self.loop.create_task(fn(self, entry))
        return changed

    async def async_add_executor_job(self, func: Any, *args: Any) -> Any:
        self.executor_jobs.append(func)
        return func(*args)

    def async_create_background_task(self, coro: Any, name: str = "") -> asyncio.Task:
        return self.loop.create_task(coro, name=name)

    def async_create_task(self, coro: Any) -> asyncio.Task:
        return self.loop.create_task(coro)

    def async_run_hass_job(self, job: Any, *args: Any) -> Any:
        res = job.target(*args)
        if asyncio.iscoroutine(res):
            return self.loop.create_task(res)
        return res


class TestHacsIntegrationImportAndFlow(unittest.IsolatedAsyncioTestCase):
    def setUp(self) -> None:
        self._saved_mods, self._store_backend = _install_ha_stubs()

    def tearDown(self) -> None:
        _restore_modules(self._saved_mods)

    async def test_all_hacs_modules_import_and_config_flow_works(self) -> None:
        # Importing every module ensures HA will never fail with "Invalid handler specified"
        for mod_name in (
            "custom_components.esphome_xiaomi_mesh",
            "custom_components.esphome_xiaomi_mesh.const",
            "custom_components.esphome_xiaomi_mesh.core",
            "custom_components.esphome_xiaomi_mesh.core.coordinator",
            "custom_components.esphome_xiaomi_mesh.mesh",
            "custom_components.esphome_xiaomi_mesh.esphome",
            "custom_components.esphome_xiaomi_mesh.cloud",
            "custom_components.esphome_xiaomi_mesh.config_flow",
            "custom_components.esphome_xiaomi_mesh.diagnostics",
            "custom_components.esphome_xiaomi_mesh.system_health",
            "custom_components.esphome_xiaomi_mesh.switch",
            "custom_components.esphome_xiaomi_mesh.light",
            "custom_components.esphome_xiaomi_mesh.cover",
            "custom_components.esphome_xiaomi_mesh.climate",
            "custom_components.esphome_xiaomi_mesh.sensor",
            "custom_components.esphome_xiaomi_mesh.binary_sensor",
            "custom_components.esphome_xiaomi_mesh.select",
            "custom_components.esphome_xiaomi_mesh.number",
            "custom_components.esphome_xiaomi_mesh.event",
            "custom_components.esphome_xiaomi_mesh.device_trigger",
        ):
            importlib.import_module(mod_name)

        cc = importlib.import_module("custom_components.esphome_xiaomi_mesh")
        cf_mod = importlib.import_module("custom_components.esphome_xiaomi_mesh.config_flow")
        const = importlib.import_module("custom_components.esphome_xiaomi_mesh.const")
        crypto = importlib.import_module("custom_components.esphome_xiaomi_mesh.mesh._mesh_crypto")
        sw_mod = importlib.import_module("custom_components.esphome_xiaomi_mesh.switch")
        lt_mod = importlib.import_module("custom_components.esphome_xiaomi_mesh.light")
        sn_mod = importlib.import_module("custom_components.esphome_xiaomi_mesh.sensor")
        bs_mod = importlib.import_module("custom_components.esphome_xiaomi_mesh.binary_sensor")
        ha_ce = sys.modules["homeassistant.config_entries"]
        ha_exc = sys.modules["homeassistant.exceptions"]

        # 1. ConfigFlow: empty NetKey/AppKey generates local offline keys & parses hex unicast address
        flow = cf_mod.EspHomeXiaomiMeshConfigFlow()
        form = await flow.async_step_user(None)
        self.assertEqual(form["type"], "form")
        created = await flow.async_step_user(
            {
                const.CONF_NET_KEY: "",
                const.CONF_APP_KEY: "",
                const.CONF_IV_INDEX: 0,
                const.CONF_UNICAST_ADDRESS: "0x7E88",
                const.CONF_IMPORT_JSON: "",
            }
        )
        self.assertEqual(created["type"], "create_entry")
        self.assertEqual(created["data"][const.CONF_UNICAST_ADDRESS], 0x7E88)
        self.assertEqual(len(created["data"][const.CONF_NET_KEY]), 32)

        # 2. Setup entry + Store serialization/restoration of MeshSpecRule & SEQ
        hass = _FakeHass(asyncio.get_running_loop())
        entry_data = {
            **created["data"],
            const.CONF_DEVICES: [
                {
                    "did": "sw_tri",
                    "name": "Hall 3-Gang",
                    "mac": "AA:BB:CC:11:22:33",
                    "pri_address": 0x0010,
                    "ele_num": 3,
                    "category": "switch",
                    "proto": "auto",
                },
                {
                    "did": "lamp_1",
                    "name": "Desk Lamp",
                    "pri_address": 0x0020,
                    "ele_num": 1,
                    "category": "light",
                },
                {
                    "did": "es1_1",
                    "name": "Living Presence",
                    "pri_address": 0x0030,
                    "ele_num": 1,
                    "category": "sensor",
                    "urn": "urn:miot-spec-v2:device:occupancy-sensor:0000A0BF:linp-es1:1",
                },
            ],
            const.CONF_MIBEACON_DEVICES: [
                {"mac": "11:22:33:44:55:66", "did": "ble_112233445566", "name": "ES3", "beaconkey": ""}
            ],
        }
        entry = ha_ce.ConfigEntry("entry_1", entry_data)
        self.assertTrue(await cc.async_setup_entry(hass, entry))
        coord = entry.runtime_data
        self.assertNotIn(const.DOMAIN, hass.data)

        # Simulate learned MeshSpecRule + SEQ advance -> stop -> reload and verify restoration!
        sw_dev = coord.mesh.devices_by_did["sw_tri"]
        sw_dev.learned_proto = "miot"
        sw_dev.learned_rules[(4, 1)] = crypto.MeshSpecRule(siid=4, piid=1, fmt="bool", index=0, notify="C5")
        coord.mesh.seq = 250
        await cc.async_unload_entry(hass, entry)

        entry2 = ha_ce.ConfigEntry("entry_1", entry_data)
        self.assertTrue(await cc.async_setup_entry(hass, entry2))
        coord2 = entry2.runtime_data
        # Restored SEQ jumps forward by startup stride (250 + 64 = 314)
        self.assertEqual(coord2.mesh.seq, 250 + 64)
        restored_sw = coord2.mesh.devices_by_did["sw_tri"]
        self.assertEqual(restored_sw.learned_proto, "miot")
        self.assertIn((4, 1), restored_sw.learned_rules)
        self.assertEqual(restored_sw.learned_rules[(4, 1)].notify, "C5")

        # 3. OptionsFlow menu, rotate_controller_address & CONF_SEQ exclusion
        entry2.options[const.CONF_SEQ] = 999999  # stale option value must be ignored
        opt_flow = cf_mod.EspHomeXiaomiMeshConfigFlow.async_get_options_flow(entry2)
        opt_flow.hass = hass
        opt_flow.handler = entry2.entry_id
        menu = await opt_flow.async_step_init()
        self.assertEqual(menu["type"], "menu")
        self.assertIn("rotate_controller_address", menu["menu_options"])
        self.assertIn("remove_mibeacon", menu["menu_options"])

        rot_res = await opt_flow.async_step_rotate_controller_address({const.CONF_UNICAST_ADDRESS: "0x7E99"})
        self.assertEqual(rot_res["type"], "create_entry")
        self.assertEqual(rot_res["data"][const.CONF_UNICAST_ADDRESS], 0x7E99)
        self.assertNotIn(const.CONF_SEQ, rot_res["data"])

        # 4. Entity platforms: switch / light / sensor / binary_sensor setup + HomeAssistantError on failed TX
        sw_entities: list[Any] = []
        await sw_mod.async_setup_entry(hass, entry2, sw_entities.extend)
        self.assertEqual(len(sw_entities), 3)
        self.assertTrue(all(e._attr_has_entity_name for e in sw_entities))
        with self.assertRaises(ha_exc.HomeAssistantError):
            await sw_entities[0].async_turn_on()

        lt_entities: list[Any] = []
        await lt_mod.async_setup_entry(hass, entry2, lt_entities.extend)
        self.assertEqual(len(lt_entities), 1)
        self.assertTrue(lt_entities[0]._attr_has_entity_name)
        self.assertIsNone(lt_entities[0].color_temp_kelvin)

        sn_entities: list[Any] = []
        await sn_mod.async_setup_entry(hass, entry2, sn_entities.extend)
        self.assertTrue(all(e._attr_has_entity_name for e in sn_entities))
        evt_sensors = [e for e in sn_entities if isinstance(e, sn_mod.XiaomiMeshEventSensor)]
        self.assertEqual(len(evt_sensors), 1)
        self.assertTrue(evt_sensors[0]._attr_force_update)

        bs_entities: list[Any] = []
        await bs_mod.async_setup_entry(hass, entry2, bs_entities.extend)
        self.assertTrue(all(e._attr_has_entity_name for e in bs_entities))
        self.assertTrue(any(isinstance(e, bs_mod.XiaomiMeshOccupancyBinarySensor) for e in bs_entities))

        # 5. Removing MiBeacon and saved Mesh device via Device Registry returns True cleanly
        self.assertTrue(
            await cc.async_remove_config_entry_device(
                hass, entry2, SimpleNamespace(identifiers={(const.DOMAIN, "ble_112233445566")})
            )
        )
        self.assertNotIn("11:22:33:44:55:66", coord2.mibeacon_keys)
        self.assertEqual(entry2.data[const.CONF_MIBEACON_DEVICES], [])

        await cc.async_unload_entry(hass, entry2)
        await cc.async_remove_entry(hass, entry2)

    async def test_shared_modules_and_versions_in_sync(self) -> None:
        root = Path(__file__).resolve().parent.parent
        cc_dir = root / "custom_components" / "esphome_xiaomi_mesh"
        xm_dir = root / "xiaomi_mesh"
        for src_name, dst_rel in (
            ("_native_loader.py", "core/_native_loader.py"),
            ("remote_catalog.py", "core/_remote_catalog.py"),
            ("protocol_core.py", "mesh/protocol_core.py"),
            ("mesh_crypto.py", "mesh/_mesh_crypto.py"),
            ("mesh_provisioner.py", "mesh/_mesh_provisioner.py"),
            ("mesh_self_heal.py", "mesh/_mesh_self_heal.py"),
            ("mibeacon.py", "mesh/_mibeacon.py"),
            ("miot_spec.py", "mesh/_miot_spec.py"),
            ("proximity_room.py", "mesh/_proximity_room.py"),
            ("esphome_api.py", "esphome/_esphome_api.py"),
            ("esphome_pool.py", "esphome/_esphome_pool.py"),
            ("deploy_gen.py", "esphome/_deploy_gen.py"),
            ("mi_cloud.py", "cloud/_mi_cloud.py"),
        ):
            self.assertEqual(
                (xm_dir / src_name).read_bytes(),
                (cc_dir / dst_rel).read_bytes(),
                f"{src_name} and {dst_rel} drifted out of sync",
            )
        flat_private = [p.name for p in cc_dir.glob("_*.py") if p.name != "__init__.py"]
        self.assertEqual(flat_private, [], f"Unexpected flat internal modules at component root: {flat_private}")
        for py_file in cc_dir.rglob("*.py"):
            self.assertNotIn("hass.data", py_file.read_text(encoding="utf-8"), f"Legacy hass.data in {py_file}")

        hacs_meta = json.loads((root / "hacs.json").read_text(encoding="utf-8"))
        self.assertEqual(hacs_meta["homeassistant"], "2026.9.0")
        self.assertTrue(hacs_meta["zip_release"])
        self.assertEqual(hacs_meta["filename"], "esphome_xiaomi_mesh.zip")
        self.assertIn("2026.9.0", (root / "README.md").read_text(encoding="utf-8"))

        manifest = json.loads((cc_dir / "manifest.json").read_text(encoding="utf-8"))
        self.assertNotIn("homeassistant", manifest)
        m_keys = list(manifest.keys())
        self.assertEqual(m_keys[:2], ["domain", "name"])
        self.assertEqual(m_keys[2:], sorted(m_keys[2:]), "manifest.json keys after domain/name must be sorted")
        self.assertEqual(manifest["version"], "1.1.13")
        self.assertEqual(manifest["dependencies"], [])
        self.assertIn("bluetooth", manifest["after_dependencies"])
        self.assertIn('version = "1.1.13"', (root / "pyproject.toml").read_text(encoding="utf-8"))
        self.assertIn('__version__ = "1.1.13"', (xm_dir / "__init__.py").read_text(encoding="utf-8"))
        self.assertIn('version: "1.1.13"', (root / "addon" / "config.yaml").read_text(encoding="utf-8"))
        deploy_mod = importlib.import_module("xiaomi_mesh.deploy_gen")
        adv_dir = root / "esphome" / "components" / "xiaomi_mesh_adv"
        for fname, embedded in deploy_mod._EMBEDDED_COMPONENT_FILES.items():
            self.assertEqual(embedded, (adv_dir / fname).read_text(encoding="utf-8"), f"Embedded drift: {fname}")
        web_ui_mod = importlib.import_module("xiaomi_mesh.web_ui")
        self.assertIn(f"v{manifest['version']}", web_ui_mod._INDEX_HTML)
        self.assertIn(f"const APP_VER = '{manifest['version']}';", web_ui_mod._INDEX_HTML)

        def _key_tree(obj: Any) -> Any:
            if isinstance(obj, dict):
                return {k: _key_tree(v) for k, v in sorted(obj.items())}
            return None

        strings_tree = _key_tree(json.loads((cc_dir / "strings.json").read_text(encoding="utf-8")))
        en_tree = _key_tree(json.loads((cc_dir / "translations" / "en.json").read_text(encoding="utf-8")))
        zh_tree = _key_tree(json.loads((cc_dir / "translations" / "zh-Hans.json").read_text(encoding="utf-8")))
        self.assertEqual(strings_tree, en_tree)
        self.assertEqual(strings_tree, zh_tree)

        import struct as _struct

        brand_dir = cc_dir / "brand"
        expected_pngs = {
            brand_dir / "icon.png": (256, 256),
            brand_dir / "icon@2x.png": (512, 512),
            brand_dir / "dark_icon.png": (256, 256),
            brand_dir / "dark_icon@2x.png": (512, 512),
            brand_dir / "logo.png": (640, 200),
            brand_dir / "logo@2x.png": (1280, 400),
            brand_dir / "dark_logo.png": (640, 200),
            brand_dir / "dark_logo@2x.png": (1280, 400),
            root / "addon" / "icon.png": (256, 256),
            root / "addon" / "logo.png": (640, 200),
        }
        for png_path, dims in expected_pngs.items():
            raw = png_path.read_bytes()
            self.assertEqual(raw[:8], b"\x89PNG\r\n\x1a\n", f"Invalid PNG header: {png_path}")
            self.assertEqual(raw[12:16], b"IHDR", f"Missing IHDR chunk: {png_path}")
            self.assertEqual(_struct.unpack(">II", raw[16:24]), dims, f"Unexpected dimensions for {png_path}")

        import tempfile as _tempfile
        import zipfile as _zipfile
        from scripts.build_release_zips import ARCH_SPECS, build_release_zips

        with _tempfile.TemporaryDirectory() as tmp_d:
            tmp_root = Path(tmp_d)
            dummy_native = tmp_root / "native"
            dummy_native.mkdir()
            for tag, _zip_name, _desc in ARCH_SPECS:
                (dummy_native / f"xiaomi_mesh_native.{tag}.abi3.so").write_bytes(f"dummy-{tag}".encode())
            out_dir = tmp_root / "dist"
            outs = build_release_zips(component_dir=cc_dir, native_dir=dummy_native, out_dir=out_dir)
            self.assertTrue(outs["universal"].is_file())
            self.assertTrue(outs["checksums"].is_file())
            self.assertTrue(outs["table"].is_file())
            with _zipfile.ZipFile(outs["universal"]) as zf:
                u_natives = {n for n in zf.namelist() if n.startswith("_native/")}
            self.assertEqual(len(u_natives), 6)
            for tag, zip_name, _desc in ARCH_SPECS:
                with _zipfile.ZipFile(outs[tag]) as zf:
                    s_natives = [n for n in zf.namelist() if n.startswith("_native/")]
                self.assertEqual(s_natives, [f"_native/xiaomi_mesh_native.{tag}.abi3.so"], zip_name)

    async def test_auto_discovery_gatt_retention_control_and_device_removal(self) -> None:
        cc = importlib.import_module("custom_components.esphome_xiaomi_mesh")
        cf_mod = importlib.import_module("custom_components.esphome_xiaomi_mesh.config_flow")
        const = importlib.import_module("custom_components.esphome_xiaomi_mesh.const")
        crypto = importlib.import_module("custom_components.esphome_xiaomi_mesh.mesh._mesh_crypto")
        sw_mod = importlib.import_module("custom_components.esphome_xiaomi_mesh.switch")
        lt_mod = importlib.import_module("custom_components.esphome_xiaomi_mesh.light")
        ha_ce = sys.modules["homeassistant.config_entries"]
        ha_bt = sys.modules["homeassistant.components.bluetooth"]
        ha_exc = sys.modules["homeassistant.exceptions"]
        brc = sys.modules["bleak_retry_connector"]

        net_key_hex = "00112233445566778899aabbccddeeff"
        app_key_hex = "ffeeddccbbaa99887766554433221100"

        # 1. ConfigFlow parses Docker bundle with proxies + manages proxies in OptionsFlow
        bundle = json.dumps(
            {
                "mesh": {
                    "net_key": net_key_hex,
                    "app_key": app_key_hex,
                    "unicast_address": "0x7E88",
                },
                "proxies": [{"host": "198.51.100.55", "port": 6053, "noise_psk": "abc=", "name": "living_proxy"}],
            }
        )
        flow = cf_mod.EspHomeXiaomiMeshConfigFlow()
        res_cfg = await flow.async_step_user({const.CONF_IMPORT_JSON: bundle, const.CONF_AUTO_DISCOVER: True})
        self.assertEqual(res_cfg["type"], "create_entry")
        self.assertEqual(len(res_cfg["data"][const.CONF_PROXIES]), 1)
        self.assertEqual(res_cfg["data"][const.CONF_PROXIES][0]["host"], "198.51.100.55")
        self.assertTrue(res_cfg["data"][const.CONF_AUTO_DISCOVER])

        # Prepare runtime test without real sockets by disabling direct proxies in entry
        entry_data = {
            **res_cfg["data"],
            const.CONF_PROXIES: [],
            const.CONF_DEVICES: [
                {
                    "did": "manual_mac_only",
                    "name": "Manual Switch",
                    "mac": "12:34:56:78:9A:BC",
                    "pri_address": 0,
                    "ele_num": 1,
                    "category": "switch",
                }
            ],
        }

        adv_callbacks: dict[str, Any] = {}
        global_callbacks: list[Any] = []
        proxy_mac = "AA:BB:CC:DD:EE:01"

        # Build valid NetworkID 0x1828 advertisement for net_key_hex
        probe_eng = crypto.MeshEngine()
        probe_eng.configure(net_key_hex=net_key_hex, app_key_hex=app_key_hex, iv_index=0, unicast_address=0x0022, seq=5)
        proxy_svc_bytes = b"\x00" + probe_eng.network_id

        cached_proxy_info = SimpleNamespace(
            address=proxy_mac,
            rssi=-52,
            connectable=True,
            device=SimpleNamespace(address=proxy_mac),
            service_data={"00001828-0000-1000-8000-00805f9b34fb": proxy_svc_bytes},
            service_uuids=["00001828-0000-1000-8000-00805f9b34fb"],
            name="MeshNode",
            time=time.monotonic(),
            raw=b"",
        )

        ha_bt.async_register_callback = lambda _h, cb, _m, _mode: (global_callbacks.append(cb) or (lambda: None))
        ha_bt.async_register_advertisement_callback = lambda _h, cb, addr: (
            adv_callbacks.__setitem__(addr, cb) or (lambda: adv_callbacks.pop(addr, None))
        )
        ha_bt.async_discovered_service_info = lambda _h, connectable=True: (
            [cached_proxy_info] if connectable else []
        )
        ha_bt.async_ble_device_from_address = lambda _h, addr, connectable=True: (
            cached_proxy_info.device if connectable and addr == proxy_mac else None
        )

        hass = _FakeHass(asyncio.get_running_loop())
        entry = ha_ce.ConfigEntry("entry_auto", entry_data)
        self.assertTrue(await cc.async_setup_entry(hass, entry))
        coord = entry.runtime_data

        # 2. Verify static 0x1828 candidate stays retained across >60s refresh cycles
        self.assertIn(proxy_mac, coord._proxy_candidates)
        old_dev, old_rssi, _ = coord._proxy_candidates[proxy_mac]
        coord._proxy_candidates[proxy_mac] = (old_dev, old_rssi, time.monotonic() - 90.0)
        cached_proxy_info.time = time.monotonic()
        coord._refresh_bt_discovered(include_raw=False)
        fresh_cands = coord._select_ha_candidates()
        self.assertTrue(any(m == proxy_mac for m, _, _ in fresh_cands))
        self.assertIn(proxy_mac, adv_callbacks)

        # 3. Verify manual MAC-only switch reports unbound unicast address rather than "no active Mesh GATT Proxy"
        sw_entities: list[Any] = []
        lt_entities: list[Any] = []
        await sw_mod.async_setup_entry(hass, entry, sw_entities.extend)
        await lt_mod.async_setup_entry(hass, entry, lt_entities.extend)
        self.assertEqual(len(sw_entities), 1)
        self.assertEqual(len(lt_entities), 0)

        with self.assertRaises(ha_exc.HomeAssistantError) as ctx_unbound:
            await sw_entities[0].async_turn_on()
        self.assertIn("unicast address", str(ctx_unbound.exception))

        # 4. Feed passive 0x2A packets:
        #    (a) Manual MAC-only switch at 0x0015 auto-binds its unicast address via _src_best_ttl
        manual_eng = crypto.MeshEngine()
        manual_eng.configure(net_key_hex=net_key_hex, app_key_hex=app_key_hex, iv_index=0, unicast_address=0x0015, seq=10)
        pdu_manual = manual_eng.build_network_pdus_for_access(0xFFFF, crypto.OP_GEN_ONOFF_STATUS + b"\x01")[0]
        raw_manual = bytes([len(pdu_manual) + 1, 0x2A]) + pdu_manual
        adv_callbacks["12:34:56:78:9A:BC"](
            SimpleNamespace(
                address="12:34:56:78:9A:BC",
                rssi=-60,
                connectable=False,
                device=None,
                service_data={},
                service_uuids=[],
                raw=raw_manual,
            )
        )
        self.assertEqual(coord.mesh.devices_by_did["manual_mac_only"].pri_address, 0x0015)

        #    (b) Unknown switch at 0x0033 + unknown CCT light at 0x0044 auto-discover and create HA entities!
        unk_sw_eng = crypto.MeshEngine()
        unk_sw_eng.configure(net_key_hex=net_key_hex, app_key_hex=app_key_hex, iv_index=0, unicast_address=0x0033, seq=1)
        pdu_unk_sw = unk_sw_eng.build_network_pdus_for_access(0xFFFF, crypto.OP_GEN_ONOFF_STATUS + b"\x01")[0]
        raw_unk_sw = bytes([len(pdu_unk_sw) + 1, 0x2A]) + pdu_unk_sw

        unk_lt_eng = crypto.MeshEngine()
        unk_lt_eng.configure(net_key_hex=net_key_hex, app_key_hex=app_key_hex, iv_index=0, unicast_address=0x0044, seq=1)
        pdu_unk_lt = unk_lt_eng.build_network_pdus_for_access(
            0xFFFF, crypto.OP_CTL_STATUS + bytes.fromhex("ffff0fa0")
        )[0]
        raw_unk_lt = bytes([len(pdu_unk_lt) + 1, 0x2A]) + pdu_unk_lt

        global_callbacks[0](
            SimpleNamespace(
                address="DE:AD:BE:EF:00:33",
                rssi=-65,
                connectable=False,
                device=None,
                service_data={},
                service_uuids=[],
                raw=raw_unk_sw,
            ),
            None,
        )
        global_callbacks[0](
            SimpleNamespace(
                address="DE:AD:BE:EF:00:44",
                rssi=-66,
                connectable=False,
                device=None,
                service_data={},
                service_uuids=[],
                raw=raw_unk_lt,
            ),
            None,
        )
        self.assertIn("mesh_0033", coord.mesh.devices_by_did)
        self.assertFalse(coord.mesh.devices_by_did["mesh_0033"].saved)
        self.assertEqual(len(sw_entities), 2)
        self.assertEqual(len(lt_entities), 1)

        # Verify auto-discovered devices survive Store persistence across reload
        await cc.async_unload_entry(hass, entry)
        entry_reloaded = ha_ce.ConfigEntry("entry_auto", entry.data, options=entry.options)
        self.assertTrue(await cc.async_setup_entry(hass, entry_reloaded))
        coord_reloaded = entry_reloaded.runtime_data
        self.assertIn("mesh_0033", coord_reloaded.mesh.devices_by_did)
        self.assertIn("mesh_0044", coord_reloaded.mesh.devices_by_did)

        # 5. Control succeeds via on-demand HA Bleak GATT connection (with 0x2902 CCCD write) AND HA esphome ADV fallback
        written_chars: list[tuple[str, bytes]] = []
        written_descs: list[tuple[int, bytes]] = []

        class _FakeGattClient:
            def __init__(self) -> None:
                self.is_connected = True
                self.mtu_size = 69
                self.services = [
                    SimpleNamespace(
                        characteristics=[
                            SimpleNamespace(
                                uuid=crypto.GATT_PROXY_DATA_OUT_UUID,
                                descriptors=[
                                    SimpleNamespace(uuid="00002902-0000-1000-8000-00805f9b34fb", handle=42)
                                ],
                            )
                        ]
                    )
                ]

            async def start_notify(self, _uuid: str, _cb: Any) -> None:
                return None

            async def write_gatt_descriptor(self, handle: int, data: bytes) -> None:
                written_descs.append((handle, bytes(data)))

            async def write_gatt_char(self, uuid: str, data: bytes, response: bool = False) -> None:
                written_chars.append((uuid, bytes(data)))

            async def disconnect(self) -> None:
                self.is_connected = False

        async def _fake_establish(_cls: Any, _dev: Any, _name: str, disconnected_callback: Any = None):
            return _FakeGattClient()

        brc.establish_connection = _fake_establish
        sw_entities2: list[Any] = []
        await sw_mod.async_setup_entry(hass, entry_reloaded, sw_entities2.extend)
        auto_sw = next(e for e in sw_entities2 if e._did == "mesh_0033")
        await auto_sw.async_turn_on()
        self.assertIn((42, b"\x01\x00"), written_descs)
        self.assertGreaterEqual(len(written_chars), 2)

        # Also verify HA esphome.*_send_mesh_pdu fallback when GATT is dropped and no HA proxy is reachable
        if coord_reloaded._client is not None:
            await coord_reloaded._client.disconnect()
            coord_reloaded._client = None
        coord_reloaded._proxy_candidates.clear()
        coord_reloaded._nearby_proxies.clear()
        orig_disc = ha_bt.async_discovered_service_info
        ha_bt.async_discovered_service_info = lambda _h, connectable=True: ()
        hass.services.registered["esphome"] = {"proxy1_send_mesh_pdu": object()}
        await auto_sw.async_turn_off()
        ha_bt.async_discovered_service_info = orig_disc
        self.assertTrue(
            any(dom == "esphome" and svc == "proxy1_send_mesh_pdu" and "pdu_hex" in data for dom, svc, data, _b in hass.services.calls)
        )

        # 6. Deleting both manually added and auto-discovered devices returns True (never "rejected by integration")
        #    and does NOT trigger an entry reload, and suppresses auto-rediscovery
        hass.reloaded.clear()
        self.assertTrue(
            await cc.async_remove_config_entry_device(
                hass, entry_reloaded, SimpleNamespace(identifiers={(const.DOMAIN, "manual_mac_only")})
            )
        )
        self.assertTrue(
            await cc.async_remove_config_entry_device(
                hass, entry_reloaded, SimpleNamespace(identifiers={(const.DOMAIN, "mesh_0033")})
            )
        )
        self.assertEqual(hass.reloaded, [])
        self.assertNotIn("manual_mac_only", coord_reloaded.mesh.devices_by_did)
        self.assertNotIn("mesh_0033", coord_reloaded.mesh.devices_by_did)
        self.assertEqual(entry_reloaded.data[const.CONF_DEVICES], [])

        # Repeated 0x2A packet from deleted mesh_0033 must stay suppressed until re-added manually
        self.assertFalse(
            coord_reloaded._apply_resolved_event(
                {"kind": "gen_onoff_status", "src": 0x0033, "ttl": 5, "params": {"onoff": False}},
                time.monotonic(),
            )
        )
        self.assertFalse(coord_reloaded.is_device_exposed(coord_reloaded.mesh.devices_by_did["mesh_0033"]))

        # 7. OptionsFlow manage_proxies + pick_discovered on remaining discovered light mesh_0044
        opt_flow = cf_mod.EspHomeXiaomiMeshConfigFlow.async_get_options_flow(entry_reloaded)
        opt_flow.hass = hass
        opt_flow.handler = entry_reloaded.entry_id
        px_res = await opt_flow.async_step_manage_proxies(
            {const.CONF_AUTO_DISCOVER: False, "esphome_proxy": "192.0.2.99:6053", "noise_psk": "testpsk="}
        )
        self.assertEqual(px_res["type"], "create_entry")
        self.assertFalse(px_res["data"][const.CONF_AUTO_DISCOVER])
        self.assertEqual(px_res["data"][const.CONF_PROXIES][0]["host"], "192.0.2.99")

        pick_res = await opt_flow.async_step_add_mesh_device(
            {"pick_discovered": "mesh_0044", "device_name": "Dining Light"}
        )
        self.assertEqual(pick_res["type"], "create_entry")
        self.assertEqual(pick_res["data"][const.CONF_DEVICES][0]["pri_address"], 0x0044)
        self.assertEqual(pick_res["data"][const.CONF_DEVICES][0]["name"], "Dining Light")

        # 8. Direct :6053 EspHomeProxyPool TX path in coordinator
        pool_writes: list[bytes] = []
        pool_mod = importlib.import_module("custom_components.esphome_xiaomi_mesh.esphome._esphome_pool")

        class _FakePoolClient:
            connected = True
            supports_adv_tx = False

            async def ble_write_gatt(self, _addr: int, _h: int, data: bytes, response: bool = False) -> None:
                pool_writes.append(bytes(data))

        coord_reloaded.pool._running = True
        coord_reloaded.pool._clients = {"198.51.100.55:6053": _FakePoolClient()}
        coord_reloaded.pool._session = pool_mod.ActiveGattSession(
            proxy_key="198.51.100.55:6053",
            ble_mac=proxy_mac,
            ble_addr_int=0xAABBCCDDEE01,
            mtu=69,
            handle_data_in=11,
            handle_data_out=12,
            connected_at=time.monotonic(),
        )
        ok_pool, via_pool = await coord_reloaded.async_set_property_detailed("mesh_0044", 2, 1, True)
        self.assertTrue(ok_pool)
        self.assertIn("gatt_proxy", via_pool)
        self.assertGreaterEqual(len(pool_writes), 1)
        coord_reloaded.pool._running = False
        coord_reloaded.pool._clients.clear()
        coord_reloaded.pool._session = None

        # 9. Brand-new factory Xiaomi/Linptech 0xFE95 unprovisioned switch triggers clear hint + keeps form inputs
        linptech_mac = "CC:DD:EE:11:22:33"
        mac_le = bytes(int(x, 16) for x in linptech_mac.split(":"))[::-1]
        fe95_unprov = (0x5090).to_bytes(2, "little") + (0x3456).to_bytes(2, "little") + b"\x01" + mac_le + (0x0021).to_bytes(2, "little")
        coord_reloaded._ingest_ha_service_info(
            SimpleNamespace(
                address=linptech_mac,
                rssi=-58,
                connectable=True,
                device=None,
                service_data={"0000fe95-0000-1000-8000-00805f9b34fb": fe95_unprov},
                service_uuids=[],
                name="Linptech Switch",
                raw=b"",
            ),
            include_raw=False,
        )
        self.assertIn(linptech_mac, coord_reloaded.all_nearby_unprov_xiaomi)

        sn_mod = importlib.import_module("custom_components.esphome_xiaomi_mesh.sensor")
        diag_sensor = sn_mod.XiaomiMeshProxyStatusSensor(coord_reloaded, entry_reloaded.entry_id)
        attrs = diag_sensor.extra_state_attributes
        self.assertIn(linptech_mac, attrs["nearby_unprov_xiaomi_macs"])
        self.assertIn("last_gatt_error", attrs)

        prov_res = await opt_flow.async_step_provision_sig_device(
            {
                "mac": linptech_mac,
                "device_name": "客厅领普开关",
                "pri_address": "0x0050",
                "category": "switch",
            }
        )
        self.assertEqual(prov_res["type"], "form")
        self.assertEqual(prov_res["errors"].get("base"), "xiaomi_unprov_not_sig")
        self.assertIn(linptech_mac, prov_res["description_placeholders"]["nearby_xiaomi"])
        defaults = {k.schema: k.default for k in prov_res["data_schema"].schema}
        self.assertEqual(defaults["mac"], linptech_mac)
        self.assertEqual(defaults["device_name"], "客厅领普开关")
        self.assertEqual(defaults["pri_address"], "0x0050")

        await cc.async_unload_entry(hass, entry_reloaded)
        await cc.async_remove_entry(hass, entry_reloaded)

    async def test_diagnostics_redaction_and_system_health(self) -> None:
        cc = importlib.import_module("custom_components.esphome_xiaomi_mesh")
        const = importlib.import_module("custom_components.esphome_xiaomi_mesh.const")
        diag_mod = importlib.import_module("custom_components.esphome_xiaomi_mesh.diagnostics")
        sh_mod = importlib.import_module("custom_components.esphome_xiaomi_mesh.system_health")
        ha_ce = sys.modules["homeassistant.config_entries"]

        net_key = "00112233445566778899aabbccddeeff"
        app_key = "ffeeddccbbaa99887766554433221100"
        dev_key = "aabbccddeeff00112233445566778899"
        beacon_key = "11223344556677889900aabbccddeeff"
        noise_psk = "dGVzdF9ub2lzZV9wc2tfMzJfYnl0ZXNfZmFrZV9rZXk="
        inline_secret = "abcdef0123456789abcdef0123456789"
        mesh_mac = "AA:BB:CC:11:22:33"
        mb_mac = "11:22:33:44:55:66"

        hass = _FakeHass(asyncio.get_running_loop())
        entry = ha_ce.ConfigEntry(
            "entry_diag",
            {
                const.CONF_NET_KEY: net_key,
                const.CONF_APP_KEY: app_key,
                const.CONF_IV_INDEX: 0,
                const.CONF_UNICAST_ADDRESS: 0x7E88,
                const.CONF_PROXIES: [
                    {"host": "198.51.100.55", "port": 6053, "noise_psk": noise_psk, "name": "esp-proxy", "enabled": True}
                ],
                const.CONF_DEVICES: [
                    {
                        "did": "sw_diag",
                        "name": "Diag Switch",
                        "mac": mesh_mac,
                        "pri_address": 0x0010,
                        "ele_num": 1,
                        "category": "switch",
                        "dev_key": dev_key,
                    }
                ],
                const.CONF_MIBEACON_DEVICES: [
                    {"mac": mb_mac, "did": "ble_112233445566", "name": "Temp", "beaconkey": beacon_key}
                ],
            },
        )
        entry.version = 1
        entry.title = "ESPHome Xiaomi BLE Mesh"
        # Prevent real TCP socket connect during test setup
        coord_mod = importlib.import_module("custom_components.esphome_xiaomi_mesh.core.coordinator")
        coord = coord_mod.XiaomiMeshCoordinator(hass, entry)
        coord.spec_registry.preload_catalog()
        def _mock_client(name: str, free: int) -> Any:
            return SimpleNamespace(
                connected=True,
                name=name,
                connections_free=free,
                connections_limit=3,
                supports_adv_tx=False,
                adv_count=42,
                device_info=SimpleNamespace(esphome_version="2026.2.0"),
                rtt_ms=11.5,
                last_error="",
            )

        coord.pool._clients = {
            "198.51.100.55:6053": _mock_client("esp-proxy", 2),
            "192.0.2.44:6053": _mock_client("esp-proxy-2", 1),
        }
        coord.active_proxy_mac = mesh_mac
        coord.active_proxy_source = "esphome_pool"
        coord.last_gatt_error = f"err on 198.51.100.55 ({mesh_mac}) token={inline_secret}"
        entry.runtime_data = coord
        hass.register_entry(entry)

        # Verify spec_cache_size counts actual cached specs (0 before fetch, 1 after) without clearing dirty
        snap0 = coord.get_diagnostics_snapshot()
        self.assertEqual(snap0["mesh_stats"]["spec_cache_size"], 0)
        self.assertTrue(snap0["mesh_stats"]["catalog_loaded"])

        # 1. ConfigEntry diagnostics layered redaction
        d_entry = await diag_mod.async_get_config_entry_diagnostics(hass, entry)
        dumped = json.dumps(d_entry)
        for secret in (net_key, app_key, dev_key, beacon_key, noise_psk, inline_secret, mesh_mac, mb_mac, "198.51.100.55", "192.0.2.44"):
            self.assertNotIn(secret, dumped, f"secret/PII leaked in diagnostics: {secret}")
        self.assertIn("198.51.100.x", dumped)
        self.assertIn("192.0.2.x", dumped)

        # 2. Device diagnostics for Mesh, MiBeacon, and Hub devices
        coord.pool._tx_diag_history = {"sw_diag": ("198.51.100.55:6053", "gatt_proxy")}
        dev_mesh = SimpleNamespace(id="dm", name="Diag Switch", manufacturer="Xiaomi", model="switch", identifiers={(const.DOMAIN, "sw_diag")})
        dm_out = await diag_mod.async_get_device_diagnostics(hass, entry, dev_mesh)
        self.assertNotIn(mesh_mac, json.dumps(dm_out))
        self.assertNotIn("198.51.100.55", json.dumps(dm_out))
        self.assertEqual(dm_out["mesh_device"]["did"], "sw_diag")
        self.assertEqual(dm_out["mesh_device"]["last_tx_bearer"], "gatt_proxy")
        self.assertEqual(dm_out["mesh_device"]["last_tx_proxy"], "198.51.100.x:6053")

        dev_mb = SimpleNamespace(id="dmb", name="Temp", manufacturer="Xiaomi", model="MiBeacon", identifiers={(const.DOMAIN, "ble_112233445566")})
        dmb_out = await diag_mod.async_get_device_diagnostics(hass, entry, dev_mb)
        self.assertNotIn(mb_mac, json.dumps(dmb_out))
        self.assertTrue(dmb_out["mibeacon_device"]["has_beaconkey"])
        self.assertIn("device_rssi", dmb_out["mibeacon_device"])

        # 3. System Health registration & summary (verifies proxies_online counts list[str] cleanly)
        registered: list[Any] = []
        sh_mod.async_register(hass, SimpleNamespace(async_register_info=registered.append))
        self.assertEqual(registered, [sh_mod.system_health_info])
        sh = await sh_mod.system_health_info(hass)
        self.assertEqual(sh["version"], "0.9.0")
        self.assertEqual(sh["proxies_online"], 2)
        self.assertEqual(sh["gatt_link"], "esphome_pool")
        self.assertEqual(sh["mesh_devices"], 1)
        self.assertEqual(sh["mibeacon_devices"], 1)
        self.assertIn("4498 models / 337 specs", sh["catalog_loaded"])
        del cc

    async def test_coordinator_targeted_listeners_and_write_coalescing(self) -> None:
        const = importlib.import_module("custom_components.esphome_xiaomi_mesh.const")
        coord_mod = importlib.import_module("custom_components.esphome_xiaomi_mesh.core.coordinator")
        entity_base = importlib.import_module("custom_components.esphome_xiaomi_mesh.core._entity_base")
        ha_ce = sys.modules["homeassistant.config_entries"]

        hass = _FakeHass(asyncio.get_running_loop())
        entry = ha_ce.ConfigEntry(
            "entry_fanout",
            {
                const.CONF_NET_KEY: "00112233445566778899aabbccddeeff",
                const.CONF_APP_KEY: "ffeeddccbbaa99887766554433221100",
                const.CONF_UNICAST_ADDRESS: 0x7E88,
                const.CONF_DEVICES: [
                    {"did": "dev_a", "name": "Lamp A", "pri_address": 0x0010, "category": "light"},
                    {"did": "dev_b", "name": "Lamp B", "pri_address": 0x0020, "category": "light"},
                ],
            },
        )
        coord = coord_mod.XiaomiMeshCoordinator(hass, entry)

        # 1. Targeted did / mac listener fan-out via register_coordinator_listener
        hits = {"global": 0, "dev_a": 0, "dev_b": 0, "mac_1": 0}
        u_g = coord.add_listener(lambda: hits.__setitem__("global", hits["global"] + 1))
        u_a = entity_base.register_coordinator_listener(coord, lambda: hits.__setitem__("dev_a", hits["dev_a"] + 1), did="dev_a")
        u_b = entity_base.register_coordinator_listener(coord, lambda: hits.__setitem__("dev_b", hits["dev_b"] + 1), did="dev_b")
        u_m = entity_base.register_coordinator_listener(coord, lambda: hits.__setitem__("mac_1", hits["mac_1"] + 1), mac="aa:bb:cc:dd:ee:01")

        coord._notify_listeners(did="dev_a")
        self.assertEqual(hits, {"global": 1, "dev_a": 1, "dev_b": 0, "mac_1": 0})
        coord._notify_listeners(mac="AA:BB:CC:DD:EE:01")
        self.assertEqual(hits, {"global": 2, "dev_a": 1, "dev_b": 0, "mac_1": 1})
        coord._notify_listeners()
        self.assertEqual(hits, {"global": 3, "dev_a": 2, "dev_b": 1, "mac_1": 2})

        u_g()
        u_a()
        u_b()
        u_m()
        self.assertEqual(coord._did_listeners, {})
        self.assertEqual(coord._mac_listeners, {})

        # 2. Per-device write coalescing collapses rapid queued writes to latest value
        sent_vals: list[object] = []
        first_gate = asyncio.Event()
        first_started = asyncio.Event()

        async def _fake_exec(did: str, siid: int, piid: int, value: object) -> tuple[bool, str]:
            sent_vals.append(value)
            if len(sent_vals) == 1:
                first_started.set()
                await first_gate.wait()
            coord.mesh.devices_by_did[did].last_values[(siid, piid)] = value
            return True, "mock_tx"

        coord._exec_set_property_detailed = _fake_exec  # type: ignore[method-assign]
        t1 = asyncio.create_task(coord.async_set_property_detailed("dev_a", 2, 2, 10))
        await first_started.wait()
        # Fire 3 rapid updates while t1 holds the per-device write lock -> coalesced into a single TX (90)
        t2 = asyncio.create_task(coord.async_set_property_detailed("dev_a", 2, 2, 30))
        t3 = asyncio.create_task(coord.async_set_property_detailed("dev_a", 2, 2, 60))
        t4 = asyncio.create_task(coord.async_set_property_detailed("dev_a", 2, 2, 90))
        await asyncio.sleep(0)
        first_gate.set()
        results = await asyncio.gather(t1, t2, t3, t4)
        self.assertTrue(all(ok for ok, _ in results))
        self.assertEqual(sent_vals, [10, 90])

    async def test_v080_cover_outlet_group_service_and_dynamic_mibeacon(self) -> None:
        cc = importlib.import_module("custom_components.esphome_xiaomi_mesh")
        const = importlib.import_module("custom_components.esphome_xiaomi_mesh.const")
        bundle_mod = importlib.import_module("custom_components.esphome_xiaomi_mesh.core._bundle")
        cf_mod = importlib.import_module("custom_components.esphome_xiaomi_mesh.config_flow")
        cv_mod = importlib.import_module("custom_components.esphome_xiaomi_mesh.cover")
        sw_mod = importlib.import_module("custom_components.esphome_xiaomi_mesh.switch")
        lt_mod = importlib.import_module("custom_components.esphome_xiaomi_mesh.light")
        sn_mod = importlib.import_module("custom_components.esphome_xiaomi_mesh.sensor")
        bs_mod = importlib.import_module("custom_components.esphome_xiaomi_mesh.binary_sensor")
        diag_mod = importlib.import_module("custom_components.esphome_xiaomi_mesh.diagnostics")
        spec_mod = importlib.import_module("custom_components.esphome_xiaomi_mesh.mesh._miot_spec")
        ha_ce = sys.modules["homeassistant.config_entries"]
        ha_cv = sys.modules["homeassistant.components.cover"]
        ha_sw = sys.modules["homeassistant.components.switch"]
        ha_sn = sys.modules["homeassistant.components.sensor"]
        ha_bs = sys.modules["homeassistant.components.binary_sensor"]
        ha_const = sys.modules["homeassistant.const"]
        ha_exc = sys.modules["homeassistant.exceptions"]

        # 1. Group address validation in core/_bundle.py
        self.assertTrue(bundle_mod.is_group_address(0xC001))
        self.assertFalse(bundle_mod.is_group_address(0x0010))
        self.assertEqual(bundle_mod.parse_unicast("0xC001", allow_group=True), 0xC001)
        self.assertEqual(bundle_mod.parse_mesh_address("0xFEFF"), 0xFEFF)
        with self.assertRaises(ValueError):
            bundle_mod.parse_unicast("0xC001")
        parsed_bundle = bundle_mod.parse_bundle_dict(
            {
                "mesh": {
                    "net_key": "00112233445566778899aabbccddeeff",
                    "app_key": "ffeeddccbbaa99887766554433221100",
                    "devices": [
                        {"did": "grp_l", "name": "All Lights", "pri_address": "0xC001", "ele_num": 4, "category": "light"},
                    ],
                }
            }
        )
        self.assertEqual(parsed_bundle[const.CONF_DEVICES][0]["pri_address"], 0xC001)
        self.assertEqual(parsed_bundle[const.CONF_DEVICES][0]["ele_num"], 1)

        hass = _FakeHass(asyncio.get_running_loop())
        mb_mac = "A4:C1:38:77:88:99"
        entry = ha_ce.ConfigEntry(
            "entry_v08",
            {
                const.CONF_NET_KEY: "00112233445566778899aabbccddeeff",
                const.CONF_APP_KEY: "ffeeddccbbaa99887766554433221100",
                const.CONF_IV_INDEX: 0,
                const.CONF_UNICAST_ADDRESS: 0x7E88,
                const.CONF_DEVICES: [
                    {"did": "curt_1", "name": "Living Curtain", "pri_address": 0x0010, "category": "curtain"},
                    {"did": "win_1", "name": "Balcony Window", "pri_address": 0x0011, "category": "curtain"},
                    {"did": "curt_pos", "name": "Pos Only Curtain", "pri_address": 0x0012, "category": "curtain"},
                    {"did": "plug_1", "name": "Smart Plug", "pri_address": 0x0013, "category": "switch"},
                    {"did": "sw_1", "name": "Wall Switch", "pri_address": 0x0014, "category": "switch"},
                    {"did": "grp_l", "name": "Group Lights", "pri_address": 0xC001, "category": "light"},
                    {"did": "grp_c", "name": "Group Curtains", "pri_address": 0xC002, "category": "curtain"},
                    {"did": "grp_s", "name": "Group Switches", "pri_address": 0xC003, "category": "switch"},
                ],
                const.CONF_MIBEACON_DEVICES: [
                    {"mac": mb_mac, "did": "ble_a4c138778899", "name": "ES3 Multi", "beaconkey": ""},
                ],
            },
        )
        self.assertTrue(await cc.async_setup_entry(hass, entry))
        coord = entry.runtime_data

        # Attach rich specs for window-opener, position-only curtain, and outlet
        win_spec = spec_mod.build_device_spec(
            {
                "s": [
                    {
                        "i": 2,
                        "t": "window-opener",
                        "p": [
                            {"i": 1, "t": "motor-control", "f": "uint8", "a": "w", "vl": [[0, "Pause"], [1, "Open"], [2, "Close"]]},
                            {"i": 2, "t": "target-position", "f": "uint8", "a": "rwn", "vr": [0, 100, 1]},
                            {"i": 3, "t": "current-position", "f": "uint8", "a": "rn", "vr": [0, 100, 1]},
                            {"i": 4, "t": "status", "f": "uint8", "a": "rn", "vl": [[0, "Stopped"], [1, "Opening"], [2, "Closing"]]},
                        ],
                    }
                ]
            },
            urn="urn:miot-spec-v2:device:window-opener:0000A0A1:demo-w1:1",
            model="demo.wopener.w1",
        )
        pos_only_spec = spec_mod.build_device_spec(
            {
                "s": [
                    {
                        "i": 2,
                        "t": "curtain",
                        "p": [
                            {"i": 2, "t": "target-position", "f": "uint8", "a": "rwn", "vr": [0, 100, 1]},
                            {"i": 3, "t": "current-position", "f": "uint8", "a": "rn", "vr": [0, 100, 1]},
                        ],
                    }
                ]
            },
            urn="urn:miot-spec-v2:device:curtain:0000A00C:demo-p1:1",
            model="demo.curtain.posonly",
        )
        outlet_spec = spec_mod.build_device_spec(
            {"s": [{"i": 2, "t": "outlet", "p": [{"i": 1, "t": "on", "f": "bool", "a": "rwn"}]}]},
            urn="urn:miot-spec-v2:device:outlet:0000A002:demo-o1:1",
            model="demo.plug.p1",
        )
        coord.mesh.devices_by_did["win_1"].spec = win_spec
        coord.mesh.devices_by_did["curt_pos"].spec = pos_only_spec
        coord.mesh.devices_by_did["plug_1"].model = "demo.plug.p1"
        coord.mesh.devices_by_did["plug_1"].spec = outlet_spec

        # 2. Cover platform: open/close/stop/set_position/restore/assumed_state & switch exclusion
        miot_calls: list[tuple[str, int, int, object]] = []

        async def _mock_miot_set(did: str, siid: int, piid: int, val: object) -> tuple[bool, str]:
            miot_calls.append((did, siid, piid, val))
            coord.mesh.devices_by_did[did].last_values[(siid, piid)] = val
            return True, "mock"

        coord.async_send_miot_set = _mock_miot_set  # type: ignore[method-assign]

        covers: list[Any] = []
        await cv_mod.async_setup_entry(hass, entry, covers.extend)
        by_did = {c._did: c for c in covers}
        self.assertEqual(set(by_did.keys()), {"curt_1", "win_1", "curt_pos", "grp_c"})
        self.assertEqual(by_did["curt_1"]._attr_device_class, ha_cv.CoverDeviceClass.CURTAIN)
        self.assertEqual(by_did["win_1"]._attr_device_class, ha_cv.CoverDeviceClass.WINDOW)
        self.assertTrue(getattr(by_did["grp_c"], "_attr_assumed_state", False))
        self.assertFalse(getattr(by_did["curt_1"], "_attr_assumed_state", False))
        self.assertFalse(bool(by_did["curt_pos"]._attr_supported_features & ha_cv.CoverEntityFeature.STOP))

        # RestoreEntity position restoration
        by_did["curt_1"]._mock_last_state = SimpleNamespace(state="open", attributes={"current_position": 62})
        await by_did["curt_1"].async_added_to_hass()
        self.assertEqual(by_did["curt_1"].current_cover_position, 62)
        self.assertIs(by_did["curt_1"].is_closed, False)

        await by_did["win_1"].async_open_cover()
        await by_did["win_1"].async_close_cover()
        await by_did["win_1"].async_stop_cover()
        await by_did["win_1"].async_set_cover_position(position=35)
        await by_did["curt_pos"].async_open_cover()
        await by_did["curt_pos"].async_close_cover()
        self.assertEqual(
            miot_calls,
            [
                ("win_1", 2, 1, 1),
                ("win_1", 2, 1, 2),
                ("win_1", 2, 1, 0),
                ("win_1", 2, 2, 35),
                ("curt_pos", 2, 2, 100),
                ("curt_pos", 2, 2, 0),
            ],
        )
        coord.mesh.devices_by_did["win_1"].last_values[(2, 3)] = 0
        coord.mesh.devices_by_did["win_1"].last_values[(2, 4)] = 1
        self.assertEqual(by_did["win_1"].current_cover_position, 0)
        self.assertIs(by_did["win_1"].is_closed, True)
        self.assertIs(by_did["win_1"].is_opening, True)
        self.assertIs(by_did["win_1"].is_closing, False)

        # 3. Switch OUTLET device_class, curtain exclusion, and group assumed_state on switch & light
        switches: list[Any] = []
        await sw_mod.async_setup_entry(hass, entry, switches.extend)
        sw_by_did = {s._did: s for s in switches}
        self.assertNotIn("curt_1", sw_by_did)
        self.assertEqual(sw_by_did["plug_1"]._attr_device_class, ha_sw.SwitchDeviceClass.OUTLET)
        self.assertEqual(sw_by_did["sw_1"]._attr_device_class, ha_sw.SwitchDeviceClass.SWITCH)
        self.assertTrue(getattr(sw_by_did["grp_s"], "_attr_assumed_state", False))

        lights: list[Any] = []
        await lt_mod.async_setup_entry(hass, entry, lights.extend)
        self.assertEqual(len(lights), 1)
        self.assertTrue(getattr(lights[0], "_attr_assumed_state", False))

        # 4. send_group_command service registration, execution, error handling, multi-entry & unregister
        self.assertTrue(hass.services.has_service(const.DOMAIN, const.SERVICE_SEND_GROUP_COMMAND))
        grp_sent: list[dict[str, Any]] = []

        async def _mock_grp_cmd(group_addr: int, **kwargs: Any) -> bool:
            grp_sent.append({"group_addr": group_addr, **kwargs})
            return True

        coord.async_send_group_command = _mock_grp_cmd  # type: ignore[method-assign]
        await hass.services.async_call(
            const.DOMAIN,
            const.SERVICE_SEND_GROUP_COMMAND,
            {"group_address": "0xC001", "on": True, "brightness_pct": 80, "color_temp_k": 4000},
            blocking=True,
        )
        self.assertEqual(len(grp_sent), 1)
        self.assertEqual(grp_sent[0]["group_addr"], 0xC001)
        self.assertIs(grp_sent[0]["onoff"], True)
        self.assertEqual(grp_sent[0]["brightness_pct"], 80)
        self.assertEqual(grp_sent[0]["color_temp_k"], 4000)

        with self.assertRaises((ValueError, ha_exc.HomeAssistantError)):
            await hass.services.async_call(
                const.DOMAIN,
                const.SERVICE_SEND_GROUP_COMMAND,
                {"group_address": "0x0010", "on": True},
                blocking=True,
            )

        # Validate services.yaml contains send_group_command and expected fields
        svc_yaml = (
            Path(__file__).resolve().parent.parent / "custom_components" / "esphome_xiaomi_mesh" / "services.yaml"
        ).read_text(encoding="utf-8")
        for tok in ("send_group_command:", "group_address:", '"on":', "brightness_pct:", "color_temp_k:", "siid:", "piid:", "value:"):
            self.assertIn(tok, svc_yaml)

        # 5. OptionsFlow accepts group 0xC004 without MAC (ele_num forced to 1) & rejects group in controller rotate
        opt_flow = cf_mod.EspHomeXiaomiMeshConfigFlow.async_get_options_flow(entry)
        opt_flow.hass = hass
        opt_flow.handler = entry.entry_id
        add_grp = await opt_flow.async_step_add_mesh_device(
            {
                "device_name": "Kitchen Group",
                "mac": "",
                "pri_address": "0xC004",
                "category": "curtain",
                "ele_num": 3,
                "proto": "auto",
            }
        )
        self.assertEqual(add_grp["type"], "create_entry")
        added_rec = next(d for d in add_grp["data"][const.CONF_DEVICES] if d["pri_address"] == 0xC004)
        self.assertEqual(added_rec["ele_num"], 1)

        bad_rot = await opt_flow.async_step_rotate_controller_address({const.CONF_UNICAST_ADDRESS: "0xC001"})
        self.assertEqual(bad_rot["type"], "form")
        self.assertEqual(bad_rot["errors"].get("base"), "invalid_keys")

        # 6. Dynamic MiBeacon entities are NOT created until observed, then appear with exact metadata & polarity
        sensors: list[Any] = []
        bsensors: list[Any] = []
        await sn_mod.async_setup_entry(hass, entry, sensors.extend)
        await bs_mod.async_setup_entry(hass, entry, bsensors.extend)
        mac_flat = mb_mac.replace(":", "").lower()
        eid_pfx = f"{const.DOMAIN}_{entry.entry_id}_mb_{mac_flat}"
        dyn_uids = {
            f"{eid_pfx}_co2",
            f"{eid_pfx}_distance",
            f"{eid_pfx}_tamper",
            f"{eid_pfx}_lock",
            f"{eid_pfx}_close_range",
        }
        self.assertTrue(dyn_uids.isdisjoint({e._attr_unique_id for e in sensors + bsensors}))

        coord.mibeacon_states[mb_mac] = {
            "co2": 720,
            "occupancy_distance_m": 2.25,
            "tamper": "ON",
            "locked": "OFF",
            "occupancy_close_range": "ON",
        }
        coord._notify_listeners(mac=mb_mac)

        sn_by_uid = {e._attr_unique_id: e for e in sensors}
        bs_by_uid = {e._attr_unique_id: e for e in bsensors}
        co2_ent = sn_by_uid[f"{eid_pfx}_co2"]
        dist_ent = sn_by_uid[f"{eid_pfx}_distance"]
        self.assertEqual(co2_ent.entity_description.device_class, ha_sn.SensorDeviceClass.CO2)
        self.assertEqual(co2_ent.entity_description.native_unit_of_measurement, ha_const.UnitOfRatio.PARTS_PER_MILLION)
        self.assertEqual(co2_ent.native_value, 720)
        self.assertEqual(dist_ent.entity_description.device_class, ha_sn.SensorDeviceClass.DISTANCE)
        self.assertEqual(dist_ent.entity_description.native_unit_of_measurement, ha_const.UnitOfLength.METERS)
        self.assertEqual(dist_ent.native_value, 2.25)

        tamper_ent = bs_by_uid[f"{eid_pfx}_tamper"]
        lock_ent = bs_by_uid[f"{eid_pfx}_lock"]
        cr_ent = bs_by_uid[f"{eid_pfx}_close_range"]
        self.assertEqual(tamper_ent.entity_description.device_class, ha_bs.BinarySensorDeviceClass.TAMPER)
        self.assertIs(tamper_ent.is_on, True)
        self.assertEqual(lock_ent.entity_description.device_class, ha_bs.BinarySensorDeviceClass.LOCK)
        self.assertIs(lock_ent.is_on, True)  # locked="OFF" -> HA LOCK ON (Unlocked)
        coord.mibeacon_states[mb_mac]["locked"] = "ON"
        self.assertIs(lock_ent.is_on, False)  # locked="ON" -> HA LOCK OFF (Locked)
        self.assertEqual(cr_ent.entity_description.device_class, ha_bs.BinarySensorDeviceClass.OCCUPANCY)
        self.assertIs(cr_ent.is_on, True)

        # 7. Diagnostics & Proxy status sensor surface is_group & subscription_conflicts
        dev_grp_diag = await diag_mod.async_get_device_diagnostics(
            hass,
            entry,
            SimpleNamespace(id="dg", name="Group Lights", manufacturer="Xiaomi", model="light", identifiers={(const.DOMAIN, "grp_l")}),
        )
        self.assertTrue(dev_grp_diag["mesh_device"]["is_group"])
        proxy_sensor = next(e for e in sensors if isinstance(e, sn_mod.XiaomiMeshProxyStatusSensor))
        self.assertIn("subscription_conflicts", proxy_sensor.extra_state_attributes)

        # 8. Service stays registered while a second entry (distinct controller address) is loaded, then unregisters when last entry unloads
        entry2 = ha_ce.ConfigEntry("entry_v08_b", {**dict(entry.data), const.CONF_UNICAST_ADDRESS: 0x7E89})
        self.assertTrue(await cc.async_setup_entry(hass, entry2))
        await cc.async_unload_entry(hass, entry)
        self.assertTrue(hass.services.has_service(const.DOMAIN, const.SERVICE_SEND_GROUP_COMMAND))
        await cc.async_unload_entry(hass, entry2)
        self.assertFalse(hass.services.has_service(const.DOMAIN, const.SERVICE_SEND_GROUP_COMMAND))

    async def test_r3_climate_rgb_multichannel_repairs_flows_triggers_and_seeds(self) -> None:
        cc = importlib.import_module("custom_components.esphome_xiaomi_mesh")
        cf_mod = importlib.import_module("custom_components.esphome_xiaomi_mesh.config_flow")
        const = importlib.import_module("custom_components.esphome_xiaomi_mesh.const")
        lt_mod = importlib.import_module("custom_components.esphome_xiaomi_mesh.light")
        cv_mod = importlib.import_module("custom_components.esphome_xiaomi_mesh.cover")
        cl_mod = importlib.import_module("custom_components.esphome_xiaomi_mesh.climate")
        dt_mod = importlib.import_module("custom_components.esphome_xiaomi_mesh.device_trigger")
        diag_mod = importlib.import_module("custom_components.esphome_xiaomi_mesh.diagnostics")
        ha_ce = sys.modules["homeassistant.config_entries"]
        ha_cl = sys.modules["homeassistant.components.climate"]
        ha_lt = sys.modules["homeassistant.components.light"]
        ha_ir = sys.modules["homeassistant.helpers.issue_registry"]
        ha_er = sys.modules["homeassistant.helpers.entity_registry"]
        ha_hev = sys.modules["homeassistant.helpers.event"]

        net_key = "00112233445566778899aabbccddeeff"
        app_key = "ffeeddccbbaa99887766554433221100"
        hass = _FakeHass(asyncio.get_running_loop())
        entry = ha_ce.ConfigEntry(
            "entry_r3",
            {
                const.CONF_NET_KEY: net_key,
                const.CONF_APP_KEY: app_key,
                const.CONF_IV_INDEX: 0,
                const.CONF_UNICAST_ADDRESS: 0x7E40,
                const.CONF_PROXIES: [{"host": "198.51.100.30", "port": 6053, "noise_psk": "", "name": "p1", "enabled": True}],
                const.CONF_DEVICES: [
                    {"did": "panel_68", "name": "Panel 68", "mac": "AA:BB:CC:00:68:01", "pri_address": 0x0010, "ele_num": 3, "model": "090615.switch.akstft", "category": "switch"},
                    {"did": "panel_168", "name": "Panel 168", "mac": "AA:BB:CC:00:68:02", "pri_address": 0x0020, "ele_num": 3, "model": "lemesh.switch.sw2d02", "category": "switch"},
                    {"did": "ac_fb", "name": "Fallback AC", "mac": "AA:BB:CC:00:68:03", "pri_address": 0x0030, "ele_num": 1, "category": "climate"},
                    {"did": "grp_rgb", "name": "RGB Group", "mac": "", "pri_address": 0xC006, "ele_num": 1, "category": "light"},
                ],
                const.CONF_MIBEACON_DEVICES: [],
            },
        )
        hass.register_entry(entry)
        self.assertTrue(await cc.async_setup_entry(hass, entry))
        coord = entry.runtime_data

        # 1. Light platform: Template 68 (siid=10 RGB+Effect), Template 168 (3 RGB+CCT lights), ColorMode exclusivity
        lights: list[Any] = []
        await lt_mod.async_setup_entry(hass, entry, lights.extend)
        l68 = [x for x in lights if x._did == "panel_68"]
        l168 = [x for x in lights if x._did == "panel_168"]
        self.assertEqual([x._siid for x in l68], [8, 9, 10])
        self.assertEqual([x._siid for x in l168], [11, 12, 13])

        # Verify ColorMode exclusivity across all created lights
        for lt in lights:
            modes = lt._attr_supported_color_modes
            if ha_lt.ColorMode.RGB in modes or ha_lt.ColorMode.COLOR_TEMP in modes:
                self.assertNotIn(ha_lt.ColorMode.BRIGHTNESS, modes)
                self.assertNotIn(ha_lt.ColorMode.ONOFF, modes)

        rgb_68 = next(x for x in l68 if x._siid == 10)
        self.assertEqual(rgb_68._attr_supported_color_modes, {ha_lt.ColorMode.RGB})
        self.assertTrue(bool(rgb_68._attr_supported_features & ha_lt.LightEntityFeature.EFFECT))

        rgb_cct_168 = l168[0]
        self.assertEqual(rgb_cct_168._attr_supported_color_modes, {ha_lt.ColorMode.RGB, ha_lt.ColorMode.COLOR_TEMP})

        sent_props: list[tuple[str, int, int, object]] = []

        async def _mock_set_prop(did: str, siid: int, piid: int, val: object) -> tuple[bool, str]:
            sent_props.append((did, siid, piid, val))
            coord.mesh.devices_by_did[did].last_values[(siid, piid)] = val
            return True, "mock"

        coord.async_set_property_detailed = _mock_set_prop  # type: ignore[method-assign]
        coord.async_send_miot_set = _mock_set_prop  # type: ignore[method-assign]

        await rgb_68.async_turn_on(rgb_color=(0x12, 0x34, 0x56), effect="温馨篝火")
        self.assertEqual(rgb_68.rgb_color, (0x12, 0x34, 0x56))
        self.assertEqual(rgb_68.effect, "温馨篝火")
        self.assertIn(("panel_68", 10, 4, 0x123456), sent_props)
        self.assertIn(("panel_68", 10, 2, 2), sent_props)

        # 2. Multi-channel Cover discovery (_cover + _cover_s{siid})
        covers: list[Any] = []
        await cv_mod.async_setup_entry(hass, entry, covers.extend)
        c168 = [c for c in covers if c._did == "panel_168"]
        self.assertEqual([c._siid for c in c168], [14, 15])
        self.assertTrue(c168[0]._attr_unique_id.endswith("_cover"))
        self.assertTrue(c168[1]._attr_unique_id.endswith("_cover_s15"))

        # 3. Climate platform (Template 168 + fallback without spec + RestoreEntity + controls)
        climates: list[Any] = []
        await cl_mod.async_setup_entry(hass, entry, climates.extend)
        cl_168 = next(c for c in climates if c._did == "panel_168")
        cl_fb = next(c for c in climates if c._did == "ac_fb")
        self.assertEqual(cl_168._siid, 16)
        self.assertIn(ha_cl.HVACMode.COOL, cl_168._attr_hvac_modes)
        self.assertIn(ha_cl.HVACMode.OFF, cl_168._attr_hvac_modes)
        self.assertTrue(bool(cl_168._attr_supported_features & ha_cl.ClimateEntityFeature.TARGET_TEMPERATURE))
        self.assertTrue(bool(cl_168._attr_supported_features & ha_cl.ClimateEntityFeature.FAN_MODE))

        cl_fb._mock_last_state = SimpleNamespace(
            state="cool",
            attributes={"temperature": 23.0, "current_temperature": 25.5, "fan_mode": "low"},
        )
        await cl_fb.async_added_to_hass()
        self.assertEqual(cl_fb.hvac_mode, ha_cl.HVACMode.COOL)
        self.assertEqual(cl_fb.native_target_temperature, 23.0)

        sent_props.clear()
        await cl_168.async_set_hvac_mode(ha_cl.HVACMode.COOL)
        await cl_168.async_set_temperature(temperature=24)
        await cl_168.async_set_fan_mode("high")
        await cl_168.async_set_hvac_mode(ha_cl.HVACMode.OFF)
        self.assertIn(("panel_168", 16, 1, True), sent_props)
        self.assertIn(("panel_168", 16, 2, 1), sent_props)
        self.assertIn(("panel_168", 16, 4, 24), sent_props)
        self.assertIn(("panel_168", 17, 1, 4), sent_props)
        self.assertIn(("panel_168", 16, 1, False), sent_props)

        # 4. Repairs issue_registry lifecycle + proxy_seeds persistence + async_update_mesh_device
        coord.pool._clients["198.51.100.30:6053"] = SimpleNamespace(subscription_conflict=True, rtt_ms=12.0)  # type: ignore[assignment]
        coord.pool._health_seeds["198.51.100.30:6053"] = {"rtt_ms": 12.0, "ema_rssi": -55.0, "success_rate": 0.95}
        coord._sync_repair_issues()
        self.assertIn((const.DOMAIN, "subscription_conflict_198.51.100.30:6053"), ha_ir._issues)
        coord.pool._clients["198.51.100.30:6053"].subscription_conflict = False
        coord._sync_repair_issues()
        self.assertNotIn((const.DOMAIN, "subscription_conflict_198.51.100.30:6053"), ha_ir._issues)

        await coord._store.async_save(coord._serialize_runtime_state())
        stored_rt = await coord._store.async_load()
        self.assertIn("proxy_seeds", stored_rt)
        self.assertEqual(stored_rt["proxy_seeds"]["198.51.100.30:6053"]["rtt_ms"], 12.0)

        self.assertTrue(
            await coord.async_update_mesh_device("ac_fb", {"name": "Living AC", "pri_address": "0x0035", "proto": "miot"})
        )
        self.assertEqual(coord.mesh.devices_by_did["ac_fb"].name, "Living AC")
        self.assertEqual(coord.mesh.devices_by_did["ac_fb"].pri_address, 0x0035)

        # 5. ConfigFlow reconfigure + OptionsFlow edit_mesh_device
        flow = cf_mod.EspHomeXiaomiMeshConfigFlow()
        flow.hass = hass
        flow._reconfigure_entry_id = entry.entry_id
        reconf_res = await flow.async_step_reconfigure(
            {const.CONF_AUTO_DISCOVER: False, "esphome_proxy": "198.51.100.31:6053", "noise_psk": "", "remove_proxy": ""}
        )
        self.assertEqual(reconf_res["type"], "abort")
        self.assertFalse(entry.data[const.CONF_AUTO_DISCOVER])
        self.assertEqual(len(entry.data[const.CONF_PROXIES]), 2)

        opt = cf_mod.EspHomeXiaomiMeshConfigFlow.async_get_options_flow(entry)
        opt.hass = hass
        opt.handler = entry.entry_id
        sel_form = await opt.async_step_edit_mesh_device(None)
        self.assertEqual(sel_form["step_id"], "edit_mesh_device")
        edit_res = await opt.async_step_edit_mesh_device(
            {"did": "ac_fb", "device_name": "Master AC", "category": "climate", "ele_num": 1, "pri_address": "0x0036", "proto": "miot"}
        )
        self.assertEqual(edit_res["type"], "create_entry")
        self.assertEqual(coord.mesh.devices_by_did["ac_fb"].name, "Master AC")

        # 6. device_trigger.py (async_get_triggers & async_attach_trigger)
        ev_reg = ha_er.async_get(hass)
        ev_reg.entries.append(
            SimpleNamespace(
                id="ent_uuid_1",
                entity_id="event.panel_68_btn1",
                device_id="ha_dev_1",
                domain="event",
                platform=const.DOMAIN,
                device_class="button",
                original_device_class="button",
                capabilities={"event_types": ["click", "double_click", "long_press"]},
            )
        )
        triggers = await dt_mod.async_get_triggers(hass, "ha_dev_1")
        self.assertEqual([t["type"] for t in triggers], ["event_triggered", "click", "double_click", "long_press"])
        fired: list[dict[str, Any]] = []
        unsub = await dt_mod.async_attach_trigger(
            hass,
            {"platform": "device", "domain": const.DOMAIN, "device_id": "ha_dev_1", "entity_id": "ent_uuid_1", "type": "click"},
            lambda data, _ctx=None: fired.append(data),
            {"trigger_data": {"id": "t0"}},
        )
        cb = ha_hev._listeners["event.panel_68_btn1"][0]
        cb(
            SimpleNamespace(
                data={
                    "entity_id": "event.panel_68_btn1",
                    "old_state": SimpleNamespace(state="2026-01-01T00:00:00", attributes={}),
                    "new_state": SimpleNamespace(state="2026-01-01T00:00:01", attributes={"event_type": "click"}),
                },
                context=None,
            )
        )
        self.assertEqual(len(fired), 1)
        self.assertEqual(fired[0]["trigger"]["event_type"], "click")
        unsub()

        # 7. Group rgb_color service & diagnostics counts
        grp_sent: list[dict[str, Any]] = []

        async def _mock_grp(group_addr: int, **kwargs: Any) -> bool:
            grp_sent.append({"group_addr": group_addr, **kwargs})
            return True

        coord.async_send_group_command = _mock_grp  # type: ignore[method-assign]
        await hass.services.async_call(
            const.DOMAIN,
            const.SERVICE_SEND_GROUP_COMMAND,
            {"group_address": "0xC006", "siid": 10, "rgb_color": [255, 160, 64]},
            blocking=True,
        )
        self.assertEqual(grp_sent[0]["rgb_color"], (255, 160, 64))
        svc_yaml = (
            Path(__file__).resolve().parent.parent / "custom_components" / "esphome_xiaomi_mesh" / "services.yaml"
        ).read_text(encoding="utf-8")
        self.assertIn("rgb_color:", svc_yaml)

        d_diag = await diag_mod.async_get_device_diagnostics(
            hass,
            entry,
            SimpleNamespace(id="d168", name="Panel 168", manufacturer="Xiaomi", model="lemesh.switch.sw2d02", identifiers={(const.DOMAIN, "panel_168")}),
        )
        self.assertEqual(d_diag["mesh_device"]["spec"]["light_count"], 3)
        self.assertEqual(d_diag["mesh_device"]["spec"]["curtain_count"], 2)
        self.assertEqual(d_diag["mesh_device"]["spec"]["climate_count"], 1)

        # 8. MiBeacon wireless switch dynamic EventEntity triggers repeated identical clicks
        from xiaomi_mesh.mibeacon import _ST_TLV_HDR

        ev_mod = importlib.import_module("custom_components.esphome_xiaomi_mesh.event")
        added_ev: list[Any] = []
        await ev_mod.async_setup_entry(hass, entry, lambda ents: added_ev.extend(ents))
        btn_mac = "AA:BB:CC:DD:EE:77"
        coord._mibeacon_keys[btn_mac] = {"mac": btn_mac, "name": "PTX Switch"}
        coord.mibeacon_states[btn_mac] = {"action": "single"}
        coord._notify_listeners()
        mb_btn = next((e for e in added_ev if getattr(e, "_attr_unique_id", "").endswith("_aabbccddee77_button")), None)
        self.assertIsNotNone(mb_btn)
        await mb_btn.async_added_to_hass()
        for cnt in (10, 11):
            raw_mb = bytearray([0x40, 0x30, 0x8F, 0x03, cnt]) + _ST_TLV_HDR.pack(0x4E0C, 1) + b"\x00"
            coord._handle_mibeacon(btn_mac, -45, bytes(raw_mb), 1000.0 + cnt)
        single_triggers = [t for t in mb_btn.triggered_events if t[0] == "single"]
        self.assertGreaterEqual(len(single_triggers), 3)

        await cc.async_unload_entry(hass, entry)

    async def test_network_id_mismatch_error_details_and_proxy_sensor_attrs(self) -> None:
        cf_mod = importlib.import_module("custom_components.esphome_xiaomi_mesh.config_flow")
        coord_mod = importlib.import_module("custom_components.esphome_xiaomi_mesh.core.coordinator")
        sn_mod = importlib.import_module("custom_components.esphome_xiaomi_mesh.sensor")
        crypto = importlib.import_module("custom_components.esphome_xiaomi_mesh.mesh._mesh_crypto")
        ha_ce = sys.modules["homeassistant.config_entries"]

        net_key = "00112233445566778899aabbccddeeff"
        app_key = "ffeeddccbbaa99887766554433221100"
        other_eng = crypto.MeshEngine()
        other_eng.configure(
            net_key_hex="11223344556677889900aabbccddeeff",
            app_key_hex="aabbccddeeff00112233445566778899",
            iv_index=0,
            unicast_address=1,
        )
        hass = _FakeHass(asyncio.get_running_loop())
        entry = ha_ce.ConfigEntry(
            "entry_nid_diag",
            {
                "net_key": net_key,
                "app_key": app_key,
                "iv_index": 0,
                "unicast_address": 0x7E88,
                "devices": [
                    {
                        "did": "900001",
                        "name": "安想开关",
                        "mac": "AA:BB:CC:DD:EE:01",
                        "pri_address": 0x0010,
                        "ele_num": 3,
                        "category": "switch",
                    }
                ],
                "mibeacon_devices": [],
                "proxies": [],
                "auto_discover": True,
            },
        )
        coord = coord_mod.XiaomiMeshCoordinator(hass, entry)
        own_nid = coord.mesh.network_id.hex()
        other_nid = other_eng.network_id.hex()

        # Neighbor 0x1828 advertisement (unknown MAC) with rx_adv_pdus == 0 shows BOTH IDs
        svc_1828 = b"\x00" + other_eng.network_id
        coord._handle_bt_adv(
            SimpleNamespace(
                address="DE:AD:BE:EF:00:99",
                rssi=-62,
                service_data={"00001828-0000-1000-8000-00805f9b34fb": svc_1828},
                service_uuids=[],
                connectable=True,
                device=object(),
            ),
            None,
        )
        ok, msg = await coord._send_any_mesh_pdus([b"\x01\x02"])
        self.assertFalse(ok)
        self.assertIn(own_nid, msg)
        self.assertIn(other_nid, msg)

        # When 0x2A RX already works, error clarifies configured NetKey works & nearby 0x1828 is neighbor/other network
        coord.mesh.rx_adv_pdus = 3
        ok2, msg2 = await coord._send_any_mesh_pdus([b"\x01\x02"])
        self.assertFalse(ok2)
        self.assertIn("already decrypts 0x2A", msg2)
        self.assertIn("xiaomi_mesh_adv", msg2)

        # When mismatched 0x1828 MAC belongs to user's saved device, explicitly diagnose own-device mismatch
        coord.mesh.rx_adv_pdus = 0
        coord._handle_bt_adv(
            SimpleNamespace(
                address="AA:BB:CC:DD:EE:01",
                rssi=-55,
                service_data={"00001828-0000-1000-8000-00805f9b34fb": svc_1828},
                service_uuids=[],
                connectable=True,
                device=object(),
            ),
            None,
        )
        ok3, msg3 = await coord._send_any_mesh_pdus([b"\x01\x02"])
        self.assertFalse(ok3)
        self.assertIn("own device 0x1828 NetworkID mismatch", msg3)
        self.assertIn("安想开关", msg3)

        proxy_sensor = sn_mod.XiaomiMeshProxyStatusSensor(coord, entry.entry_id)
        attrs = proxy_sensor.extra_state_attributes
        self.assertEqual(attrs["network_id"], own_nid)
        self.assertEqual(attrs["mismatched_network_ids"], [other_nid])
        self.assertEqual(attrs["rx_adv_pdus"], 0)
        self.assertTrue(callable(cf_mod._handle_qr_step))

    async def test_plug_centiwatt_scaling_and_mibeacon_door_lock_entities(self) -> None:
        sn_mod = importlib.import_module("custom_components.esphome_xiaomi_mesh.sensor")
        bs_mod = importlib.import_module("custom_components.esphome_xiaomi_mesh.binary_sensor")
        coord_mod = importlib.import_module("custom_components.esphome_xiaomi_mesh.core.coordinator")
        crypto = importlib.import_module("custom_components.esphome_xiaomi_mesh.mesh._mesh_crypto")
        spec_mod = importlib.import_module("custom_components.esphome_xiaomi_mesh.mesh._miot_spec")
        ha_ce = sys.modules["homeassistant.config_entries"]
        hass = _FakeHass(asyncio.get_running_loop())

        # Verify Bleak seen_devices trim helper
        from xiaomi_mesh.ble_bleak import _trim_seen_devices

        fake_scanner = SimpleNamespace(
            _backend=SimpleNamespace(seen_devices={f"m{i}": i for i in range(300)})
        )
        self.assertEqual(_trim_seen_devices(fake_scanner), 300)
        self.assertEqual(fake_scanner._backend.seen_devices, {})

        entry = ha_ce.ConfigEntry(
            "entry_lock_plug",
            {
                "devices": [
                    {
                        "did": "plug1",
                        "name": "电饭煲插座",
                        "mac": "EC:4D:3E:CE:81:BF",
                        "pri_address": 0x0010,
                        "category": "plug",
                        "model": "zimi.plug.zncz01",
                    }
                ],
                "mibeacon_devices": [
                    {
                        "mac": "AA:11:22:33:44:55",
                        "name": "前门锁",
                        "beaconkey": "00112233445566778899aabbccddeeff",
                    }
                ],
            },
            options={},
        )
        coord = coord_mod.XiaomiMeshCoordinator(hass, entry)
        entry.runtime_data = coord
        hass.register_entry(entry)
        spec = spec_mod.build_device_spec(
            {
                "s": [
                    {"i": 2, "t": "outlet", "p": [{"i": 1, "t": "on", "f": "bool", "a": "rwn"}]},
                    {
                        "i": 3,
                        "t": "power-consumption",
                        "p": [
                            {
                                "i": 1,
                                "t": "electric-power",
                                "f": "uint32",
                                "a": "rn",
                                "u": "watt",
                                "vr": [0, 350000, 1],
                            }
                        ],
                    },
                ]
            },
            model="zimi.plug.zncz01",
        )
        dev = coord.mesh.devices_by_did["plug1"]
        dev.spec = spec
        prop = spec.get_property(3, 1)
        assert prop is not None
        psensor = sn_mod.XiaomiMeshSpecSensor(coord, dev, prop)
        psensor.hass = hass
        psensor.entity_id = "sensor.plug1_electric_power"
        psensor._mock_last_state = SimpleNamespace(state="4.65", attributes={})
        await psensor.async_added_to_hass()
        # Restored state must NOT be double-scaled
        self.assertEqual(psensor.native_value, 4.65)
        # Live raw wire value 229 -> 2.29 (not 229 or 0.0229)
        dev.last_values[(3, 1)] = 229
        self.assertEqual(psensor.native_value, 2.29)

        # Verify dynamic MiBeacon door lock entities (sensors + binary_sensors) are registered & exposed
        sensor_keys = {d.key for d, _ in sn_mod._DYNAMIC_MIBEACON_SENSOR_DESCRIPTIONS}
        binary_keys = {d.key for d, _, _ in bs_mod._DYNAMIC_MIBEACON_BINARY_DESCRIPTIONS}
        self.assertTrue({"lock_action", "lock_method", "lock_key_id"}.issubset(sensor_keys))
        self.assertTrue({"locked", "tamper", "door_left_open", "door_stuck", "knock"}.issubset(binary_keys))

        # Populate coordinator MiBeacon state as if 0x000B & 0x0007 decoded and check entity instantiation
        mac = "AA:11:22:33:44:55"
        coord.mibeacon_states[mac] = {
            "locked": "ON",
            "lock_action": 1,
            "lock_method": 2,
            "lock_key_id": 42,
            "door_left_open": "ON",
            "door_stuck": "OFF",
            "knock": "ON",
            "tamper": "OFF",
        }
        added_sensors = []
        await sn_mod.async_setup_entry(hass, entry, added_sensors.extend)
        added_bins = []
        await bs_mod.async_setup_entry(hass, entry, added_bins.extend)
        dyn_sensor_vals = {
            getattr(getattr(e, "entity_description", None), "key", ""): e.native_value
            for e in added_sensors
            if getattr(getattr(e, "entity_description", None), "key", "") in ("lock_action", "lock_method", "lock_key_id")
        }
        dyn_bin_vals = {
            getattr(getattr(e, "entity_description", None), "key", ""): e.is_on
            for e in added_bins
            if getattr(getattr(e, "entity_description", None), "key", "") in ("locked", "door_left_open", "door_stuck", "knock")
        }
        self.assertEqual(dyn_sensor_vals, {"lock_action": 1, "lock_method": 2, "lock_key_id": 42})
        # "locked"="ON" has invert=True on HA LOCK device class -> is_on=False (locked!)
        self.assertEqual(
            dyn_bin_vals,
            {"locked": False, "door_left_open": True, "door_stuck": False, "knock": True},
        )
        self.assertIsNotNone(crypto.MeshDevice)

    async def test_placeholder_beaconkey_and_runtime_lock_discovery(self) -> None:
        from cryptography.hazmat.primitives.ciphers.aead import AESCCM

        cf_mod = importlib.import_module("custom_components.esphome_xiaomi_mesh.config_flow")
        bundle_mod = importlib.import_module("custom_components.esphome_xiaomi_mesh.core._bundle")
        coord_mod = importlib.import_module("custom_components.esphome_xiaomi_mesh.core.coordinator")
        sn_mod = importlib.import_module("custom_components.esphome_xiaomi_mesh.sensor")
        bs_mod = importlib.import_module("custom_components.esphome_xiaomi_mesh.binary_sensor")
        ha_ce = sys.modules["homeassistant.config_entries"]
        hass = _FakeHass(asyncio.get_running_loop())

        mac = "F6:19:6F:8C:61:DB"
        real_hex = "0123456789abcdef0123456789abcdef"

        # 1. Bundle parser strips all-f placeholder and merge preserves any existing real key
        parsed = bundle_mod.parse_bundle_dict(
            {
                "mibeacon": {
                    "devices": [
                        {
                            "mac": mac,
                            "name": "门锁",
                            "model": "lumi.lock.bacn01",
                            "beaconkey": "f" * 32,
                        }
                    ]
                }
            }
        )
        self.assertEqual(parsed["mibeacon"][0]["beaconkey"], "")
        merged = bundle_mod.merge_parsed_bundle(
            {
                "mibeacon_devices": [
                    {"mac": mac, "did": "ble_f6196f8c61db", "name": "门锁", "beaconkey": real_hex}
                ]
            },
            parsed,
        )
        self.assertEqual(merged["mibeacon_devices"][0]["beaconkey"], real_hex)
        self.assertEqual(merged["mibeacon_devices"][0]["model"], "lumi.lock.bacn01")

        # 2. Coordinator ignores legacy all-f key on load and reports placeholder in diagnostics
        entry_ph = ha_ce.ConfigEntry(
            "entry_ph",
            {
                "mibeacon_devices": [
                    {"mac": mac, "name": "门锁", "model": "lumi.lock.bacn01", "beaconkey": "f" * 32}
                ]
            },
            options={},
        )
        coord_ph = coord_mod.XiaomiMeshCoordinator(hass, entry_ph)
        self.assertNotIn(mac, coord_ph._mibeacon_key_bytes)
        self.assertIn(mac, coord_ph._mibeacon_placeholder_macs)
        snap = coord_ph.get_diagnostics_snapshot(mibeacon_mac=mac)
        self.assertFalse(snap["mibeacon_device"]["has_beaconkey"])
        self.assertTrue(snap["mibeacon_device"]["placeholder_beaconkey"])

        # 3. OptionsFlow add_mibeacon rejects placeholder key input with specific error
        entry_ph.runtime_data = coord_ph
        hass.register_entry(entry_ph)
        opt = cf_mod.EspHomeXiaomiMeshConfigFlow.async_get_options_flow(entry_ph)
        opt.hass = hass
        opt.handler = entry_ph.entry_id
        res_err = await opt.async_step_add_mibeacon({"mac": mac, "device_name": "门锁", "beaconkey": "f" * 32})
        self.assertEqual(res_err["type"], "form")
        self.assertEqual(res_err["errors"]["base"], "placeholder_beaconkey")

        # 4. Runtime _handle_mibeacon receiving 0x000B + 0x0008 + 0x0007 triggers dynamic discovery
        entry_dyn = ha_ce.ConfigEntry(
            "entry_lock_dyn",
            {
                "mibeacon_devices": [
                    {"mac": mac, "name": "门锁", "model": "lumi.lock.bacn01", "beaconkey": real_hex}
                ]
            },
            options={},
        )
        coord_dyn = coord_mod.XiaomiMeshCoordinator(hass, entry_dyn)
        entry_dyn.runtime_data = coord_dyn
        hass.register_entry(entry_dyn)

        dyn_sensors: list[Any] = []
        dyn_bins: list[Any] = []
        await sn_mod.async_setup_entry(hass, entry_dyn, dyn_sensors.extend)
        await bs_mod.async_setup_entry(hass, entry_dyn, dyn_bins.extend)

        mac_le = bytes(int(x, 16) for x in mac.split(":"))[::-1]
        pdid = 1890
        fcnt = 1
        ext_cnt = b"\x00\x00\x00"
        plain = (
            struct.pack("<HB", 0x000B, 9) + bytes([0x10]) + struct.pack("<II", 3, 1700000100)
            + struct.pack("<HBB", 0x0008, 1, 0)
            + struct.pack("<HBB", 0x0007, 1, 2)
        )
        nonce = mac_le + struct.pack("<HB", pdid, fcnt) + ext_cnt
        ct_mic = AESCCM(bytes.fromhex(real_hex), tag_length=4).encrypt(nonce, plain, b"\x11")
        raw_svc = struct.pack("<HHB", 0x5058, pdid, fcnt) + mac_le + ct_mic[:-4] + ext_cnt + ct_mic[-4:]
        coord_dyn._handle_mibeacon(mac, -52, raw_svc, time.monotonic())

        s_keys = {getattr(getattr(e, "entity_description", None), "key", "") for e in dyn_sensors}
        b_keys = {getattr(getattr(e, "entity_description", None), "key", "") for e in dyn_bins}
        self.assertTrue({"lock_action", "lock_method", "lock_key_id"}.issubset(s_keys))
        self.assertTrue({"locked", "armed", "door_left_open"}.issubset(b_keys))
        armed_ent = next(e for e in dyn_bins if getattr(getattr(e, "entity_description", None), "key", "") == "armed")
        self.assertTrue(armed_ent.is_on)

    async def test_v097_on_demand_mibeacon_entities_persistence_and_migration(self) -> None:
        cc = importlib.import_module("custom_components.esphome_xiaomi_mesh")
        const = importlib.import_module("custom_components.esphome_xiaomi_mesh.const")
        sn_mod = importlib.import_module("custom_components.esphome_xiaomi_mesh.sensor")
        bs_mod = importlib.import_module("custom_components.esphome_xiaomi_mesh.binary_sensor")
        ev_mod = importlib.import_module("custom_components.esphome_xiaomi_mesh.event")
        ha_ce = sys.modules["homeassistant.config_entries"]
        ha_er = sys.modules["homeassistant.helpers.entity_registry"]
        ha_rs = sys.modules["homeassistant.helpers.restore_state"]

        hass = _FakeHass(asyncio.get_running_loop())
        mac = "A4:C1:38:11:22:33"
        mac_flat = mac.replace(":", "").lower()

        # 1. Fresh MiBeacon HT sensor creates 0 MiBeacon entities before any packet arrives
        entry_fresh = ha_ce.ConfigEntry(
            "entry_ht_fresh",
            {
                const.CONF_MIBEACON_DEVICES: [
                    {"mac": mac, "name": "温湿度计", "model": "miaomiaoce.sensor_ht.t2", "beaconkey": ""}
                ]
            },
            options={},
        )
        self.assertTrue(await cc.async_setup_entry(hass, entry_fresh))
        sensors: list[Any] = []
        bins: list[Any] = []
        events: list[Any] = []
        await sn_mod.async_setup_entry(hass, entry_fresh, sensors.extend)
        await bs_mod.async_setup_entry(hass, entry_fresh, bins.extend)
        await ev_mod.async_setup_entry(hass, entry_fresh, events.extend)
        self.assertEqual([e for e in sensors if getattr(e, "_mac", None) == mac], [])
        self.assertEqual(bins, [])
        self.assertEqual(events, [])

        # 2. Receiving plaintext 0x100D (temp+hum) creates ONLY temperature & humidity with legacy UIDs & model
        mac_le = bytes(int(x, 16) for x in mac.split(":"))[::-1]
        plain_ht = struct.pack("<HBhH", 0x100D, 4, 157, 557)
        raw_ht = struct.pack("<HHB", 0x5050, 0x055B, 1) + mac_le + plain_ht
        entry_fresh.runtime_data._handle_mibeacon(mac, -48, raw_ht, time.monotonic())

        ht_sensors = [e for e in sensors if getattr(e, "_mac", None) == mac]
        self.assertEqual(
            {e._attr_unique_id for e in ht_sensors},
            {
                f"{const.DOMAIN}_{entry_fresh.entry_id}_{mac_flat}_temperature",
                f"{const.DOMAIN}_{entry_fresh.entry_id}_{mac_flat}_humidity",
            },
        )
        self.assertEqual(ht_sensors[0]._attr_device_info["model"], "miaomiaoce.sensor_ht.t2")
        self.assertEqual(bins, [])
        self.assertEqual(events, [])

        # 3. Unload + reload recreates temperature & humidity from Store mibeacon_seen_keys without waiting for frames
        await cc.async_unload_entry(hass, entry_fresh)
        hass_reloaded = _FakeHass(asyncio.get_running_loop())
        entry_reloaded = ha_ce.ConfigEntry("entry_ht_fresh", entry_fresh.data, options=entry_fresh.options)
        self.assertTrue(await cc.async_setup_entry(hass_reloaded, entry_reloaded))
        sensors_rel: list[Any] = []
        bins_rel: list[Any] = []
        await sn_mod.async_setup_entry(hass_reloaded, entry_reloaded, sensors_rel.extend)
        await bs_mod.async_setup_entry(hass_reloaded, entry_reloaded, bins_rel.extend)
        self.assertEqual(
            {e._attr_unique_id for e in sensors_rel if getattr(e, "_mac", None) == mac},
            {
                f"{const.DOMAIN}_{entry_reloaded.entry_id}_{mac_flat}_temperature",
                f"{const.DOMAIN}_{entry_reloaded.entry_id}_{mac_flat}_humidity",
            },
        )
        self.assertEqual(bins_rel, [])

        # 4. One-time upgrade migration prunes unused legacy "unknown" entities while keeping real & customized ones
        ent_reg = ha_er.async_get(hass)
        ent_reg.entries.clear()
        ha_rs._stored_states.clear()
        mac2 = "A4:C1:38:44:55:66"
        mac2_flat = mac2.replace(":", "").lower()
        eid_legacy = "entry_ht_legacy"
        hass_mig = _FakeHass(asyncio.get_running_loop())
        hass_mig.states.set("sensor.ht_humidity", SimpleNamespace(state="55.7"))
        ha_rs._stored_states["sensor.ht_temperature"] = SimpleNamespace(state=SimpleNamespace(state="15.7"))

        for eid, key in (
            ("sensor.ht_temperature", "temperature"),
            ("sensor.ht_humidity", "humidity"),
            ("sensor.ht_battery", "battery"),
            ("binary_sensor.ht_gas", "gas"),
            ("binary_sensor.ht_smoke", "smoke"),
            ("sensor.ht_action", "action"),
        ):
            ent_reg.entries.append(
                SimpleNamespace(
                    entity_id=eid,
                    unique_id=f"{const.DOMAIN}_{mac2_flat}_{key}",
                    config_entry_id=eid_legacy,
                    name=None,
                    icon=None,
                )
            )
        ent_reg.entries.append(
            SimpleNamespace(
                entity_id="binary_sensor.ht_occ_custom",
                unique_id=f"{const.DOMAIN}_{mac2_flat}_occupancy",
                config_entry_id=eid_legacy,
                name="Custom Occ",
                icon=None,
            )
        )

        entry_mig = ha_ce.ConfigEntry(
            eid_legacy,
            {
                const.CONF_MIBEACON_DEVICES: [
                    {"mac": mac2, "name": "客厅温湿度", "model": "miaomiaoce.sensor_ht.t2", "beaconkey": ""}
                ]
            },
            options={},
        )
        self.assertTrue(await cc.async_setup_entry(hass_mig, entry_mig))
        remaining_eids = {e.entity_id for e in ent_reg.entries}
        self.assertEqual(remaining_eids, {"sensor.ht_temperature", "sensor.ht_humidity", "binary_sensor.ht_occ_custom"})
        self.assertEqual(entry_mig.runtime_data.mibeacon_seen_keys[mac2], {"temperature", "humidity", "occupancy"})
        # Surviving legacy entities are migrated in place to entry-scoped unique_ids
        migrated_uids = {e.entity_id: e.unique_id for e in ent_reg.entries}
        self.assertEqual(
            migrated_uids,
            {
                "sensor.ht_temperature": f"{const.DOMAIN}_{eid_legacy}_{mac2_flat}_temperature",
                "sensor.ht_humidity": f"{const.DOMAIN}_{eid_legacy}_{mac2_flat}_humidity",
                "binary_sensor.ht_occ_custom": f"{const.DOMAIN}_{eid_legacy}_{mac2_flat}_occupancy",
            },
        )

        # Newly arriving battery packet after upgrade dynamically creates battery entity with entry-scoped UID
        mig_sensors: list[Any] = []
        await sn_mod.async_setup_entry(hass_mig, entry_mig, mig_sensors.extend)
        mac2_le = bytes(int(x, 16) for x in mac2.split(":"))[::-1]
        raw_bat = struct.pack("<HHB", 0x5050, 0x055B, 2) + mac2_le + struct.pack("<HBB", 0x100A, 1, 88)
        entry_mig.runtime_data._handle_mibeacon(mac2, -51, raw_bat, time.monotonic())
        self.assertIn(f"{const.DOMAIN}_{eid_legacy}_{mac2_flat}_battery", {e._attr_unique_id for e in mig_sensors})

    async def test_v0101_mibeacon_ht_48xx_4c08_and_unhandled_eid_diagnostics(self) -> None:
        from cryptography.hazmat.primitives.ciphers.aead import AESCCM

        cc = importlib.import_module("custom_components.esphome_xiaomi_mesh")
        const = importlib.import_module("custom_components.esphome_xiaomi_mesh.const")
        diag_mod = importlib.import_module("custom_components.esphome_xiaomi_mesh.diagnostics")
        sn_mod = importlib.import_module("custom_components.esphome_xiaomi_mesh.sensor")
        ha_ce = sys.modules["homeassistant.config_entries"]
        hass = _FakeHass(asyncio.get_running_loop())

        mac_mj = "A4:C1:38:80:15:07"
        bk_mj = "4d8f1373fb4d3bab557d0ebd1c78f8c4"
        mac_xm = "2C:11:65:25:70:04"
        bk_xm = "b2cf9a553d53571b5657defd582d676e"

        entry = ha_ce.ConfigEntry(
            "entry_ht_v5",
            {
                const.CONF_MIBEACON_DEVICES: [
                    {"mac": mac_mj, "name": "卧室温湿度计", "model": "miaomiaoce.sensor_ht.t9", "beaconkey": bk_mj},
                    {"mac": mac_xm, "name": "客厅温湿度计", "model": "miaomiaoce.sensor_ht.t6", "beaconkey": bk_xm},
                ]
            },
            options={},
        )
        self.assertTrue(await cc.async_setup_entry(hass, entry))
        sensors: list[Any] = []
        await sn_mod.async_setup_entry(hass, entry, sensors.extend)
        coord = entry.runtime_data

        # 1. MJWSD06MMC: encrypted 0x4803 battery (100%) creates only battery entity first
        mac_mj_le = bytes(int(x, 16) for x in mac_mj.split(":"))[::-1]
        nonce_bat = mac_mj_le + struct.pack("<HB", 0x55B5, 1) + b"\x00\x00\x00"
        ct_bat = AESCCM(bytes.fromhex(bk_mj), tag_length=4).encrypt(
            nonce_bat, struct.pack("<HBB", 0x4803, 1, 100), b"\x11"
        )
        raw_bat = struct.pack("<HHB", 0x5858, 0x55B5, 1) + mac_mj_le + ct_bat[:-4] + b"\x00\x00\x00" + ct_bat[-4:]
        coord._handle_mibeacon(mac_mj, -55, raw_bat, time.monotonic())
        mj_keys = {e.entity_description.key for e in sensors if getattr(e, "_mac", None) == mac_mj}
        self.assertEqual(mj_keys, {"battery"})

        # 2. Feeding real MJWSD06MMC encrypted 0x4802 hum (39%, cnt=3636) + 0x4801 temp (25.2°C, cnt=4666) creates both
        raw_mj_hum = b"XY\xb5U4\x07\x15\x808\xc1\xa4\xbc\xc72\x98\x0e\x00\x00f\x96\x0f\x10"
        raw_mj_temp = b"HY\xb5U:\x86\x99\xbd\xa0SD\x8f\x12\x00\x00[\x04mj"
        coord._handle_mibeacon(mac_mj, -53, raw_mj_hum, time.monotonic())
        coord._handle_mibeacon(mac_mj, -54, raw_mj_temp, time.monotonic())
        mj_ents = {e.entity_description.key: e for e in sensors if getattr(e, "_mac", None) == mac_mj}
        self.assertEqual(set(mj_ents), {"battery", "temperature", "humidity"})
        self.assertEqual(mj_ents["temperature"].native_value, 25.2)
        self.assertEqual(mj_ents["humidity"].native_value, 39.0)
        self.assertEqual(coord.mibeacon_seen_keys[mac_mj], {"battery", "temperature", "humidity"})

        # 3. XMWSDJ04MMC: real encrypted 0x4C08 hum (45.0%) dynamically creates humidity entity
        raw_xm_hum = b"HY\x03\x12\xa4\x1bwn|\x96\xad\xd7\x00\x00\x00\xf2\xbfT["
        coord._handle_mibeacon(mac_xm, -50, raw_xm_hum, time.monotonic())
        xm_ents = {e.entity_description.key: e for e in sensors if getattr(e, "_mac", None) == mac_xm}
        self.assertEqual(set(xm_ents), {"humidity"})
        self.assertEqual(xm_ents["humidity"].native_value, 45.0)

        # 4. Unknown EID (0x4C99) is recorded in diagnostics snapshot & survives redaction
        mac_xm_le = bytes(int(x, 16) for x in mac_xm.split(":"))[::-1]
        nonce_unk = mac_xm_le + struct.pack("<HB", 0x1203, 1) + b"\x01\x00\x00"
        ct_unk = AESCCM(bytes.fromhex(bk_xm), tag_length=4).encrypt(
            nonce_unk, struct.pack("<HB", 0x4C99, 2) + b"\x01\x02", b"\x11"
        )
        raw_unk = struct.pack("<HHB", 0x5848, 0x1203, 1) + ct_unk[:-4] + b"\x01\x00\x00" + ct_unk[-4:]
        coord._handle_mibeacon(mac_xm, -50, raw_unk, time.monotonic())
        snap = coord.get_diagnostics_snapshot(mibeacon_mac=mac_xm)
        self.assertEqual(snap["mibeacon_device"]["unhandled_eids"], {"0x4C99": "0102"})
        redacted = diag_mod._redact_layered(snap)
        self.assertEqual(redacted["mibeacon_device"]["unhandled_eids"], {"0x4C99": "0102"})
        entry_snap = coord.get_diagnostics_snapshot()
        xm_item = next(d for d in entry_snap["mibeacon_devices"] if d["mac"] == mac_xm)
        self.assertEqual(xm_item["unhandled_eids"], ["0x4C99"])

    async def test_v0102_command_verify_retry_fallback_query_and_options(self) -> None:
        cc = importlib.import_module("custom_components.esphome_xiaomi_mesh")
        cf_mod = importlib.import_module("custom_components.esphome_xiaomi_mesh.config_flow")
        const = importlib.import_module("custom_components.esphome_xiaomi_mesh.const")
        crypto = importlib.import_module("custom_components.esphome_xiaomi_mesh.mesh._mesh_crypto")
        sw_mod = importlib.import_module("custom_components.esphome_xiaomi_mesh.switch")
        ha_ce = sys.modules["homeassistant.config_entries"]
        hass = _FakeHass(asyncio.get_running_loop())

        nk = "00112233445566778899aabbccddeeff"
        ak = "ffeeddccbbaa99887766554433221100"
        entry = ha_ce.ConfigEntry(
            "entry_cmd_verify",
            {
                const.CONF_NET_KEY: nk,
                const.CONF_APP_KEY: ak,
                const.CONF_UNICAST_ADDRESS: 1,
                const.CONF_DEVICES: [
                    {
                        "did": "sw_v102",
                        "name": "走廊灯",
                        "pri_address": 0x0022,
                        "ele_num": 1,
                        "category": "switch",
                        "proto": "sig",
                    }
                ],
            },
            options={},
        )
        self.assertTrue(await cc.async_setup_entry(hass, entry))
        coord = entry.runtime_data
        coord._cmd_verify_wait_s = 0.03
        coord._cmd_verify_get_wait_s = 0.03
        switches: list[Any] = []
        await sw_mod.async_setup_entry(hass, entry, switches.extend)
        sw = switches[0]
        sw.hass = hass
        await sw.async_added_to_hass()
        dev = coord.mesh.devices_by_did["sw_v102"]

        node_eng = crypto.MeshEngine()
        node_eng.configure(net_key_hex=nk, app_key_hex=ak, iv_index=0, unicast_address=0x0022)
        sent_ops: list[tuple[str, object]] = []
        scenario = "immediate_ack"
        set_call_num = 0
        physical_state = True

        def _emit_status(onoff: bool) -> None:
            status_pdu = node_eng.build_network_pdus_for_access(
                0xFFFF, crypto.OP_GEN_ONOFF_STATUS + bytes([1 if onoff else 0])
            )[0]
            for evt in coord.mesh.ingest_proxy_pdu(crypto.PROXY_MSG_NETWORK, status_pdu):
                ok_e, did_e, disc_e = coord._apply_resolved_event_did_info(evt, time.monotonic())
                if ok_e and did_e:
                    coord._notify_listeners(did=did_e, discover=disc_e)

        async def _mock_send(pdus: list[bytes], *, prefer_mac: str = "", allow_on_demand: bool = True):
            nonlocal set_call_num, physical_state
            for pdu in pdus:
                dec = crypto.decrypt_network_pdu(
                    pdu,
                    nid=node_eng.nid,
                    enc_key=node_eng.enc_key,
                    priv_key=node_eng.priv_key,
                    iv_index=node_eng.iv_index,
                )
                self.assertIsNotNone(dec)
                assert dec is not None
                acc = crypto.decrypt_access_payload(
                    app_key=node_eng.app_key,
                    iv_index=dec.iv_index,
                    seq=dec.seq,
                    src=dec.src,
                    dst=dec.dst,
                    enc_access=dec.transport_pdu[1:],
                    aszmic=0,
                    is_dev_key=False,
                )
                assert acc is not None
                if acc[:2] == crypto.OP_GEN_ONOFF_SET:
                    target = bool(acc[2])
                    sent_ops.append(("SET", target))
                    set_call_num += 1
                    if scenario == "immediate_ack" or (scenario == "recover_on_retry" and set_call_num >= 2):
                        physical_state = target
                        _emit_status(physical_state)
                elif acc[:2] == crypto.OP_GEN_ONOFF_GET:
                    sent_ops.append(("GET", None))
                    if scenario == "persistent_drop":
                        _emit_status(physical_state)
            return True, "mock_gatt"

        coord._send_any_mesh_pdus = _mock_send  # type: ignore[method-assign]

        # 1. Happy path: immediate ACK -> 0 retries, 0 GETs
        dev.last_values[(2, 1)] = True
        await sw.async_turn_off()
        await asyncio.sleep(0.05)
        self.assertEqual(sent_ops, [("SET", False)])
        self.assertFalse(sw.is_on)
        self.assertEqual(coord._cmd_verify_stats["retries"], 0)
        self.assertEqual(coord._cmd_verify_stats["queries"], 0)
        self.assertEqual(coord._cmd_verify_stats["confirmed"], 1)

        # 2. Dropped SET recovers cleanly on retry #1 without GET
        sent_ops.clear()
        set_call_num = 0
        physical_state = True
        dev.last_values[(2, 1)] = True
        scenario = "recover_on_retry"
        await sw.async_turn_off()
        self.assertFalse(sw.is_on)  # non-blocking UI update
        await asyncio.sleep(0.12)
        self.assertEqual(sent_ops, [("SET", False), ("SET", False)])
        self.assertEqual(coord._cmd_verify_stats["retries"], 1)
        self.assertEqual(coord._cmd_verify_stats["recovered"], 1)
        self.assertEqual(coord._cmd_verify_stats["queries"], 0)

        # 3. Persistent drop -> 2 retries + fallback GET syncs HA UI back to real ON state
        sent_ops.clear()
        set_call_num = 0
        physical_state = True
        dev.last_values[(2, 1)] = True
        scenario = "persistent_drop"
        await sw.async_turn_off()
        self.assertFalse(sw.is_on)
        await asyncio.sleep(0.22)
        self.assertEqual(sent_ops, [("SET", False), ("SET", False), ("SET", False), ("GET", None)])
        self.assertTrue(sw.is_on)
        self.assertEqual(dev.last_values[(2, 1)], True)
        self.assertEqual(coord._cmd_verify_stats["retries"], 3)
        self.assertEqual(coord._cmd_verify_stats["queries"], 1)
        self.assertEqual(coord._cmd_verify_stats["mismatches"], 1)

        # 4. Superseded user toggle cancels prior verify so no stale retry fires
        sent_ops.clear()
        set_call_num = 0
        scenario = "drop_all"
        await sw.async_turn_off()
        scenario = "immediate_ack"
        await sw.async_turn_on()
        await asyncio.sleep(0.12)
        self.assertEqual(sent_ops, [("SET", False), ("SET", True)])
        self.assertTrue(sw.is_on)

        # 5. OptionsFlow & reconfigure persist CONF_COMMAND_VERIFY / CONF_COMMAND_RETRIES cleanly
        entry.runtime_data = coord
        hass.register_entry(entry)
        opt = cf_mod.EspHomeXiaomiMeshConfigFlow.async_get_options_flow(entry)
        opt.hass = hass
        opt.handler = entry.entry_id
        res_opt = await opt.async_step_manage_proxies(
            {const.CONF_AUTO_DISCOVER: True, const.CONF_COMMAND_VERIFY: False, const.CONF_COMMAND_RETRIES: 1}
        )
        self.assertEqual(res_opt["type"], "create_entry")
        self.assertFalse(res_opt["data"][const.CONF_COMMAND_VERIFY])
        self.assertEqual(res_opt["data"][const.CONF_COMMAND_RETRIES], 1)

        flow = cf_mod.EspHomeXiaomiMeshConfigFlow()
        flow.hass = hass
        flow._reconfigure_entry_id = entry.entry_id
        res_reconf = await flow.async_step_reconfigure(
            {const.CONF_AUTO_DISCOVER: True, const.CONF_COMMAND_VERIFY: True, const.CONF_COMMAND_RETRIES: 3}
        )
        self.assertEqual(res_reconf["type"], "abort")
        self.assertTrue(entry.data[const.CONF_COMMAND_VERIFY])
        self.assertEqual(entry.data[const.CONF_COMMAND_RETRIES], 3)
        snap = coord.get_diagnostics_snapshot()
        self.assertTrue(snap["mesh_stats"]["command_verify"])
        self.assertIn("mismatches", snap["mesh_stats"]["command_verify_stats"])
        await cc.async_unload_entry(hass, entry)

    async def test_rgb_light_sig_hsl_and_multi_brand_passive_ble_sensors(self) -> None:
        cc = importlib.import_module("custom_components.esphome_xiaomi_mesh")
        const = importlib.import_module("custom_components.esphome_xiaomi_mesh.const")
        crypto = importlib.import_module("custom_components.esphome_xiaomi_mesh.mesh._mesh_crypto")
        lt_mod = importlib.import_module("custom_components.esphome_xiaomi_mesh.light")
        sen_mod = importlib.import_module("custom_components.esphome_xiaomi_mesh.sensor")
        ha_ce = sys.modules["homeassistant.config_entries"]
        ha_lt = sys.modules["homeassistant.components.light"]
        hass = _FakeHass(asyncio.get_running_loop())

        nk = "00112233445566778899aabbccddeeff"
        ak = "ffeeddccbbaa99887766554433221100"
        qp_mac = "58:2D:34:AA:BB:CC"
        pvvx_mac = "A4:C1:38:DD:EE:FF"
        entry = ha_ce.ConfigEntry(
            "entry_multibrand",
            {
                const.CONF_NET_KEY: nk,
                const.CONF_APP_KEY: ak,
                const.CONF_UNICAST_ADDRESS: 1,
                const.CONF_COMMAND_VERIFY: False,
                const.CONF_DEVICES: [
                    {
                        "did": "yeelight_rgb",
                        "name": "Yeelight Strip",
                        "model": "yeelink.light.strip6",
                        "pri_address": 0x0041,
                        "ele_num": 1,
                        "category": "rgb_light",
                        "proto": "sig",
                    },
                    {
                        "did": "rgb_grp",
                        "name": "RGB Group",
                        "pri_address": 0xC003,
                        "ele_num": 1,
                        "category": "rgb_light",
                        "proto": "sig",
                    },
                ],
                const.CONF_MIBEACON_DEVICES: [
                    {"mac": qp_mac, "did": "ble_qp", "name": "Qingping Air", "model": "CGDN1", "beaconkey": ""},
                    {"mac": pvvx_mac, "did": "ble_pvvx", "name": "PVVX TH", "model": "LYWSD03MMC", "beaconkey": ""},
                ],
            },
            options={},
        )
        self.assertTrue(await cc.async_setup_entry(hass, entry))
        coord = entry.runtime_data
        lights: list[Any] = []
        sensors: list[Any] = []
        await lt_mod.async_setup_entry(hass, entry, lights.extend)
        await sen_mod.async_setup_entry(hass, entry, sensors.extend)

        rgb_ent = next(e for e in lights if e._did == "yeelight_rgb")
        self.assertIn(ha_lt.ColorMode.RGB, rgb_ent._attr_supported_color_modes)
        self.assertEqual(rgb_ent._attr_device_info["manufacturer"], "Yeelight")

        node = crypto.MeshEngine()
        node.configure(net_key_hex=nk, app_key_hex=ak, iv_index=0, unicast_address=0x0041)
        seen_opcodes: list[str] = []

        async def _mock_send(pdus: list[bytes], **_kw: Any) -> tuple[bool, str]:
            for pdu in pdus:
                dec = node.ingest_adv_mesh_pdu(pdu)
                if dec:
                    seen_opcodes.append(dec[0]["opcode"])
            return True, "mock"

        coord._send_any_mesh_pdus = _mock_send  # type: ignore[method-assign]
        await rgb_ent.async_turn_on(**{ha_lt.ATTR_RGB_COLOR: (255, 128, 0)})
        self.assertIn(crypto.OP_LIGHT_HSL_SET.hex(), seen_opcodes)

        seen_opcodes.clear()
        await coord.async_send_group_command_detailed(0xC003, rgb_color=(0, 255, 128))
        self.assertIn(crypto.OP_LIGHT_HSL_SET_UNACK.hex(), seen_opcodes)

        # Multi-brand passive BLE (Qingping 0xFDCD + PVVX 0x181A) creates dynamic pressure/pm25/pm10/voltage sensors
        qp_raw = (
            bytes([0x00, 0x0E])
            + bytes.fromhex(qp_mac.replace(":", ""))[::-1]
            + bytes([0x01, 4])
            + struct.pack("<hH", 224, 480)
            + bytes([0x07, 2])
            + struct.pack("<H", 10125)
            + bytes([0x12, 4])
            + struct.pack("<HH", 14, 21)
        )
        coord._ingest_ha_service_info(
            SimpleNamespace(
                address=qp_mac,
                rssi=-58,
                connectable=False,
                device=None,
                service_data={"0000fdcd-0000-1000-8000-00805f9b34fb": qp_raw},
                service_uuids=[],
                manufacturer_data={},
                name="Qingping",
                raw=b"",
            ),
            include_raw=False,
        )
        pvvx_raw = bytes.fromhex(pvvx_mac.replace(":", ""))[::-1] + struct.pack("<hHHBBB", 2400, 5000, 2950, 88, 1, 0x04)
        coord._ingest_ha_service_info(
            SimpleNamespace(
                address=pvvx_mac,
                rssi=-60,
                connectable=False,
                device=None,
                service_data={"0000181a-0000-1000-8000-00805f9b34fb": pvvx_raw},
                service_uuids=[],
                manufacturer_data={},
                name="ATC",
                raw=b"",
            ),
            include_raw=False,
        )
        by_uid = {s._attr_unique_id: s for s in sensors}
        qp_id = f"{entry.entry_id}_mb_{qp_mac.replace(':', '').lower()}"
        pvvx_id = f"{entry.entry_id}_mb_{pvvx_mac.replace(':', '').lower()}"
        self.assertEqual(by_uid[f"{const.DOMAIN}_{qp_id}_pressure"].native_value, 1012.5)
        self.assertEqual(by_uid[f"{const.DOMAIN}_{qp_id}_pm25"].native_value, 14)
        self.assertEqual(by_uid[f"{const.DOMAIN}_{qp_id}_pm10"].native_value, 21)
        self.assertEqual(by_uid[f"{const.DOMAIN}_{pvvx_id}_voltage"].native_value, 2.95)
        await cc.async_unload_entry(hass, entry)

    async def test_yeelink_light3_brightness_scale_and_subelement_ctl_temp_hacs(self) -> None:
        cc = importlib.import_module("custom_components.esphome_xiaomi_mesh")
        const = importlib.import_module("custom_components.esphome_xiaomi_mesh.const")
        crypto = importlib.import_module("custom_components.esphome_xiaomi_mesh.mesh._mesh_crypto")
        mspec = importlib.import_module("custom_components.esphome_xiaomi_mesh.mesh._miot_spec")
        lt_mod = importlib.import_module("custom_components.esphome_xiaomi_mesh.light")
        ha_ce = sys.modules["homeassistant.config_entries"]
        ha_lt = sys.modules["homeassistant.components.light"]
        hass = _FakeHass(asyncio.get_running_loop())

        nk = "00112233445566778899aabbccddeeff"
        ak = "ffeeddccbbaa99887766554433221100"
        spec = mspec.build_device_spec(
            {
                "s": [
                    {
                        "i": 2,
                        "t": "light",
                        "p": [
                            {"i": 1, "t": "on", "f": "bool", "a": "rwn"},
                            {"i": 2, "t": "brightness", "f": "uint16", "u": "percentage", "a": "rwn", "vr": [1, 65535, 1]},
                            {"i": 3, "t": "color-temperature", "f": "uint16", "u": "kelvin", "a": "rwn", "vr": [2700, 6500, 1]},
                        ],
                    }
                ]
            },
            urn="urn:miot-spec-v2:device:light:0000A001:yeelink-light3:1:0000C802",
            model="yeelink.light.light3",
        )
        assert spec is not None

        entry = ha_ce.ConfigEntry(
            "entry_light3",
            {
                const.CONF_NET_KEY: nk,
                const.CONF_APP_KEY: ak,
                const.CONF_UNICAST_ADDRESS: 1,
                const.CONF_DEVICES: [
                    {
                        "did": "light3_did",
                        "name": "米家LED筒灯",
                        "pri_address": 0x0060,
                        "ele_num": 2,
                        "category": "cct_light",
                        "proto": "auto",
                        "model": "yeelink.light.light3",
                    },
                    {
                        "did": "light3_grp",
                        "name": "筒灯分组",
                        "pri_address": 0xC000,
                        "ele_num": 1,
                        "category": "cct_light",
                        "proto": "auto",
                        "model": "yeelink.light.light3",
                    },
                ],
            },
            options={},
        )
        self.assertTrue(await cc.async_setup_entry(hass, entry))
        coord = entry.runtime_data
        coord._cmd_verify_wait_s = 0.03
        coord._cmd_verify_get_wait_s = 0.03
        dev = coord.mesh.devices_by_did["light3_did"]
        dev.spec = spec
        dev.learned_proto = "sig"
        grp_dev = coord.mesh.devices_by_did["light3_grp"]
        grp_dev.spec = spec
        # Legacy persisted 3:3 rule self-heals on _restore_learned_rules
        from custom_components.esphome_xiaomi_mesh.core.coordinator import _restore_learned_rules

        _restore_learned_rules(
            dev,
            {
                "2:2": {"siid": 2, "piid": 2, "fmt": "uint8", "index": 0, "notify": "824E", "name": "brightness"},
                "3:3": {"siid": 3, "piid": 3, "fmt": "uint16", "index": 1, "notify": "8266", "name": "color_temperature"},
            },
        )
        self.assertNotIn((3, 3), dev.learned_rules)
        self.assertIn((2, 3), dev.learned_rules)

        lights: list[Any] = []
        await lt_mod.async_setup_entry(hass, entry, lights.extend)
        lamp = lights[0]
        lamp.hass = hass
        await lamp.async_added_to_hass()

        elem0 = crypto.MeshEngine()
        elem1 = crypto.MeshEngine()
        elem0.configure(net_key_hex=nk, app_key_hex=ak, iv_index=0, unicast_address=0x0060)
        elem1.configure(net_key_hex=nk, app_key_hex=ak, iv_index=0, unicast_address=0x0061)
        sent_lightness: list[int] = []

        async def _mock_send(pdus: list[bytes], **_kw: Any) -> tuple[bool, str]:
            for pdu in pdus:
                dec = crypto.decrypt_network_pdu(
                    pdu, nid=elem0.nid, enc_key=elem0.enc_key, priv_key=elem0.priv_key, iv_index=0
                )
                assert dec is not None
                acc = crypto.decrypt_access_payload(
                    app_key=elem0.app_key,
                    iv_index=0,
                    seq=dec.seq,
                    src=dec.src,
                    dst=dec.dst,
                    enc_access=dec.transport_pdu[1:],
                )
                assert acc is not None
                if acc[:2] == crypto.OP_LIGHTNESS_SET:
                    u16 = struct.unpack_from("<H", acc, 2)[0]
                    sent_lightness.append(u16)
                    st = elem0.build_network_pdus_for_access(
                        0xFFFF, crypto.OP_LIGHTNESS_STATUS + struct.pack("<H", u16)
                    )[0]
                    for evt in coord.mesh.ingest_proxy_pdu(crypto.PROXY_MSG_NETWORK, st):
                        coord._apply_resolved_event_did_info(evt, time.monotonic())
                elif acc[:2] == crypto.OP_CTL_TEMP_SET:
                    k_val = struct.unpack_from("<H", acc, 2)[0]
                    st = elem1.build_network_pdus_for_access(
                        0xFFFF, crypto.OP_CTL_TEMP_STATUS + struct.pack("<HH", k_val, 0)
                    )[0]
                    for evt in coord.mesh.ingest_proxy_pdu(crypto.PROXY_MSG_NETWORK, st):
                        coord._apply_resolved_event_did_info(evt, time.monotonic())
            return True, "mock"

        coord._send_any_mesh_pdus = _mock_send  # type: ignore[method-assign]
        dev.last_values[(2, 1)] = True

        # 25% -> HA 64; 50% -> HA 128; 100% -> HA 255 (never 1 or 65535 mismatch)
        await lamp.async_turn_on(**{ha_lt.ATTR_BRIGHTNESS: 64})
        self.assertAlmostEqual(sent_lightness[-1], 16384, delta=700)
        self.assertEqual(dev.last_values[(2, 2)], 25)
        self.assertEqual(lamp.brightness, 64)

        await lamp.async_turn_on(**{ha_lt.ATTR_BRIGHTNESS: 128})
        self.assertAlmostEqual(sent_lightness[-1], 32768, delta=700)
        self.assertEqual(dev.last_values[(2, 2)], 50)
        self.assertEqual(lamp.brightness, 128)

        # Element 1 CTL Temp status updates lamp color_temp_kelvin & confirms verifier
        await lamp.async_turn_on(**{ha_lt.ATTR_COLOR_TEMP_KELVIN: 4000})
        await asyncio.sleep(0.05)
        self.assertEqual(lamp.color_temp_kelvin, 4000)
        self.assertEqual(coord._cmd_verify_stats["retries"], 0)
        self.assertEqual(coord._cmd_verify_stats["mismatches"], 0)

        # Dynamic runtime switch to MIoT uses spec range (1, 65535) without recreating entity
        dev.learned_rules.pop((2, 2), None)
        dev.learned_proto = "miot"
        dev.last_values[(2, 2)] = 32768
        self.assertAlmostEqual(lamp.brightness or 0, 128, delta=1)

        # Group light (0xC000, unlearned proto=auto) sends ~32768 SIG + 32437 MIoT at 50% and keeps brightness=128
        grp_lamp = next(e for e in lights if e._did == "light3_grp")
        grp_lamp.hass = hass
        await grp_lamp.async_added_to_hass()
        sent_grp_pdus: list[bytes] = []

        async def _mock_grp_send(pdus: list[bytes], **_kw: Any) -> tuple[bool, str]:
            sent_grp_pdus.extend(pdus)
            return True, "mock_grp"

        coord._send_any_mesh_pdus = _mock_grp_send  # type: ignore[method-assign]
        grp_dev.last_values[(2, 1)] = True
        await grp_lamp.async_turn_on(**{ha_lt.ATTR_BRIGHTNESS: 128})
        self.assertEqual(grp_dev.last_values[(2, 2)], 50)
        self.assertEqual(grp_lamp.brightness, 128)
        grp_accs = []
        for pdu in sent_grp_pdus:
            dec = crypto.decrypt_network_pdu(
                pdu, nid=elem0.nid, enc_key=elem0.enc_key, priv_key=elem0.priv_key, iv_index=0
            )
            assert dec is not None
            acc = crypto.decrypt_access_payload(
                app_key=elem0.app_key,
                iv_index=0,
                seq=dec.seq,
                src=dec.src,
                dst=dec.dst,
                enc_access=dec.transport_pdu[1:],
            )
            assert acc is not None
            grp_accs.append(acc)
        self.assertTrue(grp_accs[0].startswith(crypto.OP_LIGHTNESS_SET_UNACK))
        self.assertAlmostEqual(struct.unpack_from("<H", grp_accs[0], 2)[0], 32768, delta=700)
        self.assertTrue(grp_accs[1].startswith(crypto.OP_MIOT_SET_UNACK))
        self.assertEqual(struct.unpack_from("<I", grp_accs[1], 5)[0], 32437)
        await cc.async_unload_entry(hass, entry)

    async def test_v012_ble_noise_guard_iv_persist_platform_guards_and_unrecorded_attrs(self) -> None:
        cc = importlib.import_module("custom_components.esphome_xiaomi_mesh")
        const = importlib.import_module("custom_components.esphome_xiaomi_mesh.const")
        crypto = importlib.import_module("custom_components.esphome_xiaomi_mesh.mesh._mesh_crypto")
        mibeacon_mod = importlib.import_module("custom_components.esphome_xiaomi_mesh.mesh._mibeacon")
        sn_mod = importlib.import_module("custom_components.esphome_xiaomi_mesh.sensor")
        ha_ce = sys.modules["homeassistant.config_entries"]
        ha_bt = sys.modules["homeassistant.components.bluetooth"]
        ha_bt.async_register_callback = lambda *_a, **_kw: (lambda: None)
        ha_bt.async_register_advertisement_callback = lambda *_a, **_kw: (lambda: None)
        ha_bt.async_discovered_service_info = lambda *_a, **_kw: []
        ha_bt.async_ble_device_from_address = lambda *_a, **_kw: None

        # 1. PARALLEL_UPDATES == 0 across all 9 entity platforms
        for plat in (
            "binary_sensor",
            "climate",
            "cover",
            "event",
            "light",
            "number",
            "select",
            "sensor",
            "switch",
        ):
            mod = importlib.import_module(f"custom_components.esphome_xiaomi_mesh.{plat}")
            self.assertEqual(getattr(mod, "PARALLEL_UPDATES", None), 0, f"{plat}.PARALLEL_UPDATES must be 0")

        # 2. _unrecorded_attributes set on diagnostic & high-churn sensors
        self.assertEqual(
            sn_mod.XiaomiMeshProxyStatusSensor._unrecorded_attributes,
            frozenset(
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
            ),
        )
        expected_unrec = sn_mod.XiaomiMeshEntityMixin._unrecorded_attributes | frozenset({"full_value"})
        self.assertEqual(sn_mod.XiaomiMeshSpecSensor._unrecorded_attributes, expected_unrec)
        self.assertEqual(sn_mod.XiaomiMiBeaconSensor._unrecorded_attributes, expected_unrec)

        # 3. Unconfigured neighbor passive BLE ads do not flood mibeacon_states or trigger discover=True storms
        net_key_hex = "00112233445566778899aabbccddeeff"
        app_key_hex = "ffeeddccbbaa99887766554433221100"
        hass = _FakeHass(asyncio.get_running_loop())
        entry = ha_ce.ConfigEntry(
            "entry_v012_noise",
            {
                const.CONF_NET_KEY: net_key_hex,
                const.CONF_APP_KEY: app_key_hex,
                const.CONF_IV_INDEX: 5,
                const.CONF_UNICAST_ADDRESS: 0x0001,
                const.CONF_AUTO_DISCOVER: True,
                const.CONF_PROXIES: [],
                const.CONF_DEVICES: [],
                const.CONF_MIBEACON_DEVICES: [],
            },
        )
        self.assertTrue(await cc.async_setup_entry(hass, entry))
        coord = entry.runtime_data
        try:
            disc_wakeups = 0

            def _on_disc() -> None:
                nonlocal disc_wakeups
                disc_wakeups += 1

            unsub_disc = coord.async_add_discovery_listener(_on_disc)
            notify_calls: list[dict[str, Any]] = []
            orig_notify = coord._notify_listeners

            def _spy_notify(*, did: str | None = None, mac: str | None = None, discover: bool | None = None) -> None:
                notify_calls.append({"did": did, "mac": mac, "discover": discover})
                orig_notify(did=did, mac=mac, discover=discover)

            coord._notify_listeners = _spy_notify  # type: ignore[method-assign]

            # Plaintext neighbor MiBeacon frame with temperature object (0x1004)
            # Plaintext neighbor BTHome v2 frame (UUID 0xFCD2)
            neighbor_bthome = bytes.fromhex("4002ca0903bf13")
            for idx in range(5):
                nmac = f"AA:BB:CC:99:88:{idx:02X}"
                neighbor_mb_raw = bytes.fromhex(f"50585b0501{idx:02x}2211998877041002dc00")
                coord._ingest_ha_service_info(
                    SimpleNamespace(
                        address=nmac,
                        rssi=-74,
                        connectable=False,
                        service_data={"0000fe95-0000-1000-8000-00805f9b34fb": neighbor_mb_raw},
                        service_uuids=[],
                        manufacturer_data={},
                        name=f"Neighbor-{idx}",
                        raw=b"",
                    ),
                    include_raw=True,
                )
                coord._handle_pool_mibeacon(
                    "127.0.0.1:6053",
                    mibeacon_mod.ParsedBleAdv(
                        mac=f"DD:EE:FF:77:66:{idx:02X}",
                        rssi=-79,
                        local_name=f"BTHome-{idx}",
                        service_data_16={0xFCD2: neighbor_bthome},
                    ),
                )

            self.assertEqual(len(coord.mibeacon_states), 0)
            self.assertEqual(disc_wakeups, 0)
            self.assertFalse(any(c["discover"] is True for c in notify_calls))
            self.assertEqual(len(coord.nearby_mibeacon), 5)
            unsub_disc()

            # 4. mesh_beacon with unchanged iv_index does NOT force .storage disk write
            save_calls = 0
            orig_save = coord._store.async_save

            async def _spy_save(data: Any) -> None:
                nonlocal save_calls
                save_calls += 1
                await orig_save(data)

            coord._store.async_save = _spy_save  # type: ignore[method-assign]
            coord._pending_store_flush = False
            coord._runtime_dirty = False
            coord._cancel_pending_store_save()

            def _make_beacon(iv_val: int) -> bytes:
                body13 = bytes([0x00]) + coord.mesh.network_id + struct.pack(">I", iv_val)
                return b"\x01" + body13 + crypto.aes_cmac(coord.mesh.beacon_key, body13)[:8]

            same_beacon = _make_beacon(5)
            coord._handle_pool_mesh_event({"kind": "mesh_beacon", "iv_index": 5})
            coord._ingest_ha_service_info(
                SimpleNamespace(
                    address="AA:BB:CC:00:00:99",
                    rssi=-55,
                    connectable=False,
                    service_data={},
                    service_uuids=[],
                    manufacturer_data={},
                    name="",
                    raw=bytes([1 + len(same_beacon), 0x2B]) + same_beacon,
                ),
                include_raw=True,
            )
            coord._process_gatt_chunk(
                crypto.ProxySarAssembler(),
                crypto.sar_encode(crypto.PROXY_MSG_BEACON, same_beacon, mtu=69)[0],
            )

            self.assertEqual(coord.mesh.iv_index, 5)
            self.assertEqual(save_calls, 0)
            self.assertIsNone(coord._runtime_save_timer)
            self.assertFalse(coord._pending_store_flush)

            # Advancing iv_index to 6 schedules a save timer without prematurely claiming _persisted_iv == 6
            new_beacon = _make_beacon(6)
            coord._ingest_ha_service_info(
                SimpleNamespace(
                    address="AA:BB:CC:00:00:99",
                    rssi=-55,
                    connectable=False,
                    service_data={},
                    service_uuids=[],
                    manufacturer_data={},
                    name="",
                    raw=bytes([1 + len(new_beacon), 0x2B]) + new_beacon,
                ),
                include_raw=True,
            )
            self.assertEqual(coord.mesh.iv_index, 6)
            self.assertTrue(coord._pending_store_flush)
            self.assertIsNotNone(coord._runtime_save_timer)
            await coord.async_save_runtime_state()
            self.assertEqual(coord._persisted_iv, 6)
        finally:
            await cc.async_unload_entry(hass, entry)

    async def test_v012_options_flow_yaml_learn_batch_mibeacon_and_split_names(self) -> None:
        cc = importlib.import_module("custom_components.esphome_xiaomi_mesh")
        cf_mod = importlib.import_module("custom_components.esphome_xiaomi_mesh.config_flow")
        const = importlib.import_module("custom_components.esphome_xiaomi_mesh.const")
        crypto = importlib.import_module("custom_components.esphome_xiaomi_mesh.mesh._mesh_crypto")
        sw_mod = importlib.import_module("custom_components.esphome_xiaomi_mesh.switch")
        ha_ce = sys.modules["homeassistant.config_entries"]
        ha_bt = sys.modules["homeassistant.components.bluetooth"]
        ha_bt.async_register_callback = lambda *_a, **_kw: (lambda: None)
        ha_bt.async_register_advertisement_callback = lambda *_a, **_kw: (lambda: None)
        ha_bt.async_discovered_service_info = lambda *_a, **_kw: []
        ha_bt.async_ble_device_from_address = lambda *_a, **_kw: None

        net_key_hex = "00112233445566778899aabbccddeeff"
        app_key_hex = "ffeeddccbbaa99887766554433221100"
        hass = _FakeHass(asyncio.get_running_loop())
        entry = ha_ce.ConfigEntry(
            "entry_v012_opts",
            {
                const.CONF_NET_KEY: net_key_hex,
                const.CONF_APP_KEY: app_key_hex,
                const.CONF_IV_INDEX: 0,
                const.CONF_UNICAST_ADDRESS: 0x0001,
                const.CONF_AUTO_DISCOVER: True,
                const.CONF_PROXIES: [],
                const.CONF_DEVICES: [
                    {
                        "did": "sw_split_2gang",
                        "name": "Hall Wall Switch",
                        "mac": "AA:BB:CC:11:22:33",
                        "pri_address": 0x0010,
                        "ele_num": 2,
                        "category": "switch",
                        "proto": "miot",
                        "split_names": {"2": "Main Light", "3": "Desk Spot"},
                    },
                    {
                        "did": "sw_split_1based",
                        "name": "Bedside Switch",
                        "mac": "AA:BB:CC:11:22:44",
                        "pri_address": 0x0020,
                        "ele_num": 2,
                        "category": "switch",
                        "proto": "miot",
                        "split_names": {"1": "Top Lamp", "2": "Bottom Lamp"},
                    },
                ],
                const.CONF_MIBEACON_DEVICES: [],
            },
        )
        hass.register_entry(entry)
        self.assertTrue(await cc.async_setup_entry(hass, entry))
        coord = entry.runtime_data
        try:
            # 1. split_names switch naming (both SIID-keyed and 1-based fallback)
            sw_entities: list[Any] = []
            await sw_mod.async_setup_entry(hass, entry, sw_entities.extend)
            names_by_uid = {e._attr_unique_id: e._attr_name for e in sw_entities}
            self.assertEqual(names_by_uid[f"{const.DOMAIN}_{entry.entry_id}_sw_split_2gang_ch2"], "Main Light")
            self.assertEqual(names_by_uid[f"{const.DOMAIN}_{entry.entry_id}_sw_split_2gang_ch3"], "Desk Spot")
            self.assertEqual(names_by_uid[f"{const.DOMAIN}_{entry.entry_id}_sw_split_1based_ch2"], "Top Lamp")
            self.assertEqual(names_by_uid[f"{const.DOMAIN}_{entry.entry_id}_sw_split_1based_ch3"], "Bottom Lamp")

            opt_flow = cf_mod.EspHomeXiaomiMeshOptionsFlow()
            opt_flow.hass = hass
            opt_flow.handler = entry.entry_id

            # 2. OptionsFlow generate_esphome_yaml -> generate_esphome_yaml_result -> abort
            yaml_form = await opt_flow.async_step_generate_esphome_yaml(None)
            self.assertEqual(yaml_form["type"], "form")
            self.assertEqual(yaml_form["step_id"], "generate_esphome_yaml")
            yaml_res = await opt_flow.async_step_generate_esphome_yaml(
                {
                    "board_profile": "esp32s3",
                    "node_name": "study-proxy",
                    "friendly_name": "Study Proxy",
                    "mode": "full",
                    "source_mode": "offline_local",
                    "api_syntax": "actions",
                    "tx_duration_ms": 140,
                    "repeat_count": 2,
                    "active_scan": True,
                }
            )
            self.assertEqual(yaml_res["type"], "form")
            self.assertEqual(yaml_res["step_id"], "generate_esphome_yaml_result")
            self.assertEqual(yaml_res["description_placeholders"]["node_name"], "study-proxy")
            self.assertIn("type: esp-idf", opt_flow._generated_yaml["yaml"])
            self.assertIn("path: my_components", opt_flow._generated_yaml["yaml"])
            yaml_done = await opt_flow.async_step_generate_esphome_yaml_result({})
            self.assertEqual(yaml_done["type"], "abort")
            self.assertEqual(yaml_done["reason"], "esphome_yaml_generated")

            # 3. OptionsFlow learn_mesh_switch
            node = crypto.MeshEngine()
            node.configure(net_key_hex=net_key_hex, app_key_hex=app_key_hex, iv_index=0, unicast_address=0x0044)
            pdu_44 = node.build_network_pdus_for_access(
                0xFFFF, crypto.OP_MIOT_STATUS + bytes([2, 1, 1])
            )[0]
            for evt in coord.mesh.ingest_adv_mesh_pdu(pdu_44):
                coord._apply_resolved_event_did_info(evt, time.monotonic())

            learn_form = await opt_flow.async_step_learn_mesh_switch(None)
            self.assertEqual(learn_form["type"], "form")
            self.assertEqual(learn_form["step_id"], "learn_mesh_switch")
            self.assertEqual(learn_form["description_placeholders"]["count"], "1")
            learned = await opt_flow.async_step_learn_mesh_switch(
                {
                    "pick_candidate": str(0x0044),
                    "device_name": "Learned Dining Switch",
                    "category": "switch",
                    "ele_num": 2,
                    "pri_address": "0x0044",
                    "proto": "miot",
                }
            )
            self.assertEqual(learned["type"], "create_entry")
            learned_devs = {d["did"]: d for d in learned["data"][const.CONF_DEVICES]}
            self.assertIn("mesh_0044", learned_devs)
            self.assertEqual(learned_devs["mesh_0044"]["name"], "Learned Dining Switch")
            self.assertEqual(learned_devs["mesh_0044"]["ele_num"], 2)

            # 4. OptionsFlow batch add_mibeacon (pick_nearby)
            now = time.monotonic()
            coord.nearby_mibeacon["AA:BB:CC:00:11:01"] = {
                "mac": "AA:BB:CC:00:11:01",
                "pdid": 0x055B,
                "rssi": -54,
                "encrypted": False,
                "protocol": "mibeacon",
                "brand": "Xiaomi",
                "local_name": "Room TH",
                "last_seen": now,
            }
            coord.nearby_mibeacon["AA:BB:CC:00:11:02"] = {
                "mac": "AA:BB:CC:00:11:02",
                "pdid": 0x055B,
                "rssi": -61,
                "encrypted": False,
                "protocol": "bthome",
                "brand": "BTHome",
                "local_name": "Bath TH",
                "last_seen": now,
            }
            mb_form = await opt_flow.async_step_add_mibeacon(None)
            self.assertEqual(mb_form["type"], "form")
            self.assertEqual(mb_form["step_id"], "add_mibeacon")
            mb_created = await opt_flow.async_step_add_mibeacon(
                {
                    "pick_nearby": ["AA:BB:CC:00:11:01", "AA:BB:CC:00:11:02"],
                    "mac": "",
                    "device_name": "",
                    "beaconkey": "",
                }
            )
            self.assertEqual(mb_created["type"], "create_entry")
            saved_mb = {d["mac"]: d for d in mb_created["data"][const.CONF_MIBEACON_DEVICES]}
            self.assertIn("AA:BB:CC:00:11:01", saved_mb)
            self.assertIn("AA:BB:CC:00:11:02", saved_mb)
            self.assertEqual(saved_mb["AA:BB:CC:00:11:01"]["name"], "Room TH")
            self.assertEqual(saved_mb["AA:BB:CC:00:11:02"]["name"], "Bath TH")
        finally:
            await cc.async_unload_entry(hass, entry)

    async def test_v0122_proximity_room_and_auto_discover_ble(self) -> None:
        """Verify suggested_area, AreaRegistry RSSI room assignment, and optional auto_discover_ble."""
        import time

        cc = importlib.import_module("custom_components.esphome_xiaomi_mesh")
        const = importlib.import_module("custom_components.esphome_xiaomi_mesh.const")
        ha_ce = sys.modules["homeassistant.config_entries"]
        dr_mod = sys.modules["homeassistant.helpers.device_registry"]
        ar_mod = sys.modules["homeassistant.helpers.area_registry"]
        hass = _FakeHass(asyncio.get_running_loop())
        dev_reg = dr_mod.async_get(hass)
        area_reg = ar_mod.async_get(hass)
        area_lr = area_reg.async_get_or_create("Living Room")
        area_br = area_reg.async_get_or_create("Bedroom")
        area_keep = area_reg.async_get_or_create("Kitchen")

        # Register HA ESPHome scanner devices in different HA areas
        dev_reg.register(
            "scanner_lr",
            connections={("bluetooth", "10:20:30:40:50:01")},
            name="proxy_living",
            area_id=area_lr.id,
        )
        dev_reg.register(
            "scanner_br",
            connections={("bluetooth", "10:20:30:40:50:02")},
            name="proxy_bed",
            area_id=area_br.id,
        )

        # Mesh devices: d_room (suggested_area from bundle), d_manual (existing HA area), d_auto (roomless)
        entry = ha_ce.ConfigEntry(
            "entry_v0122_room",
            {
                const.CONF_NET_KEY: "00112233445566778899aabbccddeeff",
                const.CONF_APP_KEY: "ffeeddccbbaa99887766554433221100",
                const.CONF_IV_INDEX: 0,
                const.CONF_UNICAST_ADDRESS: 0x7E88,
                const.CONF_AUTO_ASSIGN_ROOM: True,
                const.CONF_AUTO_DISCOVER_BLE: False,
                const.CONF_DEVICES: [
                    {"did": "d_room", "name": "Hall Light", "mac": "AA:00:00:00:00:01", "pri_address": 0x0010, "category": "light", "room": "Living Room"},
                    {"did": "d_manual", "name": "Kitchen Plug", "mac": "AA:00:00:00:00:02", "pri_address": 0x0011, "category": "plug"},
                    {"did": "d_auto", "name": "Bed Switch", "mac": "AA:00:00:00:00:03", "pri_address": 0x0012, "category": "switch"},
                ],
                const.CONF_MIBEACON_DEVICES: [
                    {"mac": "BB:00:00:00:00:01", "name": "Study TH", "room": "Study", "beaconkey": ""},
                ],
            },
        )
        dev_reg.register("dev_d_room", identifiers={(const.DOMAIN, "d_room")}, area_id=None)
        dev_reg.register("dev_d_manual", identifiers={(const.DOMAIN, "d_manual")}, area_id=area_keep.id)
        dev_reg.register("dev_d_auto", identifiers={(const.DOMAIN, "d_auto")}, area_id=None)
        dev_reg.register("dev_mb_study", identifiers={(const.DOMAIN, "ble_bb0000000001")}, area_id=None)

        hass.register_entry(entry)
        ok = await cc.async_setup_entry(hass, entry)
        self.assertTrue(ok)
        try:
            coord = entry.runtime_data
            # 1. DeviceInfo suggested_area propagates from MeshDevice.room and MiBeacon room
            from custom_components.esphome_xiaomi_mesh.core._entity_base import mesh_device_info, mibeacon_device_info

            dinfo_m = mesh_device_info(coord.mesh.devices_by_did["d_room"])
            self.assertEqual(dinfo_m["suggested_area"], "Living Room")
            dinfo_mb = mibeacon_device_info("BB:00:00:00:00:01", "Study TH", suggested_area="Study")
            self.assertEqual(dinfo_mb["suggested_area"], "Study")

            # 2. RSSI from Bedroom scanner assigns d_auto -> Bedroom, creates Study area, preserves d_manual=Kitchen
            coord._record_ha_source_rssi("AA:00:00:00:00:03", "10:20:30:40:50:02", -54)
            coord._record_ha_source_rssi("AA:00:00:00:00:03", "10:20:30:40:50:01", -84)
            coord._record_ha_source_rssi("AA:00:00:00:00:02", "10:20:30:40:50:01", -45)
            assigned = await coord.async_assign_device_rooms()
            self.assertGreaterEqual(assigned, 3)
            self.assertEqual(dev_reg.devices["dev_d_auto"].area_id, area_br.id)
            self.assertEqual(dev_reg.devices["dev_d_manual"].area_id, area_keep.id)
            self.assertEqual(dev_reg.devices["dev_d_room"].area_id, area_lr.id)
            self.assertIsNotNone(area_reg.async_get_area_by_name("Study"))

            # 3. auto_discover_ble=False ignores unknown passive BLE; True hot-joins decoded rssi>=-75 only
            from custom_components.esphome_xiaomi_mesh.mesh import ParsedBleAdv

            bthome_ok = ParsedBleAdv(
                mac="CC:11:22:33:44:55",
                rssi=-62,
                local_name="Bed TH",
                service_data_16={0xFCD2: bytes([0x40, 0x02, 0x64, 0x09])},
            )
            bthome_weak = ParsedBleAdv(
                mac="CC:11:22:33:44:66",
                rssi=-82,
                local_name="Far Neighbor",
                service_data_16={0xFCD2: bytes([0x40, 0x02, 0x64, 0x09])},
            )
            bthome_enc = ParsedBleAdv(
                mac="CC:11:22:33:44:77",
                rssi=-55,
                local_name="Enc Sensor",
                service_data_16={0xFCD2: bytes([0x41, 0x01, 0x02, 0x03, 0x04])},
            )
            coord._handle_passive_ble_adv(bthome_ok, time.monotonic())
            self.assertNotIn("CC:11:22:33:44:55", coord.mibeacon_keys)

            coord.auto_discover_ble = True
            coord._record_ha_source_rssi("CC:11:22:33:44:55", "10:20:30:40:50:02", -62)
            coord._handle_passive_ble_adv(bthome_ok, time.monotonic())
            coord._handle_passive_ble_adv(bthome_weak, time.monotonic())
            coord._handle_passive_ble_adv(bthome_enc, time.monotonic())
            self.assertIn("CC:11:22:33:44:55", coord.mibeacon_keys)
            self.assertEqual(coord.mibeacon_keys["CC:11:22:33:44:55"].get("room"), "Bedroom")
            self.assertNotIn("CC:11:22:33:44:66", coord.mibeacon_keys)
            self.assertNotIn("CC:11:22:33:44:77", coord.mibeacon_keys)

            # 4. Deleting a hot-joined MiBeacon sensor suppresses re-discovery
            await coord.async_remove_device_identifiers({"ble_cc1122334455"})
            self.assertNotIn("CC:11:22:33:44:55", coord.mibeacon_keys)
            self.assertIn("CC:11:22:33:44:55", coord.suppressed_mibeacon_macs)
            coord._handle_passive_ble_adv(bthome_ok, time.monotonic())
            self.assertNotIn("CC:11:22:33:44:55", coord.mibeacon_keys)
        finally:
            await cc.async_unload_entry(hass, entry)

    async def test_v012_coordination_adv_fast_path_affinity_and_proxy_status_sensor(self) -> None:
        const = importlib.import_module("custom_components.esphome_xiaomi_mesh.const")
        coord_mod = importlib.import_module("custom_components.esphome_xiaomi_mesh.core.coordinator")
        sn_mod = importlib.import_module("custom_components.esphome_xiaomi_mesh.sensor")
        sh_mod = importlib.import_module("custom_components.esphome_xiaomi_mesh.system_health")
        ha_ce = sys.modules["homeassistant.config_entries"]

        hass = _FakeHass(asyncio.get_running_loop())
        entry = ha_ce.ConfigEntry(
            "entry_v012_coord",
            {
                const.CONF_NET_KEY: "00112233445566778899aabbccddeeff",
                const.CONF_APP_KEY: "ffeeddccbbaa99887766554433221100",
                const.CONF_IV_INDEX: 5,
                const.CONF_UNICAST_ADDRESS: 0x0001,
                const.CONF_DEVICES: [
                    {
                        "did": "did_bath",
                        "name": "Bath Light",
                        "mac": "AA:BB:CC:00:11:22",
                        "pri_address": 0x0033,
                        "category": "light",
                    }
                ],
            },
        )
        coord = coord_mod.XiaomiMeshCoordinator(hass, entry)
        entry.runtime_data = coord
        hass.register_entry(entry)

        # 1. Proxy status sensor shows disconnected when neither GATT nor 0x2A TX exists
        sensor = sn_mod.XiaomiMeshProxyStatusSensor(coord, entry.entry_id)
        self.assertEqual(sensor.native_value, "disconnected")
        self.assertEqual(sensor.extra_state_attributes["tx_mode"], "none")

        # 2. Register two HA ESPHome 0x2A TX services and verify MAC->slug resolution, affinity & batched fast path
        hass.services.registered["esphome"] = {
            "bedroom_proxy_send_mesh_pdu": object(),
            "hall_proxy_send_mesh_pdu": object(),
        }
        self.assertEqual(sensor.native_value, "adv_0x2a_ready")
        attrs = sensor.extra_state_attributes
        self.assertEqual(attrs["tx_mode"], "adv_0x2a")
        self.assertEqual(attrs["adv_tx_proxies"], ["bedroom_proxy_send_mesh_pdu", "hall_proxy_send_mesh_pdu"])
        sh = await sh_mod.system_health_info(hass)
        self.assertEqual(sh["gatt_link"], "adv_0x2a_ready")

        # Map MAC-based HA bluetooth sources -> ESPHome proxy slugs via pool metadata
        from custom_components.esphome_xiaomi_mesh.esphome._esphome_pool import ProxyConfig

        coord.pool.set_proxies(
            [
                ProxyConfig("10.0.5.1", 6053, name="bedroom_proxy"),
                ProxyConfig("10.0.5.2", 6053, name="hall_proxy"),
            ]
        )
        coord.pool._clients = {
            "10.0.5.1:6053": SimpleNamespace(
                connected=True,
                name="bedroom_proxy",
                connections_free=3,
                connections_limit=3,
                supports_adv_tx=True,
                adv_count=5,
                device_info=SimpleNamespace(esphome_version="2026.2.0", mac_address="11:22:33:44:55:01", bluetooth_mac_address="11:22:33:44:55:01"),
                rtt_ms=10.0,
                last_error="",
            ),
            "10.0.5.2:6053": SimpleNamespace(
                connected=True,
                name="hall_proxy",
                connections_free=3,
                connections_limit=3,
                supports_adv_tx=True,
                adv_count=5,
                device_info=SimpleNamespace(esphome_version="2026.2.0", mac_address="11:22:33:44:55:02", bluetooth_mac_address="11:22:33:44:55:02"),
                rtt_ms=12.0,
                last_error="",
            ),
        }
        coord._record_ha_source_rssi("AA:BB:CC:00:11:22", "11:22:33:44:55:01", -45)
        coord._record_ha_source_rssi("AA:BB:CC:00:11:22", "11:22:33:44:55:02", -72)

        async def _must_not_stall(*_a: Any, **_kw: Any) -> bool:
            raise AssertionError("async_ensure_gatt_connected must be skipped by zero-stall 0x2A fast path")

        coord.async_ensure_gatt_connected = _must_not_stall  # type: ignore[method-assign]
        pdus = coord.mesh.build_set_property_pdus("did_bath", 2, 1, True, ack=True, dual_fallback=True)
        self.assertEqual(len(pdus), 2)

        ok, detail = await coord._send_any_mesh_pdus_targeted(
            pdus, prefer_mac="AA:BB:CC:00:11:22", target_did="did_bath", allow_on_demand=True
        )
        self.assertTrue(ok)
        self.assertIn("bedroom_proxy_send_mesh_pdu", detail)
        # Batched into 1 RPC call targeting only the dominant owner proxy
        self.assertEqual(len(hass.services.calls), 1)
        dom0, svc0, data0, _blk0 = hass.services.calls[0]
        self.assertEqual((dom0, svc0), ("esphome", "bedroom_proxy_send_mesh_pdu"))
        self.assertEqual(data0["pdu_hex"], " ".join(p.hex() for p in pdus))

        # Retry rotates away from the first proxy to hall_proxy_send_mesh_pdu
        hass.services.calls.clear()
        ok_r, _detail_r = await coord._send_any_mesh_pdus_targeted(
            pdus,
            prefer_mac="AA:BB:CC:00:11:22",
            target_did="did_bath",
            allow_on_demand=True,
            retry_attempt=1,
        )
        self.assertTrue(ok_r)
        self.assertEqual(hass.services.calls[0][1], "hall_proxy_send_mesh_pdu")

        # ACK observation records latency onto avg_ack_ms
        coord._record_ack_latency("did_bath", 44.0, bearer="ha_esphome_adv_0x2a", proxy_key="bedroom_proxy_send_mesh_pdu")
        self.assertEqual(sensor.extra_state_attributes["avg_ack_ms"], 44.0)
        self.assertGreaterEqual(sensor.extra_state_attributes["proxy_assignments_count"], 1)

    def test_no_entity_attr_in_slots(self) -> None:
        platforms = (
            "binary_sensor",
            "climate",
            "cover",
            "event",
            "light",
            "number",
            "select",
            "sensor",
            "switch",
        )
        for plat in platforms:
            mod = importlib.import_module(f"custom_components.esphome_xiaomi_mesh.{plat}")
            for cls_name, cls in vars(mod).items():
                if not isinstance(cls, type):
                    continue
                slots = cls.__dict__.get("__slots__")
                if slots is None:
                    continue
                slot_names = (slots,) if isinstance(slots, str) else tuple(slots)
                bad = [s for s in slot_names if str(s).startswith("_attr_")]
                self.assertEqual(bad, [], f"{plat}.{cls_name} declares _attr_* in __slots__: {bad}")

    async def test_v012_unihome_coalescing_digest_dedup_and_ha_cluster_election(self) -> None:
        const = importlib.import_module("custom_components.esphome_xiaomi_mesh.const")
        coord_mod = importlib.import_module("custom_components.esphome_xiaomi_mesh.core.coordinator")
        sn_mod = importlib.import_module("custom_components.esphome_xiaomi_mesh.sensor")
        ha_ce = sys.modules["homeassistant.config_entries"]

        hass = _FakeHass(asyncio.get_running_loop())
        entry = ha_ce.ConfigEntry(
            "entry_v012_unihome",
            {
                const.CONF_NET_KEY: "00112233445566778899aabbccddeeff",
                const.CONF_APP_KEY: "ffeeddccbbaa99887766554433221100",
                const.CONF_IV_INDEX: 5,
                const.CONF_UNICAST_ADDRESS: 0x0001,
                const.CONF_DEVICES: [
                    {
                        "did": "did_sens",
                        "name": "Env Sensor",
                        "mac": "AA:BB:CC:00:22:11",
                        "pri_address": 0x0041,
                        "category": "sensor",
                    }
                ],
                const.CONF_MIBEACON_DEVICES: [
                    {
                        "mac": "DD:EE:FF:00:11:22",
                        "did": "ble_ddeeff001122",
                        "name": "Temp Meter",
                        "beaconkey": "",
                    }
                ],
            },
        )
        coord = coord_mod.XiaomiMeshCoordinator(hass, entry)
        save_calls: list[dict[str, Any]] = []

        async def _fake_save(data: dict[str, Any]) -> None:
            save_calls.append(data)

        coord._store.async_save = _fake_save  # type: ignore[method-assign]

        # 1. Runtime store digest dedup & seed epsilon skip
        await coord.async_save_runtime_state()
        self.assertEqual(len(save_calls), 1)
        await coord.async_save_runtime_state()
        self.assertEqual(len(save_calls), 1, "unchanged runtime state must skip Store write")
        coord.pool._health_seeds["10.0.0.1:6053"] = {"rtt_ms": 10.0}
        await coord.async_save_runtime_state()
        self.assertEqual(len(save_calls), 2)
        coord.pool._health_seeds["10.0.0.1:6053"] = {"rtt_ms": 10.2}
        await coord.async_save_runtime_state()
        self.assertEqual(len(save_calls), 2, "seed jitter within epsilon must skip Store write")
        coord.mesh.seq += 1
        await coord.async_save_runtime_state()
        self.assertEqual(len(save_calls), 3)

        # 2. Sensor 2.0s numeric coalescing + MiBeacon action immediate emit
        temp_desc = sn_mod._MIBEACON_SENSOR_DESCRIPTIONS[0]
        act_desc = next(d for d in sn_mod._MIBEACON_SENSOR_DESCRIPTIONS if d.key == "action")
        temp_ent = sn_mod.XiaomiMiBeaconSensor(coord, "DD:EE:FF:00:11:22", "Temp Meter", temp_desc)
        act_ent = sn_mod.XiaomiMiBeaconSensor(coord, "DD:EE:FF:00:11:22", "Temp Meter", act_desc)
        temp_ent.hass = hass  # type: ignore[assignment]
        act_ent.hass = hass  # type: ignore[assignment]
        temp_writes: list[Any] = []
        act_writes: list[Any] = []
        temp_ent.async_write_ha_state = lambda: temp_writes.append(temp_ent.native_value)  # type: ignore[method-assign]
        act_ent.async_write_ha_state = lambda: act_writes.append(act_ent.native_value)  # type: ignore[method-assign]

        async def _no_last_state() -> None:
            return None

        temp_ent.async_get_last_state = _no_last_state  # type: ignore[method-assign]
        act_ent.async_get_last_state = _no_last_state  # type: ignore[method-assign]
        await temp_ent.async_added_to_hass()
        await act_ent.async_added_to_hass()

        coord.mibeacon_states["DD:EE:FF:00:11:22"] = {"temperature": 21.0, "action": "click"}
        temp_ent._handle_coordinator_update()
        act_ent._handle_coordinator_update()
        self.assertEqual(temp_writes, [21.0])
        self.assertEqual(act_writes, ["click"])
        # Repeat button press still emits immediately
        act_ent._handle_coordinator_update()
        self.assertEqual(len(act_writes), 2)
        # Rapid numeric churn within 2.0s coalesces via pending TimerHandle
        coord.mibeacon_states["DD:EE:FF:00:11:22"]["temperature"] = 21.5
        temp_ent._handle_coordinator_update()
        coord.mibeacon_states["DD:EE:FF:00:11:22"]["temperature"] = 22.0
        temp_ent._handle_coordinator_update()
        self.assertEqual(len(temp_writes), 1)
        self.assertIsNotNone(temp_ent._coalesce_handle)
        temp_ent._flush_coalesced_write()
        self.assertEqual(temp_writes, [21.0, 22.0])
        # Cancel timer cleanly on remove
        coord.mibeacon_states["DD:EE:FF:00:11:22"]["temperature"] = 22.5
        temp_ent._handle_coordinator_update()
        self.assertIsNotNone(temp_ent._coalesce_handle)
        temp_ent._cancel_coalesce()
        self.assertIsNone(temp_ent._coalesce_handle)

        # 3. HA-native cluster election + XiaomiMeshProxyStatusSensor volatile coalescing
        hass.services.registered["esphome"] = {
            "alpha_proxy_send_mesh_pdu": object(),
            "beta_proxy_send_mesh_pdu": object(),
        }
        coord._ha_adv_health["alpha_proxy_send_mesh_pdu"] = {"ok": 10.0, "err": 0.0, "ema_ack_ms": 25.0}
        coord._ha_adv_health["beta_proxy_send_mesh_pdu"] = {"ok": 2.0, "err": 3.0, "ema_ack_ms": 300.0}
        ps_ent = sn_mod.XiaomiMeshProxyStatusSensor(coord, entry.entry_id)
        ps_ent.hass = hass  # type: ignore[assignment]
        ps_writes: list[Any] = []
        ps_ent.async_write_ha_state = lambda: ps_writes.append(ps_ent.extra_state_attributes["avg_ack_ms"])  # type: ignore[method-assign]
        await ps_ent.async_added_to_hass()
        self.assertEqual(ps_ent.extra_state_attributes["cluster_primary"], "alpha_proxy_send_mesh_pdu")
        self.assertEqual(ps_ent.extra_state_attributes["cluster_secondary"], "beta_proxy_send_mesh_pdu")
        self.assertEqual(ps_ent.extra_state_attributes["cluster_epoch"], 1)

        # Volatile avg_ack_ms change writes immediately on first update, then coalesces within 5.0s
        coord.avg_ack_ms = 30.0
        ps_ent._on_update()
        self.assertEqual(ps_writes, [30.0])
        coord.avg_ack_ms = 31.0
        ps_ent._on_update()
        self.assertEqual(ps_writes, [30.0])
        self.assertIsNotNone(ps_ent._coalesce_handle)
        ps_ent._flush_coalesced_write()
        self.assertEqual(ps_writes, [30.0, 31.0])

        # Removing primary HA service triggers immediate failover (epoch=2) and immediate state flush
        del hass.services.registered["esphome"]["alpha_proxy_send_mesh_pdu"]
        ps_ent._on_update()
        self.assertEqual(ps_ent.extra_state_attributes["cluster_primary"], "beta_proxy_send_mesh_pdu")
        self.assertEqual(ps_ent.extra_state_attributes["cluster_epoch"], 2)
        self.assertEqual(len(ps_writes), 3)

    async def test_v0126_ha_leak_perf_and_trigger_fixes(self) -> None:
        import inspect
        cf_mod = importlib.import_module("custom_components.esphome_xiaomi_mesh.config_flow")
        const = importlib.import_module("custom_components.esphome_xiaomi_mesh.const")
        coord_mod = importlib.import_module("custom_components.esphome_xiaomi_mesh.core.coordinator")
        dt_mod = importlib.import_module("custom_components.esphome_xiaomi_mesh.device_trigger")
        ha_ce = sys.modules["homeassistant.config_entries"]
        ha_er = sys.modules["homeassistant.helpers.entity_registry"]
        ha_hev = sys.modules["homeassistant.helpers.event"]

        # 1. ConfigFlow & OptionsFlow async_remove must be synchronous @callback (never return coroutine)
        self.assertFalse(inspect.iscoroutinefunction(cf_mod.EspHomeXiaomiMeshConfigFlow.async_remove))
        self.assertFalse(inspect.iscoroutinefunction(cf_mod.EspHomeXiaomiMeshOptionsFlow.async_remove))
        cf_inst = cf_mod.EspHomeXiaomiMeshConfigFlow()
        self.assertIsNone(cf_inst.async_remove())
        of_inst = cf_mod.EspHomeXiaomiMeshOptionsFlow()
        self.assertIsNone(of_inst.async_remove())

        # 2. Scheduled save timer cancelled when digest short-circuits (no private Store attrs); _elect_ha_adv_roles memoizes slugs
        hass = _FakeHass(asyncio.get_running_loop())
        entry = ha_ce.ConfigEntry("entry_v0126", {const.CONF_NET_KEY: "00" * 16, const.CONF_APP_KEY: "11" * 16})
        coord = coord_mod.XiaomiMeshCoordinator(hass, entry)
        coord._running = True
        coord._runtime_dirty = True
        coord._schedule_runtime_save()
        self.assertIsNotNone(coord._runtime_save_timer)
        await coord.async_save_runtime_state()
        self.assertIsNone(coord._runtime_save_timer)
        coord._schedule_runtime_save(force=True)
        self.assertIsNotNone(coord._runtime_save_timer)
        await coord.async_save_runtime_state()  # digest matches -> early return + timer cleanup
        self.assertIsNone(coord._runtime_save_timer)
        coord_src = Path(coord_mod.__file__).read_text(encoding="utf-8")
        self.assertNotIn("_async_cleanup_delay_listener", coord_src)
        self.assertNotIn("_async_cleanup_final_write_listener", coord_src)
        self.assertNotIn("._data", coord_src)

        # Memoization inside _elect_ha_adv_roles calls _ha_source_slugs once per unique ha_src
        hass.services.registered["esphome"] = {
            "p1_send_mesh_pdu": object(),
            "p2_send_mesh_pdu": object(),
        }
        for i in range(10):
            coord._record_ha_source_rssi(f"AA:BB:CC:00:00:{i:02X}", "src_a", -60)
            coord._record_ha_source_rssi(f"AA:BB:CC:00:00:{i:02X}", "src_b", -70)
        slug_calls: list[str] = []
        orig_slugs = coord._ha_source_slugs

        def _spy_slugs(ha_src: str) -> set[str]:
            slug_calls.append(ha_src)
            return orig_slugs(ha_src)

        coord._ha_source_slugs = _spy_slugs  # type: ignore[method-assign]
        coord._elect_ha_adv_roles(["p1_send_mesh_pdu", "p2_send_mesh_pdu"], now=100.0)
        self.assertEqual(sorted(slug_calls), ["src_a", "src_b"])

        # 3. auto_discover_ble cap (_MAX_AUTO_MIBEACON)
        coord.auto_discover_ble = True
        for i in range(coord_mod._MAX_AUTO_MIBEACON + 5):
            coord._auto_register_passive_ble(f"DE:AD:00:00:{i >> 8:02X}:{i & 0xFF:02X}", name=f"S{i}", model="ATC", rssi=-55)
        self.assertEqual(len(coord._auto_mibeacon_macs), coord_mod._MAX_AUTO_MIBEACON)

        # 4. device_trigger ignores None/unavailable -> state (reload/startup) while firing unknown/normal -> click
        ev_reg = ha_er.async_get(hass)
        ev_reg.entries.append(
            SimpleNamespace(
                id="ent_v0126_btn",
                entity_id="event.v0126_btn",
                device_id="ha_dev_v0126",
                domain="event",
                platform=const.DOMAIN,
                device_class="button",
                original_device_class="button",
                capabilities={"event_types": ["click"]},
            )
        )
        fired: list[dict[str, Any]] = []
        unsub = await dt_mod.async_attach_trigger(
            hass,
            {"platform": "device", "domain": const.DOMAIN, "device_id": "ha_dev_v0126", "entity_id": "ent_v0126_btn", "type": "click"},
            lambda data, _ctx=None: fired.append(data),
            {"trigger_data": {"id": "t_reload"}},
        )
        cb = ha_hev._listeners["event.v0126_btn"][0]
        cb(SimpleNamespace(data={"entity_id": "event.v0126_btn", "old_state": None, "new_state": SimpleNamespace(state="2026-01-01", attributes={"event_type": "click"})}, context=None))
        cb(SimpleNamespace(data={"entity_id": "event.v0126_btn", "old_state": SimpleNamespace(state="unavailable", attributes={}), "new_state": SimpleNamespace(state="2026-01-01", attributes={"event_type": "click"})}, context=None))
        self.assertEqual(len(fired), 0)
        cb(SimpleNamespace(data={"entity_id": "event.v0126_btn", "old_state": SimpleNamespace(state="unknown", attributes={}), "new_state": SimpleNamespace(state="2026-01-02", attributes={"event_type": "click"})}, context=None))
        self.assertEqual(len(fired), 1)
        unsub()

    async def test_unihome_seq_reserve_entity_guards_q16_reset_block_and_reload_lock(self) -> None:
        """Verify 256-SEQ block reserve, entity lifecycle guards, Q16 number round-trip, reset blocking, and reload lock."""
        import tempfile

        from xiaomi_mesh.app import BridgeApp
        from xiaomi_mesh.miot_spec import build_device_spec

        saved, store_backend = _install_ha_stubs()
        try:
            cc = importlib.import_module("custom_components.esphome_xiaomi_mesh")
            const = importlib.import_module("custom_components.esphome_xiaomi_mesh.const")
            coord_mod = importlib.import_module("custom_components.esphome_xiaomi_mesh.core.coordinator")
            num_mod = importlib.import_module("custom_components.esphome_xiaomi_mesh.number")
            sw_mod = importlib.import_module("custom_components.esphome_xiaomi_mesh.switch")
            eb_mod = importlib.import_module("custom_components.esphome_xiaomi_mesh.core._entity_base")
            ha_ce = sys.modules["homeassistant.config_entries"]

            hass = _FakeHass(asyncio.get_running_loop())
            entry_data = {
                const.CONF_NET_KEY: "00112233445566778899aabbccddeeff",
                const.CONF_APP_KEY: "ffeeddccbbaa99887766554433221100",
                const.CONF_IV_INDEX: 0,
                const.CONF_UNICAST_ADDRESS: 0x7E88,
                const.CONF_SEQ: 100,
                const.CONF_DEVICES: [
                    {
                        "did": "plug_zimi",
                        "name": "Zimi Plug",
                        "mac": "AA:BB:CC:00:11:22",
                        "pri_address": 0x0015,
                        "ele_num": 1,
                        "category": "plug",
                        "model": "zimi.plug.zncz01",
                    }
                ],
            }
            entry = ha_ce.ConfigEntry("entry_uni", entry_data)
            self.assertTrue(await cc.async_setup_entry(hass, entry))
            try:
                coord = entry.runtime_data
                # 1. SEQ pre-reserves 256 block while running; stays quiet inside block & advances when exhausted
                initial_reserved = coord._reserved_seq
                self.assertEqual(initial_reserved, coord.mesh.seq + coord_mod._SEQ_BLOCK_RESERVE)
                stored_initial = coord._serialize_runtime_state()
                self.assertEqual(stored_initial["seq"], initial_reserved)

                coord._pending_store_flush = False
                coord._runtime_dirty = False
                coord._cancel_pending_store_save()
                coord.mesh.seq += 10
                coord._schedule_runtime_save()
                self.assertIsNone(coord._runtime_save_timer)
                self.assertFalse(coord._pending_store_flush)

                coord.mesh.seq = initial_reserved + 1
                coord._schedule_runtime_save()
                self.assertIsNotNone(coord._runtime_save_timer)
                self.assertTrue(coord._pending_store_flush)
                # Confirmed _reserved_seq advances only after confirmed async_save_runtime_state
                await coord.async_save_runtime_state()
                self.assertEqual(coord._reserved_seq, coord.mesh.seq + coord_mod._SEQ_BLOCK_RESERVE)

                # 2. Q16.16 Number entity round-trip + PowerStrip outlet detection
                dev = coord.mesh.devices_by_did["plug_zimi"]
                dev.spec = build_device_spec(
                    {
                        "s": [
                            {"i": 2, "t": "switch", "p": [{"i": 1, "t": "on", "f": "bool", "a": "rwn"}]},
                            {
                                "i": 5,
                                "t": "power-protect",
                                "p": [{"i": 2, "t": "power-value", "f": "uint32", "a": "rwn", "vr": [0, 163840000, 1]}],
                            },
                        ]
                    },
                    urn="urn:miot-spec-v2:device:outlet:0000A002:zimi-zncz01:1",
                    model="zimi.plug.zncz01",
                )
                prop = dev.spec.get_property(5, 2)
                assert prop is not None
                num_ent = num_mod.XiaomiMeshSpecNumber(coord, dev, prop)
                self.assertEqual(num_ent._attr_native_min_value, 0.0)
                self.assertEqual(num_ent._attr_native_max_value, 2500.0)
                dev.last_values[(5, 2)] = 131072000
                self.assertEqual(num_ent.native_value, 2000.0)

                written_props: list[tuple[str, int, int, Any]] = []

                async def _fake_set_prop(d: str, s: int, p: int, v: Any) -> tuple[bool, str]:
                    written_props.append((d, s, p, v))
                    return True, "ok"

                coord.async_set_property_detailed = _fake_set_prop  # type: ignore[method-assign]
                await num_ent.async_set_native_value(1800.0)
                self.assertEqual(written_props[-1], ("plug_zimi", 5, 2, 117964800))

                # 3. Reset-pending marks device unavailable and blocks non-restore writes
                sw_ent = sw_mod.XiaomiMeshSwitch(coord, dev, 0, siid=2)
                self.assertTrue(sw_ent.available)
                dev.factory_reset_pending = True
                self.assertFalse(sw_ent.available)
                coord.async_set_property_detailed = coord_mod.XiaomiMeshCoordinator.async_set_property_detailed.__get__(coord, coord_mod.XiaomiMeshCoordinator)  # type: ignore[method-assign]
                ok_blk, reason_blk = await coord.async_set_property_detailed("plug_zimi", 2, 1, True)
                self.assertFalse(ok_blk)
                self.assertIn("pending factory-reset", reason_blk)
                dev.factory_reset_pending = False

                # 4. Entity lifecycle guards stop writes after removal / abort / disable
                writes = 0
                sw_ent.hass = hass  # type: ignore[assignment]

                def _count_write() -> None:
                    nonlocal writes
                    writes += 1

                sw_ent.async_write_ha_state = _count_write  # type: ignore[method-assign]
                await sw_ent.async_added_to_hass()
                dev.last_values[(2, 1)] = True
                sw_ent._handle_coordinator_update()
                self.assertEqual(writes, 1)
                await sw_ent.async_will_remove_from_hass()
                dev.last_values[(2, 1)] = False
                sw_ent._handle_coordinator_update()
                self.assertEqual(writes, 1)
                self.assertIsInstance(eb_mod, types.ModuleType)

                # 5. Concurrent reload serialization lock without hass.data
                self.assertNotIn(const.DOMAIN, hass.data)
                reload_calls: list[str] = []

                async def _track_reload(eid: str) -> None:
                    reload_calls.append(eid)
                    await asyncio.sleep(0.01)

                hass.config_entries.async_reload = _track_reload  # type: ignore[attr-defined]
                await asyncio.gather(
                    cc._async_update_listener(hass, entry),
                    cc._async_update_listener(hass, entry),
                )
                self.assertEqual(reload_calls, ["entry_uni", "entry_uni"])
            finally:
                await cc.async_unload_entry(hass, entry)
        finally:
            _restore_modules(saved)

        # 6. Standalone BridgeApp 256-SEQ block reserve skips disk writes within reserved block
        with tempfile.TemporaryDirectory() as tmp:
            cfg = Path(tmp) / "cfg.json"
            app = BridgeApp(cfg)
            app.store.set_mesh_keys(
                net_key="00112233445566778899aabbccddeeff",
                app_key="ffeeddccbbaa99887766554433221100",
                iv_index=0,
                unicast_address=0x0001,
                seq=10,
            )
            app._reserved_seq = 0
            app.reload_mesh_config()
            reserved = app._reserved_seq
            self.assertEqual(reserved, app.mesh.seq + 4096)
            app.mesh.seq += 5
            prev_raw = cfg.read_bytes()
            app._maybe_persist_mesh_state()
            self.assertEqual(cfg.read_bytes(), prev_raw)  # zero disk writes inside reserved block

    async def test_pr7_miot_lock_and_es5b_dynamic_sensor_entities(self) -> None:
        saved, _ = _install_ha_stubs()
        try:
            import struct
            from cryptography.hazmat.primitives.ciphers.aead import AESCCM

            cc = importlib.import_module("custom_components.esphome_xiaomi_mesh")
            const = importlib.import_module("custom_components.esphome_xiaomi_mesh.const")
            sn_mod = importlib.import_module("custom_components.esphome_xiaomi_mesh.sensor")
            ha_ce = sys.modules["homeassistant.config_entries"]

            lock_mac = "AA:BB:CC:22:33:44"
            es5b_mac = "AA:BB:CC:22:33:55"
            bkey_hex = "00112233445566778899aabbccddeeff"
            hass = _FakeHass(asyncio.get_running_loop())
            entry = ha_ce.ConfigEntry(
                "entry_pr7",
                {
                    const.CONF_NET_KEY: "00" * 16,
                    const.CONF_APP_KEY: "11" * 16,
                    const.CONF_MIBEACON_DEVICES: [
                        {
                            "mac": lock_mac,
                            "did": "ble_lock_s20pro",
                            "name": "Front Lock",
                            "model": "xiaomi.lock.s20pro",
                            "beaconkey": bkey_hex,
                        },
                        {
                            "mac": es5b_mac,
                            "did": "ble_es5b",
                            "name": "Study Presence",
                            "model": "linp.sensor_occupy.es5b",
                            "beaconkey": "",
                        },
                    ],
                },
            )
            hass.register_entry(entry)
            self.assertTrue(await cc.async_setup_entry(hass, entry))
            coord = entry.runtime_data
            try:
                # 1. Dynamic sensor descriptions registered in sensor.py for PR #7 keys
                dyn_keys = {desc.key for desc, _ in sn_mod._DYNAMIC_MIBEACON_SENSOR_DESCRIPTIONS}
                self.assertTrue({"has_someone_seconds", "lock_position", "lock_error"}.issubset(dyn_keys))

                # 2. Coordinator passes device model into decode_mibeacon_eid for Xiaomi V2 lock
                mac_le = bytes(int(x, 16) for x in lock_mac.split(":"))[::-1]
                plain = struct.pack("<HB", 0x4A14, 9) + struct.pack("<BHIBB", 5, 9, 1_750_000_000, 1, 7)
                nonce = mac_le + struct.pack("<HB", 0x1111, 1) + b"\x00\x00\x00"
                ct_mic = AESCCM(bytes.fromhex(bkey_hex), tag_length=4).encrypt(nonce, plain, b"\x11")
                raw_svc = struct.pack("<HHB", 0x5058, 0x1111, 1) + mac_le + ct_mic[:-4] + b"\x00\x00\x00" + ct_mic[-4:]
                coord._handle_mibeacon(lock_mac, -50, raw_svc, time.monotonic())
                st_lock = coord.mibeacon_states[lock_mac]
                self.assertEqual(st_lock["lock_action"], "away_mode_on")
                self.assertEqual(st_lock["lock_position"], "indoor")
                self.assertEqual(st_lock["armed"], "ON")

                # 3. ES5B has_someone_seconds instantiates dynamic HA Sensor entity cleanly
                plain_es5b = struct.pack("<HBB", 0x4851, 1, 4)
                raw_es5b = (
                    struct.pack("<HHB", 0x5050, 0x2222, 2)
                    + bytes(int(x, 16) for x in es5b_mac.split(":"))[::-1]
                    + plain_es5b
                )
                coord._handle_mibeacon(es5b_mac, -55, raw_es5b, time.monotonic())
                self.assertEqual(coord.mibeacon_states[es5b_mac]["has_someone_seconds"], 240)
                added: list[Any] = []
                await sn_mod.async_setup_entry(hass, entry, lambda ents: added.extend(ents))
                keys_by_uid = {
                    e.entity_description.key: e
                    for e in added
                    if getattr(e, "entity_description", None) is not None
                }
                self.assertIn("has_someone_seconds", keys_by_uid)
                self.assertEqual(keys_by_uid["has_someone_seconds"].native_value, 240)
            finally:
                await cc.async_unload_entry(hass, entry)
        finally:
            _restore_modules(saved)


    async def test_v1112_mixins_telemetry_gate_jitter_and_sync_script(self) -> None:
        from scripts.sync_shared_modules import sync_shared_modules
        from xiaomi_mesh._native_loader import load_native
        from xiaomi_mesh.ha_mqtt.bridge import HaMqttBridge

        self.assertEqual(sync_shared_modules(check_only=True), [])
        native = load_native()
        self.assertIsNotNone(native)
        self.assertTrue(hasattr(native, "EsphomeStreamCodec"))
        self.assertTrue(hasattr(native, "TelemetryGate"))
        self.assertTrue(hasattr(native, "atomic_write_if_changed"))
        self.assertTrue(native.is_mains_occupancy_model("linp.sensor_occupy.es4b"))
        self.assertTrue(native.is_mains_occupancy_model("linp.sensor_occupy.hb01"))
        self.assertFalse(native.is_mains_occupancy_model("linp.sensor_occupy.es2"))
        self.assertFalse(native.is_mains_occupancy_model("linp.sensor_occupy.es5b"))
        import tempfile as _tf
        with _tf.TemporaryDirectory() as _td:
            _tp = Path(_td) / "pathlike_test.json"
            self.assertTrue(native.atomic_write_if_changed(_tp, b'{"ok":1}', 0o600, False))
            self.assertFalse(native.atomic_write_if_changed(_tp, b'{"ok":1}', 0o600, False))

        # Coordinator domain mixin decomposition verification
        coord_mod = importlib.import_module("custom_components.esphome_xiaomi_mesh.core.coordinator")
        self.assertEqual(coord_mod._SEQ_BLOCK_RESERVE, 4096)
        mro_names = {cls.__name__ for cls in coord_mod.XiaomiMeshCoordinator.__mro__}
        self.assertTrue(
            {
                "CoordinatorPersistenceMixin",
                "CoordinatorRoomProximityMixin",
                "CoordinatorClusterHealthMixin",
                "CoordinatorProvisioningSelfHealMixin",
            }.issubset(mro_names)
        )

        # HaMqttBridge TelemetryGate suppresses 60s sub-threshold jitter while emitting real shifts
        bridge = HaMqttBridge({"enabled": True, "host": "127.0.0.1", "port": 1883})
        bridge.publish_mibeacon_reading("ble_jitter", "TH", "temperature", 24.50, "sensor", {})
        self.assertEqual(len(bridge._queue), 1)
        bridge.publish_mibeacon_reading("ble_jitter", "TH", "temperature", 24.52, "sensor", {})
        self.assertEqual(len(bridge._queue), 1)
        bridge.publish_mibeacon_reading("ble_jitter", "TH", "temperature", 24.65, "sensor", {})
        self.assertEqual(len(bridge._queue), 2)

        # HA Sensor 60s sub-threshold jitter suppression
        const = importlib.import_module("custom_components.esphome_xiaomi_mesh.const")
        sn_mod = importlib.import_module("custom_components.esphome_xiaomi_mesh.sensor")
        ha_ce = sys.modules["homeassistant.config_entries"]
        hass = _FakeHass(asyncio.get_running_loop())
        mac = "DD:EE:FF:11:22:33"
        entry = ha_ce.ConfigEntry(
            "entry_v1112_jitter",
            {const.CONF_MIBEACON_DEVICES: [{"mac": mac, "did": "ble_jitter_ha", "name": "TH", "beaconkey": ""}]},
        )
        coord = coord_mod.XiaomiMeshCoordinator(hass, entry)
        temp_desc = sn_mod._MIBEACON_SENSOR_DESCRIPTIONS[0]
        temp_ent = sn_mod.XiaomiMiBeaconSensor(coord, mac, "TH", temp_desc)
        temp_ent.hass = hass  # type: ignore[assignment]
        writes: list[Any] = []
        temp_ent.async_write_ha_state = lambda: writes.append(temp_ent.native_value)  # type: ignore[method-assign]
        temp_ent.async_get_last_state = lambda: asyncio.sleep(0, result=None)  # type: ignore[method-assign]
        await temp_ent.async_added_to_hass()
        coord.mibeacon_states[mac] = {"temperature": 23.0}
        temp_ent._handle_coordinator_update()
        self.assertEqual(writes, [23.0])
        coord.mibeacon_states[mac]["temperature"] = 23.02
        temp_ent._handle_coordinator_update()
        self.assertIsNone(temp_ent._coalesce_handle)
        self.assertEqual(writes, [23.0])
        coord.mibeacon_states[mac]["temperature"] = 23.15
        temp_ent._handle_coordinator_update()
        self.assertIsNotNone(temp_ent._coalesce_handle)
        temp_ent._cancel_coalesce()


if __name__ == "__main__":
    unittest.main()
