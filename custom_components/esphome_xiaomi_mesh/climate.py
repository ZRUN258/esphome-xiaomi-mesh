"""Climate entities for Xiaomi BLE Mesh air-conditioners, thermostats, heaters, and panels."""
from __future__ import annotations

import math
from typing import Any

from homeassistant.components.climate import (
    ATTR_CURRENT_TEMPERATURE,
    ATTR_FAN_MODE,
    ATTR_HVAC_MODE,
    ClimateEntity,
    ClimateEntityFeature,
    HVACMode,
)
from homeassistant.const import (
    ATTR_TEMPERATURE,
    STATE_UNAVAILABLE,
    STATE_UNKNOWN,
    UnitOfTemperature,
)
from homeassistant.core import HomeAssistant
from homeassistant.exceptions import HomeAssistantError
from homeassistant.helpers.entity_platform import AddConfigEntryEntitiesCallback
from homeassistant.helpers.restore_state import RestoreEntity

from .core import (
    XiaomiMeshConfigEntry,
    XiaomiMeshCoordinator,
    entity_unique_id,
    is_group_device,
    mesh_device_info,
    prune_unexposed_keys,
)
from .core._entity_base import XiaomiMeshEntityMixin, async_setup_mesh_platform
from .mesh import MeshDevice
from .mesh._miot_spec import MiotClimateSpec

PARALLEL_UPDATES = 0

_FALLBACK_CLIMATE_SPEC = MiotClimateSpec(
    siid=2,
    on_piid=1,
    mode_piid=2,
    target_temp_piid=4,
    current_temp_siid=None,
    current_temp_piid=None,
    fan_piid=None,
    temp_range=(16.0, 32.0, 1.0),
    hvac_modes=(
        (0, HVACMode.COOL.value),
        (1, HVACMode.HEAT.value),
        (2, HVACMode.FAN_ONLY.value),
        (3, HVACMode.DRY.value),
        (4, HVACMode.AUTO.value),
    ),
    fan_modes=(),
    description="",
)


async def async_setup_entry(
    hass: HomeAssistant,
    entry: XiaomiMeshConfigEntry,
    async_add_entities: AddConfigEntryEntitiesCallback,
) -> None:
    coordinator = entry.runtime_data
    created: set[tuple[str, int]] = set()

    def _collect_climates() -> list[XiaomiMeshClimate]:
        prune_unexposed_keys(coordinator, created, lambda k: k[0])
        new_entities: list[XiaomiMeshClimate] = []
        for dev in list(coordinator.mesh.devices_by_did.values()):
            if not coordinator.is_device_exposed(dev):
                continue
            clspecs = list(dev.spec.climate_specs()) if dev.spec is not None else []
            if clspecs:
                force_named = dev.category != "climate"
                for idx, clspec in enumerate(clspecs):
                    key = (dev.did, clspec.siid)
                    if key in created:
                        continue
                    created.add(key)
                    new_entities.append(
                        XiaomiMeshClimate(
                            coordinator,
                            dev,
                            clspec=clspec,
                            channel_idx=idx,
                            force_named=force_named,
                        )
                    )
            elif dev.category == "climate":
                key = (dev.did, _FALLBACK_CLIMATE_SPEC.siid)
                if key in created:
                    continue
                created.add(key)
                new_entities.append(
                    XiaomiMeshClimate(
                        coordinator,
                        dev,
                        clspec=_FALLBACK_CLIMATE_SPEC,
                        channel_idx=0,
                        force_named=False,
                    )
                )
        return new_entities

    async_setup_mesh_platform(entry, async_add_entities, _collect_climates)


class XiaomiMeshClimate(XiaomiMeshEntityMixin, RestoreEntity, ClimateEntity):
    """Xiaomi BLE Mesh Climate entity supporting HVAC modes, target temp, and fan modes."""

    _attr_native_temperature_unit = UnitOfTemperature.CELSIUS

    def __init__(
        self,
        coordinator: XiaomiMeshCoordinator,
        dev: MeshDevice,
        *,
        clspec: MiotClimateSpec | None = None,
        channel_idx: int = 0,
        force_named: bool = False,
    ) -> None:
        self._coordinator = coordinator
        self._did = dev.did
        self._clspec = clspec if clspec is not None else _FALLBACK_CLIMATE_SPEC
        self._siid = self._clspec.siid
        self._cached_dev_spec: Any = None
        self._cached_clspec: MiotClimateSpec = self._clspec
        self._restored_hvac_mode: HVACMode | None = None
        self._restored_target_temp: float | None = None
        self._restored_current_temp: float | None = None
        self._restored_fan_mode: str | None = None

        self._attr_unique_id = entity_unique_id(
            coordinator,
            f"{dev.did}_climate"
            if channel_idx == 0
            else f"{dev.did}_climate_s{self._clspec.siid}",
        )
        if channel_idx == 0 and not force_named:
            self._attr_name = None
            self._label = dev.name or dev.did
        elif self._clspec.description:
            ch_name = self._clspec.description
            self._attr_name = ch_name
            self._label = f"{dev.name or dev.did} {ch_name}"
        else:
            self._attr_translation_key = "climate_channel"
            self._attr_translation_placeholders = {"channel": str(self._clspec.siid)}
            self._label = f"{dev.name or dev.did} Climate {self._clspec.siid}"

        lo_t, hi_t, step_t = self._clspec.temp_range
        self._attr_min_temp = float(lo_t)
        self._attr_max_temp = float(hi_t)
        self._attr_target_temperature_step = float(step_t) if step_t > 0 else 1.0

        self._val_to_hvac: dict[int, HVACMode] = {}
        self._hvac_to_val: dict[HVACMode, int] = {}
        supports_off = self._clspec.on_piid is not None or any(
            str(mode_str).strip().lower() == "off" for _raw_v, mode_str in self._clspec.hvac_modes
        )
        hvac_list: list[HVACMode] = [HVACMode.OFF] if supports_off else []
        for raw_val, mode_str in self._clspec.hvac_modes:
            try:
                hm = HVACMode(mode_str)
            except ValueError:
                continue
            self._val_to_hvac[raw_val] = hm
            if hm not in self._hvac_to_val:
                self._hvac_to_val[hm] = raw_val
            if hm not in hvac_list:
                hvac_list.append(hm)
        self._attr_hvac_modes = hvac_list or [HVACMode.OFF]

        self._val_to_fan: dict[int, str] = {}
        self._fan_to_val: dict[str, int] = {}
        fan_list: list[str] = []
        for raw_val, fan_lbl in self._clspec.fan_modes:
            self._val_to_fan[raw_val] = fan_lbl
            if fan_lbl not in self._fan_to_val:
                self._fan_to_val[fan_lbl] = raw_val
            if fan_lbl not in fan_list:
                fan_list.append(fan_lbl)
        self._attr_fan_modes = fan_list or None

        features = (
            ClimateEntityFeature.TURN_ON | ClimateEntityFeature.TURN_OFF
            if supports_off
            else ClimateEntityFeature(0)
        )
        if self._clspec.target_temp_piid is not None:
            features |= ClimateEntityFeature.TARGET_TEMPERATURE
        if self._clspec.fan_piid is not None and fan_list:
            features |= ClimateEntityFeature.FAN_MODE
        self._attr_supported_features = features

        if is_group_device(dev):
            self._attr_assumed_state = True
        self._attr_device_info = mesh_device_info(dev, default_model="BLE Mesh Climate")

    def _climate_spec(self, dev: MeshDevice | None) -> MiotClimateSpec:
        spec_obj = dev.spec if dev is not None else None
        if spec_obj is None:
            return self._clspec
        if spec_obj is self._cached_dev_spec:
            return self._cached_clspec
        resolved = self._clspec
        for item in spec_obj.climate_specs():
            if item.siid == self._siid:
                resolved = item
                break
        self._cached_dev_spec = spec_obj
        self._cached_clspec = resolved
        return resolved

    @property
    def hvac_mode(self) -> HVACMode | None:
        dev = self._dev
        if dev is None:
            return None
        clspec = self._climate_spec(dev)
        has_live = False
        if clspec.on_piid is not None and (clspec.siid, clspec.on_piid) in dev.last_values:
            has_live = True
            if not bool(dev.last_values[(clspec.siid, clspec.on_piid)]):
                self._restored_hvac_mode = None
                return HVACMode.OFF
        if clspec.mode_piid is not None and (clspec.siid, clspec.mode_piid) in dev.last_values:
            raw_mode = dev.last_values[(clspec.siid, clspec.mode_piid)]
            if raw_mode is not None and not isinstance(raw_mode, bool):
                try:
                    mapped = self._val_to_hvac.get(round(float(raw_mode)))  # type: ignore[arg-type]
                    if mapped is not None:
                        self._restored_hvac_mode = None
                        return mapped
                except (ValueError, TypeError):
                    pass
        if has_live:
            for hm in self._attr_hvac_modes:
                if hm != HVACMode.OFF:
                    return hm
            return HVACMode.OFF
        return self._restored_hvac_mode

    @property
    def native_target_temperature(self) -> float | None:
        dev = self._dev
        if dev is None:
            return None
        clspec = self._climate_spec(dev)
        if clspec.target_temp_piid is not None and (clspec.siid, clspec.target_temp_piid) in dev.last_values:
            raw = dev.last_values[(clspec.siid, clspec.target_temp_piid)]
            if raw is not None and not isinstance(raw, bool):
                try:
                    fv = float(raw)  # type: ignore[arg-type]
                    if math.isfinite(fv):
                        self._restored_target_temp = None
                        return fv
                except (ValueError, TypeError):
                    return None
        return self._restored_target_temp

    @property
    def native_current_temperature(self) -> float | None:
        dev = self._dev
        if dev is None:
            return None
        clspec = self._climate_spec(dev)
        if clspec.current_temp_piid is not None:
            ct_siid = clspec.current_temp_siid if clspec.current_temp_siid is not None else clspec.siid
            if (ct_siid, clspec.current_temp_piid) in dev.last_values:
                raw = dev.last_values[(ct_siid, clspec.current_temp_piid)]
                if raw is not None and not isinstance(raw, bool):
                    try:
                        fv = float(raw)  # type: ignore[arg-type]
                        if math.isfinite(fv):
                            self._restored_current_temp = None
                            return fv
                    except (ValueError, TypeError):
                        return None
        return self._restored_current_temp

    @property
    def fan_mode(self) -> str | None:
        dev = self._dev
        if dev is None:
            return None
        clspec = self._climate_spec(dev)
        if clspec.fan_piid is not None:
            fan_siid = clspec.fan_siid if clspec.fan_siid is not None else clspec.siid
            if (fan_siid, clspec.fan_piid) in dev.last_values:
                raw = dev.last_values[(fan_siid, clspec.fan_piid)]
                if raw is not None and not isinstance(raw, bool):
                    try:
                        mapped = self._val_to_fan.get(round(float(raw)))  # type: ignore[arg-type]
                        if mapped is not None:
                            self._restored_fan_mode = None
                            return mapped
                    except (ValueError, TypeError):
                        pass
        return self._restored_fan_mode

    def _state_snapshot(
        self,
    ) -> tuple[bool, HVACMode | None, float | None, float | None, str | None]:
        return (
            self.available,
            self.hvac_mode,
            self.native_target_temperature,
            self.native_current_temperature,
            self.fan_mode,
        )

    async def async_added_to_hass(self) -> None:
        await super().async_added_to_hass()
        last = await self.async_get_last_state()
        if last is not None:
            if last.state not in (STATE_UNKNOWN, STATE_UNAVAILABLE, ""):
                try:
                    hm = HVACMode(last.state)
                    if hm in self._attr_hvac_modes:
                        self._restored_hvac_mode = hm
                except ValueError:
                    pass
            raw_tgt = last.attributes.get(ATTR_TEMPERATURE)
            if raw_tgt is not None and not isinstance(raw_tgt, bool):
                try:
                    fv = float(raw_tgt)
                    if math.isfinite(fv):
                        self._restored_target_temp = fv
                except (ValueError, TypeError):
                    pass
            raw_cur = last.attributes.get(ATTR_CURRENT_TEMPERATURE)
            if raw_cur is not None and not isinstance(raw_cur, bool):
                try:
                    fv = float(raw_cur)
                    if math.isfinite(fv):
                        self._restored_current_temp = fv
                except (ValueError, TypeError):
                    pass
            raw_fan = last.attributes.get(ATTR_FAN_MODE)
            if isinstance(raw_fan, str) and self._attr_fan_modes and raw_fan in self._attr_fan_modes:
                self._restored_fan_mode = raw_fan
        self._subscribe_mesh_updates()

    async def _async_send_climate_prop(self, siid: int, piid: int, value: object, action: str) -> None:
        ok, reason = await self._coordinator.async_send_miot_set(self._did, siid, piid, value)
        if not ok:
            raise HomeAssistantError(f"Failed to {action} {self._label}: {reason}")

    async def async_set_hvac_mode(self, hvac_mode: HVACMode) -> None:
        clspec = self._climate_spec(self._dev)
        if hvac_mode == HVACMode.OFF:
            if clspec.on_piid is not None:
                await self._async_send_climate_prop(clspec.siid, clspec.on_piid, False, "turn off")
                return
            if clspec.mode_piid is not None and HVACMode.OFF in self._hvac_to_val:
                await self._async_send_climate_prop(
                    clspec.siid, clspec.mode_piid, self._hvac_to_val[HVACMode.OFF], "turn off"
                )
                return
            raise HomeAssistantError(f"{self._label} has no power off control property")

        if clspec.on_piid is not None and self.hvac_mode in (None, HVACMode.OFF):
            await self._async_send_climate_prop(clspec.siid, clspec.on_piid, True, "turn on")
        if clspec.mode_piid is not None and hvac_mode in self._hvac_to_val:
            await self._async_send_climate_prop(
                clspec.siid, clspec.mode_piid, self._hvac_to_val[hvac_mode], f"set mode to {hvac_mode.value}"
            )
        elif clspec.on_piid is None:
            raise HomeAssistantError(f"{self._label} does not support HVAC mode {hvac_mode.value}")

    async def async_set_temperature(self, **kwargs: Any) -> None:
        if ATTR_HVAC_MODE in kwargs and kwargs[ATTR_HVAC_MODE] is not None:
            await self.async_set_hvac_mode(HVACMode(kwargs[ATTR_HVAC_MODE]))
        raw_temp = kwargs.get(ATTR_TEMPERATURE)
        if raw_temp is None:
            return
        clspec = self._climate_spec(self._dev)
        if clspec.target_temp_piid is None:
            raise HomeAssistantError(f"{self._label} does not support target temperature")
        if isinstance(raw_temp, bool):
            raise HomeAssistantError(f"Invalid target temperature {raw_temp!r} for {self._label}")
        try:
            fv = float(raw_temp)
        except (ValueError, TypeError) as exc:
            raise HomeAssistantError(f"Invalid target temperature {raw_temp!r} for {self._label}") from exc
        if not math.isfinite(fv):
            raise HomeAssistantError(f"Non-finite target temperature {raw_temp!r} for {self._label}")
        lo_t, hi_t, step_t = clspec.temp_range
        clamped = max(lo_t, min(hi_t, fv))
        if step_t > 0:
            clamped = max(lo_t, min(hi_t, lo_t + round((clamped - lo_t) / step_t) * step_t))
        prop = self._dev.spec.get_property(clspec.siid, clspec.target_temp_piid) if (self._dev and self._dev.spec) else None
        if prop is not None:
            payload: int | float = prop.clamp_value(clamped)
        elif float(step_t).is_integer() and float(lo_t).is_integer():
            payload = round(clamped)
        else:
            payload = round(clamped, 1)
        await self._async_send_climate_prop(
            clspec.siid, clspec.target_temp_piid, payload, f"set temperature to {payload}°C"
        )

    async def async_set_fan_mode(self, fan_mode: str) -> None:
        clspec = self._climate_spec(self._dev)
        if clspec.fan_piid is None or fan_mode not in self._fan_to_val:
            raise HomeAssistantError(f"Unsupported fan mode {fan_mode!r} for {self._label}")
        fan_siid = clspec.fan_siid if clspec.fan_siid is not None else clspec.siid
        await self._async_send_climate_prop(
            fan_siid, clspec.fan_piid, self._fan_to_val[fan_mode], f"set fan mode to {fan_mode}"
        )

    async def async_turn_on(self, **kwargs: Any) -> None:
        clspec = self._climate_spec(self._dev)
        if clspec.on_piid is not None:
            await self._async_send_climate_prop(clspec.siid, clspec.on_piid, True, "turn on")
            return
        await super().async_turn_on()

    async def async_turn_off(self, **kwargs: Any) -> None:
        clspec = self._climate_spec(self._dev)
        if clspec.on_piid is not None:
            await self._async_send_climate_prop(clspec.siid, clspec.on_piid, False, "turn off")
            return
        await super().async_turn_off()
