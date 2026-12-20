"""Light entities for Xiaomi BLE Mesh lights, dimmers, CCT, RGB, and multi-channel panels."""
from __future__ import annotations

import contextlib
import math
from typing import Any

from homeassistant.components.light import (
    ATTR_BRIGHTNESS,
    ATTR_COLOR_MODE,
    ATTR_COLOR_TEMP_KELVIN,
    ATTR_EFFECT,
    ATTR_RGB_COLOR,
    ColorMode,
    LightEntity,
    LightEntityFeature,
)
from homeassistant.const import STATE_OFF, STATE_ON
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
from .mesh._miot_spec import MiotLightSpec

PARALLEL_UPDATES = 0
_LIGHT_CATEGORIES = frozenset({"light", "dimmer", "cct_light", "rgb_light"})


def _to_ha_brightness(raw: float, lo: int, hi: int) -> int:
    if hi <= lo:
        return 255 if raw > 0 else 0
    clamped = max(0.0, min(float(hi), raw))
    if clamped <= 0:
        return 0
    if lo <= 1:
        return max(1, min(255, round(clamped * 255.0 / hi)))
    return max(1, min(255, round(1.0 + (max(float(lo), clamped) - lo) * 254.0 / (hi - lo))))


def _from_ha_brightness(ha_bri: float, lo: int, hi: int) -> int:
    b = max(1, min(255, round(ha_bri)))
    if hi <= lo:
        return max(1, hi)
    if lo <= 1:
        return max(max(1, lo), min(hi, round(b * hi / 255.0)))
    return max(lo, min(hi, round(lo + (b - 1) * (hi - lo) / 254.0)))


def _u32_to_rgb(raw: object) -> tuple[int, int, int] | None:
    if raw is None or isinstance(raw, bool):
        return None
    try:
        val = round(float(raw))  # type: ignore[arg-type]
    except (ValueError, TypeError):
        return None
    val &= 0xFFFFFF
    return ((val >> 16) & 0xFF, (val >> 8) & 0xFF, val & 0xFF)


def _rgb_to_u32(rgb: Any) -> int:
    if not isinstance(rgb, (list, tuple)) or len(rgb) != 3:
        raise ValueError(f"Invalid RGB color: {rgb!r}")
    r = max(0, min(255, round(float(rgb[0]))))
    g = max(0, min(255, round(float(rgb[1]))))
    b = max(0, min(255, round(float(rgb[2]))))
    return (r << 16) | (g << 8) | b


def _fallback_light_spec(category: str) -> MiotLightSpec:
    return MiotLightSpec(
        siid=2,
        on_piid=1,
        brightness_piid=2,
        color_temp_piid=3 if category in ("cct_light", "rgb_light") else None,
        color_piid=4 if category == "rgb_light" else None,
        mode_piid=None,
        brightness_range=(1, 100),
        color_temp_range=(2700, 6500),
        effects=(),
        description="",
    )


async def async_setup_entry(
    hass: HomeAssistant,
    entry: XiaomiMeshConfigEntry,
    async_add_entities: AddConfigEntryEntitiesCallback,
) -> None:
    coordinator = entry.runtime_data
    created: set[tuple[str, int]] = set()

    def _collect_lights() -> list[XiaomiMeshLight]:
        prune_unexposed_keys(coordinator, created, lambda k: k[0])
        new_entities: list[XiaomiMeshLight] = []
        for dev in list(coordinator.mesh.devices_by_did.values()):
            if not coordinator.is_device_exposed(dev):
                continue
            lspecs = list(dev.spec.light_specs()) if dev.spec is not None else []
            if lspecs:
                force_named = dev.category not in _LIGHT_CATEGORIES
                for idx, lspec in enumerate(lspecs):
                    key = (dev.did, lspec.siid)
                    if key in created:
                        continue
                    created.add(key)
                    new_entities.append(
                        XiaomiMeshLight(
                            coordinator,
                            dev,
                            lspec=lspec,
                            channel_idx=idx,
                            force_named=force_named,
                        )
                    )
            elif dev.category in _LIGHT_CATEGORIES:
                lspec = _fallback_light_spec(dev.category)
                key = (dev.did, lspec.siid)
                if key in created:
                    continue
                created.add(key)
                new_entities.append(
                    XiaomiMeshLight(
                        coordinator,
                        dev,
                        lspec=lspec,
                        channel_idx=0,
                        force_named=False,
                    )
                )
        return new_entities

    async_setup_mesh_platform(entry, async_add_entities, _collect_lights)


class XiaomiMeshLight(XiaomiMeshEntityMixin, RestoreEntity, LightEntity):
    """Xiaomi BLE Mesh Light / Dimmer / CCT / RGB / Effect Light entity."""

    def __init__(
        self,
        coordinator: XiaomiMeshCoordinator,
        dev: MeshDevice,
        *,
        lspec: MiotLightSpec | None = None,
        channel_idx: int = 0,
        force_named: bool = False,
    ) -> None:
        self._coordinator = coordinator
        self._did = dev.did
        self._lspec = lspec if lspec is not None else _fallback_light_spec(dev.category)
        self._siid = self._lspec.siid
        self._attr_unique_id = entity_unique_id(
            coordinator,
            f"{dev.did}_light"
            if channel_idx == 0
            else f"{dev.did}_light_s{self._lspec.siid}",
        )
        if channel_idx == 0 and not force_named:
            self._attr_name = None
            self._label = dev.name or dev.did
        elif self._lspec.description:
            ch_name = self._lspec.description
            self._attr_name = ch_name
            self._label = f"{dev.name or dev.did} {ch_name}"
        else:
            self._attr_translation_key = "light_channel"
            self._attr_translation_placeholders = {"channel": str(self._lspec.siid)}
            self._label = f"{dev.name or dev.did} Light {self._lspec.siid}"

        self._ct_mode = "kelvin"
        self._ct_raw_range: tuple[int, int] = (2700, 6500)
        self._attr_min_color_temp_kelvin = 2700
        self._attr_max_color_temp_kelvin = 6500

        modes: set[Any] = set()
        if self._lspec.color_piid is not None:
            modes.add(ColorMode.RGB)
        if self._lspec.color_temp_piid is not None:
            modes.add(ColorMode.COLOR_TEMP)
            ct_lo, ct_hi = self._lspec.color_temp_range
            ct_prop = (
                dev.spec.get_property(self._siid, self._lspec.color_temp_piid)
                if dev.spec is not None
                else None
            )
            ct_unit = (ct_prop.unit or "").strip().lower() if ct_prop is not None else ""
            if ct_unit in ("%", "percentage") or (ct_unit not in ("mired", "mireds") and ct_lo < 50 and ct_hi <= 200):
                self._ct_mode = "percent"
                self._ct_raw_range = (ct_lo, max(ct_lo + 1, ct_hi))
                self._attr_min_color_temp_kelvin = 2700
                self._attr_max_color_temp_kelvin = 6500
            elif ct_unit in ("mired", "mireds") or ct_hi <= 1000:
                self._ct_mode = "mired"
                lo_m = max(1, ct_lo)
                hi_m = max(lo_m, ct_hi)
                self._ct_raw_range = (lo_m, hi_m)
                self._attr_min_color_temp_kelvin = round(1_000_000 / hi_m)
                self._attr_max_color_temp_kelvin = round(1_000_000 / lo_m)
            else:
                self._ct_mode = "kelvin"
                self._ct_raw_range = (ct_lo, max(ct_lo, ct_hi))
                self._attr_min_color_temp_kelvin = ct_lo
                self._attr_max_color_temp_kelvin = max(ct_lo, ct_hi)
        if not modes:
            if self._lspec.brightness_piid is not None:
                modes.add(ColorMode.BRIGHTNESS)
            else:
                modes.add(ColorMode.ONOFF)
        self._attr_supported_color_modes = modes

        if ColorMode.COLOR_TEMP in modes:
            self._active_color_mode: Any = ColorMode.COLOR_TEMP
        elif ColorMode.RGB in modes:
            self._active_color_mode = ColorMode.RGB
        elif ColorMode.BRIGHTNESS in modes:
            self._active_color_mode = ColorMode.BRIGHTNESS
        else:
            self._active_color_mode = ColorMode.ONOFF

        self._last_ct_raw: object = (
            dev.last_values.get((self._siid, self._lspec.color_temp_piid))
            if self._lspec.color_temp_piid is not None
            else None
        )
        self._last_rgb_raw: object = (
            dev.last_values.get((self._siid, self._lspec.color_piid))
            if self._lspec.color_piid is not None
            else None
        )

        self._effect_to_val: dict[str, int] = {}
        self._val_to_effect: dict[int, str] = {}
        if self._lspec.mode_piid is not None and self._lspec.effects:
            for val, lbl in self._lspec.effects:
                self._effect_to_val[lbl] = val
                self._val_to_effect[val] = lbl
            self._attr_supported_features = LightEntityFeature.EFFECT
            self._attr_effect_list = [lbl for _, lbl in self._lspec.effects]

        if is_group_device(dev):
            self._attr_assumed_state = True
        self._attr_device_info = mesh_device_info(dev)

    def _raw_to_kelvin(self, raw_val: float) -> int | None:
        if not math.isfinite(raw_val):
            return None
        lo_k = self._attr_min_color_temp_kelvin
        hi_k = self._attr_max_color_temp_kelvin
        if self._ct_mode == "percent":
            r_lo, r_hi = self._ct_raw_range
            clamped = max(float(r_lo), min(float(r_hi), raw_val))
            k = lo_k + (clamped - r_lo) * (hi_k - lo_k) / max(1, r_hi - r_lo)
            return max(lo_k, min(hi_k, round(k)))
        n = round(raw_val)
        if self._ct_mode == "mired":
            if n <= 0:
                return None
            return max(lo_k, min(hi_k, round(1_000_000 / n)))
        return max(lo_k, min(hi_k, n))

    def _kelvin_to_raw(self, kelvin: float) -> int:
        lo_k = self._attr_min_color_temp_kelvin
        hi_k = self._attr_max_color_temp_kelvin
        k = max(lo_k, min(hi_k, round(kelvin)))
        if self._ct_mode == "percent":
            r_lo, r_hi = self._ct_raw_range
            if hi_k <= lo_k:
                return r_lo
            raw = r_lo + (k - lo_k) * (r_hi - r_lo) / (hi_k - lo_k)
            return max(r_lo, min(r_hi, round(raw)))
        if self._ct_mode == "mired":
            r_lo, r_hi = self._ct_raw_range
            return max(r_lo, min(r_hi, round(1_000_000 / max(1, k))))
        return k

    def _sync_color_mode_from_dev(self, dev: MeshDevice | None) -> None:
        if dev is None:
            return
        has_ct = ColorMode.COLOR_TEMP in self._attr_supported_color_modes and self._lspec.color_temp_piid is not None
        has_rgb = ColorMode.RGB in self._attr_supported_color_modes and self._lspec.color_piid is not None
        if not (has_ct and has_rgb):
            return
        cur_rgb = dev.last_values.get((self._siid, self._lspec.color_piid))  # type: ignore[arg-type]
        cur_ct = dev.last_values.get((self._siid, self._lspec.color_temp_piid))  # type: ignore[arg-type]
        if cur_rgb is not None and cur_rgb != self._last_rgb_raw:
            self._last_rgb_raw = cur_rgb
            self._active_color_mode = ColorMode.RGB
        elif cur_ct is not None and cur_ct != self._last_ct_raw:
            self._last_ct_raw = cur_ct
            self._active_color_mode = ColorMode.COLOR_TEMP

    @property
    def color_mode(self) -> Any:
        return self._active_color_mode

    @property
    def is_on(self) -> bool | None:
        dev = self._dev
        if dev is None or self._lspec.on_piid is None:
            return None
        key = (self._siid, self._lspec.on_piid)
        if key not in dev.last_values:
            return None
        return bool(dev.last_values[key])

    def _brightness_range(self, dev: MeshDevice | None = None) -> tuple[int, int]:
        d = dev if dev is not None else self._dev
        if d is None:
            return self._lspec.brightness_range
        return self._coordinator.mesh.effective_brightness_range(
            d,
            self._siid,
            self._lspec.brightness_piid,
            self._lspec.brightness_range,
        )

    @property
    def brightness(self) -> int | None:
        dev = self._dev
        if dev is None or self._lspec.brightness_piid is None:
            return None
        key = (self._siid, self._lspec.brightness_piid)
        if key not in dev.last_values:
            return None
        try:
            raw = float(dev.last_values[key])  # type: ignore[arg-type]
        except (ValueError, TypeError):
            return None
        if not math.isfinite(raw):
            return None
        bri_min, bri_max = self._brightness_range(dev)
        return _to_ha_brightness(raw, bri_min, bri_max)

    @property
    def color_temp_kelvin(self) -> int | None:
        if self._active_color_mode != ColorMode.COLOR_TEMP or self._lspec.color_temp_piid is None:
            return None
        dev = self._dev
        key = (self._siid, self._lspec.color_temp_piid)
        if dev is None or key not in dev.last_values:
            return None
        try:
            raw = float(dev.last_values[key])  # type: ignore[arg-type]
        except (ValueError, TypeError):
            return None
        return self._raw_to_kelvin(raw)

    @property
    def rgb_color(self) -> tuple[int, int, int] | None:
        if self._active_color_mode != ColorMode.RGB or self._lspec.color_piid is None:
            return None
        dev = self._dev
        if dev is None:
            return None
        return _u32_to_rgb(dev.last_values.get((self._siid, self._lspec.color_piid)))

    @property
    def effect(self) -> str | None:
        if self._lspec.mode_piid is None or not self._val_to_effect:
            return None
        dev = self._dev
        if dev is None:
            return None
        raw = dev.last_values.get((self._siid, self._lspec.mode_piid))
        if raw is None or isinstance(raw, bool):
            return None
        try:
            return self._val_to_effect.get(round(float(raw)))  # type: ignore[arg-type]
        except (ValueError, TypeError):
            return None

    def _state_snapshot(
        self,
    ) -> tuple[bool, bool | None, int | None, int | None, tuple[int, int, int] | None, str | None, Any]:
        self._sync_color_mode_from_dev(self._dev)
        return (
            self.available,
            self.is_on,
            self.brightness,
            self.color_temp_kelvin,
            self.rgb_color,
            self.effect,
            self.color_mode,
        )

    async def async_added_to_hass(self) -> None:
        await super().async_added_to_hass()
        dev = self._dev
        if dev is not None:
            on_piid = self._lspec.on_piid
            bri_piid = self._lspec.brightness_piid
            ct_piid = self._lspec.color_temp_piid
            rgb_piid = self._lspec.color_piid
            mode_piid = self._lspec.mode_piid
            need_on = on_piid is not None and (self._siid, on_piid) not in dev.last_values
            need_bri = bri_piid is not None and (self._siid, bri_piid) not in dev.last_values
            need_ct = ct_piid is not None and (self._siid, ct_piid) not in dev.last_values
            need_rgb = rgb_piid is not None and (self._siid, rgb_piid) not in dev.last_values
            need_mode = mode_piid is not None and bool(self._effect_to_val) and (self._siid, mode_piid) not in dev.last_values
            if need_on or need_bri or need_ct or need_rgb or need_mode:
                last = await self.async_get_last_state()
                if last is not None and last.state in (STATE_ON, STATE_OFF):
                    last_cm = last.attributes.get(ATTR_COLOR_MODE)
                    if last_cm in self._attr_supported_color_modes:
                        self._active_color_mode = last_cm
                    if need_on and on_piid is not None:
                        dev.last_values[(self._siid, on_piid)] = last.state == STATE_ON
                    if need_bri and bri_piid is not None:
                        bri = last.attributes.get(ATTR_BRIGHTNESS)
                        if bri is not None:
                            bri_min, bri_max = self._brightness_range(dev)
                            with contextlib.suppress(ValueError, TypeError):
                                dev.last_values[(self._siid, bri_piid)] = _from_ha_brightness(
                                    float(bri), bri_min, bri_max
                                )
                    if need_ct and ct_piid is not None:
                        ct = last.attributes.get(ATTR_COLOR_TEMP_KELVIN)
                        if ct is not None:
                            try:
                                raw_ct = self._kelvin_to_raw(float(ct))
                                dev.last_values[(self._siid, ct_piid)] = raw_ct
                                self._last_ct_raw = raw_ct
                            except (ValueError, TypeError):
                                pass
                    if need_rgb and rgb_piid is not None:
                        rgb = last.attributes.get(ATTR_RGB_COLOR)
                        if rgb is not None:
                            try:
                                u32 = _rgb_to_u32(rgb)
                                dev.last_values[(self._siid, rgb_piid)] = u32
                                self._last_rgb_raw = u32
                            except (ValueError, TypeError):
                                pass
                    if need_mode and mode_piid is not None:
                        eff = last.attributes.get(ATTR_EFFECT)
                        if isinstance(eff, str) and eff in self._effect_to_val:
                            dev.last_values[(self._siid, mode_piid)] = self._effect_to_val[eff]
        self._subscribe_mesh_updates()

    async def async_turn_on(self, **kwargs: Any) -> None:
        sent_attr = False
        if ATTR_BRIGHTNESS in kwargs and self._lspec.brightness_piid is not None:
            bri_min, bri_max = self._brightness_range()
            raw_bri = _from_ha_brightness(float(kwargs[ATTR_BRIGHTNESS]), bri_min, bri_max)
            ok, reason = await self._coordinator.async_set_property_detailed(
                self._did, self._siid, self._lspec.brightness_piid, raw_bri
            )
            if not ok:
                raise HomeAssistantError(f"Failed to set brightness on {self._label}: {reason}")
            sent_attr = True
        if ATTR_RGB_COLOR in kwargs and self._lspec.color_piid is not None:
            try:
                rgb_u32 = _rgb_to_u32(kwargs[ATTR_RGB_COLOR])
            except (ValueError, TypeError) as exc:
                raise HomeAssistantError(f"Invalid RGB color for {self._label}: {exc}") from exc
            ok, reason = await self._coordinator.async_set_property_detailed(
                self._did, self._siid, self._lspec.color_piid, rgb_u32
            )
            if not ok:
                raise HomeAssistantError(f"Failed to set RGB color on {self._label}: {reason}")
            self._last_rgb_raw = rgb_u32
            self._active_color_mode = ColorMode.RGB
            sent_attr = True
        if ATTR_COLOR_TEMP_KELVIN in kwargs and self._lspec.color_temp_piid is not None:
            raw_ct = self._kelvin_to_raw(float(kwargs[ATTR_COLOR_TEMP_KELVIN]))
            ok, reason = await self._coordinator.async_set_property_detailed(
                self._did, self._siid, self._lspec.color_temp_piid, raw_ct
            )
            if not ok:
                raise HomeAssistantError(f"Failed to set color temp on {self._label}: {reason}")
            self._last_ct_raw = raw_ct
            self._active_color_mode = ColorMode.COLOR_TEMP
            sent_attr = True
        if ATTR_EFFECT in kwargs and self._lspec.mode_piid is not None and self._effect_to_val:
            eff_name = str(kwargs[ATTR_EFFECT])
            if eff_name not in self._effect_to_val:
                raise HomeAssistantError(f"Unsupported effect {eff_name!r} for {self._label}")
            ok, reason = await self._coordinator.async_set_property_detailed(
                self._did, self._siid, self._lspec.mode_piid, self._effect_to_val[eff_name]
            )
            if not ok:
                raise HomeAssistantError(f"Failed to set effect on {self._label}: {reason}")
            sent_attr = True
        if (not sent_attr or self.is_on is not True) and self._lspec.on_piid is not None:
            ok, reason = await self._coordinator.async_set_property_detailed(
                self._did, self._siid, self._lspec.on_piid, True
            )
            if not ok:
                raise HomeAssistantError(f"Failed to turn on {self._label}: {reason}")

    async def async_turn_off(self, **kwargs: Any) -> None:
        if self._lspec.on_piid is None:
            raise HomeAssistantError(f"{self._label} has no power control property")
        ok, reason = await self._coordinator.async_set_property_detailed(
            self._did, self._siid, self._lspec.on_piid, False
        )
        if not ok:
            raise HomeAssistantError(f"Failed to turn off {self._label}: {reason}")
