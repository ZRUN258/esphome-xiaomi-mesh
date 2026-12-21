"""MIoT-Spec v2 catalog, dynamic resolver & BLE Mesh entity mapper.

Maps multi-brand MIoT & SIG BLE Mesh models to `MiotDeviceSpec` definitions across
primary entities, wireless events, settings, and diagnostic telemetry via:
  1. Compile-time Rust `.rodata` offline BLE Mesh catalog (`xiaomi_mesh_native`).
  2. Local persistent cache (disk JSON or Home Assistant `Store`).
  3. On-demand HTTPS fetch from `https://miot-spec.org/miot-spec-v2/`.
"""
from __future__ import annotations

import collections
import contextlib
import json
import logging
import math
import os
import re
import stat
import sys
import tempfile
import threading
import time
from collections.abc import Iterable, Iterator, Mapping
from dataclasses import dataclass, field
from functools import lru_cache
from pathlib import Path
from types import MappingProxyType
from typing import Any

try:
    import orjson as _orjson

    _json_loads = _orjson.loads
except ImportError:  # pragma: no cover
    _json_loads = json.loads

try:
    from ._native_loader import load_native
except ImportError:
    from ..core._native_loader import load_native

_NATIVE = load_native()
_CATALOG_BUNDLED_URNS = _NATIVE.catalog_bundled_urns
_CATALOG_HAS_TEMPLATE = _NATIVE.catalog_has_template
_CATALOG_COUNTS = _NATIVE.catalog_counts
_CATALOG_LOOKUP_MODEL_URN = _NATIVE.catalog_lookup_model_urn
_CATALOG_ALL_MODELS = _NATIVE.catalog_all_models
_CATALOG_LOOKUP_TEMPLATE_BY_URN = _NATIVE.catalog_lookup_template_by_urn
_CATALOG_CLEAR_CACHE = _NATIVE.catalog_clear_cache
_NATIVE_IS_MAINS_OCCUPANCY = getattr(_NATIVE, "is_mains_occupancy_model", None)
_NATIVE_IS_SLEEPY_MESH = getattr(_NATIVE, "is_sleepy_mesh_device", None)
_NATIVE_ATOMIC_WRITE = getattr(_NATIVE, "atomic_write_if_changed", None)

try:
    from .remote_catalog import fetch_remote_model_entry
except ImportError:
    from ..core._remote_catalog import fetch_remote_model_entry

_LOGGER = logging.getLogger(__name__)
_DEFAULT_BASE_URL = "https://miot-spec.org/miot-spec-v2"
_DEVICE_URN_PREFIX = "urn:miot-spec-v2:device:"
_MAX_SPEC_BYTES = 512 * 1024
_MAX_INSTANCES_BYTES = 8 * 1024 * 1024
_MAX_EXTENDED_PROPS = 24
_MAX_NUMERIC_SPAN = 100_000

_INT_FORMATS = frozenset({"uint8", "int8", "uint16", "int16", "uint32", "int32"})
_NUMERIC_FORMATS = _INT_FORMATS | frozenset({"float"})
_INT_BOUNDS: dict[str, tuple[int, int]] = {
    "uint8": (0, 0xFF),
    "int8": (-128, 127),
    "uint16": (0, 0xFFFF),
    "int16": (-32768, 32767),
    "uint32": (0, 0xFFFFFFFF),
    "int32": (-2147483648, 2147483647),
}

_CURTAIN_SERVICE_TYPES = frozenset({"curtain", "window-opener", "motor-controller"})
_CURTAIN_PRIMARY_PROPS = frozenset({"motor-control", "target-position", "current-position", "status"})
_CLIMATE_SERVICE_TYPES = frozenset(
    {"air-conditioner", "thermostat", "heater", "ptc-bath-heater", "bath-heater"}
)
_CLIMATE_PRIMARY_PROPS = frozenset({"on", "mode", "target-temperature", "fan-level", "soft-wind"})
_LIGHT_PRIMARY_PROPS = frozenset({"on", "brightness", "color-temperature"})
_SENSOR_DEVICE_TYPES = frozenset(
    {
        "occupancy-sensor",
        "motion-sensor",
        "magnet-sensor",
        "illumination-sensor",
        "temperature-humidity-sensor",
        "smoke-sensor",
        "gas-sensor",
        "water-leak-sensor",
    }
)

_SKIP_SERVICE_TYPES = frozenset(
    {
        "device-information",
        "ble-conn",
        "ota",
        "mesh-ota",
        "debug",
        "factory",
        "test",
        "identify",
        "time-sync",
        "function-list",
        "femote-pairing",
        "remote-control-management",
        "wireless-remote",
    }
)

_SKIP_PROP_TYPES = frozenset(
    {
        "fault",
        "reset-device",
        "factory-reset",
        "parameter-reset",
        "study-clear",
        "study-status",
        "seq-number",
        "is-seq-near-overflow",
        "distance-bitmap",
        "real-time-bitmap",
        "local-control",
        "wireless-num",
        "bound-keys",
        "max-key-count",
        "current-key",
        "switch-name",
        "screen-config",
        "saver-text",
        "key-mode",
        "key-relay-set",
        "night-mode-start",
        "night-mode-over",
        "powerup-setting",
        "iv",
        "conn-cmd",
        "motion-energy",
        "micro-energy",
        "motion-log",
        "timestamp",
        "radar-module-version",
        "device-version",
        "version",
        "del-remote",
        "sw-icon",
        "user-text",
        "remote-control-list",
        "debug-mode",
    }
)

_CONFIG_SERVICE_TYPES = frozenset(
    {
        "indicator-light",
        "vendor",
        "vandor",
        "config",
        "gateway",
        "yeelight-scene",
        "scenes",
        "power-change",
        "power-protect",
        "toggle",
        "switch-ext",
        "backlight",
        "back-light",
        "backlight-mode-ii",
        "lock-parameter",
        "setting",
        "screen-set",
        "occupancy-config",
        "switch-mode",
        "radar-range",
        "mianchu-config",
        "default",
        "alarm",
    }
)

_CONFIG_PROP_TYPES = frozenset(
    {
        "mode",
        "setmode",
        "power-on-state",
        "power-off-memory",
        "power-value",
        "physical-controls-locked",
        "interlock",
        "flex-switch",
        "jog-enable",
        "jog",
        "inching",
        "motor-reverse",
        "child-lock",
        "button-lock",
        "key-lock",
        "alarm",
        "beep",
        "buzzer",
        "remote-switch",
        "anti-flicker",
        "brightness",
        "sensitivity",
        "delay-off",
        "hasonetime",
        "gradient-duration",
        "compatible",
        "status-save",
        "radar-function-onoff",
        "approach-event-onoff",
        "human-trigger-lv",
        "distance-display-en",
        "external-switch",
        "anti-mistouch",
    }
)

_CONFIG_PROP_PREFIXES = (
    "night-mode",
    "indicator",
    "backlight",
    "delay-",
    "off-delay",
    "default-",
    "lock-",
    "flexible-",
    "flex-",
)
_CONFIG_PROP_SUFFIXES = (
    "-mode",
    "-delay",
    "-time",
    "-lock",
    "-locked",
    "-sensitivity",
    "-distance",
)

_DIAGNOSTIC_PROP_TYPES = frozenset(
    {
        "battery",
        "battery-level",
        "charging-state",
        "vol",
        "error",
        "mesh-reachable",
        "type-recognition",
        "power-consumption-accumulation-way",
    }
)

_DIAGNOSTIC_KEYWORDS = (
    "rssi",
    "signal",
    "firmware",
    "radar-ver",
    "wiring",
    "fault",
    "voltage",
    "device-type",
)

_TOTAL_INCREASING_PROPS = frozenset(
    {
        "power-consumption",
        "electric-quantity",
        "filter-used-time",
        "total-energy",
        "energy-consumption",
    }
)

# Case-sensitive SI prefix overrides evaluated before lowercase _UNIT_MAP lookup
_UNIT_CASE_MAP: dict[str, tuple[str, str | None]] = {
    "mW": ("mW", "power"),
    "MW": ("MW", "power"),
    "mWh": ("mWh", "energy"),
    "MWh": ("MWh", "energy"),
    "kV": ("kV", "voltage"),
    "μV": ("μV", "voltage"),
    "uV": ("μV", "voltage"),
    "μA": ("μA", "current"),
    "uA": ("μA", "current"),
    "dBm": ("dBm", "signal_strength"),
    "dB": ("dB", "signal_strength"),
    "Pa": ("Pa", "pressure"),
    "hPa": ("hPa", "atmospheric_pressure"),
    "kPa": ("kPa", "pressure"),
    "Hz": ("Hz", "frequency"),
    "kHz": ("kHz", "frequency"),
}

_UNIT_MAP: dict[str, tuple[str, str | None]] = {
    "percentage": ("%", None),
    "%": ("%", None),
    "celsius": ("°C", "temperature"),
    "°c": ("°C", "temperature"),
    "fahrenheit": ("°F", "temperature"),
    "°f": ("°F", "temperature"),
    "kelvin": ("K", None),
    "lux": ("lx", "illuminance"),
    "lx": ("lx", "illuminance"),
    "seconds": ("s", "duration"),
    "second": ("s", "duration"),
    "s": ("s", "duration"),
    "minutes": ("min", "duration"),
    "minute": ("min", "duration"),
    "min": ("min", "duration"),
    "hours": ("h", "duration"),
    "hour": ("h", "duration"),
    "h": ("h", "duration"),
    "days": ("d", "duration"),
    "day": ("d", "duration"),
    "d": ("d", "duration"),
    "ms": ("ms", "duration"),
    "milliseconds": ("ms", "duration"),
    "millisecond": ("ms", "duration"),
    "μs": ("μs", "duration"),
    "us": ("μs", "duration"),
    "microseconds": ("μs", "duration"),
    "metre": ("m", "distance"),
    "meter": ("m", "distance"),
    "m": ("m", "distance"),
    "cm": ("cm", "distance"),
    "centimetre": ("cm", "distance"),
    "centimeter": ("cm", "distance"),
    "mm": ("mm", "distance"),
    "millimetre": ("mm", "distance"),
    "millimeter": ("mm", "distance"),
    "km": ("km", "distance"),
    "watt": ("W", "power"),
    "kilowatt": ("kW", "power"),
    "milliwatt": ("mW", "power"),
    "w": ("W", "power"),
    "kw": ("kW", "power"),
    "volt": ("V", "voltage"),
    "millivolt": ("mV", "voltage"),
    "mv": ("mV", "voltage"),
    "v": ("V", "voltage"),
    "ampere": ("A", "current"),
    "amp": ("A", "current"),
    "milliampere": ("mA", "current"),
    "ma": ("mA", "current"),
    "a": ("A", "current"),
    "kwh": ("kWh", "energy"),
    "wh": ("Wh", "energy"),
    "mwh": ("mWh", "energy"),
    "arcdegrees": ("°", None),
    "degree": ("°", None),
    "degrees": ("°", None),
    "°": ("°", None),
    "ppm": ("ppm", None),
    "ppb": ("ppb", None),
    "mg/m3": ("mg/m³", None),
    "mg/m³": ("mg/m³", None),
    "ug/m3": ("μg/m³", None),
    "ug/m³": ("μg/m³", None),
    "μg/m3": ("μg/m³", None),
    "μg/m³": ("μg/m³", None),
    "rgb": ("", None),
}

_PROP_DEVICE_CLASS: dict[str, str] = {
    "battery-level": "battery",
    "battery": "battery",
    "temperature": "temperature",
    "target-temperature": "temperature",
    "relative-humidity": "humidity",
    "humidity": "humidity",
    "illumination": "illuminance",
    "illuminance": "illuminance",
    "body-distance": "distance",
    "electric-power": "power",
    "power-consumption": "energy",
    "electric-quantity": "energy",
    "voltage": "voltage",
    "vol": "voltage",
    "electric-current": "current",
    "rssi": "signal_strength",
    "signal-strength": "signal_strength",
    "co2-density": "carbon_dioxide",
    "co2": "carbon_dioxide",
    "pm25-density": "pm25",
    "pm10-density": "pm10",
    "tvoc-density": "volatile_organic_compounds",
}

_DEFAULT_CLASS_UNIT: dict[str, str] = {
    "energy": "kWh",
    "power": "W",
    "voltage": "V",
    "current": "A",
    "illuminance": "lx",
    "distance": "m",
    "temperature": "°C",
    "humidity": "%",
    "battery": "%",
    "duration": "s",
    "signal_strength": "dBm",
    "carbon_dioxide": "ppm",
    "pm25": "μg/m³",
    "pm10": "μg/m³",
    "volatile_organic_compounds": "μg/m³",
    "volatile_organic_compounds_parts": "ppb",
}

# Allowed unit sets aligned with Home Assistant 2026.9+ DEVICE_CLASS_UNITS
_CLASS_UNITS: dict[str, frozenset[str]] = {
    "temperature": frozenset({"°C", "°F", "K"}),
    "humidity": frozenset({"%"}),
    "battery": frozenset({"%"}),
    "illuminance": frozenset({"lx"}),
    "duration": frozenset({"d", "h", "min", "ms", "s", "μs"}),
    "distance": frozenset({"cm", "ft", "in", "km", "m", "mi", "mm", "nmi", "yd"}),
    "power": frozenset({"GW", "MW", "TW", "W", "kW", "mW"}),
    "voltage": frozenset({"MV", "V", "kV", "mV", "μV"}),
    "energy": frozenset(
        {"GJ", "GWh", "Gcal", "J", "MJ", "MWh", "Mcal", "TWh", "Wh", "cal", "kJ", "kWh", "kcal", "mWh", "thm"}
    ),
    "current": frozenset({"A", "mA", "μA"}),
    "signal_strength": frozenset({"dB", "dBm"}),
    "pressure": frozenset({"Pa", "atm", "bar", "cbar", "hPa", "inHg", "inH₂O", "kPa", "mPa", "mbar", "mmHg", "psi"}),
    "atmospheric_pressure": frozenset(
        {"Pa", "atm", "bar", "cbar", "hPa", "inHg", "inH₂O", "kPa", "mPa", "mbar", "mmHg", "psi"}
    ),
    "frequency": frozenset({"Hz", "kHz", "MHz", "GHz"}),
    "carbon_dioxide": frozenset({"ppm"}),
    "pm25": frozenset({"μg/m³"}),
    "pm10": frozenset({"μg/m³"}),
    "volatile_organic_compounds": frozenset({"μg/m³", "mg/m³"}),
    "volatile_organic_compounds_parts": frozenset({"ppb", "ppm"}),
}

_PRIMARY_TELEMETRY_CLASSES = frozenset(
    {"temperature", "humidity", "illuminance", "distance", "power", "energy", "carbon_dioxide", "pm25", "pm10"}
)
_PRIMARY_BINARY_CLASSES = frozenset(
    {"occupancy", "motion", "door", "window", "opening", "moisture", "smoke", "gas", "safety"}
)

_ICON_BY_PROP: dict[str, str] = {
    "night-mode": "mdi:weather-night",
    "relay-lock": "mdi:lock",
    "smart-lock": "mdi:lock",
    "child-lock": "mdi:lock",
    "anti-flicker": "mdi:lightbulb-auto",
    "wiring-method": "mdi:electric-switch",
    "sensitivity": "mdi:tune",
    "backlight": "mdi:television-ambient-light",
    "default-power-on-state": "mdi:power-settings",
    "power-on-state": "mdi:power-settings",
    "default-state": "mdi:power-settings",
    "device-type": "mdi:chip",
    "mode": "mdi:cog",
    "setmode": "mdi:cog",
    "flex-switch": "mdi:toggle-switch-variant",
    "flexible-mode": "mdi:toggle-switch-variant",
}

_RESERVED_RE = re.compile(r"^(reserved|none|null|unused|保留|预留)$", re.IGNORECASE)
_PLACEHOLDER_DESC_RE = re.compile(r"^(n/?a|none|null|-+)$", re.IGNORECASE)
_SLUG_RE = re.compile(r"[^a-z0-9_]+")
_NON_ALNUM_RE = re.compile(r"[\s\-_]+")
_ASCII_SLUG_RE = re.compile(r"^[a-z0-9]+(?:-[a-z0-9]+)+$")
_SERVICE_SUFFIX_RE = re.compile(r"\s+Service$", re.IGNORECASE)

_LABEL_PAREN_RE = re.compile(r"\s*[（(]([^（）()]+)[）)]")
_LABEL_BITMASK_RE = re.compile(
    r"(?:[，,;；:\s]+字节(?:\s*\[|\d|$)|[，,;；:\s]*字节\s*\[|[，,;；:\s]*(?<![a-z])bit\d+\s*[-:：]?|^字节(?:\s*\[|\d|$)|^(?<![a-z])bit\d+\s*[-:：]?).*$",
    re.IGNORECASE,
)
_LABEL_TRAILING_NOTE_RE = re.compile(r"[，,]\s*(?:单位|單位|即|上报|上報|格式|范围|範圍|注[:：]|例如).*$")
_LABEL_PRESENCE_ENUM_RE = re.compile(r"[，,;；:\s]*无人\s*0\s*[,，;；/\s]*有人\s*1\s*[-~～]\s*\d+.*$")
_LABEL_FAULT_ENUM_RE = re.compile(
    r"^((?:.*[^\d])?)[，,;；:\s]*0\s*[:：]\s*(?:无故障|正常|无)\s*[,，;；\s]*1\s*[-~～]\s*\d+\s*[:：]?\s*(?:具体)?(.+?)\s*$"
)
_LABEL_TRAILING_ENUM_RE = re.compile(
    r"(?:[，,;；:\s]+|(?<=[^\d\s]))0\s*[:：]\s*[^;；,，\s]+(?:[;；,，\s]+\d+\s*[:：]\s*[^;；,，\s]+)+.*$"
)
_LABEL_ENUM_PAIR_RE = re.compile(r"(\d+)\s*[:：]\s*([^;；,，\s]+)")
_LABEL_BIT_MARKER_RE = re.compile(r"(?<![a-z])bit(?:\d|\b)", re.IGNORECASE)
_LABEL_NOISY_MARKERS = ("字节", "极客", "0:", "0：", "1-")
_LABEL_CODE_PREFIX_RE = re.compile(r"^[A-Z]\d+[a-z]?\.\s*")
_LABEL_TRAILING_EXTRA_RE = re.compile(
    r"(?:：按照bit.*|：同上.*|：0：无人.*|，累计\d+小时.*|，水泵暂停\d+分钟.*|"
    r"，0表示关闭.*|-0恢复默认.*|\s+0-1分钟\s+1-3分钟.*|\s*1:电量低于.*|：?\s*0:普通状态.*)$"
)
_LABEL_SPACES_RE = re.compile(r"\s{2,}")
_LABEL_LEADING_ENUM_RE = re.compile(r"^0\s*[:：]")
_LABEL_REMOTE_CMD_RE = re.compile(r"遥控cmd\b", re.IGNORECASE)
_LABEL_PPC_FILTER_RE = re.compile(r"PPC复合滤芯\s+\d+滤芯剩余寿命")
_LABEL_RO_FILTER_RE = re.compile(r"RO反渗透滤芯\s+\d+滤芯剩余寿命")


def _is_noisy_paren(inner: str) -> bool:
    if len(inner) > 8:
        return True
    if any(m in inner for m in _LABEL_NOISY_MARKERS):
        return True
    return bool(_LABEL_BIT_MARKER_RE.search(inner))


def clean_spec_label(raw: str) -> str:
    """Strip developer and engineering annotations from a localized MIoT spec label."""
    if not isinstance(raw, str):
        return ""
    s = raw.strip()
    if not s:
        return ""
    orig = s
    s = _LABEL_CODE_PREFIX_RE.sub("", s).strip()
    s = _LABEL_PAREN_RE.sub(lambda m: "" if _is_noisy_paren(m.group(1).strip()) else m.group(0), s).strip()
    s = _LABEL_BITMASK_RE.sub("", s).strip()
    s = _LABEL_TRAILING_NOTE_RE.sub("", s).strip()
    s = _LABEL_TRAILING_EXTRA_RE.sub("", s).strip()
    s = _LABEL_PRESENCE_ENUM_RE.sub("", s).strip()
    fault_m = _LABEL_FAULT_ENUM_RE.match(s)
    if fault_m:
        prefix = fault_m.group(1).strip(" \t\r\n:：,，;；")
        s = prefix or fault_m.group(2).strip()
    else:
        s = _LABEL_TRAILING_ENUM_RE.sub("", s).strip()
        if _LABEL_LEADING_ENUM_RE.match(s):
            pairs = _LABEL_ENUM_PAIR_RE.findall(s)
            if len(pairs) >= 2:
                labels = [lbl.strip() for _, lbl in pairs if lbl.strip()]
                s = "/".join(labels) if (2 <= len(labels) <= 3 and sum(len(x) for x in labels) <= 12) else ""
    s = _LABEL_SPACES_RE.sub(" ", s).strip()
    s = _LABEL_REMOTE_CMD_RE.sub("遥控指令", s)
    s = _LABEL_PPC_FILTER_RE.sub("PPC复合滤芯剩余寿命", s)
    s = _LABEL_RO_FILTER_RE.sub("RO反渗透滤芯剩余寿命", s)
    if s != orig:
        s = s.strip(" \t\r\n:：,，;；")
    return s


@lru_cache(maxsize=1)
def _user_agent() -> str:
    """Resolve package version dynamically for HTTP requests."""
    try:
        from . import __version__ as pkg_ver  # type: ignore[attr-defined]

        if pkg_ver:
            return f"esphome-xiaomi-mesh/{pkg_ver}"
    except ImportError:
        pass
    here = Path(__file__).resolve().parent
    for manifest in (here.parent / "manifest.json", here / "manifest.json"):
        if manifest.is_file():
            try:
                ver = _json_loads(manifest.read_text(encoding="utf-8")).get("version")
                if ver:
                    return f"esphome-xiaomi-mesh/{ver}"
            except (OSError, ValueError):
                pass
    return "esphome-xiaomi-mesh/0.12.7"


_SLEEPY_KEYWORDS = (
    "sensor",
    "remote",
    "button",
    "knob",
    "wireless",
    "magnet",
    "motion",
    "occupancy",
    "contact",
    "water",
    "leak",
    "smoke",
    "gas",
    "lock",
    "door",
    "doorbell",
    "cateye",
    "weather",
    "temp",
    "hum",
)
_MAINS_OCCUPANCY_MODELS = frozenset({
    "090615.sensor_occupy.mw",
    "090615.sensor_occupy.xw",
    "ainice.sensor_occupy.rd",
    "izq.sensor_occupy.24",
    "izq.sensor_occupy.24n",
    "lemesh.sensor_occupy.s3",
    "linp.sensor_occupy.es4b",
    "linp.sensor_occupy.hb01",
    "lumi.motion.ac01",
    "lumi.sensor_occupy.acn01",
    "lumi.sensor_occupy.agl1",
    "lxun.sensor_occupy.cz01",
    "merryt.sensor_occupy.m1",
    "mipin.sensor_occupy.mc2",
    "mirsz.sensor_occupy.h01",
    "qjiang.sensor_occupy.qj",
    "rhj.sensor_occupy.l730",
    "rhj.sensor_occupy.l730a",
    "xhuan.sensor_occupy.s01",
    "xiaomi.sensor_occupy.p1",
    "yeelink.sensor_occupy.1",
    "yeelink.sensor_occupy.a",
    "zywjw.sensor_occupy.c01",
})
_MAINS_OCCUPANCY_PREFIXES: tuple[str, ...] = ()
_MAINS_KEYWORDS = (
    "light",
    "lamp",
    "bulb",
    "ceil",
    "panel",
    "strip",
    "wall",
    "outlet",
    "plug",
    "socket",
    "curtain",
    "motor",
    "relay",
    "switch",
)


def is_sleepy_mesh_device(
    model: str = "",
    category: str = "",
    urn: str = "",
    prop_types: Iterable[str] = (),
) -> bool:
    """Return True for battery/sleepy Mesh devices that ignore unsolicited active RX GETs."""
    m_raw = str(model or "")
    c_raw = str(category or "")
    u_raw = str(urn or "")
    has_bat_only = False
    if prop_types:
        pt_set = {str(p).strip().lower() for p in prop_types if p}
        if "battery" in pt_set or "battery-level" in pt_set:
            if not ({"on", "brightness", "color-temperature", "motor-control"} & pt_set):
                has_bat_only = True
    if _NATIVE_IS_MAINS_OCCUPANCY is not None and _NATIVE_IS_MAINS_OCCUPANCY(m_raw):
        return False
    if _NATIVE_IS_SLEEPY_MESH is not None and _NATIVE_IS_SLEEPY_MESH(m_raw, c_raw, u_raw, has_bat_only):
        return True
    m = m_raw.strip().lower()
    if m in _MAINS_OCCUPANCY_MODELS or m.startswith(_MAINS_OCCUPANCY_PREFIXES):
        return False
    cat = c_raw.strip().lower()
    if cat in ("sensor", "binary_sensor", "button", "event", "lock", "remote"):
        return True
    if cat in ("light", "dimmer", "cct_light", "rgb_light", "curtain", "climate", "plug"):
        return False
    u = u_raw.strip().lower()
    if ".remote." in m or ".sensor_" in m or ":remote:" in u:
        return True
    if ".wireless" in m or "_wireless" in m or "knob" in m:
        return True
    if any(k in m for k in _MAINS_KEYWORDS) or any(k in u for k in _MAINS_KEYWORDS):
        return False
    if any(k in m for k in _SLEEPY_KEYWORDS) or any(k in u for k in _SLEEPY_KEYWORDS):
        return True
    return has_bat_only


def clean_float(
    val: Any,
    *,
    precision: int | None = None,
    device_class: str | None = None,
) -> Any:
    """Snap IEEE-754 float32 noise (e.g. `24.700001 -> 24.7`), skipping cumulative energy counters."""
    if isinstance(val, float) and not isinstance(val, bool) and math.isfinite(val):
        if isinstance(precision, int) and not isinstance(precision, bool) and precision >= 0:
            if device_class == "energy":
                return round(val, max(precision, 2))
            return round(val) if precision == 0 else round(val, precision)
        if device_class != "energy" and abs(val) >= 0.01 and abs(val - round(val, 3)) < 2e-5:
            return round(val, 3)
    return val


def _norm_desc(raw: Any, *, clean: bool = False) -> str:
    s = str(raw or "").strip()
    if not s or _PLACEHOLDER_DESC_RE.fullmatch(s):
        return ""
    if clean:
        s = clean_spec_label(s)
        if not s or _PLACEHOLDER_DESC_RE.fullmatch(s):
            return ""
    return s


def _short_urn_type(raw: str) -> str:
    s = str(raw or "").strip()
    if s.count(":") >= 3:
        return s.split(":")[3].strip().lower()
    return s.lower()


def _humanize_slug(slug: str) -> str:
    return " ".join(w.capitalize() for w in _NON_ALNUM_RE.split(slug.strip()) if w)


def _normalize_event_slug(raw: str) -> str:
    s = raw.strip().lower().replace("-", "_").replace(" ", "_")
    s = _SLUG_RE.sub("_", s).strip("_")
    if s in ("", "na", "n_a"):
        return "event"
    return s


def _friendly_service_label(stype: str, sdesc: str, siid: int, multi_same_type: bool) -> str:
    desc = _norm_desc(sdesc)
    if desc:
        cleaned = _SERVICE_SUFFIX_RE.sub("", desc).strip()
        if cleaned and cleaned.lower() not in ("vendor", "vandor", "config", "gateway"):
            return cleaned
    base = _humanize_slug(stype)
    if multi_same_type:
        return f"{base} {siid}"
    return base


def _friendly_prop_name(
    stype: str,
    sdesc: str,
    ptype: str,
    pdesc: str,
    siid: int,
    multi_same_type: bool,
) -> str:
    svc_label = _friendly_service_label(stype, sdesc, siid, multi_same_type)
    if stype == "indicator-light" and ptype == "on":
        return "Indicator Light"
    raw_pd = _norm_desc(pdesc)
    if raw_pd and _ASCII_SLUG_RE.fullmatch(raw_pd):
        prop_label = _humanize_slug(raw_pd)
    else:
        prop_label = raw_pd if raw_pd else _humanize_slug(ptype)
    if stype in ("vendor", "vandor", "config", "gateway"):
        return prop_label
    if prop_label.lower() in ("switch status", "on") and ptype == "on":
        return svc_label
    if prop_label.lower().startswith(svc_label.lower()):
        return prop_label
    return f"{svc_label} {prop_label}"


def _disambiguate_value_list(items: tuple[tuple[int, str], ...] | list[tuple[int, str]]) -> tuple[tuple[int, str], ...]:
    if not items:
        return ()
    seen: set[str] = set()
    has_dup = False
    for _val, lbl in items:
        if lbl in seen:
            has_dup = True
            break
        seen.add(lbl)
    if not has_dup:
        return tuple(items)
    used: set[str] = set()
    out: list[tuple[int, str]] = []
    for val, lbl in items:
        cand = lbl if lbl not in used else f"{lbl} ({val})"
        if cand in used:
            idx = 2
            while f"{cand} #{idx}" in used:
                idx += 1
            cand = f"{cand} #{idx}"
        used.add(cand)
        out.append((val, cand))
    return tuple(out)


def _clean_value_list(raw_vl: Any) -> tuple[tuple[int, str], ...]:
    if not isinstance(raw_vl, list) or not raw_vl:
        return ()
    parsed: list[tuple[int, str]] = []
    for item in raw_vl:
        if isinstance(item, (list, tuple)) and len(item) >= 2:
            val, lbl = int(item[0]), _norm_desc(item[1])
        elif isinstance(item, dict) and "value" in item:
            val = int(item["value"])
            lbl = _norm_desc(item.get("comment") or item.get("description") or "")
        else:
            continue
        parsed.append((val, lbl or str(val)))
    if not parsed:
        return ()
    non_reserved = [(v, lbl) for v, lbl in parsed if not _RESERVED_RE.fullmatch(lbl)]
    chosen = non_reserved if len(non_reserved) >= 2 else parsed
    return _disambiguate_value_list(chosen)


def _map_unit_and_class(
    raw_unit: Any,
    ptype: str,
    kind: str,
    has_value_list: bool,
) -> tuple[str, str | None]:
    """Normalize MIoT unit, resolve HA `device_class`, and validate compatibility."""
    if has_value_list:
        return ("", "enum" if kind == "sensor" else None)

    u_str = str(raw_unit or "").strip().replace("\u00b5", "\u03bc")
    if u_str.lower() in ("", "none", "na", "n/a"):
        mapped_unit, unit_dc = "", None
    elif u_str in _UNIT_CASE_MAP:
        mapped_unit, unit_dc = _UNIT_CASE_MAP[u_str]
    else:
        mapped_unit, unit_dc = _UNIT_MAP.get(u_str.lower(), ("", None))

    dc: str | None = _PROP_DEVICE_CLASS.get(ptype, unit_dc)
    if dc == "volatile_organic_compounds" and mapped_unit in ("ppb", "ppm"):
        dc = "volatile_organic_compounds_parts"

    if kind not in ("sensor", "number", "primary"):
        return (mapped_unit, None)

    if dc is not None and dc in _CLASS_UNITS:
        if not mapped_unit and dc in _DEFAULT_CLASS_UNIT:
            mapped_unit = _DEFAULT_CLASS_UNIT[dc]
        if mapped_unit not in _CLASS_UNITS[dc]:
            dc = None
    return (mapped_unit, dc)


def _step_precision(step: float, ptype: str) -> int | None:
    if ptype in ("co2-density", "co2") and step >= 1:
        return None
    if not math.isfinite(step) or step <= 0:
        return None
    if step >= 1 and float(step).is_integer():
        return 0
    s = f"{step:.6f}".rstrip("0")
    if "." in s:
        return min(len(s.split(".")[1]), 4)
    return 0


def _infer_binary_device_class(stype: str, ptype: str) -> str:
    combined = f"{stype}:{ptype}"
    if any(k in ptype for k in ("occupy", "occupancy", "someone", "presence", "human")):
        return "occupancy"
    if any(k in ptype for k in ("motion", "move", "pir", "approach")):
        return "motion"
    if "door" in combined:
        return "door"
    if "window" in combined:
        return "window"
    if any(k in ptype for k in ("contact", "opening", "magnet")):
        return "opening"
    if any(k in ptype for k in ("moisture", "water", "leak", "flood", "rain")):
        return "moisture"
    if "smoke" in combined:
        return "smoke"
    if "gas" in combined:
        return "gas"
    if "battery" in ptype:
        return "battery"
    if any(k in ptype for k in ("fault", "error", "problem", "abnormal")):
        return "problem"
    if any(k in ptype for k in ("tamper", "pry")):
        return "tamper"
    if any(k in ptype for k in ("plug", "outlet")):
        return "plug"
    if "lock" in ptype:
        return "lock"
    if any(k in ptype for k in ("vibration", "tilt", "shake")):
        return "vibration"
    if any(k in ptype for k in ("safety", "alarm")):
        return "safety"
    if any(k in combined for k in ("backlight", "back-light", "light", "illumination")):
        return "light"
    if "power" in ptype:
        return "power"
    return ""


def _infer_event_device_class(stype: str, etype: str) -> str:
    if "doorbell" in stype or "doorbell" in etype or "ring" in etype:
        return "doorbell"
    if stype in ("occupancy-sensor", "motion-sensor", "occupancy-service", "radar-sensing") or any(
        k in etype
        for k in (
            "motion",
            "occupy",
            "someone",
            "hasone",
            "noone",
            "approach",
            "away",
            "ir-reaction",
            "ir-noninduction",
        )
    ):
        return "motion"
    if (
        stype in ("switch-sensor", "switch-sensor-for-ble", "switch", "gateway")
        or (stype == "indicator-light" and any(k in etype for k in ("click", "press", "button", "switch")))
        or any(k in etype for k in ("click", "double-click", "long-press", "key-pressed", "rotate", "button"))
    ):
        return "button"
    return ""


def _infer_entity_category(
    *,
    stype: str,
    ptype: str,
    kind: str,
    writable: bool,
    dc: str | None,
    binary_dc: str,
) -> str:
    if not kind or kind == "primary":
        return ""
    is_diag_prop = (
        ptype in _DIAGNOSTIC_PROP_TYPES
        or dc in ("battery", "voltage", "signal_strength")
        or any(tok in ptype for tok in _DIAGNOSTIC_KEYWORDS)
    )
    if is_diag_prop:
        return "diagnostic"
    is_cfg_match = (
        stype in _CONFIG_SERVICE_TYPES
        or ptype in _CONFIG_PROP_TYPES
        or ptype.startswith(_CONFIG_PROP_PREFIXES)
        or ptype.endswith(_CONFIG_PROP_SUFFIXES)
    )
    if is_cfg_match:
        if writable and kind in ("switch", "select", "number"):
            return "config"
        if kind in ("sensor", "binary_sensor"):
            if dc in _PRIMARY_TELEMETRY_CLASSES or binary_dc in _PRIMARY_BINARY_CLASSES:
                return ""
            return "diagnostic"
    return ""


def _infer_icon(stype: str, ptype: str, dc: str | None, binary_dc: str) -> str:
    if dc or binary_dc:
        return ""
    if stype == "indicator-light":
        return "mdi:led-on"
    return _ICON_BY_PROP.get(ptype, "")


def _infer_number_mode(vr: tuple[float, float, float] | None) -> str:
    if vr is None:
        return "box"
    lo, hi, step = vr
    span = abs(hi - lo)
    steps = span / step if step > 0 else span
    return "box" if (steps > 100 or span > 1000) else "slider"


def _is_q16_power_protect(
    stype: str,
    ptype: str,
    fmt: str,
    raw_unit: object,
    vr: object,
) -> bool:
    """Detect Q16.16 fixed-point watt limit properties such as `zimi.plug.zncz01` `power-protect.power-value`."""
    if fmt not in ("uint32", "int32"):
        return False
    if str(raw_unit or "").strip().lower() not in ("", "none"):
        return False
    st = stype.strip().lower()
    pt = ptype.strip().lower()
    if pt != "power-value" and "power-protect" not in st and "power-protect" not in pt:
        return False
    if not isinstance(vr, (list, tuple)) or len(vr) < 2:
        return False
    try:
        lo = float(vr[0])
        hi = float(vr[1])
    except (ValueError, TypeError):
        return False
    return (
        math.isfinite(lo)
        and math.isfinite(hi)
        and lo >= 0.0
        and hi >= 6_553_600.0
        and round(hi) % 65536 == 0
    )


def _infer_prop_scale(
    ptype: str,
    fmt: str,
    raw_unit: object,
    comment: object,
    vr: object,
    *,
    stype: str = "",
) -> float:
    """Detect non-unity MIoT-Spec scaling factors (0.01W plugs and Q16.16 power limits)."""
    if _is_q16_power_protect(stype, ptype, fmt, raw_unit, vr):
        return 1.0 / 65536.0
    cmt = str(comment or "").lower()
    unit_low = str(raw_unit or "").strip().lower()
    if (
        cmt
        and (ptype == "electric-power" or unit_low in ("w", "watt") or "power" in cmt or "功率" in cmt)
        and ("0.01w" in cmt or "0.01 w" in cmt or "100倍" in cmt)
    ):
        return 0.01
    if ptype == "electric-power" and fmt in _INT_FORMATS and unit_low in ("w", "watt") and isinstance(vr, (list, tuple)) and len(vr) >= 2:
        with contextlib.suppress(ValueError, TypeError):
            lo = float(vr[0])
            hi = float(vr[1])
            if math.isfinite(lo) and math.isfinite(hi) and lo >= 0.0 and hi >= 100000.0:
                return 0.01
    return 1.0


def compact_raw_spec(raw: dict[str, Any]) -> dict[str, Any]:
    """Normalize a full `miot-spec.org` instance JSON into compact cache format."""
    svcs_out: list[dict[str, Any]] = []
    for svc in raw.get("services", []):
        if not isinstance(svc, dict):
            continue
        stype = _short_urn_type(str(svc.get("type") or ""))
        if not stype or stype == "device-information":
            continue
        siid = int(svc.get("iid") or 0)
        if siid <= 0:
            continue
        props_out: list[dict[str, Any]] = []
        for p in svc.get("properties", []):
            if not isinstance(p, dict):
                continue
            acc_raw = p.get("access") or []
            acc = "".join(str(a)[0].lower() for a in acc_raw if a)
            if not acc:
                continue
            ptype = _short_urn_type(str(p.get("type") or ""))
            item: dict[str, Any] = {
                "i": int(p.get("iid") or 0),
                "t": ptype,
                "f": str(p.get("format") or "").strip().lower(),
                "a": acc,
            }
            if item["i"] <= 0:
                continue
            desc = _norm_desc(p.get("description"))
            if desc and desc.lower() != ptype.replace("-", " ").lower():
                item["d"] = desc
            unit = str(p.get("unit") or "").strip()
            if unit and unit.lower() != "none":
                item["u"] = unit
            vl = p.get("value-list")
            if isinstance(vl, list) and vl:
                item["vl"] = [
                    [int(v["value"]), _norm_desc(v.get("comment") or v.get("description")) or str(v["value"])]
                    for v in vl
                    if isinstance(v, dict) and "value" in v
                ]
            vr = p.get("value-range")
            if isinstance(vr, list) and len(vr) >= 2:
                item["vr"] = vr[:3]
            k_scale = _infer_prop_scale(ptype, item["f"], unit, p.get("comment"), vr, stype=stype)
            if k_scale != 1.0:
                item["k"] = k_scale
            props_out.append(item)

        evts_out: list[dict[str, Any]] = []
        for e in svc.get("events", []):
            if not isinstance(e, dict):
                continue
            eiid = int(e.get("iid") or 0)
            if eiid <= 0:
                continue
            etype = _short_urn_type(str(e.get("type") or ""))
            ev_item: dict[str, Any] = {"i": eiid, "t": etype}
            desc = _norm_desc(e.get("description"))
            if desc and desc.lower() != etype.replace("-", " ").lower():
                ev_item["d"] = desc
            raw_args = e.get("arguments")
            if isinstance(raw_args, list) and raw_args:
                arg_ids: list[int] = []
                for arg in raw_args:
                    try:
                        aid = int(arg["piid"] if isinstance(arg, dict) else arg)
                        if aid > 0:
                            arg_ids.append(aid)
                    except (ValueError, TypeError, KeyError):
                        continue
                if arg_ids:
                    ev_item["arg"] = arg_ids
            evts_out.append(ev_item)

        if not props_out and not evts_out:
            continue
        s_obj: dict[str, Any] = {"i": siid, "t": stype}
        sdesc = _norm_desc(svc.get("description"))
        if sdesc and sdesc.lower() != stype.replace("-", " ").lower():
            s_obj["d"] = sdesc
        if props_out:
            s_obj["p"] = props_out
        if evts_out:
            s_obj["e"] = evts_out
        svcs_out.append(s_obj)
    return {"s": svcs_out}


@dataclass(frozen=True, slots=True)
class MiotSpecProperty:
    """Normalized MIoT-Spec property metadata with HA entity classification."""

    siid: int
    piid: int
    service_type: str
    service_desc: str
    prop_type: str
    fmt: str
    readable: bool
    writable: bool
    unit: str = ""
    device_class: str | None = None
    value_list: tuple[tuple[int, str], ...] = ()
    value_range: tuple[float, float, float] | None = None
    entity_kind: str = ""  # primary | switch | select | number | binary_sensor | sensor | ""
    name: str = ""
    is_config: bool = False
    state_class: str = ""  # measurement | total_increasing | ""
    entity_category: str = ""  # config | diagnostic | ""
    icon: str = ""
    suggested_display_precision: int | None = None
    number_mode: str = ""  # box | slider | ""
    binary_device_class: str = ""
    scale: float = 1.0

    def __post_init__(self) -> None:
        if self.value_list:
            dis = _disambiguate_value_list(self.value_list)
            if dis != self.value_list:
                object.__setattr__(self, "value_list", dis)

    def apply_scale(self, val: Any) -> Any:
        if self.scale == 1.0 or isinstance(val, bool) or not isinstance(val, (int, float)):
            return val
        fv = float(val)
        if not math.isfinite(fv):
            return val
        scaled = fv * self.scale
        if self.suggested_display_precision == 0:
            return int(round(scaled))
        if isinstance(self.suggested_display_precision, int):
            return round(scaled, self.suggested_display_precision)
        dec = max(2, int(math.ceil(-math.log10(abs(self.scale))))) if self.scale > 0 else 4
        return round(scaled, dec)

    def display_value_range(self) -> tuple[float, float, float] | None:
        """Return `(min, max, step)` scaled for UI/HA display."""
        if self.value_range is None:
            return None
        if self.scale == 1.0:
            return self.value_range
        lo, hi, step = self.value_range
        s_lo = lo * self.scale
        s_hi = hi * self.scale
        s_step = step * self.scale
        if self.suggested_display_precision == 0:
            return (
                float(round(s_lo)),
                float(round(s_hi)),
                max(1.0, float(round(s_step))) if step > 0 else 1.0,
            )
        dec = self.suggested_display_precision if isinstance(self.suggested_display_precision, int) else 4
        return (round(s_lo, dec), round(s_hi, dec), round(s_step, dec) if s_step > 0 else 1.0)

    def to_wire_value(self, display_val: float) -> Any:
        """Convert a display-space value back into a clamped wire value."""
        fv = float(display_val)
        if not math.isfinite(fv):
            raise ValueError(f"non-finite value {display_val!r} for {self.name or self.prop_type}")
        raw = fv if self.scale in (0.0, 1.0) else (fv / self.scale)
        if self.fmt in _INT_FORMATS:
            raw = round(raw)
        return self.clamp_value(raw)

    def option_labels(self) -> list[str]:
        return [lbl for _, lbl in self.value_list]

    def label_for_value(self, val: Any) -> str | None:
        if val is None or not self.value_list:
            return None
        pairs = self.value_list
        if isinstance(val, bool):
            iv = int(val)
            for v, lbl in pairs:
                if v == iv:
                    return lbl
            return None
        try:
            fv = float(val)
            if math.isfinite(fv) and fv.is_integer():
                iv = int(fv)
                for v, lbl in pairs:
                    if v == iv:
                        return lbl
        except (ValueError, TypeError):
            pass
        s = str(val)
        for _v, lbl in pairs:
            if lbl == s:
                return lbl
        return None

    def value_for_label(self, label: str) -> Any | None:
        if not self.value_list:
            return None
        pairs = self.value_list
        for v, lbl in pairs:
            if lbl == label:
                return v
        try:
            iv = int(label)
            for v, _lbl in pairs:
                if v == iv:
                    return v
        except (ValueError, TypeError):
            pass
        return None

    def clamp_value(self, val: Any) -> Any:
        """Validate finiteness, swap inverted bounds, clamp, snap to step, and cast integer types."""
        fv = float(val)
        if not math.isfinite(fv):
            raise ValueError(f"non-finite value {val!r} for {self.name or self.prop_type}")
        step = 1.0
        lo_int_step = True
        if self.value_range is not None:
            lo, hi, raw_step = self.value_range
            if math.isfinite(lo) and math.isfinite(hi):
                if lo > hi:
                    lo, hi = hi, lo
                fv = max(lo, min(hi, fv))
                if math.isfinite(raw_step) and raw_step > 0:
                    step = raw_step
                    snapped = lo + round((fv - lo) / step) * step
                    fv = max(lo, min(hi, snapped))
                    lo_int_step = float(lo).is_integer() and float(step).is_integer()
        if self.fmt in _INT_FORMATS:
            iv = round(fv)
            b_lo, b_hi = _INT_BOUNDS[self.fmt]
            return max(b_lo, min(b_hi, iv))
        if self.fmt == "float":
            prec = _step_precision(step, self.prop_type) if self.value_range is not None else None
            return float(round(fv, prec)) if (prec is not None and prec > 0) else float(fv)
        if lo_int_step:
            return round(fv)
        return float(fv)

    def _static_ui_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {
            "siid": self.siid,
            "piid": self.piid,
            "name": self.name,
            "kind": self.entity_kind,
            "fmt": self.fmt,
            "writable": self.writable,
            "readable": self.readable,
            "unit": self.unit,
        }
        if self.entity_category:
            out["category"] = self.entity_category
        if self.number_mode:
            out["mode"] = self.number_mode
        if self.value_list:
            out["options"] = [{"value": v, "label": lbl} for v, lbl in self.value_list]
        dvr = self.display_value_range()
        if dvr is not None:
            out["min"] = dvr[0]
            out["max"] = dvr[1]
            out["step"] = dvr[2]
        return out

    def to_ui_dict(self, current_value: object = None) -> dict[str, Any]:
        val = self.apply_scale(current_value) if current_value is not None else None
        out = self._static_ui_dict()
        out["value"] = val
        if self.value_list and val is not None:
            out["value_label"] = self.label_for_value(val)
        return out


@dataclass(frozen=True, slots=True)
class MiotSpecEvent:
    """Normalized MIoT-Spec event (`0xC8`/`0xCB`)."""

    siid: int
    eiid: int
    service_type: str
    slug: str
    name: str
    arguments: tuple[int, ...] = ()
    event_device_class: str = ""


@dataclass(frozen=True, slots=True)
class MiotEventGroup:
    """Per-service (`siid`) group of MIoT events (maps to one HA `EventEntity`)."""

    siid: int
    service_type: str
    name: str
    events: tuple[MiotSpecEvent, ...]
    event_types: tuple[str, ...]
    device_class: str = ""


def _resolve_motor_control_values(
    value_list: tuple[tuple[int, str], ...],
) -> tuple[int, int, int]:
    """Resolve `(open_val, close_val, stop_val)` from a curtain `motor-control` value list."""
    open_val: int | None = None
    close_val: int | None = None
    stop_val: int | None = None
    for val, raw_lbl in value_list:
        lbl = raw_lbl.strip().lower()
        if not lbl or "/" in lbl or "开关" in lbl or "toggle" in lbl:
            continue
        is_stop = any(k in lbl for k in ("pause", "stop", "暂停", "停止")) or lbl == "停"
        is_open = any(k in lbl for k in ("open", "打开", "开窗", "开启", "展开")) or lbl == "开"
        is_close = any(k in lbl for k in ("close", "关闭", "关窗", "合上", "合拢")) or lbl == "关"
        if int(is_stop) + int(is_open) + int(is_close) != 1:
            continue
        if is_stop and stop_val is None:
            stop_val = val
        elif is_open and open_val is None:
            open_val = val
        elif is_close and close_val is None:
            close_val = val
    return (
        1 if open_val is None else open_val,
        2 if close_val is None else close_val,
        0 if stop_val is None else stop_val,
    )


def _resolve_curtain_status_values(
    value_list: tuple[tuple[int, str], ...],
) -> tuple[int, int, int]:
    """Resolve `(opening_val, closing_val, stopped_val)` from a curtain `status` value list."""
    opening_val: int | None = None
    closing_val: int | None = None
    stopped_val: int | None = None
    for val, raw_lbl in value_list:
        lbl = raw_lbl.strip().lower()
        if not lbl:
            continue
        is_opening = any(k in lbl for k in ("opening", "打开中", "开启中", "开窗中", "正在打开", "rising"))
        is_closing = any(k in lbl for k in ("closing", "关闭中", "关窗中", "正在关闭", "falling"))
        is_stopped = any(k in lbl for k in ("stop", "pause", "idle", "暂停", "停止", "静止", "空闲"))
        if int(is_opening) + int(is_closing) + int(is_stopped) != 1:
            continue
        if is_opening and opening_val is None:
            opening_val = val
        elif is_closing and closing_val is None:
            closing_val = val
        elif is_stopped and stopped_val is None:
            stopped_val = val
    return (
        1 if opening_val is None else opening_val,
        2 if closing_val is None else closing_val,
        0 if stopped_val is None else stopped_val,
    )


@dataclass(frozen=True, slots=True)
class MiotCurtainSpec:
    """Normalized MIoT-Spec curtain / window-opener / motor-controller mapping."""

    siid: int = 2
    motor_control_piid: int | None = 1
    target_position_piid: int | None = 2
    current_position_piid: int | None = 3
    status_piid: int | None = None
    open_val: int = 1
    close_val: int = 2
    stop_val: int = 0
    opening_val: int = 1
    closing_val: int = 2
    stopped_val: int = 0
    device_class: str = "curtain"

    def to_ui_dict(self) -> dict[str, Any]:
        return {
            "siid": self.siid,
            "motor_control_piid": self.motor_control_piid,
            "target_position_piid": self.target_position_piid,
            "current_position_piid": self.current_position_piid,
            "status_piid": self.status_piid,
            "open_val": self.open_val,
            "close_val": self.close_val,
            "stop_val": self.stop_val,
            "opening_val": self.opening_val,
            "closing_val": self.closing_val,
            "stopped_val": self.stopped_val,
            "device_class": self.device_class,
        }


@dataclass(frozen=True, slots=True)
class MiotLightSpec:
    """Normalized MIoT-Spec light / dimmer / CCT / RGB / scene-effect mapping."""

    siid: int = 2
    on_piid: int | None = 1
    brightness_piid: int | None = 2
    color_temp_piid: int | None = None
    color_piid: int | None = None
    mode_piid: int | None = None
    brightness_range: tuple[int, int] = (1, 100)
    color_temp_range: tuple[int, int] = (2700, 6500)
    effects: tuple[tuple[int, str], ...] = ()
    description: str = ""

    def to_ui_dict(self) -> dict[str, Any]:
        return {
            "siid": self.siid,
            "on_piid": self.on_piid,
            "brightness_piid": self.brightness_piid,
            "color_temp_piid": self.color_temp_piid,
            "color_piid": self.color_piid,
            "mode_piid": self.mode_piid,
            "brightness_range": list(self.brightness_range),
            "color_temp_range": list(self.color_temp_range),
            "effects": [{"value": v, "label": lbl} for v, lbl in self.effects],
            "description": self.description,
        }


def _map_climate_hvac_mode(raw_label: str) -> str | None:
    """Map MIoT-Spec climate mode label to Home Assistant `HVACMode` string."""
    lbl = raw_label.strip().lower()
    if not lbl:
        return None
    if any(k in lbl for k in ("cool", "制冷", "冷风", "cold")):
        return "cool"
    if any(k in lbl for k in ("heat", "制热", "暖风", "取暖", "warm")):
        return "heat"
    if any(k in lbl for k in ("dry", "dehumid", "除湿", "干燥")):
        return "dry"
    if any(k in lbl for k in ("fan", "wind", "送风", "吹风", "换气", "vent")):
        return "fan_only"
    if any(k in lbl for k in ("auto", "smart", "自动", "智能")):
        return "auto"
    return None


def _map_climate_fan_mode(raw_label: str) -> str:
    """Map MIoT-Spec fan level label to a clean Home Assistant fan mode string."""
    lbl = raw_label.strip().lower()
    if any(k in lbl for k in ("auto", "自动")):
        return "auto"
    if any(k in lbl for k in ("low", "低", "弱", "quiet", "静音", "sleep", "1档", "一档")):
        return "low"
    if any(k in lbl for k in ("med", "mid", "中", "2档", "二档")):
        return "medium"
    if any(k in lbl for k in ("high", "高", "强", "turbo", "3档", "三档")):
        return "high"
    return raw_label.strip() or "auto"


@dataclass(frozen=True, slots=True)
class MiotClimateSpec:
    """Normalized MIoT-Spec air-conditioner / thermostat / heater / bath-heater mapping."""

    siid: int = 2
    on_piid: int | None = 1
    mode_piid: int | None = 2
    target_temp_piid: int | None = 4
    current_temp_siid: int | None = None
    current_temp_piid: int | None = None
    fan_piid: int | None = None
    temp_range: tuple[float, float, float] = (16.0, 32.0, 1.0)
    hvac_modes: tuple[tuple[int, str], ...] = ()
    fan_modes: tuple[tuple[int, str], ...] = ()
    description: str = ""
    fan_siid: int | None = None

    def to_ui_dict(self) -> dict[str, Any]:
        eff_fan_siid = (
            self.fan_siid
            if self.fan_siid is not None
            else (self.siid if self.fan_piid is not None else None)
        )
        return {
            "siid": self.siid,
            "on_piid": self.on_piid,
            "mode_piid": self.mode_piid,
            "target_temp_piid": self.target_temp_piid,
            "current_temp_siid": self.current_temp_siid,
            "current_temp_piid": self.current_temp_piid,
            "fan_siid": eff_fan_siid,
            "fan_piid": self.fan_piid,
            "temp_range": list(self.temp_range),
            "hvac_modes": [{"value": v, "mode": m} for v, m in self.hvac_modes],
            "fan_modes": [{"value": v, "mode": m} for v, m in self.fan_modes],
            "description": self.description,
        }


def _parse_int_range(
    prop: MiotSpecProperty | None,
    default: tuple[int, int],
    *,
    min_hi: int | None = None,
) -> tuple[int, int]:
    if prop is None or prop.value_range is None:
        return default
    lo, hi, _ = prop.value_range
    if math.isfinite(lo) and math.isfinite(hi):
        if lo > hi:
            lo, hi = hi, lo
        ilo, ihi = round(lo), round(hi)
        if ihi > ilo and (min_hi is None or ihi >= min_hi):
            return (ilo, ihi)
    return default


@dataclass(frozen=True, slots=True)
class MiotDeviceSpec:
    """Compiled MIoT-Spec definition for a BLE Mesh device."""

    urn: str
    model: str
    switch_siids: tuple[int, ...]
    properties: Mapping[tuple[int, int], MiotSpecProperty]
    extended_properties: tuple[MiotSpecProperty, ...]
    events: Mapping[tuple[int, int], MiotSpecEvent]
    event_groups: tuple[MiotEventGroup, ...]
    queryable_extended_props: tuple[tuple[int, int], ...]
    _device_type: str | None = field(default=None, init=False, repr=False, compare=False)
    _is_outlet: bool | None = field(default=None, init=False, repr=False, compare=False)
    _curtain_specs: tuple[MiotCurtainSpec, ...] | None = field(default=None, init=False, repr=False, compare=False)
    _light_specs: tuple[MiotLightSpec, ...] | None = field(default=None, init=False, repr=False, compare=False)
    _climate_specs: tuple[MiotClimateSpec, ...] | None = field(default=None, init=False, repr=False, compare=False)
    _category: str | None = field(default=None, init=False, repr=False, compare=False)
    _brightness_range: tuple[int, int] | None = field(default=None, init=False, repr=False, compare=False)
    _color_temp_range: tuple[int, int] | None = field(default=None, init=False, repr=False, compare=False)
    _qprops_key: tuple[str, int] | None = field(default=None, init=False, repr=False, compare=False)
    _qprops_val: tuple[tuple[int, int], ...] | None = field(default=None, init=False, repr=False, compare=False)
    _ui_summary_static: dict[str, Any] | None = field(default=None, init=False, repr=False, compare=False)
    _prop_ui_templates: tuple[tuple[MiotSpecProperty, dict[str, Any]], ...] | None = field(
        default=None, init=False, repr=False, compare=False
    )

    @property
    def device_type(self) -> str:
        """Short MIoT-Spec device type parsed from `urn` (e.g. `switch`, `outlet`, `curtain`)."""
        if self._device_type is not None:
            return self._device_type
        val = _short_urn_type(self.urn) if self.urn else ""
        object.__setattr__(self, "_device_type", val)
        return val

    @property
    def is_outlet(self) -> bool:
        """Return True when the device URN, model, or lowest primary service is an outlet/power strip."""
        if self._is_outlet is not None:
            return self._is_outlet
        ml = (self.model or "").strip().lower()
        if self.device_type in ("outlet", "powerstrip", "power-strip") or any(
            tok in ml for tok in (".plug.", ".outlet.", "powerstrip", "power-strip", "power_strip", "powerbar")
        ):
            object.__setattr__(self, "_is_outlet", True)
            return True
        svc_siids = [
            siid
            for (siid, _piid), prop in self.properties.items()
            if prop.service_type and prop.service_type not in _SKIP_SERVICE_TYPES
        ]
        if not svc_siids:
            object.__setattr__(self, "_is_outlet", False)
            return False
        min_siid = min(svc_siids)
        res = any(
            prop.service_type == "outlet"
            for (siid, _piid), prop in self.properties.items()
            if siid == min_siid
        )
        object.__setattr__(self, "_is_outlet", res)
        return res

    def _build_curtain_spec(
        self,
        target_siid: int,
        svc_props: list[MiotSpecProperty],
    ) -> MiotCurtainSpec:
        svc_type = svc_props[0].service_type
        motor_prop: MiotSpecProperty | None = None
        target_prop: MiotSpecProperty | None = None
        current_prop: MiotSpecProperty | None = None
        status_prop: MiotSpecProperty | None = None
        for p in svc_props:
            if p.prop_type == "motor-control" and motor_prop is None:
                motor_prop = p
            elif p.prop_type == "target-position" and target_prop is None:
                target_prop = p
            elif p.prop_type == "current-position" and current_prop is None:
                current_prop = p
            elif p.prop_type == "status" and status_prop is None:
                status_prop = p

        open_val, close_val, stop_val = (
            _resolve_motor_control_values(motor_prop.value_list)
            if motor_prop is not None
            else (1, 2, 0)
        )
        opening_val, closing_val, stopped_val = (
            _resolve_curtain_status_values(status_prop.value_list)
            if status_prop is not None
            else (1, 2, 0)
        )
        dev_class = (
            "window"
            if (svc_type == "window-opener" or self.device_type == "window-opener")
            else "curtain"
        )
        return MiotCurtainSpec(
            siid=target_siid,
            motor_control_piid=motor_prop.piid if motor_prop is not None else None,
            target_position_piid=target_prop.piid if target_prop is not None else None,
            current_position_piid=current_prop.piid if current_prop is not None else None,
            status_piid=status_prop.piid if status_prop is not None else None,
            open_val=open_val,
            close_val=close_val,
            stop_val=stop_val,
            opening_val=opening_val,
            closing_val=closing_val,
            stopped_val=stopped_val,
            device_class=dev_class,
        )

    def curtain_specs(self) -> tuple[MiotCurtainSpec, ...]:
        """Return normalized `MiotCurtainSpec` entries sorted by ascending `siid`."""
        if self._curtain_specs is not None:
            return self._curtain_specs
        by_siid: dict[int, list[MiotSpecProperty]] = {}
        for prop in self.properties.values():
            if prop.service_type in _CURTAIN_SERVICE_TYPES:
                by_siid.setdefault(prop.siid, []).append(prop)
        if not by_siid:
            object.__setattr__(self, "_curtain_specs", ())
            return ()
        with_primary = [
            siid
            for siid, plist in by_siid.items()
            if any(p.prop_type in _CURTAIN_PRIMARY_PROPS for p in plist)
        ]
        target_siids = sorted(with_primary) if with_primary else sorted(by_siid)
        res = tuple(
            self._build_curtain_spec(siid, sorted(by_siid[siid], key=lambda p: p.piid))
            for siid in target_siids
        )
        object.__setattr__(self, "_curtain_specs", res)
        return res

    def curtain_spec(self) -> MiotCurtainSpec | None:
        """Return normalized `MiotCurtainSpec` for the primary curtain/window-opener/motor service."""
        specs = self.curtain_specs()
        return specs[0] if specs else None

    def light_specs(self) -> tuple[MiotLightSpec, ...]:
        """Return normalized `MiotLightSpec` entries sorted by ascending `siid`."""
        if self._light_specs is not None:
            return self._light_specs
        by_siid: dict[int, list[MiotSpecProperty]] = {}
        for prop in self.properties.values():
            if prop.service_type == "light":
                by_siid.setdefault(prop.siid, []).append(prop)
        if not by_siid:
            object.__setattr__(self, "_light_specs", ())
            return ()
        multi = len(by_siid) > 1
        out: list[MiotLightSpec] = []
        for siid in sorted(by_siid):
            svc_props = sorted(by_siid[siid], key=lambda p: p.piid)
            on_prop: MiotSpecProperty | None = None
            bri_prop: MiotSpecProperty | None = None
            ct_prop: MiotSpecProperty | None = None
            color_prop: MiotSpecProperty | None = None
            mode_prop: MiotSpecProperty | None = None
            for p in svc_props:
                if p.prop_type == "on" and on_prop is None:
                    on_prop = p
                elif p.prop_type == "brightness" and bri_prop is None:
                    bri_prop = p
                elif p.prop_type == "color-temperature" and ct_prop is None:
                    ct_prop = p
                elif p.prop_type == "color" and p.entity_kind == "primary" and color_prop is None:
                    color_prop = p
                elif p.prop_type == "mode" and mode_prop is None:
                    mode_prop = p
            if on_prop is None and bri_prop is None and ct_prop is None and color_prop is None:
                continue

            bri_range = _parse_int_range(bri_prop, (1, 100), min_hi=1)
            ct_range = _parse_int_range(ct_prop, (2700, 6500))
            effects = mode_prop.value_list if mode_prop is not None else ()
            desc = _friendly_service_label("light", svc_props[0].service_desc, siid, multi)
            out.append(
                MiotLightSpec(
                    siid=siid,
                    on_piid=on_prop.piid if on_prop is not None else None,
                    brightness_piid=bri_prop.piid if bri_prop is not None else None,
                    color_temp_piid=ct_prop.piid if ct_prop is not None else None,
                    color_piid=color_prop.piid if color_prop is not None else None,
                    mode_piid=mode_prop.piid if mode_prop is not None else None,
                    brightness_range=bri_range,
                    color_temp_range=ct_range,
                    effects=effects,
                    description=desc,
                )
            )
        res = tuple(out)
        object.__setattr__(self, "_light_specs", res)
        return res

    def light_spec(self) -> MiotLightSpec | None:
        """Return normalized `MiotLightSpec` for the primary light service."""
        specs = self.light_specs()
        return specs[0] if specs else None

    def climate_specs(self) -> tuple[MiotClimateSpec, ...]:
        """Return normalized `MiotClimateSpec` entries sorted by ascending `siid`."""
        if self._climate_specs is not None:
            return self._climate_specs
        if not any(prop.service_type in _CLIMATE_SERVICE_TYPES for prop in self.properties.values()):
            object.__setattr__(self, "_climate_specs", ())
            return ()
        by_siid: dict[int, list[MiotSpecProperty]] = {}
        env_temps: list[MiotSpecProperty] = []
        fan_ctrls: list[MiotSpecProperty] = []
        for prop in sorted(self.properties.values(), key=lambda p: (p.siid, p.piid)):
            if prop.service_type in _CLIMATE_SERVICE_TYPES:
                by_siid.setdefault(prop.siid, []).append(prop)
            elif prop.service_type == "environment" and prop.prop_type == "temperature":
                env_temps.append(prop)
            elif prop.service_type == "fan-control" and prop.prop_type in ("fan-level", "soft-wind"):
                fan_ctrls.append(prop)

        multi = len(by_siid) > 1
        env_temp = env_temps[0] if env_temps else None
        fallback_fan = fan_ctrls[0] if (fan_ctrls and not multi) else None
        out: list[MiotClimateSpec] = []
        for siid in sorted(by_siid):
            svc_props = by_siid[siid]
            on_prop: MiotSpecProperty | None = None
            mode_prop: MiotSpecProperty | None = None
            target_prop: MiotSpecProperty | None = None
            temp_prop: MiotSpecProperty | None = None
            fan_prop: MiotSpecProperty | None = None
            for p in svc_props:
                if p.prop_type == "on" and on_prop is None:
                    on_prop = p
                elif p.prop_type == "mode" and mode_prop is None:
                    mode_prop = p
                elif p.prop_type == "target-temperature" and target_prop is None:
                    target_prop = p
                elif p.prop_type == "temperature" and temp_prop is None:
                    temp_prop = p
                elif p.prop_type in ("fan-level", "soft-wind") and fan_prop is None:
                    fan_prop = p
            if on_prop is None and mode_prop is None and target_prop is None:
                continue

            cur_temp = temp_prop or env_temp
            eff_fan = fan_prop or fallback_fan
            eff_fan_siid = eff_fan.siid if eff_fan is not None else None

            t_range: tuple[float, float, float] = (16.0, 32.0, 1.0)
            if target_prop is not None and target_prop.value_range is not None:
                lo, hi, step = target_prop.value_range
                if math.isfinite(lo) and math.isfinite(hi):
                    if lo > hi:
                        lo, hi = hi, lo
                    eff_step = step if (math.isfinite(step) and step > 0) else 1.0
                    t_range = (float(lo), float(hi), float(eff_step))

            hvac_modes_list: list[tuple[int, str]] = []
            seen_hvac: set[str] = set()
            if mode_prop is not None and mode_prop.value_list:
                for val, raw_lbl in mode_prop.value_list:
                    mapped = _map_climate_hvac_mode(raw_lbl)
                    if mapped is not None and mapped not in seen_hvac:
                        seen_hvac.add(mapped)
                        hvac_modes_list.append((val, mapped))

            fan_modes_list: list[tuple[int, str]] = []
            seen_fan: set[str] = set()
            if eff_fan is not None and eff_fan.value_list:
                for val, raw_lbl in eff_fan.value_list:
                    mapped_f = _map_climate_fan_mode(raw_lbl)
                    if mapped_f not in seen_fan:
                        seen_fan.add(mapped_f)
                        fan_modes_list.append((val, mapped_f))

            desc = _friendly_service_label(svc_props[0].service_type, svc_props[0].service_desc, siid, multi)
            out.append(
                MiotClimateSpec(
                    siid=siid,
                    on_piid=on_prop.piid if on_prop is not None else None,
                    mode_piid=mode_prop.piid if mode_prop is not None else None,
                    target_temp_piid=target_prop.piid if target_prop is not None else None,
                    current_temp_siid=cur_temp.siid if cur_temp is not None else None,
                    current_temp_piid=cur_temp.piid if cur_temp is not None else None,
                    fan_piid=eff_fan.piid if eff_fan is not None else None,
                    temp_range=t_range,
                    hvac_modes=tuple(hvac_modes_list),
                    fan_modes=tuple(fan_modes_list),
                    description=desc,
                    fan_siid=eff_fan_siid,
                )
            )
        res = tuple(out)
        object.__setattr__(self, "_climate_specs", res)
        return res

    def infer_category(self) -> str:
        """Infer BLE Mesh category (`switch`/`plug`/`light`/`cct_light`/`rgb_light`/`sensor`/`curtain`/`climate`)."""
        if self._category is not None:
            return self._category
        val = infer_category(model=self.model, urn=self.urn, spec=self)
        object.__setattr__(self, "_category", val)
        return val

    @property
    def category(self) -> str:
        """High-level BLE Mesh category inferred from this spec."""
        return self.infer_category()

    def get_property(self, siid: int, piid: int) -> MiotSpecProperty | None:
        return self.properties.get((siid, piid))

    def get_event(self, siid: int, eiid: int) -> MiotSpecEvent | None:
        return self.events.get((siid, eiid))

    def light_brightness_range(self) -> tuple[int, int]:
        if self._brightness_range is not None:
            return self._brightness_range
        lspec = self.light_spec()
        res = lspec.brightness_range if lspec is not None else _parse_int_range(self.get_property(2, 2), (1, 100), min_hi=1)
        object.__setattr__(self, "_brightness_range", res)
        return res

    def light_color_temp_range(self) -> tuple[int, int]:
        if self._color_temp_range is not None:
            return self._color_temp_range
        lspec = self.light_spec()
        res = lspec.color_temp_range if lspec is not None else _parse_int_range(self.get_property(2, 3), (2700, 6500))
        object.__setattr__(self, "_color_temp_range", res)
        return res

    def _ensure_ui_static(self) -> tuple[dict[str, Any], tuple[tuple[MiotSpecProperty, dict[str, Any]], ...]]:
        if self._ui_summary_static is not None and self._prop_ui_templates is not None:
            return self._ui_summary_static, self._prop_ui_templates
        static_out: dict[str, Any] = {
            "urn": self.urn,
            "model": self.model,
            "events": [
                {"siid": g.siid, "name": g.name, "types": list(g.event_types)}
                for g in self.event_groups
            ],
        }
        lspecs = self.light_specs()
        if lspecs:
            static_out["lights"] = [ls.to_ui_dict() for ls in lspecs]
        bri_prop = self.get_property(2, 2)
        if (bri_prop is not None and bri_prop.service_type == "light") or (
            lspecs and lspecs[0].brightness_piid is not None
        ):
            static_out["brightness_range"] = list(self.light_brightness_range())
        ct_prop = self.get_property(2, 3)
        if (ct_prop is not None and ct_prop.service_type == "light") or (
            lspecs and lspecs[0].color_temp_piid is not None
        ):
            static_out["color_temp_range"] = list(self.light_color_temp_range())
        cspecs = self.curtain_specs()
        if cspecs:
            static_out["curtains"] = [cs.to_ui_dict() for cs in cspecs]
            if self.device_type in _CURTAIN_SERVICE_TYPES or not self.switch_siids:
                static_out["curtain"] = cspecs[0].to_ui_dict()
        clspecs = self.climate_specs()
        if clspecs:
            static_out["climates"] = [cl.to_ui_dict() for cl in clspecs]
        prop_tpls = tuple((p, p._static_ui_dict()) for p in self.extended_properties)
        object.__setattr__(self, "_ui_summary_static", static_out)
        object.__setattr__(self, "_prop_ui_templates", prop_tpls)
        return static_out, prop_tpls

    def to_ui_summary(self, values: dict[tuple[int, int], object]) -> dict[str, Any]:
        static_out, prop_tpls = self._ensure_ui_static()
        props_out: list[dict[str, Any]] = []
        for prop, base_d in prop_tpls:
            item = dict(base_d)
            raw_val = values.get((prop.siid, prop.piid))
            val = prop.apply_scale(raw_val) if raw_val is not None else None
            item["value"] = val
            if prop.value_list and val is not None:
                item["value_label"] = prop.label_for_value(val)
            props_out.append(item)
        out: dict[str, Any] = {
            "urn": static_out["urn"],
            "model": static_out["model"],
            "props": props_out,
            "events": list(static_out["events"]),
        }
        if "lights" in static_out:
            out["lights"] = list(static_out["lights"])
        if "brightness_range" in static_out:
            out["brightness_range"] = list(static_out["brightness_range"])
        if "color_temp_range" in static_out:
            out["color_temp_range"] = list(static_out["color_temp_range"])
        if "curtains" in static_out:
            out["curtains"] = list(static_out["curtains"])
        if "curtain" in static_out:
            out["curtain"] = dict(static_out["curtain"])
        if "climates" in static_out:
            out["climates"] = list(static_out["climates"])
        return out


_BRAND_MAP: dict[str, str] = {
    "linp": "Linptech",
    "linptech": "Linptech",
    "yeelink": "Yeelight",
    "yeelight": "Yeelight",
    "yilai": "Yeelight",
    "lumi": "Aqara",
    "aqara": "Aqara",
    "ptx": "PTX",
    "090615": "PTX",
    "lemesh": "LeMesh",
    "leshi": "LeMesh",
    "zimi": "Zimi",
    "cuco": "Gosund",
    "gosund": "Gosund",
    "cgllc": "Qingping",
    "qingping": "Qingping",
    "miaomiaoce": "Miaomiaoce",
    "dooya": "Dooya",
    "opple": "Opple",
    "philips": "Philips",
    "nvc": "NVC",
    "nvcsmt": "NVC",
    "bull": "Bull",
    "giot": "GIOT",
    "babai": "Babai",
    "bymiot": "Bymiot",
    "lipro": "Lipro",
    "novo": "Novo",
    "aupu": "Aupu",
    "iot": "Qudian",
    "qudian": "Qudian",
    "zhimi": "Smartmi",
    "dmaker": "Dmaker",
    "dreame": "Dreame",
    "leshow": "Leshow",
    "isa": "ISA",
    "chuangmi": "Chuangmi",
    "switchbot": "SwitchBot",
    "bthome": "BTHome",
    "atc": "PVVX/ATC",
    "pvvx": "PVVX/ATC",
}


def infer_brand_manufacturer(model: str = "", *, protocol: str = "", is_group: bool = False) -> str:
    """Resolve display manufacturer from a MIoT model prefix or passive BLE protocol."""
    m = str(model or "").strip().lower()
    if m:
        head = m.split(".", 1)[0]
        if head in ("xiaomi", "mijia"):
            return "Xiaomi"
        if (brand := _BRAND_MAP.get(head)) is not None:
            return brand
        for sep_head in (m.split("_", 1)[0], m.split(" ", 1)[0]):
            if (brand := _BRAND_MAP.get(sep_head)) is not None:
                return brand
        if "atc1441" in m or "pvvx" in m:
            return "PVVX/ATC"
        if "bthome" in m:
            return "BTHome"
        if "switchbot" in m or m.startswith("wo"):
            return "SwitchBot"
        return "Xiaomi"
    proto = str(protocol or "").strip().lower()
    if proto in _BRAND_MAP:
        return _BRAND_MAP[proto]
    if proto in ("bthome_v2", "bthome"):
        return "BTHome"
    if proto in ("atc1441", "pvvx"):
        return "PVVX/ATC"
    if is_group:
        return "ESPHome Xiaomi Mesh"
    return "Xiaomi"


_OCCUPANCY_DEVICE_TYPES = frozenset({"occupancy-sensor", "motion-sensor"})
_OCCUPANCY_PROP_TYPES = frozenset({"occupancy-status", "motion-state", "illumination-and-motion"})
_OCCUPANCY_MODEL_TOKENS = (
    "occupy",
    "occupancy",
    "motion",
    ".sensor_occupy.",
    ".sensor_motion.",
    ".pir.",
    "mmwave",
    "presence",
)


def is_occupancy_sensor_device(
    *,
    model: str = "",
    urn: str = "",
    spec: MiotDeviceSpec | None = None,
) -> bool:
    """Return True only when MIoT model, URN, or spec explicitly indicates occupancy/motion."""
    eff_urn = urn or (spec.urn if spec is not None else "")
    eff_model = model or (spec.model if spec is not None else "")
    dt = _short_urn_type(eff_urn) if eff_urn else ""
    if dt in _OCCUPANCY_DEVICE_TYPES or "occupancy" in dt or "motion" in dt:
        return True
    ml = eff_model.strip().lower()
    if any(tok in ml for tok in _OCCUPANCY_MODEL_TOKENS):
        return True
    if spec is not None:
        for prop in spec.extended_properties:
            if prop.device_class in ("occupancy", "motion"):
                return True
            if prop.service_type in _OCCUPANCY_DEVICE_TYPES:
                return True
            if prop.prop_type in _OCCUPANCY_PROP_TYPES:
                return True
    return False


def infer_category(
    model: str = "",
    urn: str = "",
    spec: MiotDeviceSpec | None = None,
) -> str:
    """Infer high-level BLE Mesh category from MIoT model, URN, or compiled `MiotDeviceSpec`."""
    eff_urn = urn or (spec.urn if spec is not None else "")
    eff_model = model or (spec.model if spec is not None else "")
    dt = _short_urn_type(eff_urn) if eff_urn else ""
    ml = eff_model.strip().lower()

    if dt in _CURTAIN_SERVICE_TYPES or "curtain" in ml or "wopener" in ml or ".motor." in ml:
        return "curtain"
    if dt in _CLIMATE_SERVICE_TYPES or any(
        tok in ml for tok in (".airc.", ".aircondition.", ".airrtc.", ".heater.", ".bhf_light.")
    ):
        return "climate"
    if dt in ("outlet", "powerstrip", "power-strip") or any(
        tok in ml for tok in (".plug.", ".outlet.", "socket", "powerstrip", "power-strip", "power_strip", "powerbar")
    ):
        return "plug"
    if (
        dt in _SENSOR_DEVICE_TYPES
        or "sensor" in dt
        or "sensor" in ml
        or "occupy" in ml
        or "magnet" in ml
        or "motion" in ml
    ):
        return "sensor"
    if dt == "light" or any(tok in ml for tok in (".light.", ".lamp.", ".bulb.", ".ceiling.", ".downlight.")):
        if spec is not None:
            ls = spec.light_spec()
            if ls is not None:
                if ls.color_piid is not None:
                    return "rgb_light"
                return "cct_light" if ls.color_temp_piid is not None else "light"
            ct_p = spec.get_property(2, 3)
            if ct_p is not None and ct_p.service_type == "light" and ct_p.prop_type == "color-temperature":
                return "cct_light"
            bri_p = spec.get_property(2, 2)
            if bri_p is not None and bri_p.service_type == "light" and bri_p.prop_type == "brightness":
                return "light"
        if any(tok in ml for tok in ("mono", "dimmer", "spot")):
            return "light"
        return "cct_light"
    if spec is not None:
        if spec.is_outlet:
            return "plug"
        if not spec.switch_siids:
            if spec.curtain_specs():
                return "curtain"
            lspecs = spec.light_specs()
            if lspecs:
                if any(ls.color_piid is not None for ls in lspecs):
                    return "rgb_light"
                if any(ls.color_temp_piid is not None for ls in lspecs):
                    return "cct_light"
                return "light"
            if spec.climate_specs():
                return "climate"
            if any(p.service_type in ("occupancy-sensor", "motion-sensor") for p in spec.properties.values()):
                return "sensor"
    return "switch"


def _spec_light_query_props(spec: MiotDeviceSpec) -> list[tuple[int, int]]:
    out: list[tuple[int, int]] = []
    for ls in spec.light_specs():
        out.extend(
            (ls.siid, piid)
            for piid in (ls.on_piid, ls.brightness_piid, ls.color_temp_piid, ls.color_piid)
            if piid is not None
        )
    return out


def _spec_curtain_query_props(spec: MiotDeviceSpec) -> list[tuple[int, int]]:
    out: list[tuple[int, int]] = []
    for cs in spec.curtain_specs():
        added = False
        for piid in (cs.current_position_piid, cs.target_position_piid, cs.status_piid):
            if piid is not None:
                out.append((cs.siid, piid))
                added = True
        if not added:
            out.extend([(cs.siid, 3), (cs.siid, 2)])
    return out


def _spec_climate_query_props(spec: MiotDeviceSpec) -> list[tuple[int, int]]:
    out: list[tuple[int, int]] = []
    for cl in spec.climate_specs():
        out.extend(
            (cl.siid, piid)
            for piid in (cl.on_piid, cl.mode_piid, cl.target_temp_piid)
            if piid is not None
        )
        if cl.fan_piid is not None:
            out.append((cl.fan_siid if cl.fan_siid is not None else cl.siid, cl.fan_piid))
        if cl.current_temp_piid is not None:
            out.append((cl.current_temp_siid if cl.current_temp_siid is not None else cl.siid, cl.current_temp_piid))
    return out


def default_query_props(
    category: str,
    channels: int = 1,
    spec: MiotDeviceSpec | None = None,
) -> list[tuple[int, int]]:
    """Return ordered `(siid, piid)` properties to query for a device category and optional spec."""
    cat = str(category or "").strip().lower()
    ch = max(1, min(16, int(channels or 1)))
    key = (cat, ch)
    if spec is not None and spec._qprops_key == key and spec._qprops_val is not None:
        return list(spec._qprops_val)
    props: list[tuple[int, int]] = []
    if cat in ("light", "dimmer", "cct_light", "rgb_light"):
        if spec is not None and spec.light_specs():
            props.extend(_spec_light_query_props(spec))
        if not props:
            if cat in ("light", "dimmer"):
                props = [(2, 1), (2, 2)]
            elif cat == "rgb_light":
                props = [(2, 1), (2, 2), (2, 3), (2, 4)]
            else:
                props = [(2, 1), (2, 2), (2, 3)]
    elif cat == "sensor":
        props = [(2, 1)]
    elif cat == "curtain":
        if spec is not None and spec.curtain_specs():
            props.extend(_spec_curtain_query_props(spec))
        if not props:
            props = [(2, 3), (2, 2)]
    elif cat == "climate":
        if spec is not None and spec.climate_specs():
            props.extend(_spec_climate_query_props(spec))
        if not props:
            props = [(2, 1), (2, 2), (2, 4)]
    else:
        if spec is not None and spec.switch_siids:
            props = [(siid, 1) for siid in spec.switch_siids]
        else:
            props = [(2 + i, 1) for i in range(ch)]

    if spec is not None:
        seen = set(props)
        extra_groups = [
            _spec_light_query_props(spec) if cat not in ("light", "dimmer", "cct_light", "rgb_light") else (),
            _spec_curtain_query_props(spec) if cat != "curtain" else (),
            _spec_climate_query_props(spec) if cat != "climate" else (),
            spec.queryable_extended_props,
        ]
        for group in extra_groups:
            for item in group:
                if item not in seen:
                    seen.add(item)
                    props.append(item)
        object.__setattr__(spec, "_qprops_key", key)
        object.__setattr__(spec, "_qprops_val", tuple(props))
    return props


def query_props_for_device(dev: Any) -> list[tuple[int, int]]:
    """Return ordered `(siid, piid)` query properties for a `MeshDevice`."""
    props = default_query_props(
        getattr(dev, "category", "switch"),
        getattr(dev, "ele_num", 1),
        spec=getattr(dev, "spec", None),
    )
    seen = set(props)
    if getattr(dev, "category", "") == "climate":
        for pair in ((2, 1), (2, 2), (2, 4)):
            if pair not in seen:
                seen.add(pair)
                props.append(pair)
    switch_siids_fn = getattr(dev, "switch_siids", None)
    if callable(switch_siids_fn) and getattr(dev, "category", "switch") in ("switch", "plug"):
        for siid in switch_siids_fn():
            pair = (siid, 1)
            if pair not in seen:
                seen.add(pair)
                props.append(pair)
    return props


def _classify_property(
    *,
    stype: str,
    ptype: str,
    piid: int,
    fmt: str,
    readable: bool,
    writable: bool,
    notifiable: bool,
    value_list: tuple[tuple[int, str], ...],
    value_range: tuple[float, float, float] | None,
    raw_unit: str = "",
    scale: float = 1.0,
) -> str:
    # Primary entities handled directly by core switch/light/cover/climate/binary_sensor platforms
    if stype in ("switch", "outlet") and ptype == "on" and piid == 1:
        return "primary"
    if stype == "light" and (
        ptype in _LIGHT_PRIMARY_PROPS
        or (ptype == "color" and raw_unit.strip().lower() == "rgb")
    ):
        return "primary"
    if stype in ("occupancy-sensor", "motion-sensor") and piid == 1 and "status" in ptype:
        return "primary"
    if stype in _CURTAIN_SERVICE_TYPES and ptype in _CURTAIN_PRIMARY_PROPS:
        return "primary"
    if stype in _CLIMATE_SERVICE_TYPES and ptype in _CLIMATE_PRIMARY_PROPS:
        return "primary"

    if stype in _SKIP_SERVICE_TYPES or ptype in _SKIP_PROP_TYPES or ptype.startswith("remoteadr"):
        return ""
    if not (readable or writable or notifiable):
        return ""
    if fmt == "string":
        return ""

    if writable:
        # Filter write-only command/action properties (no read/notify state feedback)
        if not (readable or notifiable):
            return ""
        if fmt == "bool":
            return "switch"
        if len(value_list) >= 2:
            return "select"
        if value_range is not None and fmt in _NUMERIC_FORMATS:
            lo, hi, _step = value_range
            eff_scale = scale if (math.isfinite(scale) and scale > 0.0) else 1.0
            if hi > lo and (hi - lo) * eff_scale <= _MAX_NUMERIC_SPAN:
                return "number"
        return ""

    # Read-only or notify-only telemetry
    if readable or notifiable:
        if fmt == "bool":
            return "binary_sensor"
        if len(value_list) >= 2:
            return "sensor"
        if fmt in _NUMERIC_FORMATS:
            if value_range is not None and (value_range[1] - value_range[0]) > 1_000_000:
                return ""
            return "sensor"
    return ""


_CompiledSpecCore = tuple[
    tuple[int, ...],
    Mapping[tuple[int, int], MiotSpecProperty],
    tuple[MiotSpecProperty, ...],
    Mapping[tuple[int, int], MiotSpecEvent],
    tuple[MiotEventGroup, ...],
    tuple[tuple[int, int], ...],
]


def _compile_spec_core(
    compact: dict[str, Any],
    *,
    vl_pool: dict[tuple[tuple[int, str], ...], tuple[tuple[int, str], ...]] | None = None,
    vr_pool: dict[tuple[float, float, float], tuple[float, float, float]] | None = None,
) -> _CompiledSpecCore:
    if "services" in compact and "s" not in compact:
        compact = compact_raw_spec(compact)

    raw_svcs = compact.get("s") or []
    type_counts: dict[str, int] = {}
    for s in raw_svcs:
        st = str(s.get("t") or "").strip().lower()
        type_counts[st] = type_counts.get(st, 0) + 1

    switch_siids: list[int] = []
    props_map: dict[tuple[int, int], MiotSpecProperty] = {}
    ext_props: list[MiotSpecProperty] = []
    events_map: dict[tuple[int, int], MiotSpecEvent] = {}
    event_groups: list[MiotEventGroup] = []
    queryable_ext: list[tuple[int, int]] = []

    for s in raw_svcs:
        siid = int(s.get("i") or 0)
        stype = str(s.get("t") or "").strip().lower()
        sdesc = _norm_desc(s.get("d"), clean=True)
        if siid <= 0 or not stype:
            continue
        multi = type_counts.get(stype, 0) > 1
        svc_label = _friendly_service_label(stype, sdesc, siid, multi)
        intern_sdesc = sys.intern(sdesc) if sdesc else ""

        for p in s.get("p") or []:
            piid = int(p.get("i") or 0)
            ptype = str(p.get("t") or "").strip().lower()
            pdesc = _norm_desc(p.get("d"), clean=True)
            fmt = str(p.get("f") or "").strip().lower()
            acc = str(p.get("a") or "").lower()
            if piid <= 0 or not ptype:
                continue
            readable = "r" in acc
            writable = "w" in acc
            notifiable = "n" in acc
            vl = _clean_value_list(p.get("vl"))
            if vl and vl_pool is not None:
                vl = vl_pool.setdefault(vl, vl)
            vr_raw = p.get("vr")
            vr: tuple[float, float, float] | None = None
            if isinstance(vr_raw, (list, tuple)) and len(vr_raw) >= 2:
                try:
                    lo = float(vr_raw[0])
                    hi = float(vr_raw[1])
                    raw_step = float(vr_raw[2]) if len(vr_raw) >= 3 else 1.0
                    if math.isfinite(lo) and math.isfinite(hi):
                        if lo > hi:
                            lo, hi = hi, lo
                        step = raw_step if (math.isfinite(raw_step) and raw_step > 0) else 1.0
                        vr = (lo, hi, step)
                        if vr_pool is not None:
                            vr = vr_pool.setdefault(vr, vr)
                except (ValueError, TypeError):
                    vr = None

            if stype in ("switch", "outlet") and ptype == "on" and piid == 1 and writable:
                switch_siids.append(siid)

            raw_unit_str = str(p.get("u") or "")
            q16_power = _is_q16_power_protect(stype, ptype, fmt, raw_unit_str, vr)
            scale = 1.0
            raw_k = p.get("k")
            if isinstance(raw_k, (int, float)) and not isinstance(raw_k, bool):
                fk = float(raw_k)
                if math.isfinite(fk) and fk > 0.0:
                    scale = fk
            if scale == 1.0:
                scale = _infer_prop_scale(ptype, fmt, raw_unit_str, p.get("comment"), vr, stype=stype)
            if q16_power and vr is not None and vr[2] < 65536.0:
                vr = (vr[0], vr[1], 65536.0)
                if vr_pool is not None:
                    vr = vr_pool.setdefault(vr, vr)

            kind = _classify_property(
                stype=stype,
                ptype=ptype,
                piid=piid,
                fmt=fmt,
                readable=readable,
                writable=writable,
                notifiable=notifiable,
                value_list=vl,
                value_range=vr,
                raw_unit=raw_unit_str,
                scale=scale,
            )

            mapped_unit, dc = _map_unit_and_class("watt" if q16_power else p.get("u"), ptype, kind, bool(vl))
            if q16_power:
                mapped_unit = "W"
                dc = "power"
            binary_dc = _infer_binary_device_class(stype, ptype) if kind == "binary_sensor" else ""

            state_class = ""
            if kind == "sensor" and not vl and fmt in _NUMERIC_FORMATS and dc not in ("enum", "date", "timestamp"):
                if dc == "energy" or ptype in _TOTAL_INCREASING_PROPS:
                    state_class = "total_increasing"
                else:
                    state_class = "measurement"

            precision: int | None = None
            if q16_power:
                precision = 0
            else:
                if kind in ("sensor", "number") and not vl and vr is not None:
                    precision = _step_precision(vr[2], ptype)
                if scale != 1.0 and kind == "sensor":
                    scale_dec = 2 if scale >= 0.01 else 3
                    precision = max(precision or 0, scale_dec)

            disp_vr = (
                (vr[0] * scale, vr[1] * scale, vr[2] * scale)
                if (vr is not None and scale != 1.0)
                else vr
            )
            number_mode = _infer_number_mode(disp_vr) if kind == "number" else ""
            entity_cat = _infer_entity_category(
                stype=stype,
                ptype=ptype,
                kind=kind,
                writable=writable,
                dc=dc,
                binary_dc=binary_dc,
            )
            icon = _infer_icon(stype, ptype, dc, binary_dc)
            name = _friendly_prop_name(stype, sdesc, ptype, pdesc, siid, multi)

            prop = MiotSpecProperty(
                siid=siid,
                piid=piid,
                service_type=sys.intern(stype),
                service_desc=intern_sdesc,
                prop_type=sys.intern(ptype),
                fmt=sys.intern(fmt),
                readable=readable,
                writable=writable,
                unit=sys.intern(mapped_unit),
                device_class=sys.intern(dc) if dc is not None else None,
                value_list=vl,
                value_range=vr,
                entity_kind=sys.intern(kind),
                name=name,
                is_config=(entity_cat == "config"),
                state_class=sys.intern(state_class),
                entity_category=sys.intern(entity_cat),
                icon=sys.intern(icon),
                suggested_display_precision=precision,
                number_mode=sys.intern(number_mode),
                binary_device_class=sys.intern(binary_dc),
                scale=scale,
            )
            props_map[(siid, piid)] = prop
            if kind and kind != "primary" and len(ext_props) < _MAX_EXTENDED_PROPS:
                ext_props.append(prop)
                if readable and len(queryable_ext) < 10 and (
                    stype == "indicator-light"
                    or ptype in ("mode", "default-power-on-state", "night-mode", "relay-lock", "sensitivity", "no-one-determine-time")
                ):
                    queryable_ext.append((siid, piid))

        # Parse events on this service (skip internal-only services)
        if stype not in _SKIP_SERVICE_TYPES:
            svc_evts: list[MiotSpecEvent] = []
            seen_slugs: set[str] = set()
            slugs_ordered: list[str] = []
            group_dc = ""
            for e in s.get("e") or []:
                eiid = int(e.get("i") or 0)
                etype = str(e.get("t") or "").strip().lower()
                edesc = _norm_desc(e.get("d"), clean=True)
                if eiid <= 0 or not etype or _PLACEHOLDER_DESC_RE.fullmatch(etype):
                    continue
                if etype in ("key-enter-learn-mode", "exit-learn-mode", "bound-keys-changed", "learn-success", "study-status"):
                    continue
                slug = _normalize_event_slug(etype)
                if slug in seen_slugs:
                    slug = f"{slug}_{eiid}"
                seen_slugs.add(slug)
                slugs_ordered.append(slug)

                raw_args = e.get("arg") or e.get("arguments") or ()
                arg_piids: list[int] = []
                if isinstance(raw_args, (list, tuple)):
                    for arg in raw_args:
                        try:
                            aid = int(arg["piid"] if isinstance(arg, dict) else arg)
                            if aid > 0:
                                arg_piids.append(aid)
                        except (ValueError, TypeError, KeyError):
                            continue
                ev_dc = _infer_event_device_class(stype, etype)
                if ev_dc and not group_dc:
                    group_dc = ev_dc

                ev_obj = MiotSpecEvent(
                    siid=siid,
                    eiid=eiid,
                    service_type=sys.intern(stype),
                    slug=sys.intern(slug),
                    name=f"{svc_label}: {edesc or etype}",
                    arguments=tuple(arg_piids),
                    event_device_class=sys.intern(ev_dc),
                )
                events_map[(siid, eiid)] = ev_obj
                svc_evts.append(ev_obj)
            if svc_evts:
                grp_name = svc_label if "button" in svc_label.lower() or "sensor" in svc_label.lower() else f"{svc_label} Event"
                event_groups.append(
                    MiotEventGroup(
                        siid=siid,
                        service_type=sys.intern(stype),
                        name=grp_name,
                        events=tuple(svc_evts),
                        event_types=tuple(slugs_ordered),
                        device_class=sys.intern(group_dc),
                    )
                )

    return (
        tuple(sorted(set(switch_siids))),
        MappingProxyType(props_map),
        tuple(ext_props),
        MappingProxyType(events_map),
        tuple(event_groups),
        tuple(queryable_ext),
    )


def build_device_spec(compact: dict[str, Any], *, urn: str = "", model: str = "") -> MiotDeviceSpec:
    """Compile a compact (or raw `miot-spec.org`) spec dict into a `MiotDeviceSpec`."""
    switch_siids, props_map, ext_props, events_map, event_groups, queryable_ext = _compile_spec_core(compact)
    return MiotDeviceSpec(
        urn=urn,
        model=model,
        switch_siids=switch_siids,
        properties=props_map,
        extended_properties=ext_props,
        events=events_map,
        event_groups=event_groups,
        queryable_extended_props=queryable_ext,
    )


_MAX_COMPILED_SPECS = 128
_MAX_DECODED_TEMPLATES = 32
_MAX_MISSING_MODELS = 1024
_EMPTY_STR_MAP: Mapping[str, str] = MappingProxyType({})
_EMPTY_INT_MAP: Mapping[str, int] = MappingProxyType({})


_MAX_POOLED_TEMPLATES = 128
_MAX_VL_POOL = 256
_MAX_VR_POOL = 256
_CATALOG_LOCK = threading.Lock()
_POOLED_TEMPLATES: dict[str, _CompiledSpecCore] = {}
_VL_POOL: dict[tuple[tuple[int, str], ...], tuple[tuple[int, str], ...]] = {}
_VR_POOL: dict[tuple[float, float, float], tuple[float, float, float]] = {}


class _NativeBundledUrnMapping(Mapping[str, int]):
    """Zero-allocation mapping over bundled MIoT template URNs stored in Rust `.rodata`."""

    __slots__ = ("_bound", "_urn_cache")

    def __init__(self, *, bind: bool = False) -> None:
        self._bound = bind
        self._urn_cache: dict[str, int] | None = None

    def _map(self) -> dict[str, int]:
        if not self._bound:
            return {}
        if self._urn_cache is None:
            self._urn_cache = dict(_CATALOG_BUNDLED_URNS())
        return self._urn_cache

    def __getitem__(self, key: str) -> int:
        if self._bound and _CATALOG_HAS_TEMPLATE(key):
            return self._map().get(key, 0)
        raise KeyError(key)

    def get(self, key: str, default: Any = None) -> Any:
        if self._bound and _CATALOG_HAS_TEMPLATE(key):
            return self._map().get(key, 0)
        return default

    def __contains__(self, key: object) -> bool:
        return bool(
            self._bound
            and isinstance(key, str)
            and _CATALOG_HAS_TEMPLATE(key)
        )

    def __iter__(self) -> Iterator[str]:
        return iter(self._map())

    def __len__(self) -> int:
        if not self._bound:
            return 0
        return int(_CATALOG_COUNTS()["bundled_specs"])


class _CatalogModelMapping(Mapping[str, str]):
    """Zero-Python-heap lookup over Rust `.rodata` catalog models plus dynamic overrides."""

    __slots__ = ("_bound", "_extra")

    def __init__(self, extra: dict[str, str] | None = None) -> None:
        self._bound = False
        self._extra: dict[str, str] = extra if extra is not None else {}

    def _bind_catalog(self) -> None:
        self._bound = True

    def __getitem__(self, key: str) -> str:
        if key in self._extra:
            return self._extra[key]
        if self._bound:
            val = _CATALOG_LOOKUP_MODEL_URN(key)
            if val is not None:
                return val
        raise KeyError(key)

    def get(self, key: str, default: Any = None) -> Any:
        if key in self._extra:
            return self._extra[key]
        if self._bound:
            val = _CATALOG_LOOKUP_MODEL_URN(key)
            if val is not None:
                return val
        return default

    def __contains__(self, key: object) -> bool:
        if key in self._extra:
            return True
        return bool(
            self._bound
            and isinstance(key, str)
            and _CATALOG_LOOKUP_MODEL_URN(key) is not None
        )

    def __iter__(self) -> Iterator[str]:
        if self._bound:
            models = _CATALOG_ALL_MODELS()
            yield from models
        if self._extra:
            for k in self._extra:
                if not (self._bound and _CATALOG_LOOKUP_MODEL_URN(k) is not None):
                    yield k

    def __len__(self) -> int:
        base = int(_CATALOG_COUNTS()["total_models"]) if self._bound else 0
        if not self._extra:
            return base
        extra_only = sum(
            1
            for k in self._extra
            if not (self._bound and _CATALOG_LOOKUP_MODEL_URN(k) is not None)
        )
        return base + extra_only

    def __setitem__(self, key: str, value: str) -> None:
        self._extra[key] = value

    def setdefault(self, key: str, default: str = "") -> str:
        if key in self._extra:
            return self._extra[key]
        if self._bound:
            val = _CATALOG_LOOKUP_MODEL_URN(key)
            if val is not None:
                return val
        self._extra[key] = default
        return default


_REMOTE_INDEX_RETRY_BACKOFF_S = 300.0


class MiotSpecRegistry:
    """Thread-safe MIoT-Spec catalog + live fetcher + persistent offline cache."""

    __slots__ = (
        "_base_url",
        "_bundled_urn_tpl",
        "_cached_compact",
        "_catalog_loaded",
        "_compiled",
        "_dirty",
        "_extra_models",
        "_lock",
        "_missing_models",
        "_models_to_urn",
        "_remote_fetch_lock",
        "_remote_instances_failed_at",
        "_remote_instances_loaded",
        "_template_lru",
    )

    def __init__(self, *, base_url: str = _DEFAULT_BASE_URL) -> None:
        self._base_url = base_url.rstrip("/")
        self._lock = threading.RLock()
        self._remote_fetch_lock = threading.Lock()
        self._catalog_loaded = False
        self._extra_models: dict[str, str] = {}
        self._models_to_urn = _CatalogModelMapping(extra=self._extra_models)
        self._template_lru: collections.OrderedDict[str, dict[str, Any]] = collections.OrderedDict()
        self._bundled_urn_tpl: Mapping[str, int] = _EMPTY_INT_MAP
        self._cached_compact: collections.OrderedDict[str, dict[str, Any]] = collections.OrderedDict()  # urn -> compact dict
        self._compiled: collections.OrderedDict[tuple[str, str], MiotDeviceSpec] = collections.OrderedDict()
        self._missing_models: set[str] = set()
        self._remote_instances_failed_at = 0.0
        self._remote_instances_loaded = False
        self._dirty = False

    def _ensure_catalog_loaded(self) -> None:
        if self._catalog_loaded:
            return
        self._catalog_loaded = True
        self._models_to_urn._bind_catalog()
        self._bundled_urn_tpl = _NativeBundledUrnMapping(bind=True)

    def _get_bundled_template(self, eff_urn: str) -> dict[str, Any] | None:
        cached = self._template_lru.get(eff_urn)
        if cached is not None:
            self._template_lru.move_to_end(eff_urn)
            return cached
        raw_tpl = _CATALOG_LOOKUP_TEMPLATE_BY_URN(eff_urn)
        if raw_tpl is None:
            return None
        comp = _json_loads(bytes(raw_tpl))
        if isinstance(comp, dict):
            self._template_lru[eff_urn] = comp
            self._template_lru.move_to_end(eff_urn)
            while len(self._template_lru) > _MAX_DECODED_TEMPLATES:
                self._template_lru.popitem(last=False)
            return comp
        return None

    def _get_compiled_bundled_spec(self, eff_urn: str, *, model: str) -> MiotDeviceSpec | None:
        with _CATALOG_LOCK:
            core = _POOLED_TEMPLATES.get(eff_urn)
        if core is None:
            comp = self._get_bundled_template(eff_urn)
            if comp is None:
                return None
            with _CATALOG_LOCK:
                core = _POOLED_TEMPLATES.get(eff_urn)
                if core is None:
                    core = _compile_spec_core(comp, vl_pool=_VL_POOL, vr_pool=_VR_POOL)
                    _POOLED_TEMPLATES[eff_urn] = core
        return MiotDeviceSpec(
            urn=eff_urn,
            model=model,
            switch_siids=core[0],
            properties=core[1],
            extended_properties=core[2],
            events=core[3],
            event_groups=core[4],
            queryable_extended_props=core[5],
        )

    def preload_catalog(self) -> None:
        """Bind the Rust `.rodata` offline MIoT catalog with zero disk I/O."""
        with self._lock:
            self._ensure_catalog_loaded()

    def trim_idle_caches(self) -> None:
        """Release transient template and compiled LRU caches to reclaim idle RAM."""
        with self._lock:
            self._template_lru.clear()
            self._compiled.clear()
        with _CATALOG_LOCK:
            while len(_POOLED_TEMPLATES) > _MAX_POOLED_TEMPLATES:
                _POOLED_TEMPLATES.pop(next(iter(_POOLED_TEMPLATES)))
            while len(_VL_POOL) > _MAX_VL_POOL:
                _VL_POOL.pop(next(iter(_VL_POOL)))
            while len(_VR_POOL) > _MAX_VR_POOL:
                _VR_POOL.pop(next(iter(_VR_POOL)))
        with contextlib.suppress(Exception):
            _CATALOG_CLEAR_CACHE()

    @property
    def catalog_model_count(self) -> int:
        with self._lock:
            self._ensure_catalog_loaded()
            return len(self._models_to_urn)

    @property
    def bundled_spec_count(self) -> int:
        with self._lock:
            self._ensure_catalog_loaded()
            return len(self._bundled_urn_tpl)

    @property
    def dirty(self) -> bool:
        with self._lock:
            return self._dirty

    def load_cache_dict(self, data: Any) -> None:
        if not isinstance(data, dict):
            return
        with self._lock:
            models = data.get("models")
            if isinstance(models, dict):
                for k, v in models.items():
                    if k and v:
                        mk = str(k).lower()
                        self._extra_models[mk] = str(v)
                        self._missing_models.discard(mk)
            specs = data.get("specs")
            if isinstance(specs, dict):
                for urn, comp in specs.items():
                    if urn and isinstance(comp, dict) and "s" in comp:
                        u_key = str(urn)
                        self._cached_compact[u_key] = comp
                        self._cached_compact.move_to_end(u_key)
                        while len(self._cached_compact) > 256:
                            self._cached_compact.popitem(last=False)

    def export_cache_dict(self, *, clear_dirty: bool = True) -> dict[str, Any]:
        with self._lock:
            if clear_dirty:
                self._dirty = False
            # Only persist dynamically fetched specs (not bundled ones) to keep cache tiny
            extra_models = {
                m: u for m, u in self._extra_models.items()
                if u in self._cached_compact
            }
            return {
                "models": extra_models,
                "specs": dict(self._cached_compact),
            }

    def load_cache_file(self, path: Path) -> None:
        flags = (
            os.O_RDONLY
            | getattr(os, "O_CLOEXEC", 0)
            | getattr(os, "O_NOFOLLOW", 0)
        )
        max_bytes = 2 * 1024 * 1024
        try:
            fd = os.open(path, flags)
        except OSError:
            return
        try:
            st = os.fstat(fd)
            if not stat.S_ISREG(st.st_mode) or st.st_size > max_bytes:
                return
            chunks: list[bytes] = []
            total = 0
            while total < max_bytes + 1:
                part = os.read(fd, (max_bytes + 1) - total)
                if not part:
                    break
                chunks.append(part)
                total += len(part)
            raw = b"".join(chunks)
            if 0 < len(raw) <= max_bytes:
                self.load_cache_dict(_json_loads(raw))
        except Exception as exc:
            _LOGGER.debug("Failed loading MIoT cache %s: %s", path, exc)
        finally:
            with contextlib.suppress(OSError):
                os.close(fd)

    def save_cache_file(self, path: Path) -> None:
        payload = self.export_cache_dict(clear_dirty=False)
        if not payload["specs"]:
            return
        try:
            data = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
            if _NATIVE_ATOMIC_WRITE is not None:
                _NATIVE_ATOMIC_WRITE(str(path), data, 0o600, True)
                with self._lock:
                    self._dirty = False
                return
            path.parent.mkdir(parents=True, exist_ok=True)
            fd, tmp = tempfile.mkstemp(prefix="." + path.name + ".", dir=str(path.parent))
            fd_open = True
            try:
                with contextlib.suppress(OSError, AttributeError):
                    os.fchmod(fd, 0o600)
                mv = memoryview(data)
                try:
                    written = 0
                    total = len(data)
                    while written < total:
                        n = os.write(fd, mv[written:])
                        if n <= 0:
                            raise OSError(f"short write on {tmp}")
                        written += n
                finally:
                    mv.release()
                os.fsync(fd)
                fd_open = False
                os.close(fd)
                os.replace(tmp, path)
                with self._lock:
                    self._dirty = False
            except BaseException:
                if fd_open:
                    with contextlib.suppress(OSError):
                        os.close(fd)
                with contextlib.suppress(OSError):
                    os.unlink(tmp)
                raise
        except OSError as exc:
            _LOGGER.debug("Failed saving MIoT cache %s: %s", path, exc)

    def resolve_urn(self, model: str = "", urn: str = "") -> str:
        u = str(urn or "").strip()
        if u:
            return u
        m = str(model or "").strip().lower()
        if not m:
            return ""
        with self._lock:
            self._ensure_catalog_loaded()
            return self._models_to_urn.get(m, "")

    def get_cached_spec(self, *, model: str = "", urn: str = "") -> MiotDeviceSpec | None:
        """Zero-network lookup against memory, bundled offline catalog, and persisted cache."""
        m_low = str(model or "").strip().lower()
        with self._lock:
            self._ensure_catalog_loaded()
            eff_urn = str(urn or "").strip() or self._models_to_urn.get(m_low, "")
            if not eff_urn:
                return None
            cache_key = (eff_urn, m_low)
            if cache_key in self._compiled:
                self._compiled.move_to_end(cache_key)
                return self._compiled[cache_key]
            comp = self._cached_compact.get(eff_urn)
            if comp is not None:
                spec = build_device_spec(comp, urn=eff_urn, model=model or m_low)
            else:
                spec = self._get_compiled_bundled_spec(eff_urn, model=model or m_low)
                if spec is None:
                    return None
            self._compiled[cache_key] = spec
            self._compiled.move_to_end(cache_key)
            while len(self._compiled) > _MAX_COMPILED_SPECS:
                self._compiled.popitem(last=False)
            return spec

    def _http_get_json(self, url: str, *, timeout: float = 10.0, max_bytes: int = _MAX_SPEC_BYTES) -> dict[str, Any]:
        import urllib.request

        req = urllib.request.Request(url, headers={"User-Agent": _user_agent()})
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            if resp.status != 200:
                raise RuntimeError(f"HTTP {resp.status}")
            raw = resp.read(max_bytes + 1)
            if len(raw) > max_bytes:
                raise RuntimeError("MIoT-Spec response exceeds size limit")
        obj = _json_loads(raw)
        if not isinstance(obj, dict):
            raise RuntimeError("unexpected MIoT-Spec JSON root")
        return obj

    def _ensure_remote_instances(self, *, timeout: float = 12.0) -> None:
        with self._remote_fetch_lock:
            now = time.monotonic()
            with self._lock:
                if self._remote_instances_loaded:
                    return
                if (
                    self._remote_instances_failed_at > 0.0
                    and (now - self._remote_instances_failed_at) < _REMOTE_INDEX_RETRY_BACKOFF_S
                ):
                    return
            try:
                data = self._http_get_json(
                    f"{self._base_url}/instances?status=released",
                    timeout=timeout,
                    max_bytes=_MAX_INSTANCES_BYTES,
                )
            except Exception:
                with self._lock:
                    self._remote_instances_failed_at = time.monotonic()
                raise
            insts = data.get("instances")
            if not isinstance(insts, list):
                return
            best: dict[str, tuple[int, str]] = {}
            for item in insts:
                if not isinstance(item, dict):
                    continue
                m = str(item.get("model") or "").strip().lower()
                u = str(item.get("type") or "").strip()
                if not m or not u:
                    continue
                parts = u.split(":")
                ver = int(parts[5]) if len(parts) > 5 and parts[5].isdigit() else 0
                if m not in best or ver >= best[m][0]:
                    best[m] = (ver, u)
            with self._lock:
                for m, (_, u) in best.items():
                    self._models_to_urn.setdefault(m, u)
                    self._missing_models.discard(m)
                self._remote_instances_failed_at = 0.0
                self._remote_instances_loaded = True

    def fetch_spec(
        self,
        *,
        model: str = "",
        urn: str = "",
        timeout: float = 10.0,
    ) -> MiotDeviceSpec | None:
        """Resolve a device spec from offline catalog/cache, falling back to `miot-spec.org`."""
        cached = self.get_cached_spec(model=model, urn=urn)
        if cached is not None:
            return cached

        m_low = str(model or "").strip().lower()
        if m_low and not urn:
            with self._lock:
                if m_low in self._missing_models:
                    return None

        eff_urn = self.resolve_urn(model=m_low, urn=urn)
        if not eff_urn and m_low:
            # Fast O(1) lookup via elvin-li/miot-catalog static shards before fetching full instances index.
            with contextlib.suppress(Exception):
                remote_entry = fetch_remote_model_entry(m_low, timeout=min(timeout, 6.0))
                if remote_entry and isinstance(remote_entry.get("urn"), str):
                    eff_urn = remote_entry["urn"]
                    with self._lock:
                        self._models_to_urn.setdefault(m_low, eff_urn)
        if not eff_urn and m_low:
            try:
                self._ensure_remote_instances(timeout=timeout)
            except Exception as exc:
                _LOGGER.debug("MIoT-Spec instances index fetch failed: %s", exc)
                return None
            eff_urn = self.resolve_urn(model=m_low)
        if not eff_urn:
            if m_low and self._remote_instances_loaded:
                with self._lock:
                    if len(self._missing_models) < _MAX_MISSING_MODELS:
                        self._missing_models.add(m_low)
            return None

        # Re-check cache in case URN resolved to a bundled spec
        cached = self.get_cached_spec(model=model, urn=eff_urn)
        if cached is not None:
            return cached

        try:
            import urllib.error
            import urllib.parse

            q = urllib.parse.urlencode({"type": eff_urn})
            raw = self._http_get_json(f"{self._base_url}/instance?{q}", timeout=timeout)
            comp = compact_raw_spec(raw)
        except Exception as exc:
            _LOGGER.debug("MIoT-Spec fetch failed for %s (%s): %s", model, eff_urn, exc)
            if m_low and getattr(exc, "code", None) == 404:
                with self._lock:
                    if len(self._missing_models) < _MAX_MISSING_MODELS:
                        self._missing_models.add(m_low)
            return None

        spec = build_device_spec(comp, urn=eff_urn, model=model or m_low)
        with self._lock:
            self._cached_compact[eff_urn] = comp
            self._cached_compact.move_to_end(eff_urn)
            while len(self._cached_compact) > 256:
                self._cached_compact.popitem(last=False)
            if m_low:
                self._extra_models[m_low] = eff_urn
                self._missing_models.discard(m_low)
            cache_key = (eff_urn, m_low)
            self._compiled[cache_key] = spec
            self._compiled.move_to_end(cache_key)
            while len(self._compiled) > _MAX_COMPILED_SPECS:
                self._compiled.popitem(last=False)
            self._dirty = True
        return spec
