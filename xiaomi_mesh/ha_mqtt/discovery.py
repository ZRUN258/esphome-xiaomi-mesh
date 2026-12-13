"""Home Assistant MQTT Auto-Discovery document builders & MIoT/passive BLE metadata."""
from __future__ import annotations

import json
import re
from typing import Any

from ..mesh_crypto import MeshDevice, effective_brightness_range_for_device, is_group_address
from ..miot_spec import infer_brand_manufacturer

_MISSING = object()
_NUMERIC_FMTS = frozenset({"uint8", "int8", "uint16", "int16", "uint32", "int32", "float"})
_NUMBER_DEVICE_CLASSES = frozenset(
    {
        "apparent_power",
        "aqi",
        "area",
        "atmospheric_pressure",
        "battery",
        "carbon_dioxide",
        "carbon_monoxide",
        "conductivity",
        "current",
        "data_rate",
        "data_size",
        "distance",
        "duration",
        "energy",
        "energy_storage",
        "frequency",
        "gas",
        "humidity",
        "illuminance",
        "irradiance",
        "moisture",
        "monetary",
        "nitrogen_dioxide",
        "nitrogen_monoxide",
        "nitrous_oxide",
        "ozone",
        "ph",
        "pm1",
        "pm10",
        "pm25",
        "power",
        "power_factor",
        "precipitation",
        "precipitation_intensity",
        "pressure",
        "reactive_energy",
        "reactive_power",
        "signal_strength",
        "sound_pressure",
        "speed",
        "sulphur_dioxide",
        "temperature",
        "temperature_delta",
        "volatile_organic_compounds",
        "volatile_organic_compounds_parts",
        "voltage",
        "volume",
        "volume_flow_rate",
        "volume_storage",
        "water",
        "weight",
        "wind_direction",
        "wind_speed",
    }
)
_BINARY_DEVICE_CLASSES = frozenset(
    {
        "battery",
        "battery_charging",
        "carbon_monoxide",
        "cold",
        "connectivity",
        "door",
        "garage_door",
        "gas",
        "glass_break",
        "heat",
        "light",
        "lock",
        "moisture",
        "motion",
        "moving",
        "occupancy",
        "opening",
        "plug",
        "power",
        "presence",
        "problem",
        "running",
        "safety",
        "smoke",
        "sound",
        "tamper",
        "update",
        "vibration",
        "window",
    }
)
_EVENT_DEVICE_CLASSES = frozenset({"button", "motion", "doorbell"})
_UNITLESS_SENSOR_CLASSES = frozenset({"aqi", "date", "enum", "ph", "timestamp"})
_BASE_BLE_BUTTON_EVENTS = ("single", "double", "long", "triple", "hold", "rotate")
_BLE_ACTION_TRIGGERS = {
    "single": "button_short_press",
    "double": "button_double_press",
    "long": "button_long_press",
    "hold": "button_long_press",
    "triple": "button_triple_press",
}

_META: dict[str, dict[str, object]] = {
    "co2": {
        "device_class": "carbon_dioxide",
        "unit_of_measurement": "ppm",
        "state_class": "measurement",
    },
    "distance": {
        "device_class": "distance",
        "unit_of_measurement": "m",
        "state_class": "measurement",
    },
    "tamper": {
        "device_class": "tamper",
        "payload_on": "ON",
        "payload_off": "OFF",
    },
    "locked": {
        "device_class": "lock",
        "payload_on": "OFF",
        "payload_off": "ON",
    },
    "lock": {
        "device_class": "lock",
        "payload_on": "ON",
        "payload_off": "OFF",
    },
    "close_range": {
        "device_class": "occupancy",
        "payload_on": "ON",
        "payload_off": "OFF",
    },
    "weight": {
        "device_class": "weight",
        "unit_of_measurement": "kg",
        "state_class": "measurement",
    },
    "weight_non_stabilized": {
        "device_class": "weight",
        "unit_of_measurement": "kg",
        "state_class": "measurement",
        "entity_category": "diagnostic",
    },
    "impedance": {
        "unit_of_measurement": "Ω",
        "state_class": "measurement",
        "icon": "mdi:omega",
    },
    "heart_rate": {
        "unit_of_measurement": "bpm",
        "state_class": "measurement",
        "icon": "mdi:heart-pulse",
    },
    "stabilized": {
        "icon": "mdi:scale-bathroom",
        "payload_on": "ON",
        "payload_off": "OFF",
    },
    "soil_moisture": {
        "device_class": "moisture",
        "unit_of_measurement": "%",
        "state_class": "measurement",
    },
    "conductivity": {
        "device_class": "conductivity",
        "unit_of_measurement": "µS/cm",
        "state_class": "measurement",
    },
    "consumable": {
        "unit_of_measurement": "%",
        "state_class": "measurement",
        "icon": "mdi:percent",
    },
    "formaldehyde": {
        "unit_of_measurement": "mg/m³",
        "state_class": "measurement",
        "icon": "mdi:molecule",
    },
    "toothbrush": {
        "device_class": "running",
        "payload_on": "ON",
        "payload_off": "OFF",
    },
    "toothbrush_score": {
        "icon": "mdi:star-outline",
        "state_class": "measurement",
    },
    "toothbrush_counter": {
        "icon": "mdi:counter",
        "state_class": "total_increasing",
    },
    "power_switch": {
        "device_class": "power",
        "payload_on": "ON",
        "payload_off": "OFF",
    },
    "power": {
        "device_class": "power",
        "unit_of_measurement": "W",
        "state_class": "measurement",
    },
    "energy": {
        "device_class": "energy",
        "unit_of_measurement": "kWh",
        "state_class": "total_increasing",
    },
    "battery_low": {
        "device_class": "battery",
        "payload_on": "ON",
        "payload_off": "OFF",
    },
    "vibration": {
        "device_class": "vibration",
        "payload_on": "ON",
        "payload_off": "OFF",
    },
    "lock_open": {
        "icon": "mdi:lock",
        "payload_on": "ON",
        "payload_off": "OFF",
    },
    "dewpoint": {
        "device_class": "temperature",
        "unit_of_measurement": "°C",
        "state_class": "measurement",
    },
    "pm25": {
        "device_class": "pm25",
        "unit_of_measurement": "µg/m³",
        "state_class": "measurement",
    },
    "pm10": {
        "device_class": "pm10",
        "unit_of_measurement": "µg/m³",
        "state_class": "measurement",
    },
    "tvoc": {
        "device_class": "volatile_organic_compounds",
        "unit_of_measurement": "µg/m³",
        "state_class": "measurement",
    },
}

_MIBEACON_DYNAMIC_SPECS: dict[str, tuple[str, str, dict[str, object]]] = {
    "co2": ("co2", "sensor", _META["co2"]),
    "occupancy_distance_m": ("distance", "sensor", _META["distance"]),
    "distance": ("distance", "sensor", _META["distance"]),
    "tamper": ("tamper", "binary_sensor", _META["tamper"]),
    "locked": ("lock", "binary_sensor", _META["locked"]),
    "lock": ("lock", "binary_sensor", _META["lock"]),
    "occupancy_close_range": ("close_range", "binary_sensor", _META["close_range"]),
    "close_range": ("close_range", "binary_sensor", _META["close_range"]),
    "weight": ("weight", "sensor", _META["weight"]),
    "weight_non_stabilized": ("weight_non_stabilized", "sensor", _META["weight_non_stabilized"]),
    "impedance": ("impedance", "sensor", _META["impedance"]),
    "heart_rate": ("heart_rate", "sensor", _META["heart_rate"]),
    "stabilized": ("stabilized", "binary_sensor", _META["stabilized"]),
    "soil_moisture": ("soil_moisture", "sensor", _META["soil_moisture"]),
    "conductivity": ("conductivity", "sensor", _META["conductivity"]),
    "consumable": ("consumable", "sensor", _META["consumable"]),
    "formaldehyde": ("formaldehyde", "sensor", _META["formaldehyde"]),
    "toothbrush": ("toothbrush", "binary_sensor", _META["toothbrush"]),
    "toothbrush_score": ("toothbrush_score", "sensor", _META["toothbrush_score"]),
    "toothbrush_counter": ("toothbrush_counter", "sensor", _META["toothbrush_counter"]),
    "power_switch": ("power_switch", "binary_sensor", _META["power_switch"]),
    "power": ("power", "sensor", _META["power"]),
    "energy": ("energy", "sensor", _META["energy"]),
    "battery_low": ("battery_low", "binary_sensor", _META["battery_low"]),
    "vibration": ("vibration", "binary_sensor", _META["vibration"]),
    "lock_open": ("lock_open", "binary_sensor", _META["lock_open"]),
    "dewpoint": ("dewpoint", "sensor", _META["dewpoint"]),
    "pm25": ("pm25", "sensor", _META["pm25"]),
    "pm10": ("pm10", "sensor", _META["pm10"]),
    "tvoc": ("tvoc", "sensor", _META["tvoc"]),
}


def ble_action_trigger_meta(act: str) -> tuple[str, str]:
    """Map MiBeacon action slugs (e.g. `single`, `button_2_double`) to HA device_trigger `(type, subtype)`."""
    clean = re.sub(r"[^a-zA-Z0-9_]", "_", act.strip().lower()).strip("_") or "action"
    subtype = "button_1"
    kind = clean
    if clean.startswith("button_"):
        parts = clean.split("_", 2)
        if len(parts) == 3 and parts[1].isdigit():
            subtype = f"button_{parts[1]}"
            kind = parts[2]
    elif "_" in clean:
        head, tail = clean.rsplit("_", 1)
        if tail.isdigit():
            subtype = f"button_{tail}"
            kind = head
    return _BLE_ACTION_TRIGGERS.get(kind, clean), subtype


def coerce_int_label_pairs(raw: object) -> list[tuple[int, str]]:
    """Normalize `(int, str)` or `{label: int}` / `{int: label}` collections into ordered `(int, str)` pairs."""
    pairs: list[tuple[int, str]] = []
    seen_vals: set[int] = set()
    if isinstance(raw, dict):
        items: list[tuple[object, object]] = list(raw.items())
    elif isinstance(raw, (list, tuple)):
        items = []
        for elem in raw:
            if isinstance(elem, dict) and "value" in elem and ("label" in elem or "mode" in elem):
                items.append((elem["value"], elem.get("label") if "label" in elem else elem.get("mode")))
            elif isinstance(elem, (list, tuple)) and len(elem) >= 2:
                items.append((elem[0], elem[1]))
    else:
        return pairs

    for k, v in items:
        val_int: int | None = None
        lbl_str = ""
        if isinstance(k, int) and not isinstance(k, bool):
            val_int, lbl_str = k, str(v or "").strip()
        elif isinstance(v, int) and not isinstance(v, bool):
            val_int, lbl_str = v, str(k or "").strip()
        elif isinstance(k, str) and k.strip().lstrip("-").isdigit():
            val_int, lbl_str = int(k.strip()), str(v or "").strip()
        elif isinstance(v, str) and v.strip().lstrip("-").isdigit():
            val_int, lbl_str = int(v.strip()), str(k or "").strip()
        if val_int is not None and lbl_str and val_int not in seen_vals:
            seen_vals.add(val_int)
            pairs.append((val_int, lbl_str))
    return pairs


def lookup_label_for_val(pairs: list[tuple[int, str]], val: object) -> str | None:
    """Resolve the display label matching a numeric or string property value."""
    if isinstance(val, bool) or val is None:
        return None
    try:
        iv = round(float(val))  # type: ignore[arg-type]
    except (ValueError, TypeError):
        s = str(val).strip()
        for _v, lbl in pairs:
            if lbl.lower() == s.lower():
                return lbl
        return None
    for v, lbl in pairs:
        if v == iv:
            return lbl
    return None


def lookup_val_for_label(pairs: list[tuple[int, str]], text: str) -> int | None:
    """Resolve the integer value matching an option label or numeric string."""
    needle = text.strip().lower()
    for v, lbl in pairs:
        if lbl.lower() == needle:
            return v
    try:
        iv = int(needle)
    except ValueError:
        return None
    for v, _lbl in pairs:
        if v == iv:
            return v
    return None


def default_curtain_spec() -> dict[str, Any]:
    """Return the default MIoT curtain property mapping."""
    return {
        "siid": 2,
        "motor_control_piid": 1,
        "target_position_piid": 2,
        "current_position_piid": 3,
        "status_piid": None,
        "open_val": 1,
        "close_val": 2,
        "stop_val": 0,
        "opening_val": 1,
        "closing_val": 2,
        "stopped_val": 0,
        "device_class": "curtain",
    }


def normalize_curtain_obj(cs: object) -> dict[str, Any]:
    """Convert a MIoT curtain spec descriptor into a plain dict."""
    return {
        "siid": int(getattr(cs, "siid", 2)),
        "motor_control_piid": getattr(cs, "motor_control_piid", 1),
        "target_position_piid": getattr(cs, "target_position_piid", 2),
        "current_position_piid": getattr(cs, "current_position_piid", 3),
        "status_piid": getattr(cs, "status_piid", None),
        "open_val": int(getattr(cs, "open_val", 1)),
        "close_val": int(getattr(cs, "close_val", 2)),
        "stop_val": int(getattr(cs, "stop_val", 0)),
        "opening_val": int(getattr(cs, "opening_val", 1)),
        "closing_val": int(getattr(cs, "closing_val", 2)),
        "stopped_val": int(getattr(cs, "stopped_val", 0)),
        "device_class": str(getattr(cs, "device_class", "curtain") or "curtain"),
    }


def curtain_spec_for_dev(dev: MeshDevice) -> dict[str, Any]:
    """Return the primary curtain spec mapping for `dev`."""
    spec = dev.spec
    if spec is not None:
        fn = getattr(spec, "curtain_spec", None)
        if callable(fn):
            cs = fn()
            if cs is not None:
                return normalize_curtain_obj(cs)
    return default_curtain_spec()


def curtain_specs_for_dev(dev: MeshDevice) -> list[dict[str, Any]]:
    """Return all curtain service specs for `dev`."""
    spec = dev.spec
    if spec is not None:
        fn = getattr(spec, "curtain_specs", None)
        if callable(fn):
            items = fn()
            if items:
                return [normalize_curtain_obj(cs) for cs in items]
    return [curtain_spec_for_dev(dev)]


def mqtt_brightness_range(
    dev: MeshDevice, siid: int, piid: int | None, raw_range: tuple[int, int]
) -> tuple[int, int]:
    """Return MQTT `brightness_scale` when SIG 824E transport is active or configured."""
    if piid is None:
        return raw_range
    learned_rule = dev.learned_rules.get((siid, piid))
    sig_active = (
        dev.proto == "sig"
        or dev.learned_proto == "sig"
        or (learned_rule is not None and learned_rule.notify.upper() == "824E")
    )
    if not sig_active:
        return raw_range
    return effective_brightness_range_for_device(dev, siid, piid, raw_range)


def rescale_mqtt_brightness(
    value: float, src_range: tuple[int, int], dst_range: tuple[int, int]
) -> int:
    """Linearly rescale a brightness value from `src_range` into `dst_range` (clamped)."""
    dst_max = max(1, int(dst_range[1]))
    if value <= 0:
        return 0
    src_max = int(src_range[1])
    if (int(src_range[0]), src_max) == (int(dst_range[0]), dst_max) or src_max <= 0:
        return max(0, min(dst_max, round(value)))
    dst_min = max(1, int(dst_range[0]))
    return max(dst_min, min(dst_max, round(float(value) * dst_max / src_max)))


def _raw_light_brightness_range(dev: MeshDevice) -> tuple[int, int]:
    spec = dev.spec
    if spec is None:
        return (1, 100)
    bri_fn = getattr(spec, "light_brightness_range", None)
    if callable(bri_fn):
        try:
            lo, hi = bri_fn()
            if int(hi) >= 1:
                return max(0, int(lo)), int(hi)
        except (TypeError, ValueError):
            pass
    bprop = spec.get_property(2, 2)
    if bprop is not None and bprop.value_range is not None and bprop.value_range[1] >= 1:
        return max(0, round(bprop.value_range[0])), round(bprop.value_range[1])
    return (1, 100)


def light_ranges(dev: MeshDevice) -> tuple[int, int, int, int]:
    """Return `(bri_min, bri_max, ct_min_k, ct_max_k)` from `dev.spec` with safe defaults."""
    raw_bri = _raw_light_brightness_range(dev)
    bri_lo, bri_hi = mqtt_brightness_range(dev, 2, 2, raw_bri)
    ct_lo, ct_hi = 2700, 6500
    spec = dev.spec
    if spec is None:
        return bri_lo, bri_hi, ct_lo, ct_hi

    ct_fn = getattr(spec, "light_color_temp_range", None)
    if callable(ct_fn):
        try:
            lo, hi = ct_fn()
            if 1000 <= int(lo) < int(hi) <= 20000:
                ct_lo, ct_hi = int(lo), int(hi)
        except (TypeError, ValueError):
            pass
    else:
        cprop = spec.get_property(2, 3)
        if cprop is not None and cprop.value_range is not None:
            lo_f, hi_f = cprop.value_range[0], cprop.value_range[1]
            if 1000 <= lo_f < hi_f <= 20000:
                ct_lo, ct_hi = round(lo_f), round(hi_f)
    return bri_lo, bri_hi, ct_lo, ct_hi


def light_specs_for_dev(dev: MeshDevice) -> list[dict[str, Any]]:
    """Return normalized light service specs for `dev`."""
    spec = dev.spec
    if spec is not None:
        fn = getattr(spec, "light_specs", None)
        if callable(fn):
            items = fn()
            if items:
                out: list[dict[str, Any]] = []
                for ls in items:
                    ls_siid = int(getattr(ls, "siid", 2))
                    bri_piid = getattr(ls, "brightness_piid", None)
                    bri_piid_int = int(bri_piid) if bri_piid is not None else None
                    br = getattr(ls, "brightness_range", None)
                    raw_bri_range = (
                        (max(0, int(br[0])), max(1, int(br[1])))
                        if isinstance(br, (list, tuple)) and len(br) >= 2 and int(br[1]) >= 1
                        else (1, 100)
                    )
                    bri_range = mqtt_brightness_range(dev, ls_siid, bri_piid_int, raw_bri_range)
                    eff_bri_range = effective_brightness_range_for_device(
                        dev, ls_siid, bri_piid_int, raw_bri_range
                    )
                    cr = getattr(ls, "color_temp_range", None)
                    ct_range = (
                        (int(cr[0]), int(cr[1]))
                        if isinstance(cr, (list, tuple)) and len(cr) >= 2 and 1000 <= int(cr[0]) < int(cr[1]) <= 20000
                        else (2700, 6500)
                    )
                    out.append(
                        {
                            "siid": ls_siid,
                            "on_piid": getattr(ls, "on_piid", 1),
                            "brightness_piid": bri_piid,
                            "color_temp_piid": getattr(ls, "color_temp_piid", None),
                            "color_piid": getattr(ls, "color_piid", None),
                            "mode_piid": getattr(ls, "mode_piid", None),
                            "brightness_range": bri_range,
                            "raw_brightness_range": raw_bri_range,
                            "effective_brightness_range": eff_bri_range,
                            "color_temp_range": ct_range,
                            "effects": coerce_int_label_pairs(getattr(ls, "effects", ())),
                        }
                    )
                return out
    raw_bri_range = _raw_light_brightness_range(dev)
    bri_lo, bri_hi, ct_lo, ct_hi = light_ranges(dev)
    eff_bri_range = effective_brightness_range_for_device(dev, 2, 2, raw_bri_range)
    return [
        {
            "siid": 2,
            "on_piid": 1,
            "brightness_piid": 2,
            "color_temp_piid": 3 if dev.category in ("cct_light", "rgb_light") else None,
            "color_piid": 4 if dev.category == "rgb_light" else None,
            "mode_piid": None,
            "brightness_range": (bri_lo, bri_hi),
            "raw_brightness_range": raw_bri_range,
            "effective_brightness_range": eff_bri_range,
            "color_temp_range": (ct_lo, ct_hi),
            "effects": [],
        }
    ]


def climate_specs_for_dev(dev: MeshDevice) -> list[dict[str, Any]]:
    """Return normalized climate service specs for `dev`."""
    spec = dev.spec
    if spec is not None:
        fn = getattr(spec, "climate_specs", None)
        if callable(fn):
            items = fn()
            if items:
                out: list[dict[str, Any]] = []
                for cl in items:
                    siid = int(getattr(cl, "siid", 2))
                    tr = getattr(cl, "temp_range", None)
                    if isinstance(tr, (list, tuple)) and len(tr) >= 2:
                        t_min = float(tr[0])
                        t_max = float(tr[1])
                        t_step = float(tr[2]) if len(tr) >= 3 and float(tr[2]) > 0 else 1.0
                    else:
                        t_min, t_max, t_step = 16.0, 30.0, 1.0
                    cur_piid = getattr(cl, "current_temp_piid", None)
                    cur_siid = getattr(cl, "current_temp_siid", None)
                    if cur_piid is not None and cur_siid is None:
                        cur_siid = siid
                    fan_piid = getattr(cl, "fan_piid", None)
                    fan_siid = getattr(cl, "fan_siid", None)
                    if fan_piid is not None and fan_siid is None:
                        fan_siid = siid
                    out.append(
                        {
                            "siid": siid,
                            "on_piid": getattr(cl, "on_piid", None),
                            "mode_piid": getattr(cl, "mode_piid", None),
                            "target_temp_piid": getattr(cl, "target_temp_piid", None),
                            "current_temp_siid": cur_siid,
                            "current_temp_piid": cur_piid,
                            "fan_siid": fan_siid,
                            "fan_piid": fan_piid,
                            "temp_range": (t_min, t_max, t_step),
                            "hvac_modes": coerce_int_label_pairs(getattr(cl, "hvac_modes", ())),
                            "fan_modes": coerce_int_label_pairs(getattr(cl, "fan_modes", ())),
                        }
                    )
                return out
    return [
        {
            "siid": 2,
            "on_piid": 1,
            "mode_piid": 2,
            "target_temp_piid": 4,
            "current_temp_siid": None,
            "current_temp_piid": None,
            "fan_siid": None,
            "fan_piid": None,
            "temp_range": (16.0, 32.0, 1.0),
            "hvac_modes": [(0, "auto"), (1, "cool"), (2, "dry"), (3, "heat"), (4, "fan_only")],
            "fan_modes": [],
        }
    ]


def mesh_device_obj(node: str, dev: MeshDevice) -> dict[str, object]:
    """Build Home Assistant MQTT discovery `device` block for a Mesh device."""
    is_grp = bool(dev.is_group or is_group_address(dev.pri_address))
    obj: dict[str, object] = {
        "identifiers": [node],
        "name": dev.name or dev.did,
        "manufacturer": infer_brand_manufacturer(
            dev.model, protocol=dev.proto or dev.learned_proto, is_group=is_grp
        ),
        "model": dev.model or f"BLE Mesh ({dev.category})",
    }
    if dev.room and not is_grp:
        obj["suggested_area"] = dev.room
    return obj


def base_discovery_doc(
    *,
    name: str,
    unique_id: str,
    state_topic: str,
    avail_topic: str,
    device_obj: dict[str, object],
    **extra: object,
) -> dict[str, object]:
    """Build base Home Assistant MQTT discovery JSON document."""
    doc: dict[str, object] = {
        "name": name,
        "unique_id": unique_id,
        "state_topic": state_topic,
        "availability_topic": avail_topic,
        "device": device_obj,
    }
    doc.update(extra)
    return doc


def prop_state_class(prop: object) -> str:
    """Resolve Home Assistant `state_class` for an extended MIoT-Spec property."""
    sc = getattr(prop, "state_class", _MISSING)
    if sc is not _MISSING:
        return str(sc or "")
    if getattr(prop, "value_list", ()):
        return ""
    if getattr(prop, "device_class", None) == "energy" or getattr(prop, "prop_type", "") in (
        "power-consumption",
        "electric-quantity",
    ):
        return "total_increasing"
    if getattr(prop, "fmt", "") in _NUMERIC_FMTS:
        return "measurement"
    return ""


def prop_entity_category(prop: object, kind: str) -> str:
    """Resolve Home Assistant `entity_category` for an extended MIoT-Spec property."""
    ec = getattr(prop, "entity_category", _MISSING)
    if ec is _MISSING:
        ec = "config" if getattr(prop, "is_config", False) else ""
    ec_s = str(ec or "")
    if ec_s == "config" and kind in ("sensor", "binary_sensor"):
        return "diagnostic"
    return ec_s if ec_s in ("config", "diagnostic") else ""


def prop_number_mode(prop: object) -> str:
    """Resolve Home Assistant MQTT `number` mode (`box` / `slider` / `auto`)."""
    nm = getattr(prop, "number_mode", _MISSING)
    if nm is not _MISSING:
        nm_s = str(nm or "")
        return nm_s if nm_s in ("box", "slider", "auto") else ""
    vr = getattr(prop, "value_range", None)
    if vr is not None:
        lo, hi, step = vr
        return "box" if (hi - lo) / max(step, 1e-9) > 100 else "slider"
    return ""


def prop_binary_device_class(prop: object) -> str:
    """Resolve Home Assistant `binary_sensor` `device_class` for an extended MIoT-Spec property."""
    bdc = getattr(prop, "binary_device_class", _MISSING)
    if bdc is not _MISSING:
        bdc_s = str(bdc or "")
        return bdc_s if bdc_s in _BINARY_DEVICE_CLASSES else ""
    dc = str(getattr(prop, "device_class", "") or "")
    if dc in _BINARY_DEVICE_CLASSES:
        return dc
    stype = str(getattr(prop, "service_type", "") or "")
    ptype = str(getattr(prop, "prop_type", "") or "")
    combined = f"{stype}:{ptype}"
    for kw, cls in (
        ("occup", "occupancy"),
        ("presence", "occupancy"),
        ("motion", "motion"),
        ("door", "door"),
        ("window", "window"),
        ("moisture", "moisture"),
        ("leak", "moisture"),
        ("smoke", "smoke"),
        ("gas", "gas"),
        ("lock", "lock"),
    ):
        if kw in combined:
            return cls
    return ""


def event_group_device_class(grp: object) -> str:
    """Resolve Home Assistant `event` `device_class` for a MIoT-Spec event group."""
    for attr in ("device_class", "event_device_class"):
        dc = str(getattr(grp, attr, "") or "")
        if dc in _EVENT_DEVICE_CLASSES:
            return dc
    for ev in getattr(grp, "events", ()) or ():
        ev_dc = str(getattr(ev, "event_device_class", "") or "")
        if ev_dc in _EVENT_DEVICE_CLASSES:
            return ev_dc
    stype = str(getattr(grp, "service_type", "") or "")
    types = tuple(getattr(grp, "event_types", ()) or ())
    if "doorbell" in stype:
        return "doorbell"
    if stype in ("switch-sensor", "switch", "gateway", "indicator-light") or any(
        t in ("click", "double_click", "long_press", "single_click") for t in types
    ):
        return "button"
    if stype in ("motion-sensor", "occupancy-sensor") or any(
        "motion" in t or "approach" in t or "presence" in t for t in types
    ):
        return "motion"
    return ""


def encode_discovery_doc(doc: dict[str, object]) -> bytes:
    """Serialize an MQTT discovery JSON payload compactly as UTF-8 bytes."""
    return json.dumps(doc, separators=(",", ":")).encode("utf-8")
