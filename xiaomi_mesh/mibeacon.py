"""Passive BLE advertisement parser and multi-brand sensor decoder.

Parses raw BLE advertising payloads (`0xFE95` MiBeacon v2-v5, `0xFCD2` BTHome v2,
`0x181C`/`0x181E` BTHome v1, `0xFDCD` Qingping, `0x181A` ATC1441/PVVX, `0x181D`/`0x181B`
Xiaomi Scales, `0xFD50` HHCC Flower Care, `0xFD3D`/`0x0969` SwitchBot) alongside
SIG BLE Mesh (`0x1827`/`0x1828`/`0x2A`/`0x2B`) and local names (`0x08`/`0x09`).
"""
from __future__ import annotations

import codecs
import collections
import functools
import math
import struct
import zlib
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field
from types import MappingProxyType
from typing import Any

from . import protocol_core as _pc

PASSIVE_BLE_SVC_UUIDS: tuple[int, ...] = (
    0xFCD2,
    0x181C,
    0x181E,
    0xFDCD,
    0x181A,
    0xFD3D,
    0x181D,
    0x181B,
    0xFD50,
)
PASSIVE_BLE_UUID_META: tuple[tuple[str, str, int], ...] = (
    ("0000fcd2-0000-1000-8000-00805f9b34fb", "fcd2", 0xFCD2),
    ("0000181c-0000-1000-8000-00805f9b34fb", "181c", 0x181C),
    ("0000181e-0000-1000-8000-00805f9b34fb", "181e", 0x181E),
    ("0000fdcd-0000-1000-8000-00805f9b34fb", "fdcd", 0xFDCD),
    ("0000181a-0000-1000-8000-00805f9b34fb", "181a", 0x181A),
    ("0000fd3d-0000-1000-8000-00805f9b34fb", "fd3d", 0xFD3D),
    ("0000181d-0000-1000-8000-00805f9b34fb", "181d", 0x181D),
    ("0000181b-0000-1000-8000-00805f9b34fb", "181b", 0x181B),
    ("0000fd50-0000-1000-8000-00805f9b34fb", "fd50", 0xFD50),
)

_BUTTON_NAMES = {0: "single", 1: "double", 2: "long", 3: "triple", 4: "rotate", 5: "hold"}
_BTHOME_BUTTON_NAMES = {
    1: "single",
    2: "double",
    3: "triple",
    4: "long",
    5: "long_double",
    6: "long_triple",
    0x80: "hold",
}
_ACTION_EID_MAP = {
    0x4E01: "single",
    0x4E02: "double",
    0x4E0C: "single",
    0x4E0D: "double",
    0x4E0E: "long",
    0x4A0C: "single",
    0x4A0D: "double",
    0x4A0E: "long",
    0x4A13: "single",
    0x560C: "single",
    0x560D: "double",
    0x560E: "long",
}
_LOCK_ACTIONS = {
    0: "unlock_outside",
    1: "lock",
    2: "anti_lock_on",
    3: "anti_lock_off",
    4: "unlock_inside",
    5: "lock_inside",
    6: "child_lock_on",
    7: "child_lock_off",
    8: "lock_outside",
    15: "abnormal",
}
_LOCK_METHODS = {
    0: "bluetooth",
    1: "password",
    2: "biometrics",
    3: "key",
    4: "turntable",
    5: "nfc",
    6: "one_time_password",
    7: "two_step",
    8: "coercion",
    9: "manual",
    10: "automatic",
    15: "abnormal",
}
_FINGERPRINT_RESULTS = {
    0: "match_successful",
    1: "match_failed",
    2: "timeout",
    3: "low_quality",
    4: "insufficient_area",
    5: "skin_too_dry",
    6: "skin_too_wet",
}
_CHARGING_STATES = {
    0: "Charging",
    1: "Not Charging",
    2: "Full",
}
_MIOT_TS_MIN = 1_500_000_000
_MIOT_TS_MAX = 2_500_000_000
_MIOT_LOCK_POSITIONS = {
    1: "indoor",
    2: "outdoor",
    3: "unknown",
}
_MIOT_LOCK_STD_ACTIONS = {
    1: "lock",
    2: "unlock",
    3: "lock_outside",
    4: "lock_inside",
    5: "release_lock_inside",
    6: "child_lock_on",
    7: "child_lock_off",
    8: "away_mode_on",
    9: "away_mode_off",
    10: "add_key",
    11: "delete_key",
    12: "add_key",
    13: "delete_key",
    14: "cancel_share",
}
_MIOT_LOCK_V2_ACTIONS = {
    1: "lock",
    2: "unlock",
    3: "lock_inside",
    4: "release_lock_inside",
    5: "child_lock_on",
    6: "child_lock_off",
    7: "away_mode_on",
    8: "away_mode_off",
    9: "close_door",
    10: "child_and_inside_lock_on",
    11: "child_and_inside_lock_off",
}
_MIOT_LOCK_4CS_ACTIONS = {
    2: "unlock",
    7: "away_mode_on",
    8: "away_mode_off",
}
_MIOT_LOCK_STD_METHODS = {
    1: "mobile",
    2: "fingerprint",
    3: "password",
    4: "nfc",
    5: "face",
    6: "finger_vein",
    7: "palm_print",
    8: "key",
    9: "one_time_password",
    10: "periodic_password",
    11: "homekit",
    12: "coerce",
    13: "two_step_verification",
    14: "turntable",
    15: "manual",
    16: "auto",
    20: "member",
}
_MIOT_LOCK_V2_METHODS = {
    1: "mobile",
    2: "fingerprint",
    3: "password",
    4: "nfc",
    5: "key",
    6: "one_time_password",
    7: "periodic_password",
    8: "coerce",
    9: "button_unlock_inside",
    11: "face",
    12: "palm_print",
    13: "remote",
}
_MIOT_LOCK_4CS_METHODS = {
    1: "mobile",
    2: "fingerprint",
    3: "password",
    4: "nfc",
    7: "one_time_password",
    8: "periodic_password",
    9: "coerce",
    11: "manual",
    15: "remote",
    16: "wechat",
    18: "temp_passcode",
}
_MIOT_LOCK_STD_ERRORS = {
    1: "frequent_unlock_failed",
    2: "frequent_password_failed",
    3: "frequent_fingerprint_failed",
    4: "frequent_nfc_failed",
    5: "frequent_face_failed",
    6: "frequent_palmprint_failed",
    7: "frequent_finger_vein_failed",
    8: "frequent_key_failed",
    9: "lock_damaged",
    10: "lock_failed",
    11: "unlock_inside_after_away",
    12: "lock_reset",
    13: "keyhole_foreign_object",
    14: "key_not_removed",
    15: "fingerprint_sensor_error",
    16: "mechanical_failure",
    17: "lock_sensor_failure",
    18: "battery_overheat",
    19: "battery_low",
    20: "battery_depleted",
    21: "camera_battery_low",
    22: "camera_battery_depleted",
    23: "door_left_open",
    24: "door_ajar",
    25: "door_forced_open",
    26: "small_battery_depleted",
    27: "small_battery_depleted_large_low",
    28: "large_battery_depleted",
    29: "large_battery_depleted_small_low",
    30: "large_battery_removed",
    31: "large_battery_installed",
    32: "small_battery_removed",
    33: "small_battery_installed",
    34: "battery_low_cat_eye_suspended",
    35: "ultrasonic_sensitivity_decreased",
}
_MIOT_LOCK_V2_ERRORS = {
    1: "frequent_unlock_failed",
    2: "lock_damaged",
    3: "lock_reset",
    4: "battery_low",
    5: "battery_depleted",
    6: "unlock_inside_after_away",
    7: "door_ajar",
    9: "door_left_open",
    10: "door_closed_after_ajar",
    11: "door_not_closed",
    12: "unlock_exception",
    13: "battery_overheat",
    14: "camera_battery_low",
    15: "camera_battery_depleted",
    16: "lithium_battery_overheat",
    19: "lithium_battery_removed",
    20: "aa_battery_removed",
    21: "lithium_battery_installed",
    22: "aa_battery_installed",
    23: "lithium_battery_temp_normal",
}
_MIOT_LOCK_OMS_ERRORS = {
    **_MIOT_LOCK_STD_ERRORS,
    23: "door_ajar",
    24: "door_left_open",
    25: "unlock_inside_after_away",
}
_ES5B_CUSTOM_EVENTS = {
    0: "device_reset",
    1: "off_light_leave",
    2: "off_light_leave_exit",
    3: "off_light_sleep",
    4: "off_light_sleep_exit",
    5: "radar_noise_minor",
    6: "radar_noise_critical",
    7: "radar_noise_normal",
    8: "radar_noise_error",
}

_PASSIVE_SVC_SET = frozenset((0xFE95, *PASSIVE_BLE_SVC_UUIDS))
_RELEVANT_SVC_UUIDS = frozenset((0xFE95, 0x1828, 0x1827, *PASSIVE_BLE_SVC_UUIDS))
_RELEVANT_LIST_UUIDS = frozenset((0x1828, 0x1827))
_RELEVANT_MFR_IDS = frozenset((0x0969,))
_PLACEHOLDER_KEY_BYTES = frozenset((b"\x00" * 12, b"\xff" * 12, b"\x00" * 16, b"\xff" * 16))
_PLACEHOLDER_KEY_HEX = frozenset(("0" * 24, "f" * 24, "0" * 32, "f" * 32))
_REBOOT_SILENCE_S = 600.0
_U32_HALF = 0x7FFFFFFF
_U64_MASK = 0xFFFFFFFFFFFFFFFF
_EMPTY_DICT: Mapping[int, bytes] = MappingProxyType({})

_ST_U16_LE = struct.Struct("<H")
_ST_I16_LE = struct.Struct("<h")
_ST_U16_BE = struct.Struct(">H")
_ST_I16_BE = struct.Struct(">h")
_ST_U32_LE = struct.Struct("<I")
_ST_F32_LE = struct.Struct("<f")
_ST_F16_LE = struct.Struct("<e")
_ST_TEMP_HUM = struct.Struct("<hH")
_ST_TTB_2000 = struct.Struct("<hhB")
_ST_MIBEACON_HDR = struct.Struct("<HHB")
_ST_TLV_HDR = struct.Struct("<HB")
_ST_NONCE_V4 = struct.Struct("<6sHB3s")
_ST_NONCE_BTHOME = struct.Struct("<6sHB4s")
_ST_NONCE_BTHOME_V1 = struct.Struct("<6sH4s")
_ST_IV_V2 = struct.Struct("<BHHB3s5s2s")

_META_TEMP = MappingProxyType({"device_class": "temperature", "unit_of_measurement": "°C", "state_class": "measurement"})
_META_HUM = MappingProxyType({"device_class": "humidity", "unit_of_measurement": "%", "state_class": "measurement"})
_META_BAT = MappingProxyType({"device_class": "battery", "unit_of_measurement": "%", "state_class": "measurement"})
_META_BAT_LOW = MappingProxyType({"device_class": "battery"})
_META_LUX = MappingProxyType({"device_class": "illuminance", "unit_of_measurement": "lx", "state_class": "measurement"})
_META_DUR = MappingProxyType({"device_class": "duration", "unit_of_measurement": "s", "state_class": "measurement"})
_META_PRESSURE = MappingProxyType(
    {"device_class": "atmospheric_pressure", "unit_of_measurement": "hPa", "state_class": "measurement"}
)
_META_VOLTAGE = MappingProxyType(
    {
        "device_class": "voltage",
        "unit_of_measurement": "V",
        "state_class": "measurement",
        "entity_category": "diagnostic",
    }
)
_META_PM25 = MappingProxyType({"device_class": "pm25", "unit_of_measurement": "µg/m³", "state_class": "measurement"})
_META_PM10 = MappingProxyType({"device_class": "pm10", "unit_of_measurement": "µg/m³", "state_class": "measurement"})
_META_TVOC = MappingProxyType(
    {"device_class": "volatile_organic_compounds", "unit_of_measurement": "µg/m³", "state_class": "measurement"}
)
_META_POWER = MappingProxyType({"device_class": "power", "unit_of_measurement": "W", "state_class": "measurement"})
_META_POWER_BIN = MappingProxyType({"device_class": "power"})
_META_ENERGY = MappingProxyType(
    {"device_class": "energy", "unit_of_measurement": "kWh", "state_class": "total_increasing"}
)
_META_OCC = MappingProxyType({"device_class": "occupancy"})
_META_LIGHT = MappingProxyType({"device_class": "light"})
_META_DOOR = MappingProxyType({"device_class": "door"})
_META_MOISTURE = MappingProxyType({"device_class": "moisture"})
_META_SOIL_MOISTURE = MappingProxyType(
    {"device_class": "moisture", "unit_of_measurement": "%", "state_class": "measurement"}
)
_META_CONDUCTIVITY = MappingProxyType(
    {"device_class": "conductivity", "unit_of_measurement": "µS/cm", "state_class": "measurement"}
)
_META_FORMALDEHYDE = MappingProxyType(
    {"unit_of_measurement": "mg/m³", "state_class": "measurement", "icon": "mdi:molecule"}
)
_META_SMOKE = MappingProxyType({"device_class": "smoke"})
_META_GAS = MappingProxyType({"device_class": "gas"})
_META_ACTION = MappingProxyType({"icon": "mdi:gesture-tap-button"})
_META_CO2 = MappingProxyType({"device_class": "carbon_dioxide", "unit_of_measurement": "ppm", "state_class": "measurement"})
_META_DIST = MappingProxyType({"device_class": "distance", "unit_of_measurement": "m", "state_class": "measurement"})
_META_ZONES = MappingProxyType({"icon": "mdi:radar"})
_META_PROBLEM = MappingProxyType({"device_class": "problem"})
_META_VIBRATION = MappingProxyType({"device_class": "vibration"})
_META_TAMPER = MappingProxyType({"device_class": "tamper"})
_META_LOCK = MappingProxyType({"device_class": "lock", "payload_on": "OFF", "payload_off": "ON"})
_META_LOCK_INFO = MappingProxyType({"icon": "mdi:lock"})
_META_WEIGHT = MappingProxyType({"device_class": "weight", "unit_of_measurement": "kg", "state_class": "measurement"})
_META_WEIGHT_LB = MappingProxyType({"device_class": "weight", "unit_of_measurement": "lb", "state_class": "measurement"})
_META_WEIGHT_DIAG = MappingProxyType(
    {
        "device_class": "weight",
        "unit_of_measurement": "kg",
        "state_class": "measurement",
        "entity_category": "diagnostic",
    }
)
_META_STABILIZED = MappingProxyType({"icon": "mdi:scale-bathroom"})
_META_IMPEDANCE = MappingProxyType({"unit_of_measurement": "Ω", "state_class": "measurement", "icon": "mdi:omega"})
_META_HEART_RATE = MappingProxyType({"unit_of_measurement": "bpm", "state_class": "measurement", "icon": "mdi:heart-pulse"})
_META_PERCENT = MappingProxyType({"unit_of_measurement": "%", "state_class": "measurement", "icon": "mdi:percent"})
_META_TOOTHBRUSH = MappingProxyType({"device_class": "running"})
_META_COUNTER = MappingProxyType({"icon": "mdi:counter", "state_class": "total_increasing"})
_META_SCORE = MappingProxyType({"icon": "mdi:star-outline", "state_class": "measurement"})
_META_CHARGING = MappingProxyType({"icon": "mdi:battery-charging"})

_EID_ITEM = tuple[str, object, str, Mapping[str, Any]]


@functools.lru_cache(maxsize=1)
def _mb_crypto():
    try:
        from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
        from cryptography.hazmat.primitives.ciphers.aead import AESCCM

        return (AESCCM, Cipher, algorithms, modes)
    except Exception:
        return None


@functools.lru_cache(maxsize=256)
def _aesccm_v4(beaconkey: bytes):
    mod = _mb_crypto()
    if mod is None:
        return None
    return mod[0](beaconkey, tag_length=4)


@functools.lru_cache(maxsize=256)
def _aes_algo_v2(beaconkey: bytes):
    """Expand 12-byte v2/v3 bindkey to 16-byte AES algorithm object (cached)."""
    mod = _mb_crypto()
    if mod is None:
        return None
    key16 = beaconkey[:6] + b"\x8d\x3d\x3c\x97" + beaconkey[6:12] if len(beaconkey) == 12 else beaconkey
    return mod[2].AES(key16)


def _unprov_beacon_uuid(beacons: Sequence[bytes]) -> str:
    for b in beacons:
        if len(b) >= 17 and b[0] == 0x00:
            return b[1:17].hex()
    return ""


def _passive_sig(proto_id: int, raw: bytes) -> int:
    return zlib.crc32(raw, proto_id) & 0x7FFFFFFFFFFFFFFF


def _empty_int_bytes_map() -> Mapping[int, bytes]:
    return _EMPTY_DICT


@dataclass(frozen=True, slots=True)
class ParsedBleAdv:
    """Extracted passive BLE & SIG Mesh fields from raw BLE advertising bytes."""

    mac: str
    rssi: int
    address_type: int = 0
    address: int = 0
    local_name: str = ""
    service_data_16: Mapping[int, bytes] = field(default_factory=_empty_int_bytes_map)
    mesh_pdus: Sequence[bytes] = ()  # AD Type 0x2A (Mesh Message)
    mesh_beacons: Sequence[bytes] = ()  # AD Type 0x2B (Mesh Beacon)
    service_uuids_16: tuple[int, ...] = ()
    manufacturer_data: Mapping[int, bytes] = field(default_factory=_empty_int_bytes_map)

    @property
    def mibeacon_raw(self) -> bytes | None:
        return self.service_data_16.get(0xFE95)

    @property
    def passive_ble_raw(self) -> tuple[int, bytes] | None:
        """Return `(uuid16_or_company_id, payload)` for non-MiBeacon passive BLE protocols."""
        svc = self.service_data_16
        if svc:
            for uid in PASSIVE_BLE_SVC_UUIDS:
                if (raw := svc.get(uid)) is not None:
                    return uid, raw
        if (mfr := self.manufacturer_data.get(0x0969)) is not None:
            return 0x0969, mfr
        return None

    @property
    def has_passive_ble(self) -> bool:
        """True if advertisement carries MiBeacon (`0xFE95`) or another passive BLE payload."""
        svc = self.service_data_16
        if svc:
            if len(svc) < len(_PASSIVE_SVC_SET):
                if any(k in _PASSIVE_SVC_SET for k in svc):
                    return True
            else:
                if 0xFE95 in svc:
                    return True
                for uid in PASSIVE_BLE_SVC_UUIDS:
                    if uid in svc:
                        return True
        return 0x0969 in self.manufacturer_data

    @property
    def mesh_proxy_data(self) -> bytes | None:
        return self.service_data_16.get(0x1828)

    @property
    def mesh_proxy_id_type(self) -> int | None:
        d = self.service_data_16.get(0x1828)
        return d[0] if d else None

    @property
    def mesh_proxy_network_id(self) -> str:
        d = self.service_data_16.get(0x1828)
        if d and len(d) >= 9 and d[0] == 0x00:
            return d[1:9].hex()
        return ""

    @property
    def mesh_prov_uuid(self) -> str:
        d = self.service_data_16.get(0x1827)
        if d and len(d) >= 16:
            return d[:16].hex()
        return _unprov_beacon_uuid(self.mesh_beacons)

    @property
    def is_sig_unprovisioned(self) -> bool:
        return (
            0x1827 in self.service_data_16
            or 0x1827 in self.service_uuids_16
            or bool(_unprov_beacon_uuid(self.mesh_beacons))
        )


@functools.lru_cache(maxsize=256)
def _mac_int_to_str_cached(address: int) -> str:
    return address.to_bytes(6, "big").hex(":").upper()


def mac_int_to_str(address: int) -> str:
    """Convert ESPHome uint64 BLE address to `AA:BB:CC:DD:EE:FF`."""
    return _mac_int_to_str_cached(int(address))


@functools.lru_cache(maxsize=256)
def _fallback_mac_pair(text: str) -> tuple[str, bytes] | None:
    s = text.strip()
    if len(s) != 17 or s[2::3] != ":::::":
        return None
    try:
        raw6 = bytes.fromhex(s.replace(":", ""))
    except ValueError:
        return None
    if len(raw6) != 6:
        return None
    return s.upper(), raw6[::-1]


@functools.lru_cache(maxsize=256)
def _fallback_mac_triple(text: str) -> tuple[str, bytes, bytes] | None:
    s = text.strip()
    if len(s) != 17 or s[2::3] != ":::::":
        return None
    try:
        raw6 = bytes.fromhex(s.replace(":", ""))
    except ValueError:
        return None
    if len(raw6) != 6:
        return None
    return s.upper(), raw6[::-1], raw6


def mac_str_to_int(mac: str) -> int:
    """Convert `AA:BB:CC:DD:EE:FF` to uint64 BLE address."""
    clean = mac.strip().replace(":", "").replace("-", "")
    if len(clean) != 12:
        raise ValueError(f"invalid MAC address: {mac}")
    return int(clean, 16)


def _has_relevant_ble_ad(mv: memoryview) -> bool:
    """Zero-allocation scan checking if raw BLE AD bytes carry Mesh or supported passive BLE data."""
    pos = 0
    n = len(mv)
    while pos < n:
        length = mv[pos]
        pos += 1
        if length == 0 or pos + length > n:
            break
        ad_type = mv[pos]
        val_len = length - 1
        val_start = pos + 1
        pos += length

        if ad_type == 0x16 and val_len >= 2:
            if (mv[val_start] | (mv[val_start + 1] << 8)) in _RELEVANT_SVC_UUIDS:
                return True
        elif ad_type == 0xFF and val_len >= 2:
            if (mv[val_start] | (mv[val_start + 1] << 8)) in _RELEVANT_MFR_IDS:
                return True
        elif ad_type in (0x2A, 0x2B) and val_len >= 14:
            return True
        elif ad_type in (0x02, 0x03) and val_len >= 2:
            for off in range(0, val_len - 1, 2):
                if (mv[val_start + off] | (mv[val_start + off + 1] << 8)) in _RELEVANT_LIST_UUIDS:
                    return True
    return False


def _classify_mesh_ad(
    ad_type: int,
    mv: memoryview,
    val_start: int,
    val_end: int,
    mesh_pdus: list[bytes],
    mesh_beacons: list[bytes],
) -> None:
    val_len = val_end - val_start
    if val_len < 14:
        return
    if ad_type == 0x2A:
        mesh_pdus.append(bytes(mv[val_start:val_end]))
    elif ad_type == 0x2B:
        v0 = mv[val_start]
        raw_slice = bytes(mv[val_start:val_end])
        if (v0 == 0x00 and val_len >= 17) or (v0 == 0x01 and val_len >= 22 and mv[val_start + 1] <= 0x03):
            mesh_beacons.append(raw_slice)
        else:
            # Non-beacon 0x2B frames route to Mesh Network PDU handling.
            mesh_pdus.append(raw_slice)


def _scan_ad_structures(
    mv: memoryview,
    *,
    require_relevant: bool,
) -> tuple[dict[int, bytes] | None, list[int] | None, list[bytes] | None, list[bytes] | None, str, dict[int, bytes] | None, bool]:
    """Single-pass scan of raw BLE AD structures with lazy container allocation."""
    svc16: dict[int, bytes] | None = None
    mfr_data: dict[int, bytes] | None = None
    uuids16: list[int] | None = None
    mesh_pdus: list[bytes] | None = None
    mesh_beacons: list[bytes] | None = None
    name_start = -1
    name_end = -1
    relevant = False

    pos = 0
    n = len(mv)
    while pos < n:
        length = mv[pos]
        pos += 1
        if length == 0 or pos + length > n:
            break
        ad_type = mv[pos]
        val_start = pos + 1
        val_len = length - 1
        val_end = pos + length
        pos = val_end

        if ad_type == 0x16 and val_len >= 2:
            u16 = mv[val_start] | (mv[val_start + 1] << 8)
            if u16 in _RELEVANT_SVC_UUIDS:
                if svc16 is None:
                    svc16 = {}
                svc16[u16] = bytes(mv[val_start + 2 : val_end])
                relevant = True
        elif ad_type == 0xFF and val_len >= 2:
            cid = mv[val_start] | (mv[val_start + 1] << 8)
            if cid in _RELEVANT_MFR_IDS:
                if mfr_data is None:
                    mfr_data = {}
                mfr_data[cid] = bytes(mv[val_start + 2 : val_end])
                relevant = True
        elif ad_type in (0x02, 0x03) and val_len >= 2:
            for off in range(0, val_len - 1, 2):
                u16 = mv[val_start + off] | (mv[val_start + off + 1] << 8)
                if u16 in _RELEVANT_LIST_UUIDS:
                    relevant = True
                    if uuids16 is None:
                        uuids16 = [u16]
                    elif u16 not in uuids16:
                        uuids16.append(u16)
                elif not require_relevant:
                    if uuids16 is None:
                        uuids16 = [u16]
                    elif u16 not in uuids16:
                        uuids16.append(u16)
        elif ad_type in (0x2A, 0x2B) and val_len >= 14:
            if mesh_pdus is None:
                mesh_pdus = []
            if mesh_beacons is None:
                mesh_beacons = []
            _classify_mesh_ad(ad_type, mv, val_start, val_end, mesh_pdus, mesh_beacons)
            relevant = True
        elif ad_type in (0x08, 0x09) and name_start < 0 and val_len > 0:
            name_start = val_start
            name_end = val_end

    if require_relevant and not relevant:
        return None, None, None, None, "", None, False

    local_name = (
        codecs.utf_8_decode(mv[name_start:name_end], "replace", True)[0].strip("\x00 ")
        if name_start >= 0
        else ""
    )
    return svc16, uuids16, mesh_pdus, mesh_beacons, local_name, mfr_data, relevant


def parse_raw_ble_adv(
    mac: str,
    rssi: int,
    raw_ad: bytes | memoryview,
    *,
    address_type: int = 0,
) -> ParsedBleAdv:
    """Parse Bluetooth Core Spec LTV AD structures from a raw advertisement payload."""
    mv = raw_ad if isinstance(raw_ad, memoryview) else memoryview(raw_ad)
    svc16, uuids16, mesh_pdus, mesh_beacons, local_name, mfr_data, _rel = _scan_ad_structures(
        mv, require_relevant=False
    )
    return ParsedBleAdv(
        mac=mac.strip().upper(),
        rssi=int(rssi),
        address_type=int(address_type),
        local_name=local_name,
        service_data_16=svc16 if svc16 is not None else _EMPTY_DICT,
        mesh_pdus=mesh_pdus if mesh_pdus is not None else [],
        mesh_beacons=mesh_beacons if mesh_beacons is not None else [],
        service_uuids_16=tuple(uuids16) if uuids16 is not None else (),
        manufacturer_data=mfr_data if mfr_data is not None else _EMPTY_DICT,
    )


def parse_raw_ble_adv_fast(
    address: int,
    rssi: int,
    raw_ad: bytes | memoryview,
    *,
    address_type: int = 0,
) -> ParsedBleAdv | None:
    """Single-pass LTV parser that rejects unrelated BLE ads without allocating containers."""
    mv = raw_ad if isinstance(raw_ad, memoryview) else memoryview(raw_ad)
    if not mv:
        return None
    svc16, uuids16, mesh_pdus, mesh_beacons, local_name, mfr_data, relevant = _scan_ad_structures(
        mv, require_relevant=True
    )
    if not relevant:
        return None
    addr_int = int(address)
    return ParsedBleAdv(
        mac=mac_int_to_str(addr_int),
        rssi=int(rssi),
        address_type=int(address_type),
        address=addr_int,
        local_name=local_name,
        service_data_16=svc16 if svc16 is not None else _EMPTY_DICT,
        mesh_pdus=mesh_pdus if mesh_pdus is not None else (),
        mesh_beacons=mesh_beacons if mesh_beacons is not None else (),
        service_uuids_16=tuple(uuids16) if uuids16 is not None else (),
        manufacturer_data=mfr_data if mfr_data is not None else _EMPTY_DICT,
    )


def parse_mesh_raw_ad(raw_ad: bytes | memoryview) -> tuple[list[bytes], list[bytes]]:
    """Extract only `0x2A` Mesh PDUs and `0x2B` Mesh Beacons from raw BLE AD bytes."""
    mv = raw_ad if isinstance(raw_ad, memoryview) else memoryview(raw_ad)
    mesh_pdus: list[bytes] = []
    mesh_beacons: list[bytes] = []
    pos = 0
    n = len(mv)
    while pos < n:
        length = mv[pos]
        pos += 1
        if length == 0 or pos + length > n:
            break
        ad_type = mv[pos]
        val_start = pos + 1
        val_end = pos + length
        pos = val_end
        if ad_type in (0x2A, 0x2B):
            _classify_mesh_ad(ad_type, mv, val_start, val_end, mesh_pdus, mesh_beacons)
    return mesh_pdus, mesh_beacons


@dataclass(frozen=True, slots=True)
class MiBeaconFrame:
    """Parsed 0xFE95 MiBeacon service-data frame."""

    version: int
    frame_ctrl: int
    pdid: int
    frame_cnt: int
    mac: str
    mac_le: bytes
    is_encrypted: bool
    has_object: bool
    is_mesh: bool
    payload: bytes
    rssi: int = -70
    pb_type: int = 0
    mesh_ver: int = 0
    is_unprov: bool = False
    is_registered: bool = False


@dataclass(frozen=True, slots=True)
class MiBeaconObject:
    """One decoded MiBeacon TLV object `(eid, edata)`."""

    eid: int
    edata: bytes


def parse_mibeacon(raw: bytes, rssi: int = -70, fallback_mac: str = "") -> MiBeaconFrame | None:
    """Parse raw Xiaomi `0xFE95` service data bytes into a `MiBeaconFrame`."""
    if not raw or len(raw) < 5 or len(raw) > 256:
        return None
    fctrl, pdid, frame_cnt = _ST_MIBEACON_HDR.unpack_from(raw, 0)
    version = (fctrl >> 12) & 0x0F
    is_encrypted = bool(fctrl & 0x0008)
    has_mac = bool(fctrl & 0x0010)
    has_cap = bool(fctrl & 0x0020)
    has_obj = bool(fctrl & 0x0040)
    is_mesh = bool(fctrl & 0x0080)
    is_registered = bool(fctrl & 0x0100)

    pos = 5
    mac = ""
    mac_le = b""
    if has_mac:
        if pos + 6 > len(raw):
            return None
        mac_le = raw[pos : pos + 6]
        mac = _mac_int_to_str_cached(int.from_bytes(mac_le, "little"))
        pos += 6
    elif fallback_mac:
        pair = _fallback_mac_pair(fallback_mac)
        if pair is None:
            return None
        mac, mac_le = pair
    else:
        return None

    if has_cap:
        if pos + 1 > len(raw):
            return None
        cap = raw[pos]
        pos += 1
        if ((cap >> 3) & 0x03) == 3:
            if pos + 2 > len(raw):
                return None
            pos += 2
        if version >= 4 and (cap & 0x20):
            if pos + 2 > len(raw):
                return None
            pos += 2

    end = len(raw)
    pb_type = 0
    mesh_ver = 0
    is_unprov = False
    if version == 5 and is_mesh and (end - pos) >= 2:
        mesh_info = _ST_U16_LE.unpack_from(raw, end - 2)[0]
        end -= 2
        pb_type = mesh_info & 0x0003
        mesh_ver = (mesh_info >> 4) & 0x000F
        if is_registered:
            is_unprov = False
        elif (mesh_info & 0xFFFC) == 0:
            is_unprov = True
        else:
            # Mesh state occupies bits 2..3; provisioned encrypted frames must not trigger unprovisioned alerts
            is_unprov = (not is_encrypted) and (((mesh_info >> 2) & 0x0003) == 0)

    rval = int(rssi)
    if rval >= 0 or rval < -127:
        rval = -75
    return MiBeaconFrame(
        version=version,
        frame_ctrl=fctrl,
        pdid=pdid,
        frame_cnt=frame_cnt,
        mac=mac,
        mac_le=mac_le,
        is_encrypted=is_encrypted,
        has_object=has_obj,
        is_mesh=is_mesh,
        payload=raw[pos:end],
        rssi=rval,
        pb_type=pb_type,
        mesh_ver=mesh_ver,
        is_unprov=is_unprov,
        is_registered=is_registered,
    )


def _u24_le(buf: bytes | memoryview, off: int = 0) -> int:
    return buf[off] | (buf[off + 1] << 8) | (buf[off + 2] << 16)


def _full_frame_cnt(low8: int, buf: bytes | memoryview, off: int) -> int:
    return low8 | (_u24_le(buf, off) << 8)


def extract_mibeacon_frame_counter(frame_or_raw: MiBeaconFrame | bytes | memoryview) -> int | None:
    """Extract full 8-bit or 32-bit MiBeacon frame counter BEFORE AES-CCM/CTR decryption."""
    if isinstance(frame_or_raw, MiBeaconFrame):
        frame = frame_or_raw
    else:
        parsed = parse_mibeacon(bytes(frame_or_raw), fallback_mac="00:00:00:00:00:00")
        if parsed is None:
            return None
        frame = parsed

    payload = frame.payload
    if not frame.has_object or not payload or not frame.is_encrypted:
        return frame.frame_cnt
    if frame.version >= 4:
        if len(payload) < 10:
            return None
        return _full_frame_cnt(frame.frame_cnt, payload, len(payload) - 7)
    if len(payload) < 7:
        return None
    return _full_frame_cnt(frame.frame_cnt, payload, len(payload) - 4)


@dataclass(slots=True)
class _CounterEntry:
    last_cnt: int = -1
    last_seen: float = 0.0
    max_cnt: int | None = None
    cnt_mask: int = 0
    reboot_cnt: int | None = None
    reboot_hits: int = 0
    auth_payloads: collections.deque[bytes] = field(default_factory=lambda: collections.deque(maxlen=16))
    passive_sig: int = -1
    passive_seen: float = 0.0


class MiBeaconCounterTracker:
    """Bounded LRU replay/dedup tracker isolating authenticated encrypted windows from passive BLE."""

    __slots__ = ("_auth_entries", "_max_entries", "_passive_entries", "_silence_s")

    def __init__(self, *, max_entries: int = 512, silence_s: float = _REBOOT_SILENCE_S) -> None:
        self._auth_entries: collections.OrderedDict[str, _CounterEntry] = collections.OrderedDict()
        self._passive_entries: collections.OrderedDict[str, _CounterEntry] = collections.OrderedDict()
        self._max_entries = max(16, int(max_entries))
        self._silence_s = float(silence_s)

    def _get_or_create(self, mac: str, *, auth: bool = False) -> tuple[_CounterEntry, bool]:
        store = self._auth_entries if auth else self._passive_entries
        st = store.get(mac)
        if st is not None:
            store.move_to_end(mac)
            return st, False
        st = _CounterEntry()
        store[mac] = st
        if len(store) > self._max_entries:
            store.popitem(last=False)
        return st, True

    def accept_passive(self, mac: str, sig: int, now: float, *, ttl_s: float = 25.0) -> bool:
        """Deduplicate multi-proxy passive BLE payloads without colliding with `0xFE95` counters."""
        norm_sig = sig & 0x7FFFFFFFFFFFFFFF
        st, created = self._get_or_create(mac, auth=False)
        if not created and st.passive_sig == norm_sig and 0.0 <= (now - st.passive_seen) < ttl_s:
            return False
        st.passive_sig = norm_sig
        st.passive_seen = now
        return True

    def should_decrypt(
        self,
        mac: str,
        cnt: int,
        now: float,
        *,
        strict_v4: bool,
        payload: bytes | None = None,
    ) -> bool:
        """Fast pre-decrypt check to skip AES-CCM/CTR on duplicate or replayed counters."""
        store = self._auth_entries if strict_v4 else self._passive_entries
        st = store.get(mac)
        if st is None:
            return True

        if not strict_v4:
            if st.last_cnt < 0:
                return True
            silence_elapsed = st.last_seen > 0.0 and (now - st.last_seen) >= self._silence_s
            return silence_elapsed or (st.last_cnt != cnt and ((cnt - st.last_cnt) & 0xFF) <= 192)

        if st.max_cnt is None:
            return True
        if payload is not None and st.reboot_cnt is None and payload in st.auth_payloads:
            return False

        cnt32 = cnt & 0xFFFFFFFF
        max32 = st.max_cnt & 0xFFFFFFFF
        fwd = (cnt32 - max32) & 0xFFFFFFFF
        if 1 <= fwd <= _U32_HALF:
            return True

        bwd = (max32 - cnt32) & 0xFFFFFFFF
        silence_elapsed = st.last_seen > 0.0 and (now - st.last_seen) >= self._silence_s
        if bwd < 64:
            if silence_elapsed and cnt32 in (0, 1):
                return True
            return not (st.cnt_mask & (1 << bwd))

        if silence_elapsed and (cnt32 < max32 or cnt32 in (0, 1)):
            return True
        if cnt32 < 0x0400 and bwd > 64:
            return st.reboot_cnt != cnt32
        return False

    def commit(
        self,
        mac: str,
        cnt: int,
        now: float,
        *,
        strict_v4: bool,
        payload: bytes | None = None,
    ) -> bool:
        """Verify and commit counter after decryption succeeds; returns False on duplicate/replay."""
        st, _created = self._get_or_create(mac, auth=bool(strict_v4))

        if not strict_v4:
            if st.last_cnt >= 0:
                silence_elapsed = st.last_seen > 0.0 and (now - st.last_seen) >= self._silence_s
                if not silence_elapsed and (st.last_cnt == cnt or ((cnt - st.last_cnt) & 0xFF) > 192):
                    return False
            st.last_cnt = cnt
            st.last_seen = now
            return True

        cnt32 = cnt & 0xFFFFFFFF
        if st.max_cnt is None:
            st.max_cnt = cnt32
            st.cnt_mask = 1
            st.last_cnt = cnt32
            st.last_seen = now
            st.reboot_cnt = None
            st.reboot_hits = 0
            if payload is not None:
                st.auth_payloads.append(payload)
            return True

        max32 = st.max_cnt & 0xFFFFFFFF
        fwd = (cnt32 - max32) & 0xFFFFFFFF
        if 1 <= fwd <= _U32_HALF:
            st.cnt_mask = ((st.cnt_mask << fwd) | 1) & _U64_MASK if fwd < 64 else 1
            st.max_cnt = cnt32
            st.last_cnt = cnt32
            st.last_seen = now
            st.reboot_cnt = None
            st.reboot_hits = 0
            if payload is not None:
                st.auth_payloads.append(payload)
            return True

        bwd = (max32 - cnt32) & 0xFFFFFFFF
        silence_elapsed = st.last_seen > 0.0 and (now - st.last_seen) >= self._silence_s
        if bwd < 64:
            if silence_elapsed and cnt32 in (0, 1):
                st.auth_payloads.clear()
                st.max_cnt = cnt32
                st.cnt_mask = 1
                st.last_cnt = cnt32
                st.last_seen = now
                st.reboot_cnt = None
                st.reboot_hits = 0
                if payload is not None:
                    st.auth_payloads.append(payload)
                return True
            if st.cnt_mask & (1 << bwd):
                return False
            st.cnt_mask |= 1 << bwd
            st.last_seen = now
            if payload is not None:
                st.auth_payloads.append(payload)
            return True

        reset_ok = False
        if silence_elapsed and (cnt32 < max32 or cnt32 in (0, 1)):
            reset_ok = True
        elif cnt32 < 0x0400 and bwd > 64:
            if st.reboot_cnt is not None and cnt32 > st.reboot_cnt:
                st.reboot_hits += 1
                st.reboot_cnt = cnt32
                if st.reboot_hits >= 2:
                    reset_ok = True
            else:
                st.reboot_cnt = cnt32
                st.reboot_hits = 1
        if not reset_ok:
            return False

        st.auth_payloads.clear()
        st.reboot_cnt = None
        st.reboot_hits = 0
        st.max_cnt = cnt32
        st.cnt_mask = 1
        st.last_cnt = cnt32
        st.last_seen = now
        if payload is not None:
            st.auth_payloads.append(payload)
        return True

    def discard(self, mac: str) -> None:
        self._auth_entries.pop(mac, None)
        self._passive_entries.pop(mac, None)

    def clear(self) -> None:
        self._auth_entries.clear()
        self._passive_entries.clear()


def is_placeholder_beaconkey(raw: str | bytes | bytearray | memoryview | None) -> bool:
    """Return True if `raw` is a known Xiaomi Cloud all-zero or all-F placeholder beaconkey."""
    return _pc.is_placeholder_beaconkey(raw)


def decrypt_mibeacon(frame: MiBeaconFrame, beaconkey: bytes) -> tuple[bytes, int] | None:
    """Decrypt MiBeacon v2-v5 payload. Returns `(plaintext, full_frame_cnt)` or None."""
    payload = frame.payload
    if not frame.has_object or not payload:
        return b"", frame.frame_cnt
    if not frame.is_encrypted:
        return payload, frame.frame_cnt
    if len(beaconkey) not in (12, 16) or is_placeholder_beaconkey(beaconkey):
        return None
    mod = _mb_crypto()
    if mod is None:
        return None

    if frame.version >= 4:
        if len(payload) < 10 or len(beaconkey) != 16:
            return None
        ext_off = len(payload) - 7
        mv = memoryview(payload)
        full_cnt = _full_frame_cnt(frame.frame_cnt, payload, ext_off)
        nonce = _pc.build_mibeacon_v4_nonce(
            frame.mac_le,
            frame.pdid,
            frame.frame_cnt,
            payload[ext_off],
            payload[ext_off + 1],
            payload[ext_off + 2],
        )
        ccm = _aesccm_v4(beaconkey)
        if ccm is None:
            return None
        ct_tag = bytearray(ext_off + 4)
        ct_tag[:ext_off] = mv[:ext_off]
        ct_tag[ext_off:] = mv[-4:]
        try:
            plain = ccm.decrypt(nonce, ct_tag, b"\x11")
            return plain, full_cnt
        except Exception:
            return None

    # MiBeacon v2/v3: 4-byte trailer = 3B ext_cnt + 1B truncated MIC, AES-128-CTR stream
    if len(payload) < 7:
        return None
    aes_algo = _aes_algo_v2(beaconkey)
    if aes_algo is None:
        return None
    try:
        _aesccm, cipher_cls, _algorithms, modes = mod
        ext_off = len(payload) - 4
        mv = memoryview(payload)
        ext = payload[ext_off : ext_off + 3]
        full_cnt = _full_frame_cnt(frame.frame_cnt, payload, ext_off)
        iv = (
            b"\x01"
            + _pc.build_mibeacon_v2_nonce(
                frame.frame_ctrl,
                frame.pdid,
                frame.frame_cnt,
                ext[0],
                ext[1],
                ext[2],
                frame.mac_le,
            )
            + b"\x00\x01"
        )
        dec_ctx = cipher_cls(aes_algo, modes.CTR(iv)).decryptor()
        plain = dec_ctx.update(mv[:ext_off]) + dec_ctx.finalize()
        pos = 0
        objs_ok = 0
        while pos + 3 <= len(plain):
            _eid, elen = _ST_TLV_HDR.unpack_from(plain, pos)
            pos += 3 + elen
            objs_ok += 1
        if objs_ok == 0 or pos != len(plain):
            return None
        return plain, full_cnt
    except Exception:
        return None


def parse_mibeacon_objects(plaintext: bytes) -> list[MiBeaconObject]:
    """Decode TLV objects `[eid:u16le][len:u8][data:len]` from decrypted payload."""
    return [
        MiBeaconObject(eid=eid, edata=data)
        for eid, data in _pc.parse_mibeacon_objects(plaintext, stop_on_zero_len=False)
    ]


def _emit_temp(out: list[_EID_ITEM], raw_temp: float, *, ndigits: int = 1) -> None:
    if math.isfinite(raw_temp):
        temp = round(raw_temp, ndigits)
        if -60.0 <= temp <= 125.0:
            out.append(("temperature", temp, "sensor", _META_TEMP))


def _emit_hum(out: list[_EID_ITEM], raw_hum: float, *, ndigits: int = 1) -> None:
    if math.isfinite(raw_hum):
        hum = round(raw_hum, ndigits) if ndigits > 0 else raw_hum
        if 0.0 <= hum <= 100.0:
            out.append(("humidity", hum, "sensor", _META_HUM))


def _emit_bat(out: list[_EID_ITEM], val: int) -> None:
    out.append(("battery", min(100, max(0, int(val))), "sensor", _META_BAT))


def _emit_lux(out: list[_EID_ITEM], raw_lux: float, *, ndigits: int = 1) -> None:
    if math.isfinite(raw_lux):
        lux = round(raw_lux, ndigits) if ndigits > 0 else raw_lux
        if 0.0 <= lux <= 200000.0:
            out.append(("illuminance", lux, "sensor", _META_LUX))


def _emit_pressure(out: list[_EID_ITEM], raw_hpa: float, *, ndigits: int = 1) -> None:
    if math.isfinite(raw_hpa):
        p = round(raw_hpa, ndigits)
        if 200.0 <= p <= 1200.0:
            out.append(("pressure", p, "sensor", _META_PRESSURE))


def _emit_voltage_mv(out: list[_EID_ITEM], raw_mv: int) -> None:
    if 0 < raw_mv <= 65000:
        out.append(("voltage", round(raw_mv / 1000.0, 3), "sensor", _META_VOLTAGE))


def _eid_temp_i16(edata: bytes | memoryview, out: list[_EID_ITEM]) -> None:
    if len(edata) >= 2:
        _emit_temp(out, _ST_I16_LE.unpack_from(edata, 0)[0] / 10.0)


def _eid_temp_f32(edata: bytes | memoryview, out: list[_EID_ITEM]) -> None:
    if len(edata) >= 4:
        _emit_temp(out, _ST_F32_LE.unpack_from(edata, 0)[0])


def _eid_body_temp_000a(edata: bytes | memoryview, out: list[_EID_ITEM]) -> None:
    if len(edata) >= 2:
        _emit_temp(out, _ST_I16_LE.unpack_from(edata, 0)[0] / 100.0, ndigits=2)


def _eid_body_temp_2000(edata: bytes | memoryview, out: list[_EID_ITEM]) -> None:
    if len(edata) >= 5:
        temp1, temp2, bat = _ST_TTB_2000.unpack_from(edata, 0)
        try:
            body_temp = (
                3.71934e-11 * math.exp(0.69314 * temp1 / 100.0)
                - 1.02801e-8 * math.exp(0.53871 * temp2 / 100.0)
                + 36.413
            )
        except OverflowError:
            body_temp = float("nan")
        if math.isfinite(body_temp) and 20.0 <= body_temp <= 50.0:
            out.append(("temperature", round(body_temp, 2), "sensor", _META_TEMP))
        _emit_bat(out, bat)


def _eid_hum_u16(edata: bytes | memoryview, out: list[_EID_ITEM]) -> None:
    if len(edata) >= 2:
        _emit_hum(out, _ST_U16_LE.unpack_from(edata, 0)[0] / 10.0)


def _eid_hum_u8_or_f32(edata: bytes | memoryview, out: list[_EID_ITEM]) -> None:
    n = len(edata)
    if n == 1:
        _emit_hum(out, float(edata[0]), ndigits=0)
    elif n == 4:
        _emit_hum(out, _ST_F32_LE.unpack_from(edata, 0)[0])


def _eid_hum_f32(edata: bytes | memoryview, out: list[_EID_ITEM]) -> None:
    if len(edata) >= 4:
        _emit_hum(out, _ST_F32_LE.unpack_from(edata, 0)[0])


def _eid_temp_hum(edata: bytes | memoryview, out: list[_EID_ITEM]) -> None:
    if len(edata) >= 4:
        temp_i, hum_raw = _ST_TEMP_HUM.unpack_from(edata, 0)
        _emit_temp(out, temp_i / 10.0)
        _emit_hum(out, hum_raw / 10.0)


def _eid_bat(edata: bytes | memoryview, out: list[_EID_ITEM]) -> None:
    if edata:
        _emit_bat(out, edata[0])


def _eid_lux_u24(edata: bytes | memoryview, out: list[_EID_ITEM]) -> None:
    if len(edata) >= 3:
        out.append(("illuminance", _u24_le(edata, 0), "sensor", _META_LUX))


def _eid_light(edata: bytes | memoryview, out: list[_EID_ITEM]) -> None:
    if edata:
        out.append(("light", "ON" if edata[0] != 0 else "OFF", "binary_sensor", _META_LIGHT))


def _eid_lux_f32(edata: bytes | memoryview, out: list[_EID_ITEM]) -> None:
    if len(edata) >= 4:
        _emit_lux(out, _ST_F32_LE.unpack_from(edata, 0)[0])


def _eid_soil_moisture(edata: bytes | memoryview, out: list[_EID_ITEM]) -> None:
    if edata and 0 <= edata[0] <= 100:
        out.append(("soil_moisture", edata[0], "sensor", _META_SOIL_MOISTURE))


def _eid_conductivity(edata: bytes | memoryview, out: list[_EID_ITEM]) -> None:
    if len(edata) >= 2:
        out.append(("conductivity", _ST_U16_LE.unpack_from(edata, 0)[0], "sensor", _META_CONDUCTIVITY))


def _eid_formaldehyde(edata: bytes | memoryview, out: list[_EID_ITEM]) -> None:
    if len(edata) >= 2:
        val = round(_ST_U16_LE.unpack_from(edata, 0)[0] / 100.0, 2)
        out.append(("formaldehyde", val, "sensor", _META_FORMALDEHYDE))


def _eid_kettle_1005(edata: bytes | memoryview, out: list[_EID_ITEM]) -> None:
    if len(edata) >= 2:
        out.append(("power_switch", "ON" if edata[0] != 0 else "OFF", "binary_sensor", _META_POWER_BIN))
        _emit_temp(out, float(edata[1]), ndigits=0)


def _eid_power_switch(edata: bytes | memoryview, out: list[_EID_ITEM]) -> None:
    if edata:
        out.append(("power_switch", "ON" if edata[0] != 0 else "OFF", "binary_sensor", _META_POWER_BIN))


def _eid_consumable(edata: bytes | memoryview, out: list[_EID_ITEM]) -> None:
    if edata:
        out.append(("consumable", min(100, int(edata[0])), "sensor", _META_PERCENT))


def _eid_toothbrush_0010(edata: bytes | memoryview, out: list[_EID_ITEM]) -> None:
    if not edata:
        return
    state = edata[0]
    if state == 0:
        out.append(("toothbrush", "ON", "binary_sensor", _META_TOOTHBRUSH))
        if len(edata) >= 2:
            out.append(("toothbrush_counter", edata[1], "sensor", _META_COUNTER))
    elif state == 1:
        out.append(("toothbrush", "OFF", "binary_sensor", _META_TOOTHBRUSH))
        if len(edata) >= 2:
            out.append(("toothbrush_score", edata[1], "sensor", _META_SCORE))


def _eid_toothbrush_3003(edata: bytes | memoryview, out: list[_EID_ITEM]) -> None:
    if not edata:
        return
    state = edata[0]
    if state == 0:
        out.append(("toothbrush", "ON", "binary_sensor", _META_TOOTHBRUSH))
    elif state == 1:
        out.append(("toothbrush", "OFF", "binary_sensor", _META_TOOTHBRUSH))
    else:
        return
    if len(edata) >= 6:
        out.append(("toothbrush_score", edata[5], "sensor", _META_SCORE))


def _eid_charging_state(edata: bytes | memoryview, out: list[_EID_ITEM]) -> None:
    if edata and (lbl := _CHARGING_STATES.get(edata[0])) is not None:
        out.append(("charging_state", lbl, "sensor", _META_CHARGING))


def _eid_s400_scale(edata: bytes | memoryview, out: list[_EID_ITEM]) -> None:
    if len(edata) < 5:
        return
    packed = _ST_U32_LE.unpack_from(edata, 1)[0]
    if not packed:
        return
    mass = packed & 0x7FF
    hr = (packed >> 11) & 0x7F
    imp = packed >> 18
    if mass != 0:
        out.append(("weight", round(mass / 10.0, 1), "sensor", _META_WEIGHT))
    if 0 < hr < 127:
        out.append(("heart_rate", hr + 50, "sensor", _META_HEART_RATE))
    if imp != 0:
        out.append(("impedance", round(imp / 10.0, 1), "sensor", _META_IMPEDANCE))


def _eid_door_1019(edata: bytes | memoryview, out: list[_EID_ITEM]) -> None:
    if not edata:
        return
    code = edata[0]
    if code == 0:
        out.append(("opening", "ON", "binary_sensor", _META_DOOR))
    elif code == 1:
        out.append(("opening", "OFF", "binary_sensor", _META_DOOR))
        out.append(("door_left_open", "OFF", "binary_sensor", _META_PROBLEM))
    elif code == 2:
        out.append(("opening", "ON", "binary_sensor", _META_DOOR))
        out.append(("door_left_open", "ON", "binary_sensor", _META_PROBLEM))


def _eid_door_4804(edata: bytes | memoryview, out: list[_EID_ITEM]) -> None:
    if not edata:
        return
    code = edata[0]
    if code == 1:
        out.append(("opening", "ON", "binary_sensor", _META_DOOR))
    elif code == 2:
        out.append(("opening", "OFF", "binary_sensor", _META_DOOR))
        out.append(("door_left_open", "OFF", "binary_sensor", _META_PROBLEM))
        out.append(("tamper", "OFF", "binary_sensor", _META_TAMPER))


def _eid_door_480c(edata: bytes | memoryview, out: list[_EID_ITEM]) -> None:
    if not edata:
        return
    code = edata[0]
    if code in (0, 1):
        out.append(("opening", "ON" if code == 0 else "OFF", "binary_sensor", _META_DOOR))


def _eid_door_tamper(edata: bytes | memoryview, out: list[_EID_ITEM]) -> None:
    if edata and edata[0] == 1:
        out.append(("opening", "ON", "binary_sensor", _META_DOOR))
        out.append(("tamper", "ON", "binary_sensor", _META_TAMPER))


def _eid_door_left_open(edata: bytes | memoryview, out: list[_EID_ITEM]) -> None:
    if edata and edata[0] == 1:
        out.append(("opening", "ON", "binary_sensor", _META_DOOR))
        out.append(("door_left_open", "ON", "binary_sensor", _META_PROBLEM))


def _eid_lock_key(edata: bytes | memoryview, out: list[_EID_ITEM]) -> None:
    if len(edata) < 5:
        return
    res = edata[4]
    if res == 0x00:
        out.append(("lock_key_id", _ST_U32_LE.unpack_from(edata, 0)[0], "sensor", _META_LOCK_INFO))
        out.append(("lock_method", 1, "sensor", _META_LOCK_INFO))
    elif res >= 2 and (res_name := _FINGERPRINT_RESULTS.get(res)) is not None:
        out.append(("fingerprint_result", res_name, "sensor", _META_LOCK_INFO))


def _eid_lock_door_0007(edata: bytes | memoryview, out: list[_EID_ITEM]) -> None:
    if not edata:
        return
    code = edata[0]
    if code == 0x00:
        out.append(("opening", "ON", "binary_sensor", _META_DOOR))
        out.append(("door_stuck", "OFF", "binary_sensor", _META_PROBLEM))
        out.append(("knock", "OFF", "binary_sensor", _META_VIBRATION))
    elif code == 0x01:
        out.append(("opening", "OFF", "binary_sensor", _META_DOOR))
        out.append(("door_stuck", "OFF", "binary_sensor", _META_PROBLEM))
    elif code == 0x02:
        out.append(("opening", "ON", "binary_sensor", _META_DOOR))
        out.append(("door_left_open", "ON", "binary_sensor", _META_PROBLEM))
    elif code == 0x03:
        out.append(("knock", "ON", "binary_sensor", _META_VIBRATION))
    elif code == 0x04:
        out.append(("tamper", "ON", "binary_sensor", _META_TAMPER))
    elif code == 0x05:
        out.append(("door_stuck", "ON", "binary_sensor", _META_PROBLEM))


def _eid_lock_armed(edata: bytes | memoryview, out: list[_EID_ITEM]) -> None:
    if edata:
        out.append(("armed", "ON" if edata[0] == 0 else "OFF", "binary_sensor", _META_LOCK_INFO))


def _eid_lock_event(edata: bytes | memoryview, out: list[_EID_ITEM]) -> None:
    if len(edata) < 9:
        return
    action = edata[0] & 0x0F
    method = (edata[0] >> 4) & 0x0F
    key_id = _ST_U32_LE.unpack_from(edata, 1)[0]
    out.append(("lock_action", action, "sensor", _META_LOCK_INFO))
    out.append(("lock_method", method, "sensor", _META_LOCK_INFO))
    out.append(("lock_key_id", key_id, "sensor", _META_LOCK_INFO))
    if (act_name := _LOCK_ACTIONS.get(action)) is not None:
        out.append(("lock_action_name", act_name, "sensor", _META_LOCK_INFO))
    if (method_name := _LOCK_METHODS.get(method)) is not None:
        out.append(("lock_method_name", method_name, "sensor", _META_LOCK_INFO))
    if action in (0x00, 0x04):
        out.append(("locked", "OFF", "binary_sensor", _META_LOCK))
    elif action in (0x01, 0x02, 0x05, 0x06, 0x07, 0x08):
        out.append(("locked", "ON", "binary_sensor", _META_LOCK))


def _eid_locked(edata: bytes | memoryview, out: list[_EID_ITEM]) -> None:
    if edata:
        out.append(("locked", "ON" if (edata[0] & 0x01) else "OFF", "binary_sensor", _META_LOCK))


def _is_xiaomi_v2_lock_model(model: str) -> bool:
    m = model.strip().lower()
    return m.startswith("xiaomi.lock.") and not m.startswith("xiaomi.lock.4cs")


def _is_loock_lock_model(model: str) -> bool:
    return model.strip().lower().startswith("loock.lock.")


def _emit_miot_lock_fields(
    out: list[_EID_ITEM],
    action: int,
    method: int,
    position: int,
    op_id: int,
    *,
    schema: str = "std",
) -> None:
    pos_name = _MIOT_LOCK_POSITIONS.get(position)
    if schema == "v2":
        act_table = _MIOT_LOCK_V2_ACTIONS
        method_table = _MIOT_LOCK_V2_METHODS
        lock_actions = (1, 3)
        away_pair = (7, 8)
    elif schema == "4cs":
        act_table = _MIOT_LOCK_4CS_ACTIONS
        method_table = _MIOT_LOCK_4CS_METHODS
        lock_actions = (1, 3, 4)
        away_pair = (7, 8)
    else:
        act_table = _MIOT_LOCK_STD_ACTIONS
        method_table = _MIOT_LOCK_STD_METHODS
        lock_actions = (1, 3, 4)
        away_pair = (8, 9)

    act_name = act_table.get(action)
    if action == 2:
        if pos_name == "outdoor":
            act_name = "unlock_outside"
        elif pos_name == "indoor":
            act_name = "unlock_inside"
    method_name = method_table.get(method)

    out.append(("lock_action", act_name if act_name is not None else action, "sensor", _META_LOCK_INFO))
    out.append(("lock_method", method_name if method_name is not None else method, "sensor", _META_LOCK_INFO))
    out.append(("lock_key_id", op_id, "sensor", _META_LOCK_INFO))
    if act_name is not None:
        out.append(("lock_action_name", act_name, "sensor", _META_LOCK_INFO))
        out.append(("action", act_name, "sensor", _META_ACTION))
    if method_name is not None:
        out.append(("lock_method_name", method_name, "sensor", _META_LOCK_INFO))
    if pos_name is not None:
        out.append(("lock_position", pos_name, "sensor", _META_LOCK_INFO))

    if action == 2:
        out.append(("locked", "OFF", "binary_sensor", _META_LOCK))
    elif action in lock_actions:
        out.append(("locked", "ON", "binary_sensor", _META_LOCK))
    if action == away_pair[0]:
        out.append(("armed", "ON", "binary_sensor", _META_LOCK_INFO))
    elif action == away_pair[1]:
        out.append(("armed", "OFF", "binary_sensor", _META_LOCK_INFO))


def _eid_miot_lock_event(
    edata: bytes | memoryview,
    out: list[_EID_ITEM],
    model: str = "",
) -> None:
    """Decode MIoT-Spec BLE lock event (`0x4A14` = `2.e.1020`, >=9 bytes)."""
    if len(edata) < 9:
        return
    m_low = model.strip().lower()
    schema_b = "4cs" if m_low.startswith("xiaomi.lock.4cs") else "std"
    act_b = _MIOT_LOCK_4CS_ACTIONS if schema_b == "4cs" else _MIOT_LOCK_STD_ACTIONS
    method_b = _MIOT_LOCK_4CS_METHODS if schema_b == "4cs" else _MIOT_LOCK_STD_METHODS

    # Candidate tuple: (ts, action, method, pos, op_id, schema, act_tbl, method_tbl)
    cand_a = (
        _ST_U32_LE.unpack_from(edata, 2)[0],
        edata[6],
        edata[7],
        edata[8],
        _ST_U16_LE.unpack_from(edata, 0)[0],
        "std",
        _MIOT_LOCK_STD_ACTIONS,
        _MIOT_LOCK_STD_METHODS,
    )
    cand_c = (
        _ST_U32_LE.unpack_from(edata, 3)[0],
        edata[8],
        edata[0],
        edata[7],
        _ST_U16_LE.unpack_from(edata, 1)[0],
        "v2",
        _MIOT_LOCK_V2_ACTIONS,
        _MIOT_LOCK_V2_METHODS,
    )
    cand_b = (
        _ST_U32_LE.unpack_from(edata, 5)[0],
        edata[2],
        edata[1],
        edata[0],
        _ST_U16_LE.unpack_from(edata, 3)[0],
        schema_b,
        act_b,
        method_b,
    )

    if _is_xiaomi_v2_lock_model(m_low):
        ordered = (cand_c, cand_a, cand_b)
    elif _is_loock_lock_model(m_low) or m_low.startswith("xiaomi.lock.4cs"):
        ordered = (cand_b, cand_a, cand_c)
    else:
        ordered = (cand_a, cand_c, cand_b)

    scored = [
        (
            _MIOT_TS_MIN <= ts <= _MIOT_TS_MAX,
            action in act_tbl and method in method_tbl and pos in _MIOT_LOCK_POSITIONS,
            action,
            method,
            pos,
            op_id,
            schema,
        )
        for ts, action, method, pos, op_id, schema, act_tbl, method_tbl in ordered
    ]

    for need_ts, need_enums in ((True, True), (True, False), (False, True)):
        for ts_ok, enums_ok, action, method, pos, op_id, schema in scored:
            if (not need_ts or ts_ok) and (not need_enums or enums_ok):
                _emit_miot_lock_fields(out, action, method, pos, op_id, schema=schema)
                return


def _eid_miot_lock_event_3(
    edata: bytes | memoryview,
    out: list[_EID_ITEM],
    model: str = "",
) -> None:
    """Decode service-3 MIoT lock event (`0x4E14` = `3.e.1020`, `<HBBBI`, e.g. `oms.lock.dl01`)."""
    if len(edata) < 9:
        return
    ts_d = _ST_U32_LE.unpack_from(edata, 5)[0]
    if (
        _MIOT_TS_MIN <= ts_d <= _MIOT_TS_MAX
        and edata[2] in _MIOT_LOCK_STD_METHODS
        and edata[3] in _MIOT_LOCK_STD_ACTIONS
        and edata[4] in _MIOT_LOCK_POSITIONS
    ):
        op_id = _ST_U16_LE.unpack_from(edata, 0)[0]
        _emit_miot_lock_fields(out, edata[3], edata[2], edata[4], op_id, schema="std")
        return
    _eid_miot_lock_event(edata, out, model)


def _eid_miot_lock_exception(
    edata: bytes | memoryview,
    out: list[_EID_ITEM],
    model: str = "",
    *,
    is_service_3: bool = False,
) -> None:
    """Decode MIoT-Spec BLE lock exception (`0x4A07` = `2.e.1007`, `0x4E07` = `3.e.1007`, >=5 bytes)."""
    if len(edata) < 5:
        return
    ts_after = _ST_U32_LE.unpack_from(edata, 1)[0]
    ts_before = _ST_U32_LE.unpack_from(edata, 0)[0]
    is_v2 = (not is_service_3) and _is_xiaomi_v2_lock_model(model)

    layout = ""
    err_id = 0
    if _MIOT_TS_MIN <= ts_after <= _MIOT_TS_MAX:
        err_id, layout = edata[0], "bi"
    elif _MIOT_TS_MIN <= ts_before <= _MIOT_TS_MAX:
        err_id, layout = edata[4], "ib"
    else:
        cand_table = _MIOT_LOCK_V2_ERRORS if is_v2 else _MIOT_LOCK_STD_ERRORS
        prefer_bi = is_v2 or is_service_3
        bi_ok = edata[0] in cand_table
        ib_ok = edata[4] in _MIOT_LOCK_STD_ERRORS
        if prefer_bi and bi_ok:
            err_id, layout = edata[0], "bi"
        elif ib_ok and not bi_ok:
            err_id, layout = edata[4], "ib"
        elif bi_ok and not ib_ok:
            err_id, layout = edata[0], "bi"
        elif ib_ok:
            err_id, layout = edata[4], "ib"
        else:
            return

    if is_service_3:
        err_table = _MIOT_LOCK_OMS_ERRORS
        tamper_ids = (9,)
        bat_ids = (19, 20)
        left_open_ids = (24,)
        ajar_ids = (23,)
        closed_after_ajar_ids: tuple[int, ...] = ()
    elif layout == "bi" and is_v2:
        err_table = _MIOT_LOCK_V2_ERRORS
        tamper_ids = (2,)
        bat_ids = (4, 5, 14, 15)
        left_open_ids = (9,)
        ajar_ids = (7, 11)
        closed_after_ajar_ids = (10,)
    else:
        err_table = _MIOT_LOCK_STD_ERRORS
        tamper_ids = (9, 25)
        bat_ids = (19, 20, 21, 22, 26, 27, 28, 29, 34)
        left_open_ids = (23,)
        ajar_ids = (24,)
        closed_after_ajar_ids = ()

    err_name = err_table.get(err_id, f"error_{err_id}")
    out.append(("lock_error", err_name, "sensor", _META_LOCK_INFO))
    out.append(("action", err_name, "sensor", _META_ACTION))
    if err_id in tamper_ids:
        out.append(("tamper", "ON", "binary_sensor", _META_TAMPER))
    elif err_id in bat_ids:
        out.append(("battery_low", "ON", "binary_sensor", _META_BAT_LOW))
    elif err_id in left_open_ids:
        out.append(("opening", "ON", "binary_sensor", _META_DOOR))
        out.append(("door_left_open", "ON", "binary_sensor", _META_PROBLEM))
    elif err_id in ajar_ids:
        out.append(("opening", "ON", "binary_sensor", _META_DOOR))
        out.append(("door_stuck", "ON", "binary_sensor", _META_PROBLEM))
    elif err_id in closed_after_ajar_ids:
        out.append(("opening", "OFF", "binary_sensor", _META_DOOR))
        out.append(("door_stuck", "OFF", "binary_sensor", _META_PROBLEM))


def _eid_miot_lock_exception_3(
    edata: bytes | memoryview,
    out: list[_EID_ITEM],
    model: str = "",
) -> None:
    _eid_miot_lock_exception(edata, out, model, is_service_3=True)


def _eid_miot_door_state(
    edata: bytes | memoryview,
    out: list[_EID_ITEM],
    model: str = "",
) -> None:
    """Decode MIoT-Spec BLE door state (`0x4C15` = `3.p.1021`, `0x5015` = `4.p.1021`, uint8)."""
    if not edata:
        return
    code = edata[0]
    loock = _is_loock_lock_model(model)
    v2 = _is_xiaomi_v2_lock_model(model)

    if code in (1, 16, 17, 24, 28, 33, 49) or (code == 20 and loock):
        out.append(("opening", "OFF", "binary_sensor", _META_DOOR))
        out.append(("locked", "ON", "binary_sensor", _META_LOCK))
        out.append(("door_left_open", "OFF", "binary_sensor", _META_PROBLEM))
        out.append(("door_stuck", "OFF", "binary_sensor", _META_PROBLEM))
    elif code in (2, 18, 32, 34, 40, 44, 50) or (code == 36 and loock):
        out.append(("opening", "ON", "binary_sensor", _META_DOOR))
        out.append(("locked", "OFF", "binary_sensor", _META_LOCK))
        out.append(("door_left_open", "OFF", "binary_sensor", _META_PROBLEM))
        out.append(("door_stuck", "OFF", "binary_sensor", _META_PROBLEM))
    elif code in (19, 35, 51) or (code == 3 and v2):
        out.append(("opening", "OFF", "binary_sensor", _META_DOOR))
        out.append(("door_left_open", "OFF", "binary_sensor", _META_PROBLEM))
        out.append(("door_stuck", "OFF", "binary_sensor", _META_PROBLEM))
    elif code in (5, 21, 37, 48, 53, 56, 60) or (code == 3 and not v2) or (code == 52 and loock):
        out.append(("opening", "ON", "binary_sensor", _META_DOOR))
        out.append(("door_left_open", "ON", "binary_sensor", _META_PROBLEM))
    elif code in (4, 6, 20, 22, 36, 38, 52, 54, 64, 68, 72, 76):
        out.append(("opening", "ON", "binary_sensor", _META_DOOR))
        out.append(("door_stuck", "ON", "binary_sensor", _META_PROBLEM))


def _eid_miot_doorbell(edata: bytes | memoryview, out: list[_EID_ITEM]) -> None:
    """Decode MIoT-Spec BLE doorbell ring event (`0x5606` / `0x5A06` / `0x5E06`)."""
    del edata
    out.append(("action", "doorbell", "sensor", _META_ACTION))


def _eid_battery_low(edata: bytes | memoryview, out: list[_EID_ITEM]) -> None:
    """Decode MIoT-Spec BLE low battery event (`0x5201` / `0x5601` / `0x5A01` / `0x5E01`)."""
    del edata
    out.append(("battery_low", "ON", "binary_sensor", _META_BAT_LOW))


def _unpack_uint_le_strict(edata: bytes | memoryview) -> int | None:
    n = len(edata)
    if n == 4:
        return _ST_U32_LE.unpack_from(edata, 0)[0]
    if n == 2:
        return _ST_U16_LE.unpack_from(edata, 0)[0]
    if n == 1:
        return edata[0]
    return None


def _eid_no_motion_minutes(edata: bytes | memoryview, out: list[_EID_ITEM]) -> None:
    """Decode no-motion / no-one duration in minutes (`0x4835` = `2.p.1053`, `0x4852` = `2.p.1082`)."""
    mins = _unpack_uint_le_strict(edata)
    if mins is None or mins > 100_000:
        return
    out.append(("no_motion_seconds", mins * 60, "sensor", _META_DUR))
    out.append(("occupancy", "OFF" if mins > 0 else "ON", "binary_sensor", _META_OCC))


def _eid_has_someone_minutes(edata: bytes | memoryview, out: list[_EID_ITEM]) -> None:
    """Decode has-someone duration in minutes (`0x4851` = `2.p.1081`)."""
    mins = _unpack_uint_le_strict(edata)
    if mins is None or mins > 100_000:
        return
    out.append(("has_someone_seconds", mins * 60, "sensor", _META_DUR))
    if mins > 0:
        out.append(("occupancy", "ON", "binary_sensor", _META_OCC))


def _eid_device_reset(edata: bytes | memoryview, out: list[_EID_ITEM]) -> None:
    """Decode MIoT-Spec BLE device reset event (`0x4A1C` = `2.e.1028`)."""
    del edata
    out.append(("action", "device_reset", "sensor", _META_ACTION))


def _eid_es5b_custom_event(edata: bytes | memoryview, out: list[_EID_ITEM]) -> None:
    """Decode Linptech ES5B customized event (`0x5661` = `5.e.1097`)."""
    if not edata:
        return
    code = edata[0]
    name = _ES5B_CUSTOM_EVENTS.get(code, f"custom_event_{code}")
    out.append(("action", name, "sensor", _META_ACTION))


def _eid_radar_zones(edata: bytes | memoryview, out: list[_EID_ITEM]) -> None:
    if not edata:
        return
    mask = edata[0]
    out.append(("occupancy", "ON" if mask > 0 else "OFF", "binary_sensor", _META_OCC))
    out.append(("occupancy_zones_mask", mask, "sensor", _META_ZONES))
    if mask > 0:
        low_bit = (mask & -mask).bit_length() - 1
        out.append(("occupancy_distance_m", round((low_bit + 1) * 0.75, 2), "sensor", _META_DIST))


def _eid_occ_u8(edata: bytes | memoryview, out: list[_EID_ITEM]) -> None:
    if edata:
        out.append(("occupancy", "ON" if edata[0] > 0 else "OFF", "binary_sensor", _META_OCC))


def _eid_occ_off(edata: bytes | memoryview, out: list[_EID_ITEM]) -> None:
    out.append(("occupancy", "OFF", "binary_sensor", _META_OCC))


def _eid_occ_close(edata: bytes | memoryview, out: list[_EID_ITEM]) -> None:
    if edata:
        out.append(("occupancy_close_range", "ON" if edata[0] > 0 else "OFF", "binary_sensor", _META_OCC))


def _eid_co2(edata: bytes | memoryview, out: list[_EID_ITEM]) -> None:
    if len(edata) >= 2:
        co2 = _ST_U16_LE.unpack_from(edata, 0)[0]
        if 200 <= co2 <= 10000:
            out.append(("co2", co2, "sensor", _META_CO2))


def _eid_4a08(edata: bytes | memoryview, out: list[_EID_ITEM]) -> None:
    n = len(edata)
    if n >= 4:
        # 4B f32 lux implies occupancy=ON
        out.append(("occupancy", "ON", "binary_sensor", _META_OCC))
        _emit_lux(out, _ST_F32_LE.unpack_from(edata, 0)[0])
    elif n >= 1:
        out.append(("occupancy", "ON" if edata[0] != 0 else "OFF", "binary_sensor", _META_OCC))


def _eid_0003(edata: bytes | memoryview, out: list[_EID_ITEM]) -> None:
    out.append(("occupancy", "ON", "binary_sensor", _META_OCC))


def _eid_000f(edata: bytes | memoryview, out: list[_EID_ITEM]) -> None:
    if len(edata) >= 3:
        # 3B u24 lux implies occupancy=ON even at 0 lx
        out.append(("occupancy", "ON", "binary_sensor", _META_OCC))
        out.append(("illuminance", _u24_le(edata, 0), "sensor", _META_LUX))


def _eid_100f(edata: bytes | memoryview, out: list[_EID_ITEM]) -> None:
    n = len(edata)
    if n >= 4:
        out.append(("occupancy", "ON" if edata[0] != 0 else "OFF", "binary_sensor", _META_OCC))
        out.append(("illuminance", _u24_le(edata, 1), "sensor", _META_LUX))
    elif n == 1 and edata[0] in (0, 1):
        out.append(("door", "ON" if edata[0] == 0 else "OFF", "binary_sensor", _META_DOOR))


def _eid_no_motion_4818(edata: bytes | memoryview, out: list[_EID_ITEM]) -> None:
    if len(edata) >= 2:
        idle_s = _ST_U32_LE.unpack_from(edata, 0)[0] if len(edata) >= 4 else _ST_U16_LE.unpack_from(edata, 0)[0]
        out.append(("no_motion_seconds", idle_s, "sensor", _META_DUR))
        out.append(("occupancy", "ON" if idle_s == 0 else "OFF", "binary_sensor", _META_OCC))


def _eid_no_motion_1017(edata: bytes | memoryview, out: list[_EID_ITEM]) -> None:
    if len(edata) >= 4:
        idle_s = _ST_U32_LE.unpack_from(edata, 0)[0]
        out.append(("no_motion_seconds", idle_s, "sensor", _META_DUR))
        if idle_s > 0:
            out.append(("occupancy", "OFF", "binary_sensor", _META_OCC))


def _eid_4e16(edata: bytes | memoryview, out: list[_EID_ITEM]) -> None:
    occ = True if not edata else (edata[0] != 0)
    out.append(("occupancy", "ON" if occ else "OFF", "binary_sensor", _META_OCC))


def _eid_4e17(edata: bytes | memoryview, out: list[_EID_ITEM]) -> None:
    out.append(("occupancy", "OFF", "binary_sensor", _META_OCC))


def _eid_moisture(edata: bytes | memoryview, out: list[_EID_ITEM]) -> None:
    if edata:
        out.append(("moisture", "ON" if edata[0] != 0 else "OFF", "binary_sensor", _META_MOISTURE))


def _eid_smoke(edata: bytes | memoryview, out: list[_EID_ITEM]) -> None:
    if edata:
        out.append(("smoke", "ON" if edata[0] != 0 else "OFF", "binary_sensor", _META_SMOKE))


def _eid_gas(edata: bytes | memoryview, out: list[_EID_ITEM]) -> None:
    if edata:
        out.append(("gas", "ON" if edata[0] != 0 else "OFF", "binary_sensor", _META_GAS))


def _eid_button_1001(edata: bytes | memoryview, out: list[_EID_ITEM]) -> None:
    if len(edata) >= 3:
        btn_type = _BUTTON_NAMES.get(edata[2])
        btn_idx = edata[0]
        if btn_type is not None and btn_idx <= 16:
            act = f"button_{btn_idx}_{btn_type}" if btn_idx > 0 else btn_type
            out.append(("action", act, "sensor", _META_ACTION))


_MIBEACON_EID_HANDLERS: dict[int, Callable[[bytes | memoryview, list[_EID_ITEM]], None]] = {
    0x1004: _eid_temp_i16,
    0x4801: _eid_temp_f32,
    0x4C01: _eid_temp_f32,
    0x000A: _eid_body_temp_000a,
    0x2000: _eid_body_temp_2000,
    0x1006: _eid_hum_u16,
    0x4802: _eid_hum_u8_or_f32,
    0x4C02: _eid_hum_u8_or_f32,
    0x4808: _eid_hum_f32,
    0x4C08: _eid_hum_f32,
    0x100D: _eid_temp_hum,
    0x100A: _eid_bat,
    0x4803: _eid_bat,
    0x4C03: _eid_bat,
    0x5003: _eid_bat,
    0x5403: _eid_bat,
    0x5803: _eid_bat,
    0x5C03: _eid_bat,
    0x6003: _eid_bat,
    0x5201: _eid_battery_low,
    0x5601: _eid_battery_low,
    0x5A01: _eid_battery_low,
    0x5E01: _eid_battery_low,
    0x1007: _eid_lux_u24,
    0x1018: _eid_light,
    0x4805: _eid_lux_f32,
    0x4807: _eid_lux_f32,
    0x1008: _eid_soil_moisture,
    0x1009: _eid_conductivity,
    0x1010: _eid_formaldehyde,
    0x1005: _eid_kettle_1005,
    0x1012: _eid_power_switch,
    0x1013: _eid_consumable,
    0x0010: _eid_toothbrush_0010,
    0x3003: _eid_toothbrush_3003,
    0x5422: _eid_charging_state,
    0x6E16: _eid_s400_scale,
    0x1019: _eid_door_1019,
    0x4804: _eid_door_4804,
    0x480C: _eid_door_480c,
    0x4A0F: _eid_door_tamper,
    0x4A1A: _eid_door_left_open,
    0x0006: _eid_lock_key,
    0x0007: _eid_lock_door_0007,
    0x0008: _eid_lock_armed,
    0x000B: _eid_lock_event,
    0x100E: _eid_locked,
    0x5606: _eid_miot_doorbell,
    0x5A06: _eid_miot_doorbell,
    0x5E06: _eid_miot_doorbell,
    0x484E: _eid_radar_zones,
    0x4835: _eid_no_motion_minutes,
    0x4851: _eid_has_someone_minutes,
    0x4852: _eid_no_motion_minutes,
    0x4A1C: _eid_device_reset,
    0x5661: _eid_es5b_custom_event,
    0x483C: _eid_occ_u8,
    0x101B: _eid_occ_off,
    0x5412: _eid_occ_close,
    0x5413: _eid_occ_close,
    0x4C1D: _eid_co2,
    0x4A08: _eid_4a08,
    0x0003: _eid_0003,
    0x000F: _eid_000f,
    0x100F: _eid_100f,
    0x4A01: _eid_occ_u8,
    0x4818: _eid_no_motion_4818,
    0x1017: _eid_no_motion_1017,
    0x4E16: _eid_4e16,
    0x4E17: _eid_4e17,
    0x1014: _eid_moisture,
    0x4A12: _eid_moisture,
    0x4806: _eid_moisture,
    0x487B: _eid_moisture,
    0x4A68: _eid_moisture,
    0x1015: _eid_smoke,
    0x1016: _eid_gas,
    0x1001: _eid_button_1001,
}

_MIBEACON_MODEL_EID_HANDLERS: dict[int, Callable[[bytes | memoryview, list[_EID_ITEM], str], None]] = {
    0x4A14: _eid_miot_lock_event,
    0x4E14: _eid_miot_lock_event_3,
    0x4A07: _eid_miot_lock_exception,
    0x4E07: _eid_miot_lock_exception_3,
    0x4C15: _eid_miot_door_state,
    0x5015: _eid_miot_door_state,
}


def _decode_eid_into(
    eid: int,
    edata: bytes | memoryview,
    out: list[_EID_ITEM],
    model: str = "",
) -> None:
    model_handler = _MIBEACON_MODEL_EID_HANDLERS.get(eid)
    if model_handler is not None:
        model_handler(edata, out, model)
        return
    handler = _MIBEACON_EID_HANDLERS.get(eid)
    if handler is not None:
        handler(edata, out)
    elif (act_base := _ACTION_EID_MAP.get(eid)) is not None:
        suffix = f"_{edata[0]}" if edata and edata[0] not in (0, 1) else ""
        out.append(("action", f"{act_base}{suffix}", "sensor", _META_ACTION))


def decode_mibeacon_eid(eid: int, edata: bytes | memoryview, *, model: str = "") -> list[_EID_ITEM]:
    """Decode a MiBeacon `(eid, edata)` object into `(key, value, ha_component, meta)` entries."""
    out: list[_EID_ITEM] = []
    _decode_eid_into(eid, edata, out, model)
    return out


def decode_mibeacon_payload(plaintext: bytes | memoryview, *, model: str = "") -> list[_EID_ITEM]:
    """Single-pass TLV parse and EID decode over decrypted MiBeacon payload bytes."""
    mv = plaintext if isinstance(plaintext, memoryview) else memoryview(plaintext)
    out: list[_EID_ITEM] = []
    pos = 0
    n = len(mv)
    while pos + 3 <= n:
        eid, elen = _ST_TLV_HDR.unpack_from(mv, pos)
        pos += 3
        if pos + elen > n:
            break
        _decode_eid_into(eid, mv[pos : pos + elen], out, model)
        pos += elen
    return out


@dataclass(frozen=True, slots=True)
class PassiveBleResult:
    """Decoded multi-brand passive BLE sensor payload."""

    mac: str
    brand: str
    model: str
    protocol: str
    frame_cnt: int | None
    items: list[_EID_ITEM]
    encrypted: bool = False
    need_key: bool = False


_BTHOME_SKIP_SIZES: dict[int, int] = {
    0x09: 1,
    0x16: 1,
    0x17: 1,
    0x18: 1,
    0x19: 1,
    0x1B: 1,
    0x1D: 1,
    0x22: 1,
    0x24: 1,
    0x25: 1,
    0x26: 1,
    0x27: 1,
    0x28: 1,
    0x2A: 1,
    0x3D: 2,
    0x3E: 4,
    0x3F: 2,
    0x40: 2,
    0x41: 2,
    0x42: 3,
    0x43: 2,
    0x44: 4,
    0x46: 1,
    0x47: 2,
    0x48: 2,
    0x49: 2,
    0x4B: 3,
    0x4C: 4,
    0x4D: 4,
    0x4E: 4,
    0x4F: 4,
    0x50: 4,
}


def decode_qingping_service_data(
    raw: bytes,
    fallback_mac: str = "",
    *,
    counter_tracker: MiBeaconCounterTracker | None = None,
    now: float = 0.0,
) -> PassiveBleResult | None:
    """Decode Qingping (`0xFDCD`) service data."""
    if not raw or len(raw) < 8:
        return None
    fctrl = raw[0]
    mac = _mac_int_to_str_cached(int.from_bytes(raw[2:8], "little"))
    if fallback_mac:
        pair = _fallback_mac_pair(fallback_mac)
        if pair is not None and raw[2:8] == b"\x00\x00\x00\x00\x00\x00":
            mac = pair[0]
    pid = raw[1]
    model = f"CGPD.{pid:02X}"
    if fctrl & 0x01:
        return PassiveBleResult(
            mac=mac, brand="Qingping", model=model, protocol="qingping", frame_cnt=None, items=[], encrypted=True, need_key=True
        )
    if counter_tracker is not None and not counter_tracker.accept_passive(mac, _passive_sig(0xFDCD, raw), now):
        return None
    out: list[_EID_ITEM] = []
    frame_cnt: int | None = None
    pos = 8
    n = len(raw)
    while pos + 2 <= n:
        xid = raw[pos]
        xlen = raw[pos + 1]
        pos += 2
        if pos + xlen > n:
            break
        xdata = raw[pos : pos + xlen]
        pos += xlen
        if xid == 0x01 and xlen >= 4:
            ti, hu = _ST_TEMP_HUM.unpack_from(xdata, 0)
            _emit_temp(out, ti / 10.0)
            _emit_hum(out, hu / 10.0)
        elif xid == 0x02 and xlen >= 1:
            _emit_bat(out, xdata[0])
        elif xid == 0x04 and xlen >= 1:
            code = xdata[0]
            if code in (0, 1, 2):
                out.append(("opening", "ON" if code != 0 else "OFF", "binary_sensor", _META_DOOR))
            if code == 2:
                out.append(("door_left_open", "ON", "binary_sensor", _META_PROBLEM))
        elif xid == 0x07 and xlen >= 2:
            _emit_pressure(out, _ST_U16_LE.unpack_from(xdata, 0)[0] / 10.0)
        elif xid == 0x08 and xlen >= 4:
            out.append(("occupancy", "ON" if xdata[0] != 0 else "OFF", "binary_sensor", _META_OCC))
            out.append(("illuminance", _u24_le(xdata, 1), "sensor", _META_LUX))
        elif xid == 0x09 and xlen >= 4:
            _emit_lux(out, float(_ST_U32_LE.unpack_from(xdata, 0)[0]), ndigits=0)
        elif xid == 0x0F and xlen >= 1:
            frame_cnt = xdata[0]
        elif xid == 0x11 and xlen >= 1:
            out.append(("light", "ON" if xdata[0] != 0 else "OFF", "binary_sensor", _META_LIGHT))
        elif xid == 0x12 and xlen >= 4:
            pm25, pm10 = _ST_U16_LE.unpack_from(xdata, 0)[0], _ST_U16_LE.unpack_from(xdata, 2)[0]
            if pm25 <= 2000:
                out.append(("pm25", pm25, "sensor", _META_PM25))
            if pm10 <= 2000:
                out.append(("pm10", pm10, "sensor", _META_PM10))
        elif xid == 0x13 and xlen >= 2:
            co2 = _ST_U16_LE.unpack_from(xdata, 0)[0]
            if 200 <= co2 <= 10000:
                out.append(("co2", co2, "sensor", _META_CO2))
    if not out:
        return None
    return PassiveBleResult(
        mac=mac, brand="Qingping", model=model, protocol="qingping", frame_cnt=frame_cnt, items=out
    )


def decode_atc_pvvx_service_data(
    raw: bytes,
    fallback_mac: str = "",
    *,
    counter_tracker: MiBeaconCounterTracker | None = None,
    now: float = 0.0,
) -> PassiveBleResult | None:
    """Decode ATC1441 (13B) and PVVX (15-18B) custom thermometer (`0x181A`) service data."""
    if not raw:
        return None
    n = len(raw)
    out: list[_EID_ITEM] = []
    if n == 13:
        mac = _mac_int_to_str_cached(int.from_bytes(raw[0:6], "big"))
        if counter_tracker is not None and not counter_tracker.accept_passive(mac, _passive_sig(0x181A, raw), now):
            return None
        _emit_temp(out, _ST_I16_BE.unpack_from(raw, 6)[0] / 10.0)
        _emit_hum(out, float(raw[8]), ndigits=0)
        _emit_bat(out, raw[9])
        _emit_voltage_mv(out, _ST_U16_BE.unpack_from(raw, 10)[0])
        return PassiveBleResult(
            mac=mac,
            brand="PVVX/ATC",
            model="LYWSD03MMC (ATC1441)",
            protocol="atc1441",
            frame_cnt=raw[12],
            items=out,
        )
    if 15 <= n <= 18:
        mac = _mac_int_to_str_cached(int.from_bytes(raw[0:6], "little"))
        if counter_tracker is not None and not counter_tracker.accept_passive(mac, _passive_sig(0x181A, raw), now):
            return None
        _emit_temp(out, _ST_I16_LE.unpack_from(raw, 6)[0] / 100.0, ndigits=2)
        _emit_hum(out, _ST_U16_LE.unpack_from(raw, 8)[0] / 100.0, ndigits=2)
        _emit_voltage_mv(out, _ST_U16_LE.unpack_from(raw, 10)[0])
        _emit_bat(out, raw[12])
        return PassiveBleResult(
            mac=mac,
            brand="PVVX/ATC",
            model="LYWSD03MMC (PVVX)",
            protocol="pvvx",
            frame_cnt=raw[13],
            items=out,
        )
    if fallback_mac and (pair := _fallback_mac_pair(fallback_mac)) is not None and n in (8, 11, 12, 14):
        return PassiveBleResult(
            mac=pair[0], brand="PVVX/ATC", model="ATC/PVVX Encrypted", protocol="pvvx", frame_cnt=None, items=[], encrypted=True, need_key=True
        )
    return None


def decode_xiaomi_scale_service_data(
    raw: bytes,
    mac: str = "",
    *,
    uuid16: int = 0,
    counter_tracker: MiBeaconCounterTracker | None = None,
    now: float = 0.0,
) -> PassiveBleResult | None:
    """Decode Xiaomi Weight Scale (`0x181D`, 10B) and Mi Body Composition Scale (`0x181B`, 13B)."""
    if not raw or not mac:
        return None
    pair = _fallback_mac_pair(mac)
    if pair is None:
        return None
    norm_mac = pair[0]
    n = len(raw)
    eff_uuid = uuid16
    if eff_uuid == 0:
        if n == 10:
            eff_uuid = 0x181D
        elif n == 13:
            eff_uuid = 0x181B
        else:
            return None

    if eff_uuid == 0x181D:
        if n < 10:
            return None
        ctrl = raw[0]
        is_lbs = bool(ctrl & 0x01)
        stabilized = bool(ctrl & 0x20)
        load_removed = bool(ctrl & 0x80)
        weight_raw = _ST_U16_LE.unpack_from(raw, 1)[0]
        has_imp = False
        imp = 0
        model = "Mi Weight Scale"
    elif eff_uuid == 0x181B:
        if n < 13:
            return None
        ctrl0 = raw[0]
        ctrl1 = raw[1]
        is_lbs = bool(ctrl0 & 0x01)
        has_imp = bool(ctrl1 & 0x02)
        stabilized = bool(ctrl1 & 0x20)
        load_removed = bool(ctrl1 & 0x80)
        imp = _ST_U16_LE.unpack_from(raw, 9)[0]
        weight_raw = _ST_U16_LE.unpack_from(raw, 11)[0]
        model = "Mi Body Composition Scale"
    else:
        return None

    if counter_tracker is not None and not counter_tracker.accept_passive(norm_mac, _passive_sig(eff_uuid, raw), now):
        return None

    out: list[_EID_ITEM] = []
    if load_removed:
        out.append(("stabilized", "OFF", "binary_sensor", _META_STABILIZED))
    else:
        weight_kg = round(weight_raw * 0.0045359237, 2) if is_lbs else round(weight_raw / 200.0, 2)
        if 0.1 <= weight_kg <= 300.0:
            if stabilized:
                out.append(("weight", weight_kg, "sensor", _META_WEIGHT))
                out.append(("stabilized", "ON", "binary_sensor", _META_STABILIZED))
                if eff_uuid == 0x181B and has_imp and 0 < imp < 3000:
                    out.append(("impedance", imp, "sensor", _META_IMPEDANCE))
            else:
                out.append(("weight_non_stabilized", weight_kg, "sensor", _META_WEIGHT_DIAG))
                out.append(("stabilized", "OFF", "binary_sensor", _META_STABILIZED))
    if not out:
        return None
    return PassiveBleResult(
        mac=norm_mac,
        brand="Xiaomi",
        model=model,
        protocol="xiaomi_scale",
        frame_cnt=None,
        items=out,
    )


def decode_hhcc_service_data(
    raw: bytes,
    mac: str = "",
    *,
    counter_tracker: MiBeaconCounterTracker | None = None,
    now: float = 0.0,
) -> PassiveBleResult | None:
    """Decode HHCC Flower Care (`0xFD50`, 9B) plant sensor service data."""
    if not raw or len(raw) != 9 or not mac:
        return None
    pair = _fallback_mac_pair(mac)
    if pair is None:
        return None
    norm_mac = pair[0]
    if counter_tracker is not None and not counter_tracker.accept_passive(norm_mac, _passive_sig(0xFD50, raw), now):
        return None

    out: list[_EID_ITEM] = []
    moist = raw[0]
    if 0 <= moist <= 100:
        out.append(("soil_moisture", moist, "sensor", _META_SOIL_MOISTURE))
    _emit_temp(out, _ST_U16_BE.unpack_from(raw, 1)[0] / 10.0)
    lux = (raw[3] << 16) | (raw[4] << 8) | raw[5]
    if 0 <= lux <= 200000:
        out.append(("illuminance", lux, "sensor", _META_LUX))
    _emit_bat(out, raw[6])
    cond = _ST_U16_BE.unpack_from(raw, 7)[0]
    out.append(("conductivity", cond, "sensor", _META_CONDUCTIVITY))
    return PassiveBleResult(
        mac=norm_mac,
        brand="HHCC",
        model="HHCCJCY10",
        protocol="hhcc",
        frame_cnt=None,
        items=out,
    )


def _decode_bthome_common_object(
    oid: int,
    raw_val: int | float,
    out: list[_EID_ITEM],
    *,
    allow_packet_id: bool,
) -> int | None:
    """Map BTHome object ID and decoded scalar value to HA telemetry items."""
    if oid == 0x00 and isinstance(raw_val, int):
        return raw_val if allow_packet_id else None
    if oid == 0x01 and isinstance(raw_val, (int, float)):
        _emit_bat(out, int(raw_val))
    elif oid == 0x02:
        _emit_temp(out, float(raw_val) * 0.01, ndigits=2)
    elif oid == 0x45:
        _emit_temp(out, float(raw_val) * 0.1, ndigits=1)
    elif oid == 0x03:
        _emit_hum(out, float(raw_val) * 0.01, ndigits=2)
    elif oid == 0x2E:
        _emit_hum(out, float(raw_val), ndigits=0)
    elif oid == 0x04:
        _emit_pressure(out, float(raw_val) * 0.01, ndigits=2)
    elif oid == 0x05:
        _emit_lux(out, float(raw_val) * 0.01, ndigits=2)
    elif oid == 0x06:
        w_kg = round(float(raw_val) * 0.01, 2)
        if 0.0 <= w_kg <= 500.0:
            out.append(("weight", w_kg, "sensor", _META_WEIGHT))
    elif oid == 0x07:
        w_lb = round(float(raw_val) * 0.01, 2)
        if 0.0 <= w_lb <= 1100.0:
            out.append(("weight", w_lb, "sensor", _META_WEIGHT_LB))
    elif oid == 0x08:
        dp = round(float(raw_val) * 0.01, 2)
        if -60.0 <= dp <= 100.0:
            out.append(("dewpoint", dp, "sensor", _META_TEMP))
    elif oid == 0x0A:
        out.append(("energy", round(float(raw_val) * 0.001, 3), "sensor", _META_ENERGY))
    elif oid == 0x0B:
        out.append(("power", round(float(raw_val) * 0.01, 2), "sensor", _META_POWER))
    elif oid == 0x0C:
        _emit_voltage_mv(out, round(float(raw_val)))
    elif oid == 0x4A:
        _emit_voltage_mv(out, round(float(raw_val) * 100))
    elif oid == 0x0D:
        pm25 = round(float(raw_val))
        if 0 <= pm25 <= 2000:
            out.append(("pm25", pm25, "sensor", _META_PM25))
    elif oid == 0x0E:
        pm10 = round(float(raw_val))
        if 0 <= pm10 <= 2000:
            out.append(("pm10", pm10, "sensor", _META_PM10))
    elif oid == 0x10:
        out.append(("power_switch", "ON" if raw_val != 0 else "OFF", "binary_sensor", _META_POWER_BIN))
    elif oid in (0x11, 0x1A, 0x2D):
        out.append(("opening", "ON" if raw_val != 0 else "OFF", "binary_sensor", _META_DOOR))
    elif oid == 0x12:
        co2 = round(float(raw_val))
        if 200 <= co2 <= 10000:
            out.append(("co2", co2, "sensor", _META_CO2))
    elif oid == 0x13:
        tvoc = round(float(raw_val))
        if 0 <= tvoc <= 65000:
            out.append(("tvoc", tvoc, "sensor", _META_TVOC))
    elif oid == 0x14:
        moist = round(float(raw_val) * 0.01, 2)
        if 0.0 <= moist <= 100.0:
            out.append(("soil_moisture", moist, "sensor", _META_SOIL_MOISTURE))
    elif oid == 0x2F:
        moist_i = round(float(raw_val))
        if 0 <= moist_i <= 100:
            out.append(("soil_moisture", moist_i, "sensor", _META_SOIL_MOISTURE))
    elif oid == 0x15:
        out.append(("battery_low", "ON" if raw_val != 0 else "OFF", "binary_sensor", _META_BAT_LOW))
    elif oid == 0x1C:
        out.append(("gas", "ON" if raw_val != 0 else "OFF", "binary_sensor", _META_GAS))
    elif oid == 0x1E:
        out.append(("light", "ON" if raw_val != 0 else "OFF", "binary_sensor", _META_LIGHT))
    elif oid == 0x1F:
        out.append(("lock_open", "ON" if raw_val != 0 else "OFF", "binary_sensor", _META_LOCK_INFO))
    elif oid == 0x20:
        out.append(("moisture", "ON" if raw_val != 0 else "OFF", "binary_sensor", _META_MOISTURE))
    elif oid in (0x21, 0x23):
        out.append(("occupancy", "ON" if raw_val != 0 else "OFF", "binary_sensor", _META_OCC))
    elif oid == 0x29:
        out.append(("smoke", "ON" if raw_val != 0 else "OFF", "binary_sensor", _META_SMOKE))
    elif oid == 0x2B:
        out.append(("tamper", "ON" if raw_val != 0 else "OFF", "binary_sensor", _META_TAMPER))
    elif oid == 0x2C:
        out.append(("vibration", "ON" if raw_val != 0 else "OFF", "binary_sensor", _META_VIBRATION))
    elif oid == 0x3A and isinstance(raw_val, int):
        act = _BTHOME_BUTTON_NAMES.get(raw_val)
        if act is not None:
            out.append(("action", act, "sensor", _META_ACTION))
    return None


def decode_bthome_v1_service_data(
    raw: bytes,
    mac: str,
    *,
    uuid16: int = 0x181C,
    bindkey: bytes = b"",
    counter_tracker: MiBeaconCounterTracker | None = None,
    now: float = 0.0,
) -> PassiveBleResult | None:
    """Decode BTHome v1 (`0x181C` plaintext / `0x181E` AES-CCM) service data."""
    if not raw or len(raw) < 2:
        return None
    norm_pair = _fallback_mac_triple(mac)
    if norm_pair is None:
        return None
    norm_mac, _mac_le, mac_be = norm_pair
    encrypted = uuid16 == 0x181E
    frame_cnt: int | None = None

    if encrypted:
        if len(raw) < 9:
            return None
        cnt_bytes = raw[-8:-4]
        cnt = _ST_U32_LE.unpack_from(cnt_bytes, 0)[0]
        frame_cnt = cnt
        if len(bindkey) != 16 or is_placeholder_beaconkey(bindkey):
            return PassiveBleResult(
                mac=norm_mac,
                brand="BTHome",
                model="BTHome v1 Sensor",
                protocol="bthome_v1",
                frame_cnt=cnt,
                items=[],
                encrypted=True,
                need_key=True,
            )
        ct_payload = raw[:-8]
        if counter_tracker is not None and not counter_tracker.should_decrypt(
            norm_mac, cnt, now, strict_v4=True, payload=ct_payload
        ):
            return None
        ccm = _aesccm_v4(bindkey)
        if ccm is None:
            return PassiveBleResult(
                mac=norm_mac,
                brand="BTHome",
                model="BTHome v1 Sensor",
                protocol="bthome_v1",
                frame_cnt=cnt,
                items=[],
                encrypted=True,
                need_key=True,
            )
        nonce = _ST_NONCE_BTHOME_V1.pack(mac_be, 0x181E, cnt_bytes)
        ct_tag = bytearray(len(ct_payload) + 4)
        ct_tag[: len(ct_payload)] = ct_payload
        ct_tag[len(ct_payload) :] = raw[-4:]
        try:
            payload = ccm.decrypt(nonce, ct_tag, b"")
        except Exception:
            return None
        if counter_tracker is not None and not counter_tracker.commit(
            norm_mac, cnt, now, strict_v4=True, payload=ct_payload
        ):
            return None
    else:
        if counter_tracker is not None and not counter_tracker.accept_passive(
            norm_mac, _passive_sig(0x181C, raw), now
        ):
            return None
        payload = raw

    out: list[_EID_ITEM] = []
    pos = 0
    n = len(payload)
    while pos < n:
        ctrl = payload[pos]
        pos += 1
        ln = ctrl & 0x1F
        dtype = (ctrl >> 5) & 0x07
        if ln < 1 or pos + ln > n:
            break
        oid = payload[pos]
        vbytes = payload[pos + 1 : pos + ln]
        pos += ln
        if not vbytes:
            continue
        if oid == 0x3C and len(vbytes) >= 2:
            direction, steps = vbytes[0], vbytes[1]
            if direction == 1 and steps > 0:
                out.append(("action", f"rotate_left_{steps}", "sensor", _META_ACTION))
            elif direction == 2 and steps > 0:
                out.append(("action", f"rotate_right_{steps}", "sensor", _META_ACTION))
            continue
        raw_val: int | float | None = None
        if dtype == 0:
            raw_val = int.from_bytes(vbytes, "little", signed=False)
        elif dtype == 1:
            raw_val = int.from_bytes(vbytes, "little", signed=True)
        elif dtype == 2 and len(vbytes) in (2, 4):
            fval = _ST_F32_LE.unpack_from(vbytes, 0)[0] if len(vbytes) == 4 else _ST_F16_LE.unpack_from(vbytes, 0)[0]
            if math.isfinite(fval):
                raw_val = fval
        if raw_val is not None:
            pkt = _decode_bthome_common_object(oid, raw_val, out, allow_packet_id=not encrypted)
            if pkt is not None:
                frame_cnt = pkt

    if not out:
        return None
    return PassiveBleResult(
        mac=norm_mac, brand="BTHome", model="BTHome v1 Sensor", protocol="bthome_v1", frame_cnt=frame_cnt, items=out
    )


def decode_bthome_v2_service_data(
    raw: bytes,
    mac: str,
    *,
    bindkey: bytes = b"",
    counter_tracker: MiBeaconCounterTracker | None = None,
    now: float = 0.0,
) -> PassiveBleResult | None:
    """Decode BTHome v2 (`0xFCD2`) plaintext or AES-CCM encrypted service data."""
    if not raw or len(raw) < 2:
        return None
    dev_info = raw[0]
    if ((dev_info >> 5) & 0x07) != 2:
        return None
    encrypted = bool(dev_info & 0x01)
    has_mac = bool(dev_info & 0x02)
    idx = 1
    if has_mac:
        if len(raw) < 7:
            return None
        mac_le = raw[1:7]
        mac_be = mac_le[::-1]
        norm_mac = _mac_int_to_str_cached(int.from_bytes(mac_le, "little"))
        idx = 7
    else:
        norm_pair = _fallback_mac_triple(mac)
        if norm_pair is None:
            return None
        norm_mac, mac_le, mac_be = norm_pair

    frame_cnt: int | None = None

    if encrypted:
        if len(raw) - idx < 9:
            return None
        cnt_bytes = raw[-8:-4]
        cnt = _ST_U32_LE.unpack_from(cnt_bytes, 0)[0]
        frame_cnt = cnt
        if len(bindkey) != 16 or is_placeholder_beaconkey(bindkey):
            return PassiveBleResult(
                mac=norm_mac,
                brand="BTHome",
                model="BTHome v2 Sensor",
                protocol="bthome_v2",
                frame_cnt=cnt,
                items=[],
                encrypted=True,
                need_key=True,
            )
        ct_payload = raw[idx:-8]
        if counter_tracker is not None and not counter_tracker.should_decrypt(
            norm_mac, cnt, now, strict_v4=True, payload=ct_payload
        ):
            return None
        ccm = _aesccm_v4(bindkey)
        if ccm is None:
            return PassiveBleResult(
                mac=norm_mac,
                brand="BTHome",
                model="BTHome v2 Sensor",
                protocol="bthome_v2",
                frame_cnt=cnt,
                items=[],
                encrypted=True,
                need_key=True,
            )
        nonce = _ST_NONCE_BTHOME.pack(mac_be, 0xFCD2, dev_info, cnt_bytes)
        ct_tag = bytearray(len(ct_payload) + 4)
        ct_tag[: len(ct_payload)] = ct_payload
        ct_tag[len(ct_payload) :] = raw[-4:]
        try:
            payload = ccm.decrypt(nonce, ct_tag, b"")
        except Exception:
            return None
        if counter_tracker is not None and not counter_tracker.commit(
            norm_mac, cnt, now, strict_v4=True, payload=ct_payload
        ):
            return None
    else:
        if counter_tracker is not None and not counter_tracker.accept_passive(
            norm_mac, _passive_sig(0xFCD2, raw), now
        ):
            return None
        payload = raw[idx:]

    out: list[_EID_ITEM] = []
    pos = 0
    n = len(payload)
    while pos < n:
        oid = payload[pos]
        pos += 1
        if oid in (0x00, 0x01, 0x10, 0x11, 0x15, 0x1A, 0x1C, 0x1E, 0x1F, 0x20, 0x21, 0x23, 0x29, 0x2B, 0x2C, 0x2D, 0x2E, 0x2F, 0x3A):
            if pos + 1 > n:
                break
            pkt = _decode_bthome_common_object(oid, payload[pos], out, allow_packet_id=not encrypted)
            if pkt is not None:
                frame_cnt = pkt
            pos += 1
        elif oid in (0x02, 0x08, 0x45):
            if pos + 2 > n:
                break
            _decode_bthome_common_object(oid, _ST_I16_LE.unpack_from(payload, pos)[0], out, allow_packet_id=False)
            pos += 2
        elif oid in (0x03, 0x06, 0x07, 0x0C, 0x0D, 0x0E, 0x12, 0x13, 0x14, 0x4A):
            if pos + 2 > n:
                break
            _decode_bthome_common_object(oid, _ST_U16_LE.unpack_from(payload, pos)[0], out, allow_packet_id=False)
            pos += 2
        elif oid in (0x04, 0x05, 0x0A, 0x0B):
            if pos + 3 > n:
                break
            _decode_bthome_common_object(oid, _u24_le(payload, pos), out, allow_packet_id=False)
            pos += 3
        elif oid == 0x3C and pos + 2 <= n:
            direction, steps = payload[pos], payload[pos + 1]
            if direction == 1 and steps > 0:
                out.append(("action", f"rotate_left_{steps}", "sensor", _META_ACTION))
            elif direction == 2 and steps > 0:
                out.append(("action", f"rotate_right_{steps}", "sensor", _META_ACTION))
            pos += 2
        elif oid in (0x53, 0x54) and pos + 1 <= n:
            slen = payload[pos]
            pos += 1 + slen
        elif (skip := _BTHOME_SKIP_SIZES.get(oid)) is not None and pos + skip <= n:
            pos += skip
        else:
            break

    if not out:
        return None
    return PassiveBleResult(
        mac=norm_mac, brand="BTHome", model="BTHome v2 Sensor", protocol="bthome_v2", frame_cnt=frame_cnt, items=out
    )


def decode_switchbot_adv(
    svc_data: bytes | None,
    mfr_data: bytes | None = None,
    *,
    mac: str,
    counter_tracker: MiBeaconCounterTracker | None = None,
    now: float = 0.0,
) -> PassiveBleResult | None:
    """Decode SwitchBot (`0xFD3D` / manufacturer `0x0969`) sensor advertisements."""
    pair = _fallback_mac_pair(mac)
    if pair is None:
        return None
    norm_mac, _ = pair
    svc = svc_data or b""
    mfr = mfr_data or b""
    if not svc and not mfr:
        return None
    if counter_tracker is not None:
        sig = zlib.crc32(mfr, zlib.crc32(svc, 0xFD3D)) & 0x7FFFFFFFFFFFFFFF
        if not counter_tracker.accept_passive(norm_mac, sig, now):
            return None

    out: list[_EID_ITEM] = []
    dev_type = (svc[0] & 0x7F) if svc else 0
    model = "SwitchBot BLE"

    if dev_type in (0x54, 0x69, 0x77, 0x35):  # Meter / Meter Plus / Outdoor / Pro CO2
        model = {0x54: "WoSensorTH", 0x69: "WoSensorTHPlus", 0x77: "WoIOSensorTH", 0x35: "MeterProCO2"}[dev_type]
        if len(svc) >= 3:
            _emit_bat(out, svc[2] & 0x7F)
        th_buf = mfr[8:11] if len(mfr) >= 11 else (svc[3:6] if len(svc) >= 6 else b"")
        if len(th_buf) == 3:
            sign = 1.0 if (th_buf[1] & 0x80) else -1.0
            temp = sign * ((th_buf[1] & 0x7F) + (th_buf[0] & 0x0F) * 0.1)
            _emit_temp(out, temp)
            _emit_hum(out, float(th_buf[2] & 0x7F), ndigits=0)
        if dev_type == 0x35 and len(mfr) >= 15:
            co2 = _ST_U16_BE.unpack_from(mfr, 13)[0]
            if 200 <= co2 <= 10000:
                out.append(("co2", co2, "sensor", _META_CO2))
    elif dev_type == 0x64 and len(svc) >= 4:  # Contact
        model = "WoContact"
        _emit_bat(out, svc[2] & 0x7F)
        out.append(("occupancy", "ON" if (svc[1] & 0x40) else "OFF", "binary_sensor", _META_OCC))
        out.append(("opening", "ON" if (svc[3] & 0x06) else "OFF", "binary_sensor", _META_DOOR))
        out.append(("light", "ON" if (svc[3] & 0x01) else "OFF", "binary_sensor", _META_LIGHT))
    elif dev_type == 0x73 and len(svc) >= 6:  # Motion
        model = "WoMotion"
        _emit_bat(out, svc[2] & 0x7F)
        out.append(("occupancy", "ON" if (svc[1] & 0x40) else "OFF", "binary_sensor", _META_OCC))
        out.append(("light", "ON" if (svc[5] & 0x02) else "OFF", "binary_sensor", _META_LIGHT))
    elif dev_type == 0x26 and len(svc) >= 3:  # Water Leak
        model = "WoWaterLeak"
        _emit_bat(out, svc[2] & 0x7F)
        out.append(("moisture", "ON" if (svc[1] & 0x01) else "OFF", "binary_sensor", _META_MOISTURE))
    elif dev_type == 0x48 and len(svc) >= 3:  # Bot
        model = "WoHand"
        _emit_bat(out, svc[2] & 0x7F)
    elif len(mfr) >= 11 and not svc:  # Manufacturer-only Meter Plus / Outdoor packet
        th_buf = mfr[8:11]
        sign = 1.0 if (th_buf[1] & 0x80) else -1.0
        _emit_temp(out, sign * ((th_buf[1] & 0x7F) + (th_buf[0] & 0x0F) * 0.1))
        _emit_hum(out, float(th_buf[2] & 0x7F), ndigits=0)
    if not out:
        return None
    return PassiveBleResult(mac=norm_mac, brand="SwitchBot", model=model, protocol="switchbot", frame_cnt=None, items=out)


def decode_multi_brand_passive_adv(
    adv: ParsedBleAdv,
    *,
    bindkey: bytes = b"",
    counter_tracker: MiBeaconCounterTracker | None = None,
    now: float = 0.0,
) -> PassiveBleResult | None:
    """Decode non-MiBeacon passive BLE advertisements (`0xFCD2`, `0x181C`/`0x181E`, `0xFDCD`, `0x181A`, `0x181D`/`0x181B`, `0xFD50`, `0xFD3D`/`0x0969`)."""
    svc = adv.service_data_16
    if (bth := svc.get(0xFCD2)) is not None:
        return decode_bthome_v2_service_data(
            bth, adv.mac, bindkey=bindkey, counter_tracker=counter_tracker, now=now
        )
    if (bth1_enc := svc.get(0x181E)) is not None:
        return decode_bthome_v1_service_data(
            bth1_enc, adv.mac, uuid16=0x181E, bindkey=bindkey, counter_tracker=counter_tracker, now=now
        )
    if (bth1 := svc.get(0x181C)) is not None:
        return decode_bthome_v1_service_data(
            bth1, adv.mac, uuid16=0x181C, counter_tracker=counter_tracker, now=now
        )
    if (qp := svc.get(0xFDCD)) is not None:
        return decode_qingping_service_data(qp, fallback_mac=adv.mac, counter_tracker=counter_tracker, now=now)
    if (atc := svc.get(0x181A)) is not None:
        return decode_atc_pvvx_service_data(atc, fallback_mac=adv.mac, counter_tracker=counter_tracker, now=now)
    if (scale_comp := svc.get(0x181B)) is not None:
        return decode_xiaomi_scale_service_data(
            scale_comp, adv.mac, uuid16=0x181B, counter_tracker=counter_tracker, now=now
        )
    if (scale_wt := svc.get(0x181D)) is not None:
        return decode_xiaomi_scale_service_data(
            scale_wt, adv.mac, uuid16=0x181D, counter_tracker=counter_tracker, now=now
        )
    if (hhcc := svc.get(0xFD50)) is not None:
        return decode_hhcc_service_data(hhcc, adv.mac, counter_tracker=counter_tracker, now=now)
    sb_svc = svc.get(0xFD3D)
    sb_mfr = adv.manufacturer_data.get(0x0969)
    if sb_svc is not None or sb_mfr is not None:
        return decode_switchbot_adv(sb_svc, sb_mfr, mac=adv.mac, counter_tracker=counter_tracker, now=now)
    return None
