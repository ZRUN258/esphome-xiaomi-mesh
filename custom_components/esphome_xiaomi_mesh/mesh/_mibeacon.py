"""Passive BLE advertisement parser and multi-brand sensor decoder.

Parses raw BLE advertising payloads (`0xFE95` MiBeacon v2-v5, `0xFCD2` BTHome v2,
`0x181C`/`0x181E` BTHome v1, `0xFDCD` Qingping, `0x181A` ATC1441/PVVX, `0x181D`/`0x181B`
Xiaomi Scales, `0xFD50` HHCC Flower Care, `0xFD3D`/`0x0969` SwitchBot) alongside
SIG BLE Mesh (`0x1827`/`0x1828`/`0x2A`/`0x2B`) and local names (`0x08`/`0x09`).
"""
from __future__ import annotations

import collections
import functools
import math
import struct
import zlib
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from types import MappingProxyType
from typing import Any

from . import protocol_core as _pc

try:
    from ._native_loader import load_native
except ImportError:
    from ..core._native_loader import load_native

_NATIVE = load_native()
_AES128_CCM_DECRYPT = _NATIVE.aes128_ccm_decrypt
_BTHOME_PARSE_SERVICE_DATA = getattr(_NATIVE, "bthome_parse_service_data", None)
_HAS_RELEVANT_BLE_AD = _NATIVE.has_relevant_ble_ad
_PARSE_RAW_BLE_ADV = _NATIVE.parse_raw_ble_adv
_PARSE_MIBEACON = _NATIVE.parse_mibeacon
_DECRYPT_MIBEACON_PARTS = _NATIVE.decrypt_mibeacon_parts
_DECODE_MIBEACON_EID = _NATIVE.decode_mibeacon_eid
_DECODE_MIBEACON_PAYLOAD = _NATIVE.decode_mibeacon_payload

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

_BTHOME_BUTTON_NAMES = {
    1: "single",
    2: "double",
    3: "triple",
    4: "long",
    5: "long_double",
    6: "long_triple",
    0x80: "hold",
    0x81: "hold_release",
}
_PASSIVE_SVC_SET = frozenset((0xFE95, *PASSIVE_BLE_SVC_UUIDS))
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
_ST_TLV_HDR = struct.Struct("<HB")
_ST_NONCE_BTHOME = struct.Struct("<6sHB4s")
_ST_NONCE_BTHOME_V1 = struct.Struct("<6sH4s")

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
_EMPTY_META: Mapping[str, Any] = MappingProxyType({})
_META_BY_KIND: Mapping[str, Mapping[str, Any]] = MappingProxyType(
    {
        "": _EMPTY_META,
        "sensor": _EMPTY_META,
        "temp": _META_TEMP,
        "hum": _META_HUM,
        "bat": _META_BAT,
        "bat_low": _META_BAT_LOW,
        "lux": _META_LUX,
        "dur": _META_DUR,
        "pressure": _META_PRESSURE,
        "voltage": _META_VOLTAGE,
        "pm25": _META_PM25,
        "pm10": _META_PM10,
        "tvoc": _META_TVOC,
        "power": _META_POWER,
        "power_bin": _META_POWER_BIN,
        "energy": _META_ENERGY,
        "occ": _META_OCC,
        "light": _META_LIGHT,
        "door": _META_DOOR,
        "moisture": _META_MOISTURE,
        "soil_moisture": _META_SOIL_MOISTURE,
        "conductivity": _META_CONDUCTIVITY,
        "formaldehyde": _META_FORMALDEHYDE,
        "smoke": _META_SMOKE,
        "gas": _META_GAS,
        "action": _META_ACTION,
        "co2": _META_CO2,
        "dist": _META_DIST,
        "zones": _META_ZONES,
        "problem": _META_PROBLEM,
        "vibration": _META_VIBRATION,
        "tamper": _META_TAMPER,
        "lock": _META_LOCK,
        "lock_info": _META_LOCK_INFO,
        "weight": _META_WEIGHT,
        "weight_lb": _META_WEIGHT_LB,
        "weight_diag": _META_WEIGHT_DIAG,
        "stabilized": _META_STABILIZED,
        "impedance": _META_IMPEDANCE,
        "heart_rate": _META_HEART_RATE,
        "percent": _META_PERCENT,
        "toothbrush": _META_TOOTHBRUSH,
        "counter": _META_COUNTER,
        "score": _META_SCORE,
        "charging": _META_CHARGING,
    }
)

_EID_ITEM = tuple[str, object, str, Mapping[str, Any]]


def _decrypt_bthome_ccm(bindkey: bytes, nonce: bytes, ct_payload: bytes, tag: bytes) -> bytes | None:
    if len(bindkey) != 16 or len(tag) != 4:
        return None
    return _AES128_CCM_DECRYPT(bytes(bindkey), nonce, b"", bytes(ct_payload), bytes(tag))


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
        if 0x1828 in self.service_data_16 or 0x1828 in self.service_uuids_16:
            return False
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
    addr = int(address)
    if not (0 <= addr <= 0xFFFFFFFFFFFF):
        raise ValueError(f"BLE address out of 48-bit range: {addr:#x}")
    return _mac_int_to_str_cached(addr)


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


def _has_relevant_ble_ad(mv: bytes | bytearray | memoryview) -> bool:
    """Delegate raw BLE AD relevance screening to Rust."""
    return bool(mv) and bool(_HAS_RELEVANT_BLE_AD(bytes(mv)))


def _parsed_adv_from_native(
    raw_ad: bytes | bytearray | memoryview,
    *,
    mac: str,
    rssi: int,
    address_type: int,
    address: int,
    require_relevant: bool,
) -> ParsedBleAdv | None:
    data = _PARSE_RAW_BLE_ADV(bytes(raw_ad), require_relevant=require_relevant)
    if data is None:
        return None
    svc16 = data.get("service_data_16") or _EMPTY_DICT
    mfr = data.get("manufacturer_data") or _EMPTY_DICT
    mesh_pdus = data.get("mesh_message")
    mesh_beacons = data.get("mesh_beacon")
    return ParsedBleAdv(
        mac=mac,
        rssi=int(rssi),
        address_type=int(address_type),
        address=int(address),
        local_name=str(data.get("local_name") or ""),
        service_data_16=svc16,
        mesh_pdus=list(mesh_pdus or ()) if not require_relevant else (mesh_pdus or ()),
        mesh_beacons=list(mesh_beacons or ()) if not require_relevant else (mesh_beacons or ()),
        service_uuids_16=tuple(data.get("uuids_16") or ()),
        manufacturer_data=mfr,
    )


def parse_raw_ble_adv(
    mac: str,
    rssi: int,
    raw_ad: bytes | memoryview,
    *,
    address_type: int = 0,
) -> ParsedBleAdv:
    """Parse Bluetooth Core Spec LTV AD structures via Rust `xiaomi_mesh_native`."""
    adv = _parsed_adv_from_native(
        raw_ad,
        mac=mac.strip().upper(),
        rssi=rssi,
        address_type=address_type,
        address=0,
        require_relevant=False,
    )
    assert adv is not None
    return adv


def parse_raw_ble_adv_fast(
    address: int,
    rssi: int,
    raw_ad: bytes | memoryview,
    *,
    address_type: int = 0,
) -> ParsedBleAdv | None:
    """Single-pass Rust LTV parser rejecting unrelated BLE ads."""
    if not raw_ad:
        return None
    addr_int = int(address)
    return _parsed_adv_from_native(
        raw_ad,
        mac=mac_int_to_str(addr_int),
        rssi=rssi,
        address_type=address_type,
        address=addr_int,
        require_relevant=True,
    )


def parse_mesh_raw_ad(raw_ad: bytes | memoryview) -> tuple[list[bytes], list[bytes]]:
    """Extract only `0x2A` Mesh PDUs and `0x2B` Mesh Beacons via Rust."""
    data = _PARSE_RAW_BLE_ADV(bytes(raw_ad), require_relevant=False)
    if not data:
        return [], []
    return list(data.get("mesh_message") or ()), list(data.get("mesh_beacon") or ())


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
    """Parse raw Xiaomi `0xFE95` service data bytes via Rust `xiaomi_mesh_native`."""
    if not raw:
        return None
    info = _PARSE_MIBEACON(bytes(raw), fallback_mac)
    if info is None:
        return None
    version = int(info["version"])
    fctrl = int(info["frame_ctrl"])
    is_encrypted = bool(info["encrypted"])
    is_mesh = bool(info["is_mesh"])
    is_registered = bool(info["registered"])
    mesh_info = int(info["mesh_info"])
    payload_bytes = bytes(info["payload"])
    pb_type = 0
    mesh_ver = 0
    is_unprov = False
    if version == 5 and is_mesh:
        hdr_pos = 5 + (6 if (fctrl & 0x0010) else 0)
        if (fctrl & 0x0020) and len(raw) > hdr_pos:
            cap_b = raw[hdr_pos]
            hdr_pos += (
                1
                + (2 if ((cap_b >> 3) & 0x03) == 3 else 0)
                + ((2 if version >= 4 else 1) if (cap_b & 0x20) else 0)
            )
        has_mi = len(raw) >= hdr_pos + len(payload_bytes) + 2
        if not has_mi and not (fctrl & 0x0040) and not is_encrypted and len(raw) == hdr_pos + 1:
            mesh_info = raw[hdr_pos]
            payload_bytes = b""
            has_mi = True
        if has_mi:
            pb_type = mesh_info & 0x0003
            mesh_ver = (mesh_info >> 4) & 0x000F
            is_unprov = (not is_registered) and (
                ((mesh_info & 0xFFFC) == 0)
                or ((not is_encrypted) and (((mesh_info >> 2) & 0x0003) == 0))
            )

    rval = int(rssi)
    if rval >= 0 or rval < -127:
        rval = -75
    return MiBeaconFrame(
        version=version,
        frame_ctrl=fctrl,
        pdid=int(info["product_id"]),
        frame_cnt=int(info["frame_cnt"]),
        mac=str(info["mac"]),
        mac_le=bytes(info["mac_le"]),
        is_encrypted=is_encrypted,
        has_object=bool(info["has_object"]),
        is_mesh=is_mesh,
        payload=payload_bytes,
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
    """Decrypt MiBeacon v2-v5 payload via Rust `xiaomi_mesh_native`."""
    payload = frame.payload
    if not frame.has_object or not payload:
        return b"", frame.frame_cnt
    if not frame.is_encrypted:
        return payload, frame.frame_cnt
    if len(beaconkey) not in (12, 16) or is_placeholder_beaconkey(beaconkey):
        return None
    return _DECRYPT_MIBEACON_PARTS(
        frame.version,
        frame.frame_ctrl,
        frame.pdid,
        frame.frame_cnt,
        bytes(frame.mac_le),
        bytes(payload),
        bytes(beaconkey),
        frame.has_object,
        frame.is_encrypted,
    )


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


def _map_native_eid_items(raw_items: list[tuple[str, Any, str, str]]) -> list[_EID_ITEM]:
    return [(k, v, comp, _META_BY_KIND.get(mk, _EMPTY_META)) for k, v, comp, mk in raw_items]


def decode_mibeacon_eid(eid: int, edata: bytes | memoryview, *, model: str = "") -> list[_EID_ITEM]:
    """Decode a MiBeacon `(eid, edata)` object via Rust `xiaomi_mesh_native`."""
    return _map_native_eid_items(_DECODE_MIBEACON_EID(int(eid), bytes(edata), model))


def decode_mibeacon_payload(plaintext: bytes | memoryview, *, model: str = "") -> list[_EID_ITEM]:
    """Single-pass TLV parse and EID decode over decrypted MiBeacon payload bytes via Rust."""
    return _map_native_eid_items(_DECODE_MIBEACON_PAYLOAD(bytes(plaintext), model))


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
    0x0F: 1,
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
    0x44: 2,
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


_NATIVE_BTHOME_BUTTON_MAP: dict[str, str] = {
    "press": "single",
    "double_press": "double",
    "triple_press": "triple",
    "long_press": "long",
    "long_double_press": "long_double",
    "long_triple_press": "long_triple",
    "hold_press": "hold",
}


def _map_native_bthome_measurements(
    meas_list: Sequence[tuple[int, str, str, Any, str, int | None]],
) -> list[_EID_ITEM]:
    out: list[_EID_ITEM] = []
    for oid, _name, _kind, val, _unit, steps in meas_list:
        if oid == 0x01 and isinstance(val, (int, float)):
            _emit_bat(out, int(val))
        elif oid in (0x02, 0x45, 0x57, 0x58) and isinstance(val, (int, float)):
            _emit_temp(out, float(val), ndigits=2 if oid == 0x02 else 1)
        elif oid in (0x03, 0x2E) and isinstance(val, (int, float)):
            _emit_hum(out, float(val), ndigits=2 if oid == 0x03 else 0)
        elif oid == 0x04 and isinstance(val, (int, float)):
            _emit_pressure(out, float(val), ndigits=2)
        elif oid == 0x05 and isinstance(val, (int, float)):
            _emit_lux(out, float(val), ndigits=2)
        elif oid == 0x06 and isinstance(val, (int, float)):
            w_kg = round(float(val), 2)
            if 0.0 <= w_kg <= 500.0:
                out.append(("weight", w_kg, "sensor", _META_WEIGHT))
        elif oid == 0x07 and isinstance(val, (int, float)):
            w_lb = round(float(val), 2)
            if 0.0 <= w_lb <= 1100.0:
                out.append(("weight", w_lb, "sensor", _META_WEIGHT_LB))
        elif oid == 0x08 and isinstance(val, (int, float)):
            dp = round(float(val), 2)
            if -60.0 <= dp <= 100.0:
                out.append(("dewpoint", dp, "sensor", _META_TEMP))
        elif oid in (0x0A, 0x4D) and isinstance(val, (int, float)):
            out.append(("energy", round(float(val), 3), "sensor", _META_ENERGY))
        elif oid in (0x0B, 0x5C) and isinstance(val, (int, float)):
            out.append(("power", round(float(val), 2), "sensor", _META_POWER))
        elif oid in (0x0C, 0x4A) and isinstance(val, (int, float)):
            v_f = round(float(val), 3)
            if 0.0 < v_f <= 65.0:
                out.append(("voltage", v_f, "sensor", _META_VOLTAGE))
        elif oid == 0x0D and isinstance(val, (int, float)):
            pm25 = round(float(val))
            if 0 <= pm25 <= 2000:
                out.append(("pm25", pm25, "sensor", _META_PM25))
        elif oid == 0x0E and isinstance(val, (int, float)):
            pm10 = round(float(val))
            if 0 <= pm10 <= 2000:
                out.append(("pm10", pm10, "sensor", _META_PM10))
        elif oid == 0x10:
            out.append(("power_switch", "ON" if val else "OFF", "binary_sensor", _META_POWER_BIN))
        elif oid in (0x11, 0x1A, 0x2D):
            out.append(("opening", "ON" if val else "OFF", "binary_sensor", _META_DOOR))
        elif oid == 0x12 and isinstance(val, (int, float)):
            co2 = round(float(val))
            if 200 <= co2 <= 10000:
                out.append(("co2", co2, "sensor", _META_CO2))
        elif oid == 0x13 and isinstance(val, (int, float)):
            tvoc = round(float(val))
            if 0 <= tvoc <= 65000:
                out.append(("tvoc", tvoc, "sensor", _META_TVOC))
        elif oid == 0x14 and isinstance(val, (int, float)):
            moist = round(float(val), 2)
            if 0.0 <= moist <= 100.0:
                out.append(("soil_moisture", moist, "sensor", _META_SOIL_MOISTURE))
        elif oid == 0x2F and isinstance(val, (int, float)):
            moist_i = round(float(val))
            if 0 <= moist_i <= 100:
                out.append(("soil_moisture", moist_i, "sensor", _META_SOIL_MOISTURE))
        elif oid == 0x15:
            out.append(("battery_low", "ON" if val else "OFF", "binary_sensor", _META_BAT_LOW))
        elif oid == 0x1C:
            out.append(("gas", "ON" if val else "OFF", "binary_sensor", _META_GAS))
        elif oid == 0x1E:
            out.append(("light", "ON" if val else "OFF", "binary_sensor", _META_LIGHT))
        elif oid == 0x1F:
            out.append(("lock_open", "ON" if val else "OFF", "binary_sensor", _META_LOCK_INFO))
        elif oid == 0x20:
            out.append(("moisture", "ON" if val else "OFF", "binary_sensor", _META_MOISTURE))
        elif oid in (0x21, 0x23, 0x25):
            out.append(("occupancy", "ON" if val else "OFF", "binary_sensor", _META_OCC))
        elif oid == 0x29:
            out.append(("smoke", "ON" if val else "OFF", "binary_sensor", _META_SMOKE))
        elif oid == 0x2B:
            out.append(("tamper", "ON" if val else "OFF", "binary_sensor", _META_TAMPER))
        elif oid == 0x2C:
            out.append(("vibration", "ON" if val else "OFF", "binary_sensor", _META_VIBRATION))
        elif oid == 0x3A and isinstance(val, str):
            act = _NATIVE_BTHOME_BUTTON_MAP.get(val)
            if act is not None:
                out.append(("action", act, "sensor", _META_ACTION))
        elif oid == 0x3C and isinstance(val, str) and steps and steps > 0:
            if val in ("rotate_left", "rotate_right"):
                out.append(("action", f"{val}_{steps}", "sensor", _META_ACTION))
    return out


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
        if _BTHOME_PARSE_SERVICE_DATA is not None:
            try:
                _v, _m, _enc, _trig, _pkt, _cnt, meas = _BTHOME_PARSE_SERVICE_DATA(
                    0x181E, raw, norm_mac, bindkey
                )
            except ValueError as exc:
                if "decryption" in str(exc).lower() or "key" in str(exc).lower():
                    return None
                meas = None
            if meas is not None:
                if counter_tracker is not None and not counter_tracker.commit(
                    norm_mac, cnt, now, strict_v4=True, payload=ct_payload
                ):
                    return None
                items = _map_native_bthome_measurements(meas)
                if items:
                    return PassiveBleResult(
                        mac=norm_mac,
                        brand="BTHome",
                        model="BTHome v1 Sensor",
                        protocol="bthome_v1",
                        frame_cnt=frame_cnt,
                        items=items,
                    )
                return None
        nonce = _ST_NONCE_BTHOME_V1.pack(mac_be, 0x181E, cnt_bytes)
        payload = _decrypt_bthome_ccm(bindkey, nonce, ct_payload, raw[-4:])
        if payload is None:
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
        if _BTHOME_PARSE_SERVICE_DATA is not None:
            try:
                _v, _m, _enc, _trig, pkt_id, _cnt, meas = _BTHOME_PARSE_SERVICE_DATA(
                    0x181C, raw, norm_mac, None
                )
                items = _map_native_bthome_measurements(meas)
                if items:
                    return PassiveBleResult(
                        mac=norm_mac,
                        brand="BTHome",
                        model="BTHome v1 Sensor",
                        protocol="bthome_v1",
                        frame_cnt=pkt_id,
                        items=items,
                    )
            except ValueError:
                pass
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
        if _BTHOME_PARSE_SERVICE_DATA is not None and not has_mac:
            try:
                _v, _m, _enc, _trig, _pkt, _cnt, meas = _BTHOME_PARSE_SERVICE_DATA(
                    0xFCD2, raw, norm_mac, bindkey
                )
            except ValueError as exc:
                if "decryption" in str(exc).lower() or "key" in str(exc).lower():
                    return None
                meas = None
            if meas is not None:
                if counter_tracker is not None and not counter_tracker.commit(
                    norm_mac, cnt, now, strict_v4=True, payload=ct_payload
                ):
                    return None
                items = _map_native_bthome_measurements(meas)
                if items and b"\x3a\x81" not in raw:
                    return PassiveBleResult(
                        mac=norm_mac,
                        brand="BTHome",
                        model="BTHome v2 Sensor",
                        protocol="bthome_v2",
                        frame_cnt=frame_cnt,
                        items=items,
                    )
                if not items and b"\x3a\x81" not in raw:
                    return None
        nonce = _ST_NONCE_BTHOME.pack(mac_be, 0xFCD2, dev_info, cnt_bytes)
        payload = _decrypt_bthome_ccm(bindkey, nonce, ct_payload, raw[-4:])
        if payload is None:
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
        if _BTHOME_PARSE_SERVICE_DATA is not None and b"\x3a\x81" not in raw:
            std_raw = (bytes([dev_info & ~0x02]) + raw[7:]) if has_mac else raw
            try:
                _v, _m, _enc, _trig, pkt_id, _cnt, meas = _BTHOME_PARSE_SERVICE_DATA(
                    0xFCD2, std_raw, norm_mac, None
                )
                items = _map_native_bthome_measurements(meas)
                if items:
                    return PassiveBleResult(
                        mac=norm_mac,
                        brand="BTHome",
                        model="BTHome v2 Sensor",
                        protocol="bthome_v2",
                        frame_cnt=pkt_id,
                        items=items,
                    )
            except ValueError:
                pass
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
            if pos + 1 + slen > n:
                break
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
