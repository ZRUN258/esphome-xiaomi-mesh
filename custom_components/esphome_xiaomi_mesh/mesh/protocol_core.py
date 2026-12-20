"""Thin Python adapter over Rust `xiaomi_mesh_native` for SIG BLE Mesh & MiBeacon primitives."""
from __future__ import annotations

import math
from typing import Any

try:
    from ._native_loader import load_native
except ImportError:
    from ..core._native_loader import load_native

_NATIVE = load_native()
_AES_ECB = _NATIVE.aes_ecb
_AES_CMAC = _NATIVE.aes_cmac
_S1 = _NATIVE.s1
_K1 = _NATIVE.k1
_K2 = _NATIVE.k2
_K3 = _NATIVE.k3
_K4 = _NATIVE.k4
_DERIVE_IDENTITY_KEY = _NATIVE.derive_identity_key
_DERIVE_BEACON_KEY = _NATIVE.derive_beacon_key
_VERIFY_SECURE_NETWORK_BEACON = _NATIVE.verify_secure_network_beacon
_SAR_ENCODE = _NATIVE.sar_encode
_RGB_TO_HSL16 = _NATIVE.rgb_to_hsl16
_HSL16_TO_RGB = _NATIVE.hsl16_to_rgb
_RGB24_TO_HSL16 = _NATIVE.rgb24_to_hsl16
_HSL16_TO_RGB24 = _NATIVE.hsl16_to_rgb24
_ENCODE_HSL_SET = _NATIVE.encode_hsl_set
_ENCODE_MIOT_VALUE = _NATIVE.encode_miot_value
_ENCODE_MIOT_TYPED_VALUE = _NATIVE.encode_miot_typed_value
_DECODE_MIOT_VALUE = _NATIVE.decode_miot_value
_ENCODE_MIOT_GET_PROPERTY = _NATIVE.encode_miot_get_property
_ENCODE_MIOT_SET_PROPERTY = _NATIVE.encode_miot_set_property
_ENCODE_MIOT_ACTION = _NATIVE.encode_miot_action
_IS_PLACEHOLDER_BEACONKEY = _NATIVE.is_placeholder_beaconkey
_EXPAND_LEGACY_BEACONKEY = _NATIVE.expand_legacy_beaconkey
_BUILD_MIBEACON_V4_NONCE = _NATIVE.build_mibeacon_v4_nonce
_BUILD_MIBEACON_V2_NONCE = _NATIVE.build_mibeacon_v2_nonce
_PARSE_MIBEACON_OBJECTS = _NATIVE.parse_mibeacon_objects

XIAOMI_COMPANY_ID = 0x038F
XIAOMI_COMPANY_LE = b"\x8f\x03"

OP_MIOT_GET = b"\xc1" + XIAOMI_COMPANY_LE
OP_MIOT_SET = b"\xc3" + XIAOMI_COMPANY_LE
OP_MIOT_SET_UNACK = b"\xc4" + XIAOMI_COMPANY_LE
OP_MIOT_STATUS = b"\xc5" + XIAOMI_COMPANY_LE
OP_MIOT_ACTION_ACK = b"\xc6" + XIAOMI_COMPANY_LE
OP_MIOT_EVENT = b"\xc8" + XIAOMI_COMPANY_LE
OP_MIOT_ACTION = b"\xca" + XIAOMI_COMPANY_LE
OP_MIOT_EVENT_IND = b"\xcb" + XIAOMI_COMPANY_LE
OP_MIOT_INDICATION = b"\xce" + XIAOMI_COMPANY_LE
OP_MIOT_INDICATION_ACK = b"\xcf" + XIAOMI_COMPANY_LE

MIOT_TYPE_NUMBER = 0
MIOT_TYPE_BOOL = 1
MIOT_TYPE_FLOAT = 2
MIOT_TYPE_STRING = 3

OP_LIGHT_HSL_SET = b"\x82\x76"
OP_LIGHT_HSL_SET_UNACK = b"\x82\x77"

MESH_GROUP_ADDR_MIN = 0xC000
MESH_GROUP_ADDR_MAX = 0xFEFF

LEGACY_MIBEACON_KEY_PAD = b"\x8d\x3d\x3c\x97"


def has_crypto() -> bool:
    """Return True when the compiled Rust crypto engine is available."""
    return _NATIVE is not None


def aes_ecb(key: bytes, block: bytes, *, _aes_alg: Any = None, _encryptor: Any = None) -> bytes:
    """Encrypt one 16-byte AES-128-ECB block via Rust."""
    del _aes_alg, _encryptor
    return _AES_ECB(key, block)


def aes_cmac(key: bytes, msg: bytes, *, _aes_alg: Any = None) -> bytes:
    """Compute RFC 4493 AES-128-CMAC via Rust."""
    del _aes_alg
    return _AES_CMAC(key, msg)


def s1(m: bytes | bytearray | memoryview) -> bytes:
    return _S1(bytes(m))


def k1(n: bytes, salt: bytes, p: bytes) -> bytes:
    return _K1(n, salt, p)


def k2(net_key: bytes, p: bytes = b"\x00") -> tuple[int, bytes, bytes]:
    return _K2(net_key, p)


def k3(net_key: bytes) -> bytes:
    return _K3(net_key)


def k4(app_key: bytes) -> int:
    return _K4(app_key)


def derive_identity_key(net_key: bytes) -> bytes:
    return _DERIVE_IDENTITY_KEY(net_key)


def derive_beacon_key(net_key: bytes) -> bytes:
    return _DERIVE_BEACON_KEY(net_key)


def verify_secure_network_beacon(
    beacon: bytes,
    network_id: bytes,
    beacon_key: bytes,
) -> dict[str, Any] | None:
    if len(network_id) != 8 or len(beacon_key) != 16:
        return None
    return _VERIFY_SECURE_NETWORK_BEACON(bytes(beacon), network_id, beacon_key)


def sar_encode(msg_type: int, payload: bytes, mtu: int = 23) -> list[bytes]:
    return _SAR_ENCODE(msg_type, bytes(payload), mtu)


def is_group_address(addr: int) -> bool:
    if isinstance(addr, bool):
        return False
    try:
        val = int(addr)
    except (TypeError, ValueError):
        return False
    return MESH_GROUP_ADDR_MIN <= val <= MESH_GROUP_ADDR_MAX


def parse_mesh_address(raw: object, *, allow_group: bool = False) -> int:
    if raw is None or isinstance(raw, bool):
        return 0
    if isinstance(raw, int):
        val = raw
    elif isinstance(raw, str):
        s = raw.strip().lower()
        if not s:
            return 0
        try:
            val = int(s, 16) if (s.startswith("0x") or any(ch in s for ch in "abcdef")) else int(s, 10)
        except ValueError:
            return 0
    else:
        return 0
    if 1 <= val <= 0x7FFF:
        return val
    if allow_group and is_group_address(val):
        return val
    return 0


def mesh_values_match(
    reported: object,
    target: object,
    *,
    category: str = "",
    piid: int = 0,
) -> bool:
    """Return True when a reported Mesh property state satisfies a target write."""
    if reported is None:
        return False
    if isinstance(target, bool):
        if isinstance(reported, bool):
            return reported is target
        if isinstance(reported, (int, float)) and not isinstance(reported, bool) and reported in (0, 1):
            return bool(reported) is target
        return False
    if isinstance(target, (int, float)) and not isinstance(target, bool):
        if isinstance(reported, bool) or not isinstance(reported, (int, float)):
            return False
        tf = float(target)
        rf = float(reported)
        if not (math.isfinite(tf) and math.isfinite(rf)):
            return False
        if rf == tf:
            return True
        if category in ("light", "dimmer", "cct_light", "rgb_light"):
            if piid == 2:
                return abs(rf - tf) <= max(2.0, abs(tf) * 0.02)
            if piid == 3:
                return abs(rf - tf) <= 50.0
            if piid == 4:
                ti = int(tf) & 0xFFFFFF
                ri = int(rf) & 0xFFFFFF
                return max(
                    abs(((ri >> 16) & 0xFF) - ((ti >> 16) & 0xFF)),
                    abs(((ri >> 8) & 0xFF) - ((ti >> 8) & 0xFF)),
                    abs((ri & 0xFF) - (ti & 0xFF)),
                ) <= 8
        if isinstance(target, float) or isinstance(reported, float):
            return abs(rf - tf) <= 0.1
        return False
    return reported == target


def rgb_to_hsl16(r: int, g: int, b: int) -> tuple[int, int, int]:
    return _RGB_TO_HSL16(max(0, min(255, int(r))), max(0, min(255, int(g))), max(0, min(255, int(b))))


def hsl16_to_rgb(hue16: int, sat16: int, light16: int) -> tuple[int, int, int]:
    return _HSL16_TO_RGB(int(hue16) & 0xFFFF, max(0, min(65535, int(sat16))), max(0, min(65535, int(light16))))


def rgb24_to_hsl16(rgb24: int) -> tuple[int, int, int]:
    return _RGB24_TO_HSL16(int(rgb24) & 0xFFFFFF)


def hsl16_to_rgb24(hue16: int, sat16: int, light16: int) -> int:
    return _HSL16_TO_RGB24(int(hue16) & 0xFFFF, max(0, min(65535, int(sat16))), max(0, min(65535, int(light16))))


def encode_hsl_set(lightness: int, hue: int, saturation: int, tid: int, *, ack: bool = True) -> bytes:
    return _ENCODE_HSL_SET(max(0, min(65535, int(lightness))), int(hue) & 0xFFFF, max(0, min(65535, int(saturation))), tid & 0xFF, ack)


_STRICT_INT_BOUNDS: dict[str, tuple[int, int]] = {
    "uint8": (0, 0xFF),
    "int8": (-0x80, 0x7F),
    "uint16": (0, 0xFFFF),
    "int16": (-0x8000, 0x7FFF),
    "uint32": (0, 0xFFFFFFFF),
    "int32": (-0x80000000, 0x7FFFFFFF),
}


def encode_miot_value(fmt: str, value: Any, *, strict: bool = False) -> bytes | None:
    if strict:
        f = (fmt or "").strip().lower()
        bounds = _STRICT_INT_BOUNDS.get(f)
        if bounds is not None:
            if isinstance(value, bool):
                raise TypeError(f"bool value not allowed for strict {fmt}")
            if not isinstance(value, int):
                raise TypeError(f"expected int for strict {fmt}, got {type(value).__name__}")
            lo, hi = bounds
            if not (lo <= value <= hi):
                raise ValueError(f"{fmt} value {value} out of range [{lo}, {hi}]")
    out = _ENCODE_MIOT_VALUE(str(fmt or ""), value)
    if strict and out is None:
        raise KeyError(fmt)
    return out


def encode_miot_typed_value(
    fmt: str,
    value: Any,
    *,
    strict_float: bool = False,
) -> tuple[bytes, int] | None:
    if strict_float and (fmt or "").strip().lower() == "float":
        fv = float(value)
        if not math.isfinite(fv):
            raise ValueError(f"non-finite float value: {value!r}")
    return _ENCODE_MIOT_TYPED_VALUE(str(fmt or ""), value)


def decode_miot_value(
    fmt: str,
    raw: bytes,
    *,
    miot_type: int | None = None,
    strict_len: bool = True,
) -> Any:
    return _DECODE_MIOT_VALUE(str(fmt or ""), bytes(raw), miot_type, strict_len)


def encode_miot_get_property(siid: int, piid: int) -> bytes:
    return _ENCODE_MIOT_GET_PROPERTY(siid & 0xFF, piid & 0xFF)


def encode_miot_set_property(
    siid: int,
    piid: int,
    value: bytes,
    *,
    ack: bool = True,
    tid: int | None = None,
    miot_type: int | None = MIOT_TYPE_NUMBER,
    pad_to_4: bool = True,
    omit_tail_when_no_tid: bool = True,
) -> bytes:
    return _ENCODE_MIOT_SET_PROPERTY(
        siid & 0xFF,
        piid & 0xFF,
        bytes(value),
        ack,
        None if tid is None else (tid & 0xFF),
        None if miot_type is None else (miot_type & 0x03),
        pad_to_4,
        omit_tail_when_no_tid,
    )


def encode_miot_action(
    siid: int,
    aiid: int,
    tid: int,
    in_bytes: bytes = b"",
    *,
    tid_after: bool = True,
) -> bytes:
    return _ENCODE_MIOT_ACTION(siid & 0xFF, aiid & 0xFF, tid & 0xFF, bytes(in_bytes), tid_after)


def is_placeholder_beaconkey(raw: str | bytes | bytearray | memoryview | None) -> bool:
    if raw is None:
        return False
    if isinstance(raw, (bytes, bytearray, memoryview)):
        return _IS_PLACEHOLDER_BEACONKEY(bytes(raw))
    if isinstance(raw, str):
        s = raw.strip().lower()
        return len(s) in (24, 32) and (set(s) <= {"0"} or set(s) <= {"f"})
    return False


def expand_legacy_beaconkey(beaconkey: bytes, *, strict: bool = False) -> bytes:
    return _EXPAND_LEGACY_BEACONKEY(bytes(beaconkey), strict)


def build_mibeacon_v4_nonce(
    mac_le: bytes,
    pdid: int,
    frame_cnt: int,
    ext0: int,
    ext1: int,
    ext2: int,
) -> bytes:
    return _BUILD_MIBEACON_V4_NONCE(
        bytes(mac_le), pdid & 0xFFFF, frame_cnt & 0xFF, ext0 & 0xFF, ext1 & 0xFF, ext2 & 0xFF
    )


def build_mibeacon_v2_nonce(
    frame_ctrl: int,
    pdid: int,
    frame_cnt: int,
    ext0: int,
    ext1: int,
    ext2: int,
    mac_le: bytes,
) -> bytes:
    return _BUILD_MIBEACON_V2_NONCE(
        frame_ctrl & 0xFFFF,
        pdid & 0xFFFF,
        frame_cnt & 0xFF,
        ext0 & 0xFF,
        ext1 & 0xFF,
        ext2 & 0xFF,
        bytes(mac_le)[:6],
    )


def parse_mibeacon_objects(
    plaintext: bytes,
    *,
    stop_on_zero_len: bool = True,
) -> list[tuple[int, bytes]]:
    return _PARSE_MIBEACON_OBJECTS(bytes(plaintext), stop_on_zero_len)


__all__ = [
    "LEGACY_MIBEACON_KEY_PAD",
    "MESH_GROUP_ADDR_MAX",
    "MESH_GROUP_ADDR_MIN",
    "MIOT_TYPE_BOOL",
    "MIOT_TYPE_FLOAT",
    "MIOT_TYPE_NUMBER",
    "MIOT_TYPE_STRING",
    "OP_LIGHT_HSL_SET",
    "OP_LIGHT_HSL_SET_UNACK",
    "OP_MIOT_ACTION",
    "OP_MIOT_ACTION_ACK",
    "OP_MIOT_EVENT",
    "OP_MIOT_EVENT_IND",
    "OP_MIOT_GET",
    "OP_MIOT_INDICATION",
    "OP_MIOT_INDICATION_ACK",
    "OP_MIOT_SET",
    "OP_MIOT_SET_UNACK",
    "OP_MIOT_STATUS",
    "XIAOMI_COMPANY_ID",
    "XIAOMI_COMPANY_LE",
    "aes_cmac",
    "aes_ecb",
    "build_mibeacon_v2_nonce",
    "build_mibeacon_v4_nonce",
    "decode_miot_value",
    "derive_beacon_key",
    "derive_identity_key",
    "encode_hsl_set",
    "encode_miot_action",
    "encode_miot_get_property",
    "encode_miot_set_property",
    "encode_miot_typed_value",
    "encode_miot_value",
    "expand_legacy_beaconkey",
    "has_crypto",
    "hsl16_to_rgb",
    "hsl16_to_rgb24",
    "is_group_address",
    "is_placeholder_beaconkey",
    "k1",
    "k2",
    "k3",
    "k4",
    "mesh_values_match",
    "parse_mesh_address",
    "parse_mibeacon_objects",
    "rgb24_to_hsl16",
    "rgb_to_hsl16",
    "s1",
    "sar_encode",
    "verify_secure_network_beacon",
]
