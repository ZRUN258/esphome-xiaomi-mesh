"""SIG BLE Mesh 1.0, Xiaomi Mesh 2.0 & Multi-Brand Cryptography, GATT Proxy & 0x2A ADV Engine.

Implements Bluetooth SIG Mesh Profile v1.0.1 cryptography, GATT Proxy (`0x1828`)
SAR framing/filtering, passive `AD Type 0x2A`/`0x2B` RX & TX, SIG Mesh lighting/switch
models (`OnOff`/`Level`/`Lightness`/`CTL`/`HSL`), Xiaomi `0x038F` Vendor Model MIoT-Spec,
and shared post-command acknowledgment verification.
"""
from __future__ import annotations

import asyncio
import collections
import colorsys
import contextlib
import functools
import hmac
import math
import os
import re
import struct
import threading
import time
from collections.abc import Awaitable, Callable, Iterable
from dataclasses import dataclass, field
from typing import Any

GATT_PROV_SERVICE_UUID = "00001827-0000-1000-8000-00805f9b34fb"
GATT_PROV_DATA_IN_UUID = "00002adb-0000-1000-8000-00805f9b34fb"
GATT_PROV_DATA_OUT_UUID = "00002adc-0000-1000-8000-00805f9b34fb"

GATT_PROXY_SERVICE_UUID = "00001828-0000-1000-8000-00805f9b34fb"
GATT_PROXY_DATA_IN_UUID = "00002add-0000-1000-8000-00805f9b34fb"
GATT_PROXY_DATA_OUT_UUID = "00002ade-0000-1000-8000-00805f9b34fb"

# SIG Mesh Foundation Configuration Model opcodes (Section 4.3.4)
OP_CFG_APPKEY_ADD = b"\x00"
OP_CFG_COMPOSITION_DATA_STATUS = b"\x02"
OP_CFG_APPKEY_STATUS = b"\x80\x03"
OP_CFG_COMPOSITION_DATA_GET = b"\x80\x08"
OP_CFG_MODEL_APP_BIND = b"\x80\x3d"
OP_CFG_MODEL_APP_STATUS = b"\x80\x3e"
OP_CFG_NODE_RESET_STATUS = b"\x80\x4a"

# Common SIG Mesh server model IDs for auto-binding & category inference
SIG_MODEL_GEN_ONOFF_SERVER = 0x1000
SIG_MODEL_GEN_LEVEL_SERVER = 0x1002
SIG_MODEL_LIGHT_LIGHTNESS_SERVER = 0x1300
SIG_MODEL_LIGHT_CTL_SERVER = 0x1303
SIG_MODEL_LIGHT_CTL_TEMP_SERVER = 0x1306
SIG_MODEL_LIGHT_HSL_SERVER = 0x1307
SIG_MODEL_LIGHT_HSL_HUE_SERVER = 0x130A
SIG_MODEL_LIGHT_HSL_SAT_SERVER = 0x130B
BINDABLE_SIG_SERVER_MODELS = frozenset(
    {
        SIG_MODEL_GEN_ONOFF_SERVER,
        SIG_MODEL_GEN_LEVEL_SERVER,
        SIG_MODEL_LIGHT_LIGHTNESS_SERVER,
        SIG_MODEL_LIGHT_CTL_SERVER,
        SIG_MODEL_LIGHT_CTL_TEMP_SERVER,
        SIG_MODEL_LIGHT_HSL_SERVER,
        SIG_MODEL_LIGHT_HSL_HUE_SERVER,
        SIG_MODEL_LIGHT_HSL_SAT_SERVER,
    }
)

PROXY_MSG_NETWORK = 0x00
PROXY_MSG_BEACON = 0x01
PROXY_MSG_CONFIG = 0x02
PROXY_MSG_PROV = 0x03

PROXY_CFG_SET_FILTER_TYPE = 0x00
PROXY_CFG_FILTER_STATUS = 0x03
PROXY_FILTER_BLACKLIST = 0x01

MESH_GROUP_ADDR_MIN = 0xC000
MESH_GROUP_ADDR_MAX = 0xFEFF

# Xiaomi Vendor Model (Company ID 0x038F -> LE bytes 0x8F 0x03)
XIAOMI_COMPANY_LE = b"\x8f\x03"
OP_MIOT_GET = b"\xc1\x8f\x03"
OP_MIOT_SET = b"\xc3\x8f\x03"
OP_MIOT_SET_UNACK = b"\xc4\x8f\x03"
OP_MIOT_STATUS = b"\xc5\x8f\x03"
OP_MIOT_ACTION_ACK = b"\xc6\x8f\x03"
OP_MIOT_EVENT = b"\xc8\x8f\x03"
OP_MIOT_EVENT_IND = b"\xcb\x8f\x03"
OP_MIOT_INDICATION = b"\xce\x8f\x03"
OP_MIOT_INDICATION_ACK = b"\xcf\x8f\x03"

# Vendor Model miot_payload_t type field (vendor_mesh_state_t.type)
MIOT_TYPE_NUMBER = 0
MIOT_TYPE_BOOL = 1
MIOT_TYPE_FLOAT = 2
MIOT_TYPE_STRING = 3

# Standard SIG Mesh 2-byte big-endian opcodes (Mesh 1.0 & Mesh 2.0)
OP_GEN_ONOFF_GET = b"\x82\x01"
OP_GEN_ONOFF_SET = b"\x82\x02"
OP_GEN_ONOFF_SET_UNACK = b"\x82\x03"
OP_GEN_ONOFF_STATUS = b"\x82\x04"

OP_GEN_LEVEL_GET = b"\x82\x05"
OP_GEN_LEVEL_SET = b"\x82\x06"
OP_GEN_LEVEL_SET_UNACK = b"\x82\x07"
OP_GEN_LEVEL_STATUS = b"\x82\x08"

OP_LIGHTNESS_GET = b"\x82\x4b"
OP_LIGHTNESS_SET = b"\x82\x4c"
OP_LIGHTNESS_SET_UNACK = b"\x82\x4d"
OP_LIGHTNESS_STATUS = b"\x82\x4e"

OP_CTL_GET = b"\x82\x5d"
OP_CTL_SET_UNACK = b"\x82\x5f"
OP_CTL_STATUS = b"\x82\x60"

OP_CTL_TEMP_GET = b"\x82\x61"
OP_CTL_TEMP_SET = b"\x82\x64"
OP_CTL_TEMP_SET_UNACK = b"\x82\x65"
OP_CTL_TEMP_STATUS = b"\x82\x66"

OP_LIGHT_HSL_GET = b"\x82\x6d"
OP_LIGHT_HSL_SET = b"\x82\x76"
OP_LIGHT_HSL_SET_UNACK = b"\x82\x77"
OP_LIGHT_HSL_STATUS = b"\x82\x78"

_MAX_SAR_BYTES = 1024
_MAX_SEG_SESSIONS = 64
_MAX_REPLAY_CACHE = 1024
_MAX_RAW_ADV_DEDUP = 512
_SEG_TIMEOUT_S = 15.0
_SEG_PARTIAL_ACK_AFTER_S = 1.2
_TX_SEG_CACHE_MAX = 16
_TX_SEG_TTL_S = 5.0
_UNKNOWN_SOURCES_MAX = 64
_LIGHT_CATEGORIES = frozenset({"light", "dimmer", "cct_light", "rgb_light"})
_CATEGORY_PRIORITY: dict[str, int] = {
    "rgb_light": 6,
    "cct_light": 5,
    "light": 4,
    "dimmer": 3,
    "sensor": 2,
    "curtain": 2,
    "climate": 2,
    "plug": 1,
    "switch": 0,
}


def _categories_compatible(cat_a: str, cat_b: str, *, same_mac: bool) -> bool:
    if cat_a == cat_b:
        return True
    if cat_a in ("switch", "plug") and cat_b in ("switch", "plug"):
        return True
    if cat_a in _LIGHT_CATEGORIES and cat_b in _LIGHT_CATEGORIES:
        return True
    return bool(
        same_mac
        and cat_a not in ("sensor", "curtain", "climate")
        and cat_b not in ("sensor", "curtain", "climate")
    )


_MAC_SEP_RE = re.compile(r"[:\-\.\s]")
_HEX12_RE = re.compile(r"[0-9A-F]{12}")
_ST_I8 = struct.Struct("<b")
_ST_U16_LE = struct.Struct("<H")
_ST_I16_LE = struct.Struct("<h")
_ST_U32_LE = struct.Struct("<I")
_ST_I32_LE = struct.Struct("<i")
_ST_F32_LE = struct.Struct("<f")
_ST_HB_LE = struct.Struct("<HB")
_ST_hB_LE = struct.Struct("<hB")
_ST_HhB_LE = struct.Struct("<HhB")
_ST_HHhB_LE = struct.Struct("<HHhB")
_ST_2H_LE = struct.Struct("<HH")
_ST_3H_LE = struct.Struct("<HHH")
_ST_3HB_LE = struct.Struct("<HHHB")
_ST_5H_LE = struct.Struct("<HHHHH")
_ST_HBB_LE = struct.Struct("<HBB")
_ST_U16_BE = struct.Struct(">H")
_ST_U32_BE = struct.Struct(">I")
_ST_BIH_BE = struct.Struct(">BIH")
_ST_IH_BE = struct.Struct(">IH")
_ST_NET_NONCE = struct.Struct(">BIH2xI")
_ST_ACC_NONCE = struct.Struct(">BIHHI")

_CRYPTO_CACHE: tuple | None = None
_CRYPTO_CHECKED = False


def _crypto():
    global _CRYPTO_CACHE, _CRYPTO_CHECKED
    if not _CRYPTO_CHECKED:
        _CRYPTO_CHECKED = True
        try:
            from cryptography.hazmat.primitives import cmac
            from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
            from cryptography.hazmat.primitives.ciphers.aead import AESCCM

            _CRYPTO_CACHE = (cmac, Cipher, algorithms, modes, AESCCM)
        except Exception:
            _CRYPTO_CACHE = None
    return _CRYPTO_CACHE


def has_crypto() -> bool:
    """Return True if `cryptography` AES primitives are available."""
    return (_CRYPTO_CACHE or _crypto()) is not None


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


_ECB_TLS = threading.local()


def _ecb_encryptor(key: bytes):
    """Return a cached thread-local AES-ECB encryptor for *key* (max 64 keys per thread)."""
    cache: dict[bytes, Any] | None = getattr(_ECB_TLS, "cache", None)
    if cache is None:
        cache = {}
        _ECB_TLS.cache = cache
    enc = cache.get(key)
    if enc is None:
        if len(cache) >= 64:
            old_enc = cache.pop(next(iter(cache)))
            with contextlib.suppress(Exception):
                old_enc.finalize()
        enc = _ecb_cipher(key).encryptor()
        cache[key] = enc
    return enc


@functools.lru_cache(maxsize=64)
def _ecb_cipher(key: bytes):
    mod = _CRYPTO_CACHE or _crypto()
    if mod is None:
        raise RuntimeError("cryptography package is required")
    _cmac, cipher_cls, algorithms, modes, _aesccm = mod
    return cipher_cls(algorithms.AES(key), modes.ECB())


@functools.lru_cache(maxsize=64)
def _aesccm_cipher(key: bytes, tag_length: int):
    mod = _CRYPTO_CACHE or _crypto()
    if mod is None:
        raise RuntimeError("cryptography package is required")
    return mod[4](key, tag_length=tag_length)


def aes_cmac(key: bytes, msg: bytes) -> bytes:
    """Compute AES-128-CMAC."""
    mod = _CRYPTO_CACHE or _crypto()
    if mod is None:
        raise RuntimeError("cryptography package is required")
    cmac_mod, _cipher, algorithms, _modes, _aesccm = mod
    c = cmac_mod.CMAC(algorithms.AES(key))
    c.update(msg)
    return c.finalize()


@functools.lru_cache(maxsize=16)
def s1(m: bytes) -> bytes:
    """SIG Mesh s1 salt generation function (Section 3.8.2.4)."""
    return aes_cmac(b"\x00" * 16, m)


def k1(n: bytes, salt: bytes, p: bytes) -> bytes:
    """SIG Mesh k1 derivation function (Section 3.8.2.5)."""
    t = aes_cmac(salt, n)
    return aes_cmac(t, p)


def k2(n: bytes, p: bytes = b"\x00") -> tuple[int, bytes, bytes]:
    """Derive `(NID, EncryptionKey, PrivacyKey)` from 16-byte `NetKey` (Section 3.8.2.6)."""
    salt = s1(b"smk2")
    t = aes_cmac(salt, n)
    t1 = aes_cmac(t, p + b"\x01")
    t2 = aes_cmac(t, t1 + p + b"\x02")
    t3 = aes_cmac(t, t2 + p + b"\x03")
    return t1[15] & 0x7F, t2, t3


def k3(n: bytes) -> bytes:
    """Derive 8-byte `NetworkID` from 16-byte `NetKey` (Section 3.8.2.7)."""
    salt = s1(b"smk3")
    t = aes_cmac(salt, n)
    return aes_cmac(t, b"id64\x01")[-8:]


def k4(n: bytes) -> int:
    """Derive 6-bit `AID` from 16-byte `AppKey` (Section 3.8.2.8)."""
    salt = s1(b"smk4")
    t = aes_cmac(salt, n)
    return aes_cmac(t, b"id6\x01")[15] & 0x3F


def derive_identity_key(net_key: bytes) -> bytes:
    """Derive 16-byte `IdentityKey` for Node Identity matching (Section 3.8.6.3.2)."""
    return k1(net_key, s1(b"nkik"), b"id128\x01")


def derive_beacon_key(net_key: bytes) -> bytes:
    """Derive 16-byte `BeaconKey` for Secure Network Beacon authentication (Section 3.8.6.3.1)."""
    return k1(net_key, s1(b"nkbk"), b"id128\x01")


def match_proxy_service_data(
    service_data: bytes,
    network_id: bytes,
    *,
    identity_key: bytes = b"",
    known_addresses: Iterable[int] | None = None,
    id_ecb: Any = None,
    id_enc: Any = None,
    scratch_in: bytearray | None = None,
    scratch_out: bytearray | None = None,
) -> tuple[bool, int | None]:
    """Check if `0x1828` GATT Proxy Service Data belongs to our Mesh network.

    Returns `(matched, matched_unicast_addr_or_None)`.
    Supports Identification Type `0x00` (Network ID) and `0x01` (Node Identity).
    """
    if not service_data or len(network_id) != 8:
        return False, None
    id_type = service_data[0]
    if id_type == 0x00 and len(service_data) >= 9:
        return service_data[1:9] == network_id, None
    if (
        id_type == 0x01
        and len(service_data) >= 17
        and known_addresses
        and (id_enc is not None or id_ecb is not None or len(identity_key) == 16)
    ):
        mv = memoryview(service_data)
        adv_hash = mv[1:9]
        blk = scratch_in if scratch_in is not None else bytearray(16)
        blk[:6] = b"\x00\x00\x00\x00\x00\x00"
        blk[6:14] = mv[9:17]
        out = scratch_out if scratch_out is not None else bytearray(32)
        out_tail = memoryview(out)[8:16]
        if id_enc is not None:
            for addr in known_addresses:
                _ST_U16_BE.pack_into(blk, 14, addr & 0xFFFF)
                id_enc.update_into(blk, out)
                if out_tail == adv_hash:
                    return True, addr
            return False, None
        enc = id_ecb.encryptor() if id_ecb is not None else _ecb_encryptor(identity_key)
        try:
            for addr in known_addresses:
                _ST_U16_BE.pack_into(blk, 14, addr & 0xFFFF)
                enc.update_into(blk, out)
                if out_tail == adv_hash:
                    return True, addr
        finally:
            if id_ecb is not None:
                enc.finalize()
    return False, None


@functools.lru_cache(maxsize=64)
def _verify_beacon_cached(beacon22: bytes, beacon_key: bytes) -> tuple[int, int] | None:
    calc = aes_cmac(beacon_key, beacon22[1:14])[:8]
    if not hmac.compare_digest(calc, beacon22[14:22]):
        return None
    return beacon22[1], _ST_U32_BE.unpack_from(beacon22, 10)[0]


def verify_secure_network_beacon(beacon: bytes, network_id: bytes, beacon_key: bytes) -> dict | None:
    """Verify a 22-byte Secure Network Beacon (`0x01 | flags | net_id[8] | iv_index[4] | auth[8]`)."""
    if (
        len(beacon) < 22
        or beacon[0] != 0x01
        or len(beacon_key) != 16
        or len(network_id) != 8
        or not hmac.compare_digest(beacon[2:10], network_id)
    ):
        return None
    verified = _verify_beacon_cached(beacon[:22], beacon_key)
    if verified is None:
        return None
    flags, iv_index = verified
    return {
        "flags": flags,
        "key_refresh": bool(flags & 0x01),
        "iv_update": bool(flags & 0x02),
        "iv_index": iv_index,
    }


def sar_encode(msg_type: int, payload: bytes, mtu: int = 23) -> list[bytes]:
    """Encode a Proxy PDU into one or more GATT Proxy SAR chunks (Section 6.3.1)."""
    max_chunk = max(4, mtu - 3)
    body_max = max_chunk - 1
    mtype = msg_type & 0x3F
    if len(payload) <= body_max:
        return [bytes(((0b00 << 6) | mtype,)) + payload]
    chunks: list[bytes] = []
    pos = 0
    total = len(payload)
    while pos < total:
        end = min(total, pos + body_max)
        if pos == 0:
            sar = 0b01
        elif end >= total:
            sar = 0b11
        else:
            sar = 0b10
        chunks.append(bytes(((sar << 6) | mtype,)) + payload[pos:end])
        pos = end
    return chunks


class ProxySarAssembler:
    """Reassemble incoming `0x2ADE` GATT Proxy SAR notifications (with SIG Mesh 20s SAR timeout)."""

    __slots__ = ("_buf", "_msg_type", "_started_at")
    _SAR_TIMEOUT_S = 20.0

    def __init__(self) -> None:
        self._msg_type: int | None = None
        self._buf = bytearray()
        self._started_at: float = 0.0

    def reset(self) -> None:
        self._msg_type = None
        self._buf.clear()
        self._started_at = 0.0

    def feed(self, chunk: bytes) -> tuple[int, bytes] | None:
        if not chunk:
            return None
        b0 = chunk[0]
        sar = (b0 >> 6) & 0x03
        mtype = b0 & 0x3F
        if sar == 0b00:
            if self._msg_type is not None:
                self.reset()
            return mtype, chunk[1:]
        now = time.monotonic()
        if self._msg_type is not None and self._started_at > 0.0 and (now - self._started_at) > self._SAR_TIMEOUT_S:
            self.reset()
        body = memoryview(chunk)[1:]
        if sar == 0b01:
            if len(body) > _MAX_SAR_BYTES:
                self.reset()
                return None
            self._msg_type = mtype
            self._buf = bytearray(body)
            self._started_at = now
            return None
        if self._msg_type != mtype:
            self.reset()
            return None
        if len(self._buf) + len(body) > _MAX_SAR_BYTES:
            self.reset()
            return None
        self._buf.extend(body)
        if sar == 0b11:
            out = (mtype, bytes(self._buf))
            self.reset()
            return out
        return None


def _pack_u24(val: int) -> bytes:
    return bytes(((val >> 16) & 0xFF, (val >> 8) & 0xFF, val & 0xFF))


def _unpack_u24(raw: bytes | memoryview) -> int:
    return (raw[0] << 16) | (raw[1] << 8) | raw[2]


def _build_net_nonce(ctl_ttl: int, seq: int, src: int, iv_index: int, is_proxy_config: bool) -> tuple[bytes, int]:
    if is_proxy_config:
        return _ST_NET_NONCE.pack(0x03, seq & 0xFFFFFF, src & 0xFFFF, iv_index & 0xFFFFFFFF), 8
    return (
        _ST_NET_NONCE.pack(0x00, ((ctl_ttl & 0xFF) << 24) | (seq & 0xFFFFFF), src & 0xFFFF, iv_index & 0xFFFFFFFF),
        8 if (ctl_ttl & 0x80) else 4,
    )


def _build_access_nonce(is_dev_key: bool, aszmic: int, seq: int, src: int, dst: int, iv_index: int) -> bytes:
    return _ST_ACC_NONCE.pack(
        0x02 if is_dev_key else 0x01,
        ((aszmic & 1) << 31) | (seq & 0xFFFFFF),
        src & 0xFFFF,
        dst & 0xFFFF,
        iv_index & 0xFFFFFFFF,
    )


def encrypt_network_pdu(
    *,
    nid: int,
    enc_key: bytes,
    priv_key: bytes,
    iv_index: int,
    ctl: bool,
    ttl: int,
    seq: int,
    src: int,
    dst: int,
    transport_pdu: bytes,
    is_proxy_config: bool = False,
    enc_ccm: Any = None,
    priv_ecb: Any = None,
    priv_enc: Any = None,
    scratch_in: bytearray | None = None,
    scratch_out: bytearray | None = None,
) -> bytes:
    """Encrypt & obfuscate a SIG Mesh Network PDU or Proxy Configuration PDU."""
    ctl_ttl = ((1 if ctl else 0) << 7) | (ttl & 0x7F)
    seq24 = seq & 0xFFFFFF
    src16 = src & 0xFFFF
    iv32 = iv_index & 0xFFFFFFFF
    nonce, tag_len = _build_net_nonce(ctl_ttl, seq24, src16, iv32, is_proxy_config)
    ccm = enc_ccm if enc_ccm is not None else _aesccm_cipher(enc_key, tag_len)
    enc_payload = ccm.encrypt(nonce, _ST_U16_BE.pack(dst & 0xFFFF) + transport_pdu, b"")
    in_buf = scratch_in if scratch_in is not None else bytearray(16)
    out_buf = scratch_out if scratch_out is not None else bytearray(32)
    in_buf[:5] = b"\x00\x00\x00\x00\x00"
    _ST_U32_BE.pack_into(in_buf, 5, iv32)
    if len(enc_payload) >= 7:
        in_buf[9:16] = memoryview(enc_payload)[:7]
    else:
        in_buf[9:16] = b"\x00\x00\x00\x00\x00\x00\x00"
        in_buf[9 : 9 + len(enc_payload)] = enc_payload
    if priv_enc is not None:
        priv_enc.update_into(in_buf, out_buf)
    elif priv_ecb is not None:
        ecb = priv_ecb.encryptor()
        try:
            ecb.update_into(in_buf, out_buf)
        finally:
            ecb.finalize()
    else:
        _ecb_encryptor(priv_key).update_into(in_buf, out_buf)
    p_hi, p_lo = _ST_IH_BE.unpack_from(out_buf, 0)
    hdr_hi = ((ctl_ttl << 24) | seq24) ^ p_hi
    obf_src = src16 ^ p_lo
    ivi_nid = ((iv_index & 1) << 7) | (nid & 0x7F)
    return _ST_BIH_BE.pack(ivi_nid, hdr_hi, obf_src) + enc_payload


@dataclass(frozen=True, slots=True)
class DecryptedNetworkPdu:
    iv_index: int
    nid: int
    ctl: bool
    ttl: int
    seq: int
    src: int
    dst: int
    transport_pdu: bytes


def decrypt_network_pdu(
    pdu: bytes,
    *,
    nid: int,
    enc_key: bytes,
    priv_key: bytes,
    iv_index: int,
    is_proxy_config: bool = False,
    enc_ccm4: Any = None,
    enc_ccm8: Any = None,
    priv_ecb: Any = None,
    priv_enc: Any = None,
    scratch_in: bytearray | None = None,
    scratch_out: bytearray | None = None,
) -> DecryptedNetworkPdu | None:
    """De-obfuscate & decrypt a SIG Mesh Network or Proxy Configuration PDU."""
    if (_CRYPTO_CACHE is None and _crypto() is None) or len(pdu) < 14:
        return None
    b0 = pdu[0]
    ivi = (b0 >> 7) & 0x01
    pdu_nid = b0 & 0x7F
    if pdu_nid != (nid & 0x7F):
        return None

    # SIG Mesh Profile 3.4.6.3: IVI matches current IV Index or IV Index - 1 (reject IVI=1 at IV=0)
    if (iv_index & 1) == ivi:
        eff_iv = iv_index
    elif iv_index > 0:
        eff_iv = iv_index - 1
    else:
        return None
    iv32 = eff_iv & 0xFFFFFFFF
    in_buf = scratch_in if scratch_in is not None else bytearray(16)
    out_buf = scratch_out if scratch_out is not None else bytearray(32)
    in_buf[:5] = b"\x00\x00\x00\x00\x00"
    _ST_U32_BE.pack_into(in_buf, 5, iv32)
    in_buf[9:16] = memoryview(pdu)[7:14]
    if priv_enc is not None:
        priv_enc.update_into(in_buf, out_buf)
    elif priv_ecb is not None:
        ecb = priv_ecb.encryptor()
        try:
            ecb.update_into(in_buf, out_buf)
        finally:
            ecb.finalize()
    else:
        _ecb_encryptor(priv_key).update_into(in_buf, out_buf)
    obf_hi, obf_src = _ST_IH_BE.unpack_from(pdu, 1)
    p_hi, p_lo = _ST_IH_BE.unpack_from(out_buf, 0)
    hdr_hi = obf_hi ^ p_hi
    ctl_ttl = (hdr_hi >> 24) & 0xFF
    seq = hdr_hi & 0xFFFFFF
    src = obf_src ^ p_lo
    if not is_proxy_config and not (0x0001 <= src <= 0x7FFF):
        return None
    ctl = bool(ctl_ttl & 0x80)
    ttl = ctl_ttl & 0x7F
    nonce, tag_len = _build_net_nonce(ctl_ttl, seq, src, iv32, is_proxy_config)
    if len(pdu) < 9 + tag_len:
        return None
    enc_payload = memoryview(pdu)[7:]
    ccm = enc_ccm8 if tag_len == 8 else enc_ccm4
    if ccm is None:
        ccm = _aesccm_cipher(enc_key, tag_len)
    try:
        plain = ccm.decrypt(nonce, enc_payload, b"")
    except Exception:
        return None
    dst = _ST_U16_BE.unpack_from(plain, 0)[0]
    return DecryptedNetworkPdu(
        iv_index=eff_iv,
        nid=pdu_nid,
        ctl=ctl,
        ttl=ttl,
        seq=seq,
        src=src,
        dst=dst,
        transport_pdu=plain[2:],
    )


def encrypt_access_payload(
    *,
    app_key: bytes,
    iv_index: int,
    seq: int,
    src: int,
    dst: int,
    access_payload: bytes,
    aszmic: int = 0,
    is_dev_key: bool = False,
    ccm: Any = None,
) -> bytes:
    """Encrypt Upper Transport Access payload with `AppKey` (0x01) or `DevKey` (0x02)."""
    nonce = _build_access_nonce(is_dev_key, aszmic, seq, src, dst, iv_index)
    cipher = ccm if ccm is not None else _aesccm_cipher(app_key, 8 if aszmic else 4)
    return cipher.encrypt(nonce, access_payload, b"")


def decrypt_access_payload(
    *,
    app_key: bytes,
    iv_index: int,
    seq: int,
    src: int,
    dst: int,
    enc_access: bytes,
    aszmic: int = 0,
    is_dev_key: bool = False,
    ccm: Any = None,
) -> bytes | None:
    """Decrypt Upper Transport Access payload with `AppKey` (0x01) or `DevKey` (0x02)."""
    tag_len = 8 if aszmic else 4
    if (_CRYPTO_CACHE is None and _crypto() is None) or len(enc_access) < tag_len + 1:
        return None
    nonce = _build_access_nonce(is_dev_key, aszmic, seq, src, dst, iv_index)
    cipher = ccm if ccm is not None else _aesccm_cipher(app_key, tag_len)
    try:
        return cipher.decrypt(nonce, enc_access, b"")
    except Exception:
        return None


@dataclass(frozen=True, slots=True)
class MeshSpecRule:
    """One MIoT-Spec <-> Mesh opcode mapping rule."""

    siid: int
    piid: int
    fmt: str  # bool, uint8, int8, uint16, int16, uint32, int32, float, string, hex
    index: int = 0  # element offset from pri_address
    notify: str = "C5"  # uppercase hex: 8204, 824E, 8260, 8266, 8278, 8208, C5
    name: str = ""

    def __post_init__(self) -> None:
        object.__setattr__(self, "notify", self.notify.upper())


def is_group_address(addr: int) -> bool:
    """Return True if `addr` is a SIG Mesh group multicast address (`0xC000..0xFEFF`)."""
    try:
        val = int(addr)
    except (TypeError, ValueError):
        return False
    return MESH_GROUP_ADDR_MIN <= val <= MESH_GROUP_ADDR_MAX


@functools.lru_cache(maxsize=256)
def _normalize_mac_cached(text: str) -> str:
    clean = _MAC_SEP_RE.sub("", text).upper()
    if not _HEX12_RE.fullmatch(clean):
        return ""
    return ":".join(clean[i : i + 2] for i in range(0, 12, 2))


def normalize_mac(raw: str) -> str:
    """Normalize a BLE MAC address to `AA:BB:CC:DD:EE:FF`, or return `""` if invalid."""
    text = str(raw or "").strip()
    if not text:
        return ""
    return _normalize_mac_cached(text)


def parse_mesh_address(raw: object, *, allow_group: bool = False) -> int:
    """Parse a Mesh unicast (`0x0001..0x7FFF`) or group (`0xC000..0xFEFF`) address; return `0` if invalid."""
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


@dataclass(slots=True)
class MeshDevice:
    """BLE Mesh 1.0 / 2.0 / SIG Mesh device record."""

    did: str
    name: str = ""
    mac: str = ""
    pdid: int = 0
    model: str = ""
    urn: str = ""
    pri_address: int = 0
    ele_num: int = 1
    mesh_type: int = 0  # 0 = Mesh 1.0, 1 = Mesh 2.0
    category: str = "switch"  # light | switch | dimmer | cct_light | rgb_light | sensor | plug | curtain | climate
    proto: str = "auto"  # auto | sig | miot (0x038F Vendor Model)
    learned_proto: str = ""  # "" | sig | miot (auto-detected from device reports)
    dev_key: str = ""  # Optional 32-hex DeviceKey (never leaked in to_dict)
    room: str = ""
    saved: bool = True  # False when auto-discovered from live traffic before user saves
    last_rssi: int = -75
    last_seen: float = 0.0
    last_bearer: str = ""
    last_proxy: str = ""
    last_event: str = ""
    last_values: dict[tuple[int, int], object] = field(default_factory=dict)
    learned_rules: dict[tuple[int, int], MeshSpecRule] = field(default_factory=dict)
    seen_addrs: set[int] = field(default_factory=set)
    restore_prefs: dict[str, Any] = field(default_factory=dict)
    factory_reset_pending: bool = False
    factory_reset_at: float = 0.0
    member_dids: tuple[str, ...] = ()
    spec: Any = field(default=None, repr=False, compare=False)

    @property
    def is_group(self) -> bool:
        """True when `pri_address` is a SIG Mesh group multicast address (`0xC000..0xFEFF`)."""
        return is_group_address(self.pri_address)

    def switch_siids(self) -> list[int]:
        """Return ordered controllable `siid` channels for switch/plug devices (including non-consecutive MIoT siids)."""
        if self.category in ("switch", "plug") and self.spec is not None and getattr(self.spec, "switch_siids", ()):
            return list(self.spec.switch_siids)
        base = [2 + i for i in range(max(1, min(16, self.ele_num)))]
        if self.category not in ("switch", "plug"):
            return base
        extra: set[int] = set()
        for (s, p), r in self.learned_rules.items():
            if p == 1 and 2 <= s <= 12 and r.fmt == "bool" and s not in base:
                extra.add(s)
        for (s, p), v in self.last_values.items():
            if p == 1 and 2 <= s <= 12 and isinstance(v, bool) and s not in base:
                extra.add(s)
        if not extra:
            return base
        return base + sorted(extra)

    def to_dict(self) -> dict:
        out = {
            "did": self.did,
            "name": self.name,
            "mac": self.mac,
            "pdid": self.pdid,
            "model": self.model,
            "urn": self.urn,
            "pri_address": self.pri_address,
            "is_group": self.is_group,
            "ele_num": self.ele_num,
            "mesh_type": self.mesh_type,
            "category": self.category,
            "proto": self.proto,
            "learned_proto": self.learned_proto,
            "room": self.room,
            "saved": self.saved,
            "factory_reset_pending": self.factory_reset_pending,
            "has_dev_key": bool(self.dev_key),
            "last_rssi": self.last_rssi,
            "last_seen": self.last_seen,
            "last_bearer": self.last_bearer,
            "last_proxy": self.last_proxy,
            "age_s": round(max(0.0, time.monotonic() - self.last_seen), 1) if self.last_seen > 0 else None,
            "last_event": self.last_event,
            "values": {f"{s}:{p}": v for (s, p), v in self.last_values.items()},
        }
        if self.category in ("switch", "plug"):
            out["channels"] = self.switch_siids()
        if self.spec is not None:
            out["spec"] = self.spec.to_ui_summary(self.last_values)
        return out


# Default SIG Mesh property rules by device category.
CATEGORY_DEFAULT_RULES: dict[str, list[MeshSpecRule]] = {
    "switch": [
        MeshSpecRule(siid=2, piid=1, fmt="bool", index=0, notify="8204", name="on"),
    ],
    "plug": [
        MeshSpecRule(siid=2, piid=1, fmt="bool", index=0, notify="8204", name="on"),
    ],
    "light": [
        MeshSpecRule(siid=2, piid=1, fmt="bool", index=0, notify="8204", name="on"),
        MeshSpecRule(siid=2, piid=2, fmt="uint8", index=0, notify="824E", name="brightness"),
    ],
    "dimmer": [
        MeshSpecRule(siid=2, piid=1, fmt="bool", index=0, notify="8204", name="on"),
        MeshSpecRule(siid=2, piid=2, fmt="uint8", index=0, notify="824E", name="brightness"),
    ],
    "cct_light": [
        MeshSpecRule(siid=2, piid=1, fmt="bool", index=0, notify="8204", name="on"),
        MeshSpecRule(siid=2, piid=2, fmt="uint8", index=0, notify="824E", name="brightness"),
        MeshSpecRule(siid=2, piid=3, fmt="uint16", index=0, notify="8266", name="color_temperature"),
    ],
    "rgb_light": [
        MeshSpecRule(siid=2, piid=1, fmt="bool", index=0, notify="8204", name="on"),
        MeshSpecRule(siid=2, piid=2, fmt="uint8", index=0, notify="824E", name="brightness"),
        MeshSpecRule(siid=2, piid=3, fmt="uint16", index=0, notify="8266", name="color_temperature"),
        MeshSpecRule(siid=2, piid=4, fmt="uint32", index=0, notify="8278", name="color"),
    ],
}

_MIOT_INT_SPECS: dict[str, tuple[int, int, struct.Struct]] = {
    "uint8": (0, 255, _ST_U32_LE),
    "int8": (-128, 127, _ST_I32_LE),
    "uint16": (0, 65535, _ST_U32_LE),
    "int16": (-32768, 32767, _ST_I32_LE),
    "uint32": (0, 0xFFFFFFFF, _ST_U32_LE),
    "int32": (-0x80000000, 0x7FFFFFFF, _ST_I32_LE),
}


def _infer_miot_fmt(fmt: str, value: object) -> str:
    f = (fmt or "").strip().lower()
    if f:
        return f
    if isinstance(value, bool):
        return "bool"
    if isinstance(value, int):
        return "int32" if value < 0 else "uint32"
    if isinstance(value, float):
        return "float"
    if isinstance(value, str):
        return "string"
    return ""


def _parse_bool(value: object) -> bool:
    if isinstance(value, bool):
        return value
    if isinstance(value, (int, float)):
        return value != 0
    if isinstance(value, str):
        s = value.strip().lower()
        if s in ("0", "false", "off", "no", ""):
            return False
        if s in ("1", "true", "on", "yes"):
            return True
    return bool(value)


def encode_miot_typed_value(fmt: str, value: object) -> tuple[bytes, int] | None:
    """Encode a MIoT-Spec property value as `(4B+ LE wire bytes, miot_type)` for `miot_payload_t`."""
    f = _infer_miot_fmt(fmt, value)
    try:
        if f == "bool":
            return (b"\x01\x00\x00\x00" if _parse_bool(value) else b"\x00\x00\x00\x00"), MIOT_TYPE_BOOL
        if (spec := _MIOT_INT_SPECS.get(f)) is not None:
            lo, hi, padded_st = spec
            return padded_st.pack(max(lo, min(hi, int(value)))), MIOT_TYPE_NUMBER  # type: ignore[arg-type]
        if f == "float":
            fv = float(value)  # type: ignore[arg-type]
            return (_ST_F32_LE.pack(fv), MIOT_TYPE_FLOAT) if math.isfinite(fv) else None
        if f in ("string", "hex"):
            raw = str(value).encode("utf-8")[:64] if f == "string" else bytes.fromhex(str(value).strip())[:64]
            return (raw.ljust(4, b"\x00") if len(raw) < 4 else raw), MIOT_TYPE_STRING
    except (TypeError, ValueError, struct.error):
        return None
    return None


def _looks_like_ieee_float(raw: bytes) -> bool:
    """Heuristically distinguish IEEE-754 float32 (lux/distance/temp) from small uint32 integers."""
    if len(raw) != 4:
        return False
    u32 = _ST_U32_LE.unpack_from(raw, 0)[0]
    exp = (u32 >> 23) & 0xFF
    if not (114 <= exp <= 147):
        return False
    fv = _ST_F32_LE.unpack_from(raw, 0)[0]
    return math.isfinite(fv) and abs(fv) <= 1_000_000.0


def decode_miot_value(fmt: str, raw: bytes) -> object | None:
    """Decode little-endian Xiaomi MIoT wire bytes into a typed Python value."""
    f = (fmt or "").strip().lower()
    if not raw:
        return None
    try:
        if f == "bool":
            return bool(raw[0] != 0)
        if f == "uint8" and len(raw) >= 1:
            return raw[0]
        if f == "int8" and len(raw) >= 1:
            return _ST_I8.unpack_from(raw, 0)[0]
        if f == "uint16" and len(raw) >= 2:
            return _ST_U16_LE.unpack_from(raw, 0)[0]
        if f == "int16" and len(raw) >= 2:
            return _ST_I16_LE.unpack_from(raw, 0)[0]
        if f == "uint32" and len(raw) >= 4:
            return _ST_U32_LE.unpack_from(raw, 0)[0]
        if f == "int32" and len(raw) >= 4:
            return _ST_I32_LE.unpack_from(raw, 0)[0]
        if f == "float" and len(raw) >= 4:
            fv = _ST_F32_LE.unpack_from(raw, 0)[0]
            return round(fv, 4) if math.isfinite(fv) else None
        if f == "string":
            return raw.decode("utf-8", errors="replace").rstrip("\x00")
        if f == "hex":
            return raw.hex()
    except struct.error:
        return None
    if len(raw) == 1:
        return raw[0]
    if len(raw) == 2:
        return _ST_U16_LE.unpack(raw)[0]
    if len(raw) == 4:
        return _ST_U32_LE.unpack(raw)[0]
    return raw.hex()


def _pct_to_lightness(val: int, fmt: str) -> int:
    if fmt in ("uint8", ""):
        pct = max(0, min(100, val))
        return 0 if pct == 0 else max(1, min(65535, round(pct * 65535 / 100)))
    return max(0, min(65535, val))


def _lightness_to_spec(raw_u16: int, fmt: str) -> int:
    if fmt in ("uint8", ""):
        return 0 if raw_u16 == 0 else max(1, min(100, round(raw_u16 * 100 / 65535)))
    return raw_u16


def rgb_to_hsl16(r: int, g: int, b: int) -> tuple[int, int, int]:
    """Convert 8-bit `(r, g, b)` into SIG Mesh `(hue16, sat16, light16)`."""
    rr = max(0, min(255, int(r))) / 255.0
    gg = max(0, min(255, int(g))) / 255.0
    bb = max(0, min(255, int(b))) / 255.0
    h, l, s = colorsys.rgb_to_hls(rr, gg, bb)
    return (
        round(h * 65536.0) & 0xFFFF,
        max(0, min(65535, round(s * 65535.0))),
        max(0, min(65535, round(l * 65535.0))),
    )


def hsl16_to_rgb(hue16: int, sat16: int, light16: int) -> tuple[int, int, int]:
    """Convert SIG Mesh `(hue16, sat16, light16)` into 8-bit `(r, g, b)`."""
    h = (int(hue16) & 0xFFFF) / 65536.0
    s = max(0, min(65535, int(sat16))) / 65535.0
    l = max(0, min(65535, int(light16))) / 65535.0
    r, g, b = colorsys.hls_to_rgb(h, l, s)
    return (
        max(0, min(255, round(r * 255.0))),
        max(0, min(255, round(g * 255.0))),
        max(0, min(255, round(b * 255.0))),
    )


def rgb24_to_hsl16(rgb24: int) -> tuple[int, int, int]:
    """Convert packed 24-bit `0xRRGGBB` into SIG Mesh `(hue16, sat16, light16)`."""
    v = int(rgb24) & 0xFFFFFF
    return rgb_to_hsl16((v >> 16) & 0xFF, (v >> 8) & 0xFF, v & 0xFF)


def hsl16_to_rgb24(hue16: int, sat16: int, light16: int) -> int:
    """Convert SIG Mesh `(hue16, sat16, light16)` into packed 24-bit `0xRRGGBB`."""
    r, g, b = hsl16_to_rgb(hue16, sat16, light16)
    return (r << 16) | (g << 8) | b


def encode_hsl_set(lightness: int, hue: int, saturation: int, tid: int, *, ack: bool = True) -> bytes:
    """Encode SIG Mesh `Light HSL Set` (`0x8276`) or `Light HSL Set Unacknowledged` (`0x8277`)."""
    op = OP_LIGHT_HSL_SET if ack else OP_LIGHT_HSL_SET_UNACK
    return op + _ST_3HB_LE.pack(
        max(0, min(65535, int(lightness))),
        int(hue) & 0xFFFF,
        max(0, min(65535, int(saturation))),
        tid & 0xFF,
    )


def encode_miot_get_property(siid: int, piid: int) -> bytes:
    return OP_MIOT_GET + bytes((siid & 0xFF, piid & 0xFF))


def encode_miot_set_property(
    siid: int,
    piid: int,
    value: bytes,
    *,
    ack: bool = True,
    tid: int | None = None,
    miot_type: int = MIOT_TYPE_NUMBER,
) -> bytes:
    """Encode Xiaomi `0x038F` Vendor Model `set_property` (`[siid, piid, value[4], tid, type]`)."""
    op = OP_MIOT_SET if ack else OP_MIOT_SET_UNACK
    val4 = value.ljust(4, b"\x00") if len(value) < 4 else value
    if tid is None and len(val4) == 4:
        return op + bytes((siid & 0xFF, piid & 0xFF)) + val4
    t = 0 if tid is None else (tid & 0xFF)
    return op + bytes((siid & 0xFF, piid & 0xFF)) + val4 + bytes((t, miot_type & 0x03))


def encode_property_get(rule: MeshSpecRule | None, siid: int, piid: int) -> bytes:
    notify = rule.notify if rule is not None else "C5"
    if notify == "8204":
        return OP_GEN_ONOFF_GET
    if notify == "8208":
        return OP_GEN_LEVEL_GET
    if notify == "824E":
        return OP_LIGHTNESS_GET
    if notify == "8260":
        return OP_CTL_GET
    if notify == "8266":
        return OP_CTL_TEMP_GET
    if notify == "8278":
        return OP_LIGHT_HSL_GET
    return encode_miot_get_property(siid, piid)


def encode_property_set(
    rule: MeshSpecRule | None,
    siid: int,
    piid: int,
    value: object,
    tid: int,
    *,
    ack: bool = True,
) -> bytes | None:
    notify = rule.notify if rule is not None else "C5"
    fmt = rule.fmt if rule is not None else ""
    t = tid & 0xFF
    try:
        if notify == "8204":
            op = OP_GEN_ONOFF_SET if ack else OP_GEN_ONOFF_SET_UNACK
            return op + bytes((1 if _parse_bool(value) else 0, t))
        if notify == "8208":
            op = OP_GEN_LEVEL_SET if ack else OP_GEN_LEVEL_SET_UNACK
            lvl = max(-32768, min(32767, int(value)))  # type: ignore[arg-type]
            return op + _ST_hB_LE.pack(lvl, t)
        if notify == "824E":
            op = OP_LIGHTNESS_SET if ack else OP_LIGHTNESS_SET_UNACK
            u16 = _pct_to_lightness(int(value), fmt)  # type: ignore[arg-type]
            return op + _ST_HB_LE.pack(u16, t)
        if notify in ("8266", "8260"):
            op = OP_CTL_TEMP_SET if ack else OP_CTL_TEMP_SET_UNACK
            kelvin = max(800, min(20000, int(value)))  # type: ignore[arg-type]
            return op + _ST_HhB_LE.pack(kelvin, 0, t)
        if notify == "8278":
            if isinstance(value, (tuple, list)) and len(value) >= 3:
                hue16, sat16, light16 = rgb_to_hsl16(int(value[0]), int(value[1]), int(value[2]))
            else:
                hue16, sat16, light16 = rgb24_to_hsl16(int(value))  # type: ignore[arg-type]
            return encode_hsl_set(light16, hue16, sat16, t, ack=ack)
    except (TypeError, ValueError, struct.error):
        return None

    encoded = encode_miot_typed_value(fmt, value)
    if encoded is None:
        return None
    val_bytes, miot_type = encoded
    return encode_miot_set_property(siid, piid, val_bytes, ack=ack, tid=t, miot_type=miot_type)


def pack_two_key_indexes(first: int, second: int) -> bytes:
    """Pack two 12-bit SIG Mesh key indexes into 3 octets (Section 4.3.1.1)."""
    a = first & 0x0FFF
    b = second & 0x0FFF
    return bytes((a & 0xFF, ((a >> 8) & 0x0F) | ((b & 0x0F) << 4), (b >> 4) & 0xFF))


def encode_config_composition_data_get(page: int = 0) -> bytes:
    """Encode `Config Composition Data Get` (`0x8008`, page 0)."""
    return OP_CFG_COMPOSITION_DATA_GET + bytes((page & 0xFF,))


def encode_config_appkey_add(app_key: bytes, *, net_key_idx: int = 0, app_key_idx: int = 0) -> bytes:
    """Encode `Config AppKey Add` (`0x00`, 20 bytes total)."""
    if len(app_key) != 16:
        raise ValueError("app_key must be 16 bytes")
    return OP_CFG_APPKEY_ADD + pack_two_key_indexes(net_key_idx, app_key_idx) + app_key


def encode_config_model_app_bind(
    elem_addr: int,
    model_id: int,
    *,
    app_key_idx: int = 0,
    company_id: int | None = None,
) -> bytes:
    """Encode `Config Model App Bind` (`0x803D`) for a SIG (2B) or Vendor (4B) model."""
    head = OP_CFG_MODEL_APP_BIND + _ST_2H_LE.pack(elem_addr & 0x7FFF, app_key_idx & 0x0FFF)
    if company_id is not None:
        return head + _ST_2H_LE.pack(company_id & 0xFFFF, model_id & 0xFFFF)
    return head + _ST_U16_LE.pack(model_id & 0xFFFF)


def parse_composition_data_page0(data: bytes) -> dict | None:
    """Parse SIG Mesh Composition Data Page 0 (`CID/PID/VID/CRPL/Features/Elements`)."""
    if len(data) < 10:
        return None
    cid, pid, vid, crpl, features = _ST_5H_LE.unpack_from(data, 0)
    pos = 10
    elements: list[dict] = []
    all_sig: set[int] = set()
    while pos + 4 <= len(data):
        loc, num_s, num_v = _ST_HBB_LE.unpack_from(data, pos)
        pos += 4
        if pos + num_s * 2 + num_v * 4 > len(data):
            break
        sig_models: list[int] = []
        for _ in range(num_s):
            mid = _ST_U16_LE.unpack_from(data, pos)[0]
            pos += 2
            sig_models.append(mid)
            all_sig.add(mid)
        vendor_models: list[tuple[int, int]] = []
        for _ in range(num_v):
            vcid, vmid = _ST_2H_LE.unpack_from(data, pos)
            pos += 4
            vendor_models.append((vcid, vmid))
        elements.append({"loc": loc, "sig_models": sig_models, "vendor_models": vendor_models})

    if SIG_MODEL_LIGHT_HSL_SERVER in all_sig:
        inferred = "rgb_light"
    elif SIG_MODEL_LIGHT_CTL_SERVER in all_sig or SIG_MODEL_LIGHT_CTL_TEMP_SERVER in all_sig:
        inferred = "cct_light"
    elif SIG_MODEL_LIGHT_LIGHTNESS_SERVER in all_sig:
        inferred = "light"
    else:
        inferred = "switch"
    return {
        "cid": cid,
        "pid": pid,
        "vid": vid,
        "crpl": crpl,
        "features": features,
        "elements": elements,
        "inferred_category": inferred,
    }


def decode_access_message(src: int, dst: int, access: bytes) -> dict | None:
    """Decode Xiaomi `0x038F` MIoT Spec, SIG Mesh models, or Foundation Config status messages."""
    if not access:
        return None
    b0 = access[0]
    if (b0 & 0xC0) == 0xC0 and len(access) >= 3 and access[1] == 0x8F and access[2] == 0x03:
        params = memoryview(access)[3:]
        if b0 in (OP_MIOT_STATUS[0], OP_MIOT_INDICATION[0]) and len(params) >= 2:
            is_typed8 = len(params) == 8 and params[7] in (MIOT_TYPE_NUMBER, MIOT_TYPE_BOOL, MIOT_TYPE_FLOAT)
            out_msg: dict[str, object] = {
                "kind": "miot_status",
                "notify": "C5",
                "src": src,
                "dst": dst,
                "siid": params[0],
                "piid": params[1],
                "_raw_data": bytes(params[2:6] if is_typed8 else params[2:]),
            }
            if is_typed8:
                out_msg["tid"] = params[6]
                out_msg["miot_type"] = params[7]
            if b0 == OP_MIOT_INDICATION[0]:
                out_msg["indication"] = True
                out_msg["_raw_params"] = bytes(params[:8])
            return out_msg
        if b0 in (OP_MIOT_EVENT[0], OP_MIOT_EVENT_IND[0]) and len(params) >= 2:
            return {
                "kind": "miot_event",
                "notify": f"{b0:02X}",
                "src": src,
                "dst": dst,
                "siid": params[0],
                "eiid": params[1],
                "data_hex": bytes(params[2:]).hex(),
            }
        if b0 == OP_MIOT_ACTION_ACK[0] and len(params) >= 2:
            return {
                "kind": "miot_action_ack",
                "notify": "C6",
                "src": src,
                "dst": dst,
                "siid": params[0],
                "aiid": params[1],
                "data_hex": bytes(params[2:]).hex(),
            }
        return {
            "kind": "miot_vendor",
            "src": src,
            "dst": dst,
            "opcode": access[:3].hex(),
            "data_hex": bytes(params).hex(),
        }
    if (b0 & 0xC0) == 0xC0 and len(access) >= 3:
        return {
            "kind": "vendor_3b",
            "src": src,
            "dst": dst,
            "opcode": access[:3].hex(),
            "data_hex": access[3:].hex(),
        }
    if (b0 & 0xC0) == 0x80 and len(access) >= 2:
        op2 = access[:2]
        params = access[2:]
        if op2 == OP_CFG_APPKEY_STATUS and len(params) >= 4:
            return {
                "kind": "cfg_appkey_status",
                "src": src,
                "dst": dst,
                "status": params[0],
                "indexes_hex": params[1:4].hex(),
            }
        if op2 == OP_CFG_MODEL_APP_STATUS and len(params) >= 7:
            status = params[0]
            elem_addr, app_idx = _ST_2H_LE.unpack_from(params, 1)
            model_raw = params[5:]
            out_cfg: dict = {
                "kind": "cfg_model_app_status",
                "src": src,
                "dst": dst,
                "status": status,
                "elem_addr": elem_addr,
                "app_key_idx": app_idx,
            }
            if len(model_raw) >= 4:
                vcid, vmid = _ST_2H_LE.unpack_from(model_raw, 0)
                out_cfg["company_id"] = vcid
                out_cfg["model_id"] = vmid
            elif len(model_raw) >= 2:
                out_cfg["model_id"] = _ST_U16_LE.unpack_from(model_raw, 0)[0]
            return out_cfg
        if op2 == OP_CFG_NODE_RESET_STATUS:
            return {"kind": "cfg_node_reset_status", "src": src, "dst": dst}
        if op2 == OP_GEN_ONOFF_STATUS and len(params) >= 1:
            out_onoff: dict = {
                "kind": "gen_onoff_status",
                "notify": "8204",
                "src": src,
                "dst": dst,
                "present_onoff": int(params[0] != 0),
            }
            if len(params) >= 3:
                out_onoff["target_onoff"] = int(params[1] != 0)
                out_onoff["remaining_time"] = params[2]
            return out_onoff
        if op2 == OP_GEN_LEVEL_STATUS and len(params) >= 2:
            return {
                "kind": "gen_level_status",
                "notify": "8208",
                "src": src,
                "dst": dst,
                "present_level": _ST_I16_LE.unpack_from(params, 0)[0],
            }
        if op2 == OP_LIGHTNESS_STATUS and len(params) >= 2:
            out_light: dict[str, object] = {
                "kind": "lightness_status",
                "notify": "824E",
                "src": src,
                "dst": dst,
                "present_lightness": _ST_U16_LE.unpack_from(params, 0)[0],
            }
            if len(params) >= 5:
                out_light["target_lightness"] = _ST_U16_LE.unpack_from(params, 2)[0]
                out_light["remaining_time"] = params[4]
            return out_light
        if op2 == OP_CTL_STATUS and len(params) >= 4:
            lightness, temp = _ST_2H_LE.unpack_from(params, 0)
            out_ctl: dict[str, object] = {
                "kind": "ctl_status",
                "notify": "8260",
                "src": src,
                "dst": dst,
                "present_lightness": lightness,
                "present_temperature": temp,
            }
            if len(params) >= 9:
                t_lightness, t_temp = _ST_2H_LE.unpack_from(params, 4)
                out_ctl["target_lightness"] = t_lightness
                out_ctl["target_temperature"] = t_temp
                out_ctl["remaining_time"] = params[8]
            return out_ctl
        if op2 == OP_CTL_TEMP_STATUS and len(params) >= 2:
            out_temp: dict[str, object] = {
                "kind": "ctl_temp_status",
                "notify": "8266",
                "src": src,
                "dst": dst,
                "present_temperature": _ST_U16_LE.unpack_from(params, 0)[0],
            }
            if len(params) >= 4:
                out_temp["delta_uv"] = _ST_I16_LE.unpack_from(params, 2)[0]
            if len(params) >= 9:
                out_temp["target_temperature"] = _ST_U16_LE.unpack_from(params, 4)[0]
                out_temp["target_delta_uv"] = _ST_I16_LE.unpack_from(params, 6)[0]
                out_temp["remaining_time"] = params[8]
            return out_temp
        if op2 == OP_LIGHT_HSL_STATUS and len(params) >= 6:
            lightness, hue, sat = _ST_3H_LE.unpack_from(params, 0)
            rgb24 = hsl16_to_rgb24(hue, sat, lightness if 0 < lightness < 65535 else 32768)
            out_hsl: dict[str, object] = {
                "kind": "light_hsl_status",
                "notify": "8278",
                "src": src,
                "dst": dst,
                "present_lightness": lightness,
                "present_hue": hue,
                "present_saturation": sat,
                "rgb24": rgb24,
            }
            if len(params) >= 7:
                out_hsl["remaining_time"] = params[6]
            return out_hsl
        return {
            "kind": "sig_2b",
            "src": src,
            "dst": dst,
            "opcode": op2.hex(),
            "data_hex": params.hex(),
        }
    if b0 == OP_CFG_COMPOSITION_DATA_STATUS[0] and len(access) >= 12:
        page = access[1]
        parsed = parse_composition_data_page0(access[2:]) if page == 0 else None
        return {
            "kind": "cfg_composition_data_status",
            "src": src,
            "dst": dst,
            "page": page,
            "composition": parsed,
            "data_hex": access[2:].hex(),
        }
    return {
        "kind": "sig_1b",
        "src": src,
        "dst": dst,
        "opcode": f"{b0:02x}",
        "data_hex": access[1:].hex(),
    }


def generate_local_mesh_keys() -> dict:
    """Generate fresh cryptographically random local NetKey + AppKey for zero-cloud mode."""
    return {
        "net_key": os.urandom(16).hex(),
        "app_key": os.urandom(16).hex(),
        "iv_index": 0,
        "unicast_address": 0x0001,
    }


@dataclass(slots=True)
class _SegBuffer:
    src: int
    dst: int
    iv_index: int
    seq_auth: int
    aid: int
    szmic: int
    seg_n: int
    ttl: int = 0
    is_dev_key: bool = False
    created_at: float = field(default_factory=time.monotonic)
    parts: dict[int, bytes] = field(default_factory=dict)
    partial_ack_sent: bool = False


@dataclass(slots=True)
class _TxSegSession:
    segments: tuple[bytes, ...]
    created_at: float = field(default_factory=time.monotonic)
    retries: int = 0


_C5_ONLY_SERVICE_TYPES = frozenset(
    {
        "curtain",
        "window-opener",
        "motor-controller",
        "air-conditioner",
        "thermostat",
        "heater",
        "ptc-bath-heater",
        "bath-heater",
    }
)


def _requires_miot_c5_rule(dev: MeshDevice, sp: Any, siid: int) -> bool:
    if sp is None:
        return False
    return bool(
        sp.entity_kind != "primary"
        or dev.category in ("curtain", "climate")
        or sp.service_type in _C5_ONLY_SERVICE_TYPES
        or sp.prop_type == "color"
        or (sp.service_type == "light" and siid != 2)
    )


_SINGLE_LIGHT_SIG_NOTIFIES = frozenset({"824E", "8260", "8266", "8278"})


def _single_light_sig_target(dev: MeshDevice, notify: str, default_piid: int) -> tuple[int, int] | None:
    """Return `(siid, piid)` when a SIG lighting opcode maps onto a single exposed light service."""
    notify_u = notify.upper()
    if notify_u not in _SINGLE_LIGHT_SIG_NOTIFIES:
        return None
    if dev.spec is not None:
        lspecs = dev.spec.light_specs()
        if len(lspecs) != 1:
            return None
        ls0 = lspecs[0]
        if notify_u == "824E":
            p_id = ls0.brightness_piid or default_piid
        elif notify_u in ("8260", "8266"):
            p_id = ls0.color_temp_piid or default_piid
        else:
            p_id = ls0.color_piid or default_piid
        return (ls0.siid, p_id)
    if dev.category in ("light", "dimmer", "cct_light", "rgb_light"):
        return (2, default_piid)
    return None


def normalize_single_light_sig_rules(dev: MeshDevice) -> bool:
    """Relocate single-light sub-element SIG rules onto the primary light service property."""
    learned_rules = getattr(dev, "learned_rules", None)
    if not isinstance(learned_rules, dict) or not learned_rules:
        return False
    changed = False
    for old_key, r in list(learned_rules.items()):
        target_key = _single_light_sig_target(dev, r.notify, r.piid)
        if target_key is None or target_key == old_key:
            continue
        dev.learned_rules.pop(old_key, None)
        existing = dev.learned_rules.get(target_key)
        if existing is None or (existing.index == 0 and r.index > 0):
            dev.learned_rules[target_key] = MeshSpecRule(
                siid=target_key[0],
                piid=target_key[1],
                fmt=r.fmt,
                index=r.index,
                notify=r.notify,
                name=r.name,
            )
        if old_key in dev.last_values:
            old_val = dev.last_values.pop(old_key)
            dev.last_values.setdefault(target_key, old_val)
        changed = True
    return changed


def _resolve_device_rule(
    dev: MeshDevice,
    siid: int,
    piid: int,
    *,
    rules_by_pdid: dict[int, dict[tuple[int, int], MeshSpecRule]] | None = None,
    derived_cache: dict[tuple, MeshSpecRule] | None = None,
) -> MeshSpecRule | None:
    if rules_by_pdid is not None:
        rule = rules_by_pdid.get(dev.pdid, {}).get((siid, piid))
        if rule is not None:
            return rule
    sp = dev.spec.get_property(siid, piid) if dev.spec is not None else None
    needs_c5 = _requires_miot_c5_rule(dev, sp, siid)
    # Use auto-learned rule unless MIoT-Spec requires C5 wire format.
    lrule = dev.learned_rules.get((siid, piid))
    if lrule is not None and not needs_c5:
        if dev.proto == "miot":
            if (sp is None or not sp.fmt) and lrule.notify == "C5":
                return lrule
        elif dev.proto == "sig":
            if lrule.notify != "C5":
                return lrule
        else:
            if lrule.notify == "C5" and sp is not None and sp.fmt and lrule.fmt != sp.fmt:
                return MeshSpecRule(
                    siid=siid,
                    piid=piid,
                    fmt=sp.fmt,
                    index=lrule.index,
                    notify="C5",
                    name=sp.name or lrule.name,
                )
            return lrule

    cache_key: tuple | None = None
    if derived_cache is not None:
        spec_key = (getattr(dev.spec, "urn", "") or id(dev.spec)) if dev.spec is not None else None
        cache_key = (spec_key, dev.pdid, dev.category, dev.proto, dev.learned_proto, dev.ele_num, siid, piid)
        cached = derived_cache.get(cache_key)
        if cached is not None:
            return cached

    resolved: MeshSpecRule | None = None
    if needs_c5:
        resolved = MeshSpecRule(siid=siid, piid=piid, fmt=sp.fmt, index=0, notify="C5", name=sp.name)
    elif dev.proto == "miot" or (dev.proto != "sig" and dev.learned_proto == "miot"):
        if sp is not None and sp.fmt:
            resolved = MeshSpecRule(siid=siid, piid=piid, fmt=sp.fmt, index=0, notify="C5", name=sp.name)
        else:
            fmt = "uint8" if dev.category == "curtain" else ("bool" if piid == 1 else ("uint16" if piid == 3 else "uint8"))
            resolved = MeshSpecRule(siid=siid, piid=piid, fmt=fmt, index=0, notify="C5")
    elif dev.category in ("switch", "plug") and piid == 1 and 2 <= siid < 2 + max(1, dev.ele_num):
        resolved = MeshSpecRule(siid=siid, piid=1, fmt="bool", index=siid - 2, notify="8204", name="on")
    else:
        for r in CATEGORY_DEFAULT_RULES.get(dev.category, ()):
            if r.siid == siid and r.piid == piid:
                resolved = r
                break
        if resolved is None and sp is not None and sp.fmt:
            resolved = MeshSpecRule(siid=siid, piid=piid, fmt=sp.fmt, index=0, notify="C5", name=sp.name)

    if resolved is not None and derived_cache is not None and cache_key is not None:
        if len(derived_cache) >= 1024:
            derived_cache.pop(next(iter(derived_cache)), None)
        derived_cache[cache_key] = resolved
    return resolved


def effective_brightness_range_for_device(
    dev: MeshDevice,
    siid: int = 2,
    piid: int | None = 2,
    spec_range: tuple[int, int] = (1, 100),
    *,
    rule: MeshSpecRule | None = None,
) -> tuple[int, int]:
    """Return the active `(min, max)` brightness scale for `dev` based on its transport rule."""
    if piid is None:
        return spec_range
    resolved = rule if rule is not None else _resolve_device_rule(dev, siid, piid)
    if resolved is not None and resolved.notify == "824E" and resolved.fmt in ("uint8", ""):
        return (1, 100)
    return spec_range


class MeshEngine:
    """Unified SIG BLE Mesh 1.0 / Xiaomi Mesh 2.0 cryptographic & state engine.

    Handles GATT Proxy (`0x1828` / `0x2ADD` / `0x2ADE`) SAR PDUs, passive `0x2A`/`0x2B`
    ADV RX/TX with `(src, iv_index, seq)` replay protection, and Foundation Config PDUs.
    """

    __slots__ = (
        "_app_ccm4",
        "_app_ccm8",
        "_derived_rule_cache",
        "_enc_ccm4",
        "_enc_ccm8",
        "_id_enc",
        "_id_in",
        "_id_out",
        "_last_beacon22",
        "_last_iv_probe_ts",
        "_net_dedup",
        "_node_id_miss_cache",
        "_node_id_probe_ts",
        "_pending_rebinds",
        "_pending_seg_acks",
        "_priv_enc",
        "_priv_in",
        "_priv_out",
        "_raw_adv_dedup",
        "_registered_seen_ts",
        "_registered_spans",
        "_replay",
        "_sar",
        "_segs",
        "_tid",
        "_tx_segs",
        "_unprov_seen_ts",
        "last_adv_dedup_hit",
        "addr_to_dev",
        "aid",
        "app_key",
        "beacon_key",
        "detected_iv_index",
        "dev_keys_by_addr",
        "devices_by_did",
        "devices_by_mac",
        "enc_key",
        "identity_key",
        "iv_index",
        "iv_update_in_progress",
        "keys_ready",
        "last_error",
        "net_key",
        "network_id",
        "nid",
        "priv_key",
        "recent_unknown_sources",
        "rules_by_notify",
        "rules_by_pdid",
        "topology_version",
        "rx_adv_app_failed",
        "rx_adv_decrypted",
        "rx_adv_foreign_nid",
        "rx_adv_mic_failed",
        "rx_adv_pdus",
        "rx_adv_unmatched",
        "rx_pdus",
        "seq",
        "suggested_iv_index",
        "tx_pdus",
        "unicast_address",
    )

    def __init__(self) -> None:
        self.clear()

    def clear(self) -> None:
        self.keys_ready: bool = False
        self.net_key: bytes = b""
        self.app_key: bytes = b""
        self.nid: int = 0
        self.enc_key: bytes = b""
        self.priv_key: bytes = b""
        self.network_id: bytes = b""
        self.identity_key: bytes = b""
        self.beacon_key: bytes = b""
        self.aid: int = 0
        self._priv_enc: Any = None
        self._id_enc: Any = None
        self._priv_in: bytearray = bytearray(16)
        self._priv_out: bytearray = bytearray(32)
        self._id_in: bytearray = bytearray(16)
        self._id_out: bytearray = bytearray(32)
        self._enc_ccm4: Any = None
        self._enc_ccm8: Any = None
        self._app_ccm4: Any = None
        self._app_ccm8: Any = None
        self.iv_index: int = 0
        self.iv_update_in_progress: bool = False
        self.unicast_address: int = 0x0001
        self.seq: int = 1
        self._tid: int = 1
        self.rx_pdus: int = 0
        self.rx_adv_pdus: int = 0
        self.rx_adv_unmatched: int = 0
        self.rx_adv_foreign_nid: int = 0
        self.rx_adv_mic_failed: int = 0
        self.rx_adv_app_failed: int = 0
        self.rx_adv_decrypted: int = 0
        self.detected_iv_index: int | None = None
        self.suggested_iv_index: int | None = None
        self._last_iv_probe_ts: float = 0.0
        self._last_beacon22: bytes = b""
        self.tx_pdus: int = 0
        self.last_error: str = ""
        self.last_adv_dedup_hit: tuple[int, int] | None = None
        self._sar = ProxySarAssembler()
        self._segs: collections.OrderedDict[tuple[int, int], _SegBuffer] = collections.OrderedDict()
        self._tx_segs: collections.OrderedDict[tuple[int, int], _TxSegSession] = collections.OrderedDict()
        self._pending_rebinds: collections.deque[dict[str, Any]] = collections.deque(maxlen=32)
        self._pending_seg_acks: collections.deque[bytes] = collections.deque(maxlen=64)
        self._net_dedup: collections.OrderedDict[tuple[int, int, int, bytes], None] = collections.OrderedDict()
        self._node_id_probe_ts: collections.OrderedDict[str, float] = collections.OrderedDict()
        self._node_id_miss_cache: collections.OrderedDict[bytes, None] = collections.OrderedDict()
        self._raw_adv_dedup: collections.OrderedDict[bytes, tuple[int, int]] = collections.OrderedDict()
        self._registered_seen_ts: collections.OrderedDict[str, float] = collections.OrderedDict()
        self._unprov_seen_ts: collections.OrderedDict[str, float] = collections.OrderedDict()
        self._replay: collections.OrderedDict[int, tuple[int, int]] = collections.OrderedDict()  # src -> (iv_index, max_seq_auth)
        self._registered_spans: dict[str, tuple[int, int, str]] = {}  # did -> (pri_address, ele_num, mac)
        self.topology_version: int = 0
        self.recent_unknown_sources: collections.OrderedDict[int, dict[str, Any]] = collections.OrderedDict()
        self.devices_by_did: dict[str, MeshDevice] = {}
        self.devices_by_mac: dict[str, MeshDevice] = {}
        self.addr_to_dev: dict[int, tuple[MeshDevice, int]] = {}
        self.dev_keys_by_addr: dict[int, bytes] = {}
        self.rules_by_pdid: dict[int, dict[tuple[int, int], MeshSpecRule]] = {}
        self.rules_by_notify: dict[tuple[int, int, str], MeshSpecRule] = {}
        self._derived_rule_cache: dict[tuple, MeshSpecRule] = {}

    @property
    def controller_addr(self) -> int:
        """Controller unicast address (`0x0001..0x7FFF`)."""
        return self.unicast_address

    @property
    def tx_iv_index(self) -> int:
        """Effective IV Index for outbound TX (SIG Mesh 3.10.5.1: IV-1 while IV Update in Progress)."""
        if self.iv_update_in_progress and self.iv_index > 0:
            return self.iv_index - 1
        return self.iv_index

    def configure(
        self,
        *,
        net_key_hex: str,
        app_key_hex: str,
        iv_index: int = 0,
        unicast_address: int = 0x0001,
        seq: int = 1,
    ) -> bool:
        """Load 16-byte `NetKey` & `AppKey` and derive all SIG Mesh subkeys."""
        if not has_crypto():
            self.last_error = "cryptography package unavailable"
            return False
        try:
            nk = bytes.fromhex(net_key_hex.strip())
            ak = bytes.fromhex(app_key_hex.strip())
        except ValueError:
            self.last_error = "malformed hex key"
            return False
        if len(nk) != 16 or len(ak) != 16:
            self.last_error = "NetKey and AppKey must each be 16 bytes (32 hex chars)"
            return False
        if not (1 <= unicast_address <= 0x7FFF):
            self.last_error = "unicast_address must be in 0x0001..0x7FFF"
            return False

        new_uni = int(unicast_address) & 0x7FFF
        new_iv = int(iv_index) & 0xFFFFFFFF
        new_seq = max(1, int(seq) & 0xFFFFFF)
        identity_changed = (not self.keys_ready) or (nk != self.net_key) or (new_uni != self.unicast_address)
        keys_changed = (not self.keys_ready) or (nk != self.net_key) or (ak != self.app_key)

        nid, enc_k, priv_k = k2(nk, b"\x00")
        self.net_key = nk
        self.app_key = ak
        self.nid = nid
        self.enc_key = enc_k
        self.priv_key = priv_k
        self.network_id = k3(nk)
        self.identity_key = derive_identity_key(nk)
        self.beacon_key = derive_beacon_key(nk)
        self.aid = k4(ak)
        if self._priv_enc is not None:
            with contextlib.suppress(Exception):
                self._priv_enc.finalize()
        if self._id_enc is not None:
            with contextlib.suppress(Exception):
                self._id_enc.finalize()
        self._priv_enc = _ecb_cipher(priv_k).encryptor()
        self._id_enc = _ecb_cipher(self.identity_key).encryptor()
        self._enc_ccm4 = _aesccm_cipher(enc_k, 4)
        self._enc_ccm8 = _aesccm_cipher(enc_k, 8)
        self._app_ccm4 = _aesccm_cipher(ak, 4)
        self._app_ccm8 = _aesccm_cipher(ak, 8)
        if keys_changed:
            self.rx_adv_foreign_nid = 0
            self.rx_adv_mic_failed = 0
            self.rx_adv_app_failed = 0
            self.rx_adv_decrypted = 0
            self.detected_iv_index = None
            self.suggested_iv_index = None
            self._last_iv_probe_ts = 0.0
            self.recent_unknown_sources.clear()
        elif new_iv != self.iv_index:
            self.detected_iv_index = None
            self.suggested_iv_index = None
            self._last_iv_probe_ts = 0.0
        self._last_beacon22 = b""
        self.iv_index = new_iv
        self.iv_update_in_progress = False
        self.unicast_address = new_uni
        if identity_changed or new_seq > self.seq:
            self.seq = new_seq
        self._replay.clear()
        self._net_dedup.clear()
        self._node_id_miss_cache.clear()
        self._raw_adv_dedup.clear()
        self.last_adv_dedup_hit = None
        self._segs.clear()
        self._tx_segs.clear()
        self._pending_rebinds.clear()
        self._pending_seg_acks.clear()
        self._sar.reset()
        self._derived_rule_cache.clear()
        self.keys_ready = True
        self.last_error = ""
        return True

    def next_seq(self, count: int = 1) -> int:
        """Reserve `count` contiguous 24-bit SEQ numbers without reusing spent SEQ on the same IV."""
        n = max(1, int(count))
        val = self.seq & 0xFFFFFF
        if val == 0:
            val = 1
        if val + n > 0xFFFFFF:
            raise RuntimeError("SIG Mesh SEQ exhausted on current IV Index; trigger IV Update")
        self.seq = val + n
        return val

    def next_tid(self) -> int:
        val = self._tid & 0xFF
        self._tid = (val + 1) & 0xFF
        if self._tid == 0:
            self._tid = 1
        return val

    def set_device_key(self, pri_address: int, dev_key: bytes | str) -> None:
        """Register a node's 16-byte `DeviceKey` for Foundation Configuration messages."""
        if not (1 <= pri_address <= 0x7FFF):
            return
        raw = bytes.fromhex(dev_key.strip()) if isinstance(dev_key, str) else bytes(dev_key)
        if len(raw) == 16:
            self.dev_keys_by_addr[pri_address] = raw
            self.purge_replay_cache_for_addrs((pri_address,))

    def purge_replay_cache_for_addrs(self, addrs: Iterable[int]) -> None:
        """Clear replay/dedup/SAR state for *addrs* so reset or re-provisioned `seq=1` frames pass."""
        addr_set = {int(a) for a in addrs if 1 <= int(a) <= 0x7FFF}
        if not addr_set:
            return
        for addr in addr_set:
            self._replay.pop(addr, None)
        for key in [k for k in self._net_dedup if k[2] in addr_set]:
            self._net_dedup.pop(key, None)
        for skey in [k for k in self._segs if k[0] in addr_set]:
            self._segs.pop(skey, None)
        self._raw_adv_dedup.clear()

    def mark_device_factory_reset(
        self,
        mac_or_did: str,
        now: float | None = None,
    ) -> tuple[MeshDevice | None, bool]:
        """Flag a saved non-group device as reset-pending and clear its replay window."""
        key = str(mac_or_did or "").strip()
        if not key:
            return None, False
        norm = normalize_mac(key)
        dev = self.devices_by_mac.get(norm) if norm else None
        if dev is None:
            dev = self.devices_by_did.get(key)
        if dev is None or not dev.saved or dev.is_group:
            return None, False
        newly_marked = not dev.factory_reset_pending
        dev.factory_reset_pending = True
        dev.factory_reset_at = time.monotonic() if now is None else float(now)
        if newly_marked:
            self.topology_version += 1
        if 1 <= dev.pri_address <= 0x7FFF:
            self.purge_replay_cache_for_addrs(range(dev.pri_address, dev.pri_address + max(1, dev.ele_num)))
        return dev, newly_marked

    def clear_device_factory_reset(self, dev: MeshDevice) -> bool:
        """Clear *dev*'s factory-reset flag and purge its replay window."""
        was_pending = bool(dev.factory_reset_pending)
        dev.factory_reset_pending = False
        if was_pending:
            self.topology_version += 1
        if 1 <= dev.pri_address <= 0x7FFF:
            self.purge_replay_cache_for_addrs(range(dev.pri_address, dev.pri_address + max(1, dev.ele_num)))
        return was_pending

    def rebind_device_unicast_in_place(
        self,
        dev: MeshDevice,
        new_pri: int,
    ) -> tuple[bool, tuple[str, ...]]:
        """Re-assign a reset saved device to *new_pri* in-place while preserving `did`, name & room."""
        n_ele = max(1, min(16, int(dev.ele_num or 1)))
        if (
            not (1 <= new_pri <= 0x7FFF)
            or new_pri + n_ele - 1 > 0x7FFF
            or self.is_provisioner_address(new_pri)
            or (new_pri <= self.unicast_address <= new_pri + n_ele - 1)
        ):
            return False, ()
        for addr in range(new_pri, new_pri + n_ele):
            occ = self.addr_to_dev.get(addr)
            if occ is not None and occ[0] is not dev and occ[0].saved:
                return False, ()
        removed_orphans: list[str] = []
        for addr in range(new_pri, new_pri + n_ele):
            occ = self.addr_to_dev.get(addr)
            if occ is not None and occ[0] is not dev and not occ[0].saved:
                orphan_did = occ[0].did
                if self.remove_device(orphan_did):
                    removed_orphans.append(orphan_did)
        old_pri = int(dev.pri_address or 0)
        old_span = self._registered_spans.get(dev.did)
        self._unlink_device_indexes(dev, old_span)
        purge_addrs: list[int] = list(range(new_pri, new_pri + n_ele))
        if 1 <= old_pri <= 0x7FFF:
            purge_addrs.extend(range(old_pri, old_pri + n_ele))
        self.purge_replay_cache_for_addrs(purge_addrs)
        dev.pri_address = new_pri
        dev.seen_addrs = {new_pri}
        dev.factory_reset_pending = False
        self.register_device(dev)
        self._pending_rebinds.append(
            {
                "did": dev.did,
                "mac": dev.mac,
                "old_pri": old_pri,
                "new_pri": new_pri,
                "removed_orphans": tuple(removed_orphans),
            }
        )
        return True, tuple(removed_orphans)

    def pop_pending_rebinds(self) -> list[dict[str, Any]]:
        """Drain and return metadata for devices recently rebound after reset."""
        if not self._pending_rebinds:
            return []
        items = list(self._pending_rebinds)
        self._pending_rebinds.clear()
        return items

    def suggest_next_unicast_address(self, start: int = 0x0010, ele_num: int = 1) -> int:
        """Find the lowest unused contiguous unicast block of `ele_num` addresses."""
        need = max(1, min(16, int(ele_num)))
        addr_map = self.addr_to_dev
        ctrl = self.unicast_address
        cand = max(2, min(0x7FFF, int(start)))
        while cand + need - 1 <= 0x7FFF:
            if all((cand + off) not in addr_map and (cand + off) != ctrl for off in range(need)):
                return cand
            cand += 1
        return 0x0010

    def is_provisioner_address(self, addr: int) -> bool:
        """Return True for gateway provisioner `0x0001`, own controller unicast, or `0x7F00..0x7FFF`."""
        return addr == 0x0001 or addr == self.unicast_address or 0x7F00 <= addr <= 0x7FFF

    def _unlink_device_indexes(self, dev: MeshDevice, span: tuple[int, int, str] | None) -> None:
        old_pri, old_ele, old_mac = span if span is not None else (dev.pri_address, dev.ele_num, dev.mac.upper())
        if 1 <= old_pri <= 0x7FFF:
            for off in range(max(1, min(16, old_ele))):
                addr = old_pri + off
                occ = self.addr_to_dev.get(addr)
                if occ is not None and occ[0] is dev:
                    self.addr_to_dev.pop(addr, None)
            if not any(d is not dev and d.pri_address == old_pri for d in self.devices_by_did.values()):
                self.dev_keys_by_addr.pop(old_pri, None)
        if old_mac and self.devices_by_mac.get(old_mac) is dev:
            self.devices_by_mac.pop(old_mac, None)
        cur_mac = normalize_mac(dev.mac) or dev.mac.strip().upper()
        if cur_mac and cur_mac != old_mac and self.devices_by_mac.get(cur_mac) is dev:
            self.devices_by_mac.pop(cur_mac, None)

    def register_device(self, dev: MeshDevice) -> MeshDevice:
        """Register or update a Mesh device in all lookup tables (safe across in-place address shifts)."""
        prev = self.devices_by_did.get(dev.did)
        prev_span = self._registered_spans.pop(dev.did, None)
        preserved_dev_key = b""
        if prev is not None:
            if not dev.dev_key and prev_span is not None and prev_span[0] == dev.pri_address:
                preserved_dev_key = self.dev_keys_by_addr.get(prev_span[0], b"")
            self._unlink_device_indexes(prev, prev_span)
        norm_mac = normalize_mac(dev.mac)
        dev.mac = norm_mac if norm_mac else dev.mac.strip().upper()
        self.devices_by_did[dev.did] = dev
        if norm_mac:
            if dev.saved:
                for other in list(self.devices_by_did.values()):
                    if not other.saved and other.did != dev.did and other.mac and normalize_mac(other.mac) == norm_mac:
                        if self.is_provisioner_address(other.pri_address):
                            self.remove_device(other.did)
                        else:
                            other.mac = ""
                            self._registered_spans[other.did] = (
                                other.pri_address,
                                max(1, min(16, other.ele_num)),
                                "",
                            )
            existing_mac = self.devices_by_mac.get(norm_mac)
            if existing_mac is None or existing_mac.did == dev.did or dev.saved or not existing_mac.saved:
                self.devices_by_mac[norm_mac] = dev
        eff_ele = max(1, min(16, dev.ele_num))
        if 1 <= dev.pri_address <= 0x7FFF:
            for off in range(eff_ele):
                addr = dev.pri_address + off
                if addr <= 0x7FFF:
                    self.addr_to_dev[addr] = (dev, off)
            if dev.dev_key:
                with contextlib.suppress(ValueError):
                    self.set_device_key(dev.pri_address, dev.dev_key)
            elif preserved_dev_key:
                self.dev_keys_by_addr[dev.pri_address] = preserved_dev_key
        self._registered_spans[dev.did] = (dev.pri_address, eff_ele, dev.mac)
        self._node_id_miss_cache.clear()
        self.topology_version += 1
        if dev.saved and 1 <= dev.pri_address <= 0x7FFF:
            for off in range(eff_ele):
                self.recent_unknown_sources.pop(dev.pri_address + off, None)
        normalize_single_light_sig_rules(dev)
        return dev

    def remove_device(self, did: str) -> bool:
        old = self.devices_by_did.pop(did, None)
        span = self._registered_spans.pop(did, None)
        if old is None:
            return False
        self._unlink_device_indexes(old, span)
        self.topology_version += 1
        return True

    def add_rule(self, pdid: int, rule: MeshSpecRule) -> None:
        bucket = self.rules_by_pdid.setdefault(pdid, {})
        bucket[(rule.siid, rule.piid)] = rule
        if rule.notify != "C5":
            self.rules_by_notify[(pdid, rule.index, rule.notify)] = rule

    def get_rule(self, dev: MeshDevice, siid: int, piid: int) -> MeshSpecRule | None:
        return _resolve_device_rule(
            dev,
            siid,
            piid,
            rules_by_pdid=self.rules_by_pdid,
            derived_cache=self._derived_rule_cache,
        )

    def effective_brightness_range(
        self,
        dev: MeshDevice,
        siid: int = 2,
        piid: int | None = 2,
        spec_range: tuple[int, int] = (1, 100),
    ) -> tuple[int, int]:
        """Return `(min, max)` brightness scale matching the engine rule for `(dev, siid, piid)`."""
        if piid is None:
            return spec_range
        return effective_brightness_range_for_device(
            dev,
            siid,
            piid,
            spec_range,
            rule=self.get_rule(dev, siid, piid),
        )

    def bind_node_identity_mac(self, matched_addr: int | None, mac: str) -> bool:
        """Bind `mac` to the registered device owning `matched_addr` when its MAC is empty."""
        if matched_addr is None or not mac:
            return False
        norm = normalize_mac(mac)
        if not norm or norm in self.devices_by_mac:
            return False
        entry = self.addr_to_dev.get(matched_addr)
        if entry is not None and not entry[0].mac:
            dev = entry[0]
            dev.mac = norm
            self.devices_by_mac[norm] = dev
            self._registered_spans[dev.did] = (
                dev.pri_address,
                max(1, min(16, dev.ele_num)),
                norm,
            )
            self.topology_version += 1
            return True
        return False

    def note_registered_seen(self, mac: str, *, now: float | None = None) -> None:
        norm = normalize_mac(mac)
        if not norm:
            return
        ts = time.monotonic() if now is None else float(now)
        self._registered_seen_ts[norm] = ts
        self._registered_seen_ts.move_to_end(norm)
        while len(self._registered_seen_ts) > 512:
            self._registered_seen_ts.popitem(last=False)

    def note_unprovisioned_seen(self, mac: str, *, now: float | None = None) -> None:
        norm = normalize_mac(mac)
        if not norm:
            return
        ts = time.monotonic() if now is None else float(now)
        self._unprov_seen_ts[norm] = ts
        self._unprov_seen_ts.move_to_end(norm)
        while len(self._unprov_seen_ts) > 512:
            self._unprov_seen_ts.popitem(last=False)

    def has_fresh_registered(self, mac: str, *, max_age_s: float = 120.0, now: float | None = None) -> bool:
        """Return True if *mac* emitted a registered `0xFE95`/`0x1828` beacon more recently than unprov."""
        norm = normalize_mac(mac)
        if not norm:
            return False
        reg_ts = self._registered_seen_ts.get(norm)
        if reg_ts is None:
            return False
        cur = time.monotonic() if now is None else float(now)
        if (cur - reg_ts) > max_age_s:
            return False
        unprov_ts = self._unprov_seen_ts.get(norm)
        return unprov_ts is None or reg_ts >= unprov_ts

    def match_proxy_adv(
        self,
        service_data: bytes,
        *,
        adv_mac: str = "",
    ) -> tuple[bool, int | None]:
        """Return `(True, addr)` if `0x1828` Service Data belongs to our Mesh network."""
        if not self.keys_ready or not service_data:
            return False, None
        id_type = service_data[0]
        if id_type == 0x00:
            return (len(service_data) >= 9 and service_data[1:9] == self.network_id), None
        if id_type == 0x01 and len(service_data) >= 17:
            norm_adv = normalize_mac(adv_mac) if adv_mac else ""
            mac_dev = self.devices_by_mac.get(norm_adv) if norm_adv else None
            probe_needed = bool(
                mac_dev is not None
                and mac_dev.saved
                and not mac_dev.is_group
                and (mac_dev.factory_reset_pending or mac_dev.pri_address == 0)
            )
            nid_key = bytes(service_data[1:17])
            if not probe_needed and nid_key in self._node_id_miss_cache:
                self._node_id_miss_cache.move_to_end(nid_key)
                return False, None

            # Check advertiser's own primary unicast address first (O(1) single AES block).
            pri_addrs: list[int] = []
            seen_addrs: set[int] = set()
            if mac_dev is not None and 1 <= mac_dev.pri_address <= 0x7FFF:
                pri_addrs.append(mac_dev.pri_address)
                seen_addrs.add(mac_dev.pri_address)
            for d in self.devices_by_did.values():
                pa = d.pri_address
                if 1 <= pa <= 0x7FFF and pa not in seen_addrs:
                    seen_addrs.add(pa)
                    pri_addrs.append(pa)
            if pri_addrs:
                matched, found_addr = match_proxy_service_data(
                    service_data,
                    self.network_id,
                    identity_key=self.identity_key,
                    known_addresses=pri_addrs,
                    id_enc=self._id_enc,
                    scratch_in=self._id_in,
                    scratch_out=self._id_out,
                )
                if matched:
                    return True, found_addr
            if probe_needed and mac_dev is not None:
                now = time.monotonic()
                last_probe = self._node_id_probe_ts.get(norm_adv)
                if last_probe is not None and (now - last_probe) < 3.0:
                    return False, None
                self._node_id_probe_ts[norm_adv] = now
                self._node_id_probe_ts.move_to_end(norm_adv)
                while len(self._node_id_probe_ts) > 128:
                    self._node_id_probe_ts.popitem(last=False)
                # Probe bounded typical range [2..0x0202) plus known-address neighborhood (<=1024 ops).
                known_max = max(seen_addrs, default=0x0020)
                probe_addrs: list[int] = list(range(2, 0x0202))
                if known_max >= 0x0180:
                    lo = max(0x0202, known_max - 128)
                    hi = min(0x7F00, known_max + 256)
                    if lo < hi:
                        probe_addrs.extend(range(lo, hi))
                matched, found_addr = match_proxy_service_data(
                    service_data,
                    self.network_id,
                    identity_key=self.identity_key,
                    known_addresses=probe_addrs,
                    id_enc=self._id_enc,
                    scratch_in=self._id_in,
                    scratch_out=self._id_out,
                )
                if matched and found_addr is not None:
                    self.rebind_device_unicast_in_place(mac_dev, found_addr)
                    return True, found_addr
            else:
                self._node_id_miss_cache[nid_key] = None
                self._node_id_miss_cache.move_to_end(nid_key)
                while len(self._node_id_miss_cache) > 256:
                    self._node_id_miss_cache.popitem(last=False)
        return False, None

    def _build_proxy_set_filter_net_pdu(self, filter_type: int = PROXY_FILTER_BLACKLIST) -> bytes:
        """Build an encrypted Proxy Configuration Set Filter Type PDU using Proxy Nonce (`0x03`)."""
        if not self.keys_ready:
            return b""
        cfg_pdu = bytes((PROXY_CFG_SET_FILTER_TYPE, filter_type & 0xFF))
        net_pdu = encrypt_network_pdu(
            nid=self.nid,
            enc_key=self.enc_key,
            priv_key=self.priv_key,
            iv_index=self.tx_iv_index,
            ctl=True,
            ttl=0,
            seq=self.next_seq(),
            src=self.unicast_address,
            dst=0x0000,
            transport_pdu=cfg_pdu,
            is_proxy_config=True,
            enc_ccm=self._enc_ccm8,
            priv_enc=self._priv_enc,
            scratch_in=self._priv_in,
            scratch_out=self._priv_out,
        )
        self.tx_pdus += 1
        return net_pdu

    def build_proxy_set_filter_type_pdu(self, filter_type: int = PROXY_FILTER_BLACKLIST) -> bytes:
        """Build a complete GATT Proxy SAR Type `0x02` Proxy Configuration Set Filter Type PDU."""
        net_pdu = self._build_proxy_set_filter_net_pdu(filter_type)
        if not net_pdu:
            return b""
        return bytes(((0b00 << 6) | PROXY_MSG_CONFIG,)) + net_pdu

    def build_proxy_set_filter_blacklist(self, mtu: int = 23) -> list[bytes]:
        """Build GATT Proxy Config PDU setting filter to Blacklist (receive all traffic)."""
        net_pdu = self._build_proxy_set_filter_net_pdu(PROXY_FILTER_BLACKLIST)
        if not net_pdu:
            return []
        return sar_encode(PROXY_MSG_CONFIG, net_pdu, mtu=mtu)

    def build_segment_ack_pdu(
        self,
        dst: int,
        seq_zero: int,
        block_ack: int,
        *,
        obo: bool = False,
        ttl: int = 7,
    ) -> bytes:
        """Build an encrypted SIG Mesh Lower Transport Segment Acknowledgment Network PDU (`CTL=1`)."""
        if not self.keys_ready or not (1 <= dst <= 0x7FFF):
            return b""
        obo_seq_zero = ((1 if obo else 0) << 15) | ((seq_zero & 0x1FFF) << 2)
        lt_pdu = b"\x00" + _ST_U16_BE.pack(obo_seq_zero) + _ST_U32_BE.pack(block_ack & 0xFFFFFFFF)
        net_pdu = encrypt_network_pdu(
            nid=self.nid,
            enc_key=self.enc_key,
            priv_key=self.priv_key,
            iv_index=self.tx_iv_index,
            ctl=True,
            ttl=ttl,
            seq=self.next_seq(),
            src=self.unicast_address,
            dst=dst,
            transport_pdu=lt_pdu,
            is_proxy_config=False,
            enc_ccm=self._enc_ccm8,
            priv_enc=self._priv_enc,
            scratch_in=self._priv_in,
            scratch_out=self._priv_out,
        )
        self.tx_pdus += 1
        return net_pdu

    def has_pending_segment_acks(self) -> bool:
        """O(1) check whether any inbound segment ACK or partial-ACK timer is ready."""
        if self._pending_seg_acks:
            return True
        if self._segs:
            now = time.monotonic()
            return any((now - b.created_at) >= _SEG_PARTIAL_ACK_AFTER_S for b in self._segs.values())
        return False

    def pop_pending_segment_acks(self) -> list[bytes]:
        """Drain queued inbound Segment Acks and any selective TX segment retransmits."""
        if self._segs:
            self._prune_stale_segments(time.monotonic())
        if not self._pending_seg_acks:
            return []
        out = list(self._pending_seg_acks)
        self._pending_seg_acks.clear()
        return out

    def build_network_pdus_for_access(
        self,
        dst: int,
        access_payload: bytes,
        *,
        ttl: int = 7,
        is_dev_key: bool = False,
        dev_key: bytes = b"",
        aszmic: int = 0,
    ) -> list[bytes]:
        """Encrypt an Access PDU into one or more raw Mesh Network PDUs (usable over GATT Proxy OR `0x2A` ADV)."""
        if not self.keys_ready or not access_payload or not (1 <= dst <= 0xFFFF):
            return []
        if is_group_address(dst):
            is_dev_key = False
        key_bytes = (dev_key or self.dev_keys_by_addr.get(dst, b"")) if is_dev_key else self.app_key
        if len(key_bytes) != 16:
            return []
        szmic = 1 if aszmic else 0
        tx_iv = self.tx_iv_index
        est_len = len(access_payload) + (8 if szmic else 4)
        seg_count = 1 if (not szmic and est_len <= 15) else (est_len + 11) // 12
        if seg_count > 32:
            return []
        seq0 = self.next_seq(seg_count)
        upper_ccm = None if is_dev_key else (self._app_ccm8 if szmic else self._app_ccm4)
        enc_access = encrypt_access_payload(
            app_key=key_bytes,
            iv_index=tx_iv,
            seq=seq0,
            src=self.unicast_address,
            dst=dst,
            access_payload=access_payload,
            aszmic=szmic,
            is_dev_key=is_dev_key,
            ccm=upper_ccm,
        )
        akf_aid = 0x00 if is_dev_key else (0x40 | (self.aid & 0x3F))
        if not szmic and len(enc_access) <= 15:
            lt_pdu = bytes([akf_aid]) + enc_access
            net_pdu = encrypt_network_pdu(
                nid=self.nid,
                enc_key=self.enc_key,
                priv_key=self.priv_key,
                iv_index=tx_iv,
                ctl=False,
                ttl=ttl,
                seq=seq0,
                src=self.unicast_address,
                dst=dst,
                transport_pdu=lt_pdu,
                enc_ccm=self._enc_ccm4,
                priv_enc=self._priv_enc,
                scratch_in=self._priv_in,
                scratch_out=self._priv_out,
            )
            self.tx_pdus += 1
            return [net_pdu]

        segs = [enc_access[i : i + 12] for i in range(0, len(enc_access), 12)]
        seg_n = len(segs) - 1
        seq_zero = seq0 & 0x1FFF
        pdus: list[bytes] = []
        for seg_o, seg_body in enumerate(segs):
            seg_seq = (seq0 + seg_o) & 0xFFFFFF
            hdr24 = (szmic << 23) | (seq_zero << 10) | ((seg_o & 0x1F) << 5) | (seg_n & 0x1F)
            lt_pdu = bytes([0x80 | akf_aid]) + _pack_u24(hdr24) + seg_body
            net_pdu = encrypt_network_pdu(
                nid=self.nid,
                enc_key=self.enc_key,
                priv_key=self.priv_key,
                iv_index=tx_iv,
                ctl=False,
                ttl=ttl,
                seq=seg_seq,
                src=self.unicast_address,
                dst=dst,
                transport_pdu=lt_pdu,
                enc_ccm=self._enc_ccm4,
                priv_enc=self._priv_enc,
                scratch_in=self._priv_in,
                scratch_out=self._priv_out,
            )
            self.tx_pdus += 1
            pdus.append(net_pdu)
        if (len(pdus) > 1 or szmic) and 1 <= dst <= 0x7FFF:
            now = time.monotonic()
            self._prune_tx_segs(now)
            tx_key = (dst, seq_zero)
            self._tx_segs[tx_key] = _TxSegSession(segments=tuple(pdus), created_at=now)
            self._tx_segs.move_to_end(tx_key)
            while len(self._tx_segs) > _TX_SEG_CACHE_MAX:
                self._tx_segs.popitem(last=False)
        return pdus

    def _prune_tx_segs(self, now: float) -> None:
        while self._tx_segs:
            _k, sess = next(iter(self._tx_segs.items()))
            if (now - sess.created_at) <= _TX_SEG_TTL_S:
                break
            self._tx_segs.popitem(last=False)

    def build_mesh_access_tx(
        self,
        dst: int,
        access_payload: bytes,
        *,
        ttl: int = 7,
        mtu: int = 23,
        is_dev_key: bool = False,
        dev_key: bytes = b"",
        aszmic: int = 0,
    ) -> list[bytes]:
        """Build GATT Proxy `0x2ADD` SAR chunks for an Access payload."""
        chunks: list[bytes] = []
        for net_pdu in self.build_network_pdus_for_access(
            dst,
            access_payload,
            ttl=ttl,
            is_dev_key=is_dev_key,
            dev_key=dev_key,
            aszmic=aszmic,
        ):
            chunks.extend(sar_encode(PROXY_MSG_NETWORK, net_pdu, mtu=mtu))
        return chunks

    def _dual_fallback_target(
        self,
        dev: MeshDevice,
        siid: int,
        piid: int,
        rule: MeshSpecRule | None,
    ) -> tuple[MeshSpecRule, int] | None:
        """Resolve the complementary protocol `(rule, dst)` for unlearned `auto` devices."""
        if dev.proto != "auto" or rule is None:
            return None
        is_ext_spec = bool(
            dev.spec is not None
            and (sp := dev.spec.get_property(siid, piid)) is not None
            and sp.entity_kind != "primary"
        )
        if (
            is_ext_spec
            or (siid, piid) in dev.learned_rules
            or (siid, piid) in self.rules_by_pdid.get(dev.pdid, {})
        ):
            return None
        if rule.notify != "C5":
            sp_fb = dev.spec.get_property(siid, piid) if dev.spec is not None else None
            miot_fmt = (sp_fb.fmt if sp_fb is not None and sp_fb.fmt else "") or rule.fmt or (
                "bool" if piid == 1 else "uint8"
            )
            miot_rule = MeshSpecRule(
                siid=siid,
                piid=piid,
                fmt=miot_fmt,
                index=0,
                notify="C5",
                name=sp_fb.name if sp_fb is not None else rule.name,
            )
            return miot_rule, dev.pri_address
        if dev.category in ("switch", "plug") and piid == 1 and 2 <= siid < 2 + max(1, dev.ele_num):
            if dev.is_group:
                return MeshSpecRule(siid=siid, piid=1, fmt="bool", index=0, notify="8204", name="on"), dev.pri_address
            sig_dst = dev.pri_address + (siid - 2)
            owner = self.addr_to_dev.get(sig_dst)
            if sig_dst <= 0x7FFF and (owner is None or owner[0].did == dev.did):
                return MeshSpecRule(siid=siid, piid=1, fmt="bool", index=siid - 2, notify="8204", name="on"), sig_dst
            return None
        for cr in CATEGORY_DEFAULT_RULES.get(dev.category, ()):
            if cr.siid == siid and cr.piid == piid and cr.notify != "C5":
                fb_dst = dev.pri_address if dev.is_group else (dev.pri_address + cr.index)
                return cr, fb_dst
        return None

    def _iter_property_targets(
        self,
        dev: MeshDevice,
        siid: int,
        piid: int,
        *,
        dual_fallback: bool,
    ) -> list[tuple[MeshSpecRule | None, int]]:
        is_grp = dev.is_group
        rule = self.get_rule(dev, siid, piid)
        dst = dev.pri_address if is_grp else (dev.pri_address + (rule.index if rule is not None else 0))
        targets: list[tuple[MeshSpecRule | None, int]] = [(rule, dst)]
        if dual_fallback and (fb := self._dual_fallback_target(dev, siid, piid, rule)) is not None:
            fb_rule, fb_dst = fb
            if is_grp or fb_dst <= 0x7FFF:
                targets.append((fb_rule, fb_dst))
        return targets

    def build_set_property_pdus(
        self,
        did: str,
        siid: int,
        piid: int,
        value: object,
        *,
        ack: bool = True,
        ttl: int = 7,
        dual_fallback: bool = False,
    ) -> list[bytes]:
        """Build encrypted Mesh Network PDUs for `set_property` (unacked multicast for groups).

        When `dual_fallback=True` on unlearned `auto` devices, emits both SIG and Xiaomi
        `0x038F` PDUs so Mesh 1.0 and Mesh 2.0 nodes respond immediately.
        """
        dev = self.devices_by_did.get(did)
        if dev is None or not self.keys_ready or dev.pri_address <= 0:
            return []
        eff_ack = False if dev.is_group else ack
        pdus: list[bytes] = []
        targets = self._iter_property_targets(dev, siid, piid, dual_fallback=dual_fallback)
        primary_rule = targets[0][0] if targets else None
        scale_c5_bri = bool(
            primary_rule is not None
            and primary_rule.notify == "824E"
            and primary_rule.fmt in ("uint8", "")
            and dev.spec is not None
            and (sp := dev.spec.get_property(siid, piid)) is not None
            and sp.prop_type == "brightness"
            and sp.value_range is not None
            and sp.value_range[1] > 100
        )
        for idx, (rule, dst) in enumerate(targets):
            val_for_pdu = value
            if (
                idx > 0
                and scale_c5_bri
                and rule is not None
                and rule.notify == "C5"
                and isinstance(value, (int, float))
                and not isinstance(value, bool)
            ):
                sp_range = dev.spec.get_property(siid, piid).value_range  # type: ignore[union-attr]
                lo = round(sp_range[0])
                hi = round(sp_range[1])
                pct = max(0.0, min(100.0, float(value)))
                if pct <= 0.0:
                    val_for_pdu = 0
                elif lo >= 1:
                    val_for_pdu = max(lo, min(hi, round(lo + (pct - 1.0) * (hi - lo) / 99.0)))
                else:
                    val_for_pdu = max(0, min(hi, round(pct * hi / 100.0)))
            access = encode_property_set(rule, siid, piid, val_for_pdu, self.next_tid(), ack=eff_ack)
            if access:
                pdus.extend(self.build_network_pdus_for_access(dst, access, ttl=ttl))
        return pdus

    def build_group_command_pdus(
        self,
        group_addr: int,
        *,
        siid: int = 2,
        piid: int = 1,
        value: Any = True,
        props: list[tuple[int, int, Any]] | None = None,
        onoff: bool | None = None,
        brightness_pct: int | None = None,
        color_temp_k: int | None = None,
        rgb_u32: int | None = None,
        color_piid: int | None = None,
        sig_hsl: bool = False,
        ttl: int = 7,
    ) -> list[bytes]:
        """Build unacknowledged AppKey-encrypted Mesh Network PDUs for a group address (`0xC000..0xFEFF`)."""
        if not self.keys_ready or not is_group_address(group_addr):
            return []
        pdus: list[bytes] = []
        used_explicit = False
        if onoff is not None:
            used_explicit = True
            access = OP_GEN_ONOFF_SET_UNACK + bytes([1 if _parse_bool(onoff) else 0, self.next_tid()])
            pdus.extend(self.build_network_pdus_for_access(group_addr, access, ttl=ttl))
        if brightness_pct is not None and color_temp_k is not None:
            used_explicit = True
            lightness_u16 = _pct_to_lightness(int(brightness_pct), "uint8")
            kelvin = max(800, min(20000, int(color_temp_k)))
            access = OP_CTL_SET_UNACK + _ST_HHhB_LE.pack(lightness_u16, kelvin, 0, self.next_tid())
            pdus.extend(self.build_network_pdus_for_access(group_addr, access, ttl=ttl))
        elif brightness_pct is not None:
            used_explicit = True
            lightness_u16 = _pct_to_lightness(int(brightness_pct), "uint8")
            access = OP_LIGHTNESS_SET_UNACK + _ST_HB_LE.pack(lightness_u16, self.next_tid())
            pdus.extend(self.build_network_pdus_for_access(group_addr, access, ttl=ttl))
        elif color_temp_k is not None:
            used_explicit = True
            kelvin = max(800, min(20000, int(color_temp_k)))
            access = OP_CTL_TEMP_SET_UNACK + _ST_HhB_LE.pack(kelvin, 0, self.next_tid())
            pdus.extend(self.build_network_pdus_for_access(group_addr, access, ttl=ttl))
        if rgb_u32 is not None:
            used_explicit = True
            if not isinstance(rgb_u32, bool):
                try:
                    rgb_val = int(rgb_u32)
                except (TypeError, ValueError):
                    rgb_val = -1
                if 0 <= rgb_val <= 0xFFFFFF:
                    c_piid = int(color_piid or 4)
                    rgb_rule = MeshSpecRule(siid=int(siid), piid=c_piid, fmt="uint32", index=0, notify="C5")
                    access = encode_property_set(rgb_rule, int(siid), c_piid, rgb_val, self.next_tid(), ack=False)
                    if access:
                        pdus.extend(self.build_network_pdus_for_access(group_addr, access, ttl=ttl))
                    if sig_hsl:
                        h16, s16, l16 = rgb24_to_hsl16(rgb_val)
                        if brightness_pct is not None and not isinstance(brightness_pct, bool):
                            l16 = _pct_to_lightness(int(brightness_pct), "uint8")
                        hsl_access = encode_hsl_set(l16, h16, s16, self.next_tid(), ack=False)
                        pdus.extend(self.build_network_pdus_for_access(group_addr, hsl_access, ttl=ttl))
        if props is not None:
            used_explicit = True
            for p_siid, p_piid, p_val in props:
                access = encode_property_set(None, int(p_siid), int(p_piid), p_val, self.next_tid(), ack=False)
                if access:
                    pdus.extend(self.build_network_pdus_for_access(group_addr, access, ttl=ttl))
        if not used_explicit:
            access = encode_property_set(None, int(siid), int(piid), value, self.next_tid(), ack=False)
            if access:
                pdus.extend(self.build_network_pdus_for_access(group_addr, access, ttl=ttl))
        return pdus

    def apply_group_command_state(
        self,
        dev: MeshDevice,
        *,
        now: float | None = None,
        siid: int = 2,
        piid: int = 1,
        value: Any = True,
        props: list[tuple[int, int, Any]] | None = None,
        onoff: bool | None = None,
        brightness_pct: int | None = None,
        color_temp_k: int | None = None,
        rgb_u32: int | None = None,
        color_piid: int | None = None,
    ) -> list[tuple[int, int, Any]]:
        """Apply optimistic state updates to a group device and return `(siid, piid, value)` pairs."""
        dev.last_seen = time.monotonic() if now is None else float(now)
        updates: list[tuple[int, int, Any]] = []
        if onoff is not None:
            updates.append((2, 1, _parse_bool(onoff)))
        if brightness_pct is not None and not isinstance(brightness_pct, bool):
            with contextlib.suppress(TypeError, ValueError):
                updates.append((2, 2, max(0, min(100, int(brightness_pct)))))
        if color_temp_k is not None and not isinstance(color_temp_k, bool):
            with contextlib.suppress(TypeError, ValueError):
                updates.append((2, 3, max(800, min(20000, int(color_temp_k)))))
        if rgb_u32 is not None and not isinstance(rgb_u32, bool):
            with contextlib.suppress(TypeError, ValueError):
                rgb_val = int(rgb_u32)
                if 0 <= rgb_val <= 0xFFFFFF:
                    updates.append((int(siid), int(color_piid or 4), rgb_val))
        if props is not None:
            for p_siid, p_piid, p_val in props:
                updates.append((int(p_siid), int(p_piid), p_val))
        if not updates:
            updates.append((int(siid), int(piid), value))
        for u_siid, u_piid, u_val in updates:
            dev.last_values[(u_siid, u_piid)] = u_val
        return updates

    def build_get_property_pdus(
        self,
        did: str,
        siid: int,
        piid: int,
        *,
        ttl: int = 7,
        dual_fallback: bool = False,
    ) -> list[bytes]:
        dev = self.devices_by_did.get(did)
        if dev is None or not self.keys_ready or dev.pri_address <= 0 or dev.is_group:
            return []
        pdus: list[bytes] = []
        for rule, dst in self._iter_property_targets(dev, siid, piid, dual_fallback=dual_fallback):
            pdus.extend(
                self.build_network_pdus_for_access(dst, encode_property_get(rule, siid, piid), ttl=ttl)
            )
        return pdus

    def _check_net_dedup(self, src: int, iv_index: int, seq: int, transport_pdu: bytes) -> bool:
        """Short LRU exact-duplicate filter across multiple ESP32 proxies (immune to tampered PDU poisoning)."""
        k = (iv_index, seq, src, transport_pdu)
        if k in self._net_dedup:
            self._net_dedup.move_to_end(k)
            return False
        self._net_dedup[k] = None
        if len(self._net_dedup) > _MAX_REPLAY_CACHE:
            self._net_dedup.popitem(last=False)
        return True

    def _check_replay(self, src: int, iv_index: int, seq_auth: int) -> bool:
        """Upper Transport RPL check with LRU eviction (called after MIC verification)."""
        prev = self._replay.get(src)
        cur = (iv_index, seq_auth)
        if prev is not None and cur <= prev:
            return False
        self._replay[src] = cur
        self._replay.move_to_end(src)
        if len(self._replay) > _MAX_REPLAY_CACHE:
            self._replay.popitem(last=False)
        return True

    def _prune_stale_segments(self, now: float) -> None:
        if not self._segs:
            return
        # SIG Mesh 3.5.3.3 Incomplete Timer >= 10s; emit one partial ack after 1.2s for incomplete unicast RX
        expired: list[tuple[int, int]] = []
        for k, b in self._segs.items():
            age = now - b.created_at
            if age > _SEG_TIMEOUT_S:
                expired.append(k)
            elif (
                _SEG_PARTIAL_ACK_AFTER_S <= age < _SEG_TIMEOUT_S
                and b.dst == self.unicast_address
                and 1 <= b.src <= 0x7FFF
                and not b.partial_ack_sent
            ):
                b.partial_ack_sent = True
                mask = sum(1 << i for i in b.parts)
                ack_pdu = self.build_segment_ack_pdu(b.src, b.seq_auth & 0x1FFF, mask)
                if ack_pdu:
                    self._pending_seg_acks.append(ack_pdu)
        for k in expired:
            self._segs.pop(k, None)

    def _handle_inbound_segment_ack(self, src: int, seq_zero: int, block_ack: int) -> None:
        self._prune_tx_segs(time.monotonic())
        tx_key = (src, seq_zero)
        tx_sess = self._tx_segs.get(tx_key)
        if tx_sess is None:
            return
        full_mask = (1 << len(tx_sess.segments)) - 1
        ack_bits = block_ack & full_mask
        if ack_bits == full_mask:
            self._tx_segs.pop(tx_key, None)
            return
        if tx_sess.retries < 2:
            tx_sess.retries += 1
            for i, seg_pdu in enumerate(tx_sess.segments):
                if not (ack_bits & (1 << i)):
                    self._pending_seg_acks.append(seg_pdu)

    def _probe_iv_index_from_adv(self, payload: bytes) -> DecryptedNetworkPdu | None:
        """Probe candidate IV Indexes on `0x2A` MIC failure using 64-bit dual-key authentication."""
        now = time.monotonic()
        if (now - self._last_iv_probe_ts) < 2.0 or len(self.app_key) != 16:
            return None
        self._last_iv_probe_ts = now
        ivi = (payload[0] >> 7) & 1

        def _try_iv(cand_iv: int) -> DecryptedNetworkPdu | None:
            cand_dec = decrypt_network_pdu(
                payload,
                nid=self.nid,
                enc_key=self.enc_key,
                priv_key=self.priv_key,
                iv_index=cand_iv,
                enc_ccm4=self._enc_ccm4,
                enc_ccm8=self._enc_ccm8,
                priv_enc=self._priv_enc,
                scratch_in=self._priv_in,
                scratch_out=self._priv_out,
            )
            if cand_dec is None or cand_dec.ctl or not cand_dec.transport_pdu:
                return None
            lt0 = cand_dec.transport_pdu[0]
            if (lt0 & 0x80) or not (lt0 & 0x40) or (lt0 & 0x3F) != self.aid:
                return None
            cand_acc = decrypt_access_payload(
                app_key=self.app_key,
                iv_index=cand_dec.iv_index,
                seq=cand_dec.seq,
                src=cand_dec.src,
                dst=cand_dec.dst,
                enc_access=cand_dec.transport_pdu[1:],
                aszmic=0,
                is_dev_key=False,
                ccm=self._app_ccm4,
            )
            return cand_dec if cand_acc is not None else None

        for cand_iv in range(self.iv_index + 1, self.iv_index + 9):
            if (cand_iv & 1) != ivi:
                continue
            cand_dec = _try_iv(cand_iv)
            if cand_dec is not None:
                self.iv_index = cand_iv
                self.iv_update_in_progress = False
                self.seq = 1
                self._raw_adv_dedup.clear()
                self._last_beacon22 = b""
                self.detected_iv_index = cand_iv
                self.suggested_iv_index = None
                return cand_dec

        if self.iv_index > 0:
            for cand_iv in range(min(self.iv_index, 5)):
                if (cand_iv & 1) != ivi:
                    continue
                if _try_iv(cand_iv) is not None:
                    self.suggested_iv_index = cand_iv
                    return None
        return None

    def _process_network_pdu(self, payload: bytes, *, source_bearer: str) -> list[dict]:
        dec = decrypt_network_pdu(
            payload,
            nid=self.nid,
            enc_key=self.enc_key,
            priv_key=self.priv_key,
            iv_index=self.iv_index,
            enc_ccm4=self._enc_ccm4,
            enc_ccm8=self._enc_ccm8,
            priv_enc=self._priv_enc,
            scratch_in=self._priv_in,
            scratch_out=self._priv_out,
        )
        if dec is None:
            if source_bearer == "adv_0x2a":
                dec = self._probe_iv_index_from_adv(payload)
            if dec is None:
                if source_bearer == "adv_0x2a":
                    self.rx_adv_mic_failed += 1
                    self.rx_adv_unmatched += 1
                return []
        if source_bearer == "adv_0x2a":
            self.rx_adv_decrypted += 1
            self._raw_adv_dedup[payload] = (dec.src, dec.ttl)
            if len(self._raw_adv_dedup) > _MAX_RAW_ADV_DEDUP:
                self._raw_adv_dedup.popitem(last=False)
        if not dec.transport_pdu or dec.src == self.unicast_address:
            return []
        if dec.ctl:
            if (
                dec.dst == self.unicast_address
                and len(dec.transport_pdu) >= 7
                and (dec.transport_pdu[0] & 0x7F) == 0x00
                and self._check_net_dedup(dec.src, dec.iv_index, dec.seq, dec.transport_pdu)
            ):
                seq_zero = (_ST_U16_BE.unpack_from(dec.transport_pdu, 1)[0] >> 2) & 0x1FFF
                block_ack = _ST_U32_BE.unpack_from(dec.transport_pdu, 3)[0]
                self._handle_inbound_segment_ack(dec.src, seq_zero, block_ack)
            return []
        if not self._check_net_dedup(dec.src, dec.iv_index, dec.seq, dec.transport_pdu):
            return []

        lt0 = dec.transport_pdu[0]
        seg = bool(lt0 & 0x80)
        akf = bool(lt0 & 0x40)
        aid = lt0 & 0x3F
        is_dev_key = False
        upper_key = self.app_key
        if akf:
            if aid != self.aid:
                if source_bearer == "adv_0x2a":
                    self.rx_adv_app_failed += 1
                return []
        else:
            if aid != 0:
                return []
            dkey = self.dev_keys_by_addr.get(dec.src)
            if not dkey:
                return []
            is_dev_key = True
            upper_key = dkey

        if not seg:
            prev_rpl = self._replay.get(dec.src)
            if prev_rpl is not None and (dec.iv_index, dec.seq) <= prev_rpl:
                return []
            access = decrypt_access_payload(
                app_key=upper_key,
                iv_index=dec.iv_index,
                seq=dec.seq,
                src=dec.src,
                dst=dec.dst,
                enc_access=dec.transport_pdu[1:],
                aszmic=0,
                is_dev_key=is_dev_key,
                ccm=None if is_dev_key else self._app_ccm4,
            )
            if access is None:
                if source_bearer == "adv_0x2a" and not is_dev_key:
                    self.rx_adv_app_failed += 1
                return []
            if not self._check_replay(dec.src, dec.iv_index, dec.seq):
                return []
            decoded = decode_access_message(dec.src, dec.dst, access)
            if decoded is not None:
                decoded["bearer"] = source_bearer
                decoded["ttl"] = dec.ttl
                return [decoded]
            return []

        if len(dec.transport_pdu) < 5:
            return []
        hdr24 = _unpack_u24(dec.transport_pdu[1:4])
        szmic = (hdr24 >> 23) & 1
        seq_zero = (hdr24 >> 10) & 0x1FFF
        seg_o = (hdr24 >> 5) & 0x1F
        seg_n = hdr24 & 0x1F
        if seg_o > seg_n:
            return []
        now = time.monotonic()
        if self._segs:
            self._prune_stale_segments(now)
        key = (dec.src, seq_zero)
        buf = self._segs.get(key)
        if buf is None:
            seq_auth = (dec.seq & ~0x1FFF) | seq_zero
            if seq_auth > dec.seq:
                seq_auth -= 0x2000
                if seq_auth < 0:
                    return []
            prev_rpl = self._replay.get(dec.src)
            if prev_rpl is not None and (dec.iv_index, seq_auth) <= prev_rpl:
                return []
            if len(self._segs) >= _MAX_SEG_SESSIONS:
                self._segs.popitem(last=False)
            buf = _SegBuffer(
                src=dec.src,
                dst=dec.dst,
                iv_index=dec.iv_index,
                seq_auth=seq_auth,
                aid=aid,
                szmic=szmic,
                seg_n=seg_n,
                ttl=dec.ttl,
                is_dev_key=is_dev_key,
                created_at=now,
            )
            self._segs[key] = buf
        else:
            if (
                buf.iv_index != dec.iv_index
                or buf.dst != dec.dst
                or buf.seg_n != seg_n
                or buf.szmic != szmic
                or buf.aid != aid
                or buf.is_dev_key != is_dev_key
            ):
                return []
        buf.parts[seg_o] = dec.transport_pdu[4:]
        if len(buf.parts) < buf.seg_n + 1:
            return []
        self._segs.pop(key, None)
        full_enc = b"".join(buf.parts[i] for i in range(buf.seg_n + 1))
        seg_key = self.dev_keys_by_addr.get(buf.src, b"") if buf.is_dev_key else self.app_key
        if len(seg_key) != 16:
            return []
        seg_ccm = None if buf.is_dev_key else (self._app_ccm8 if buf.szmic else self._app_ccm4)
        access = decrypt_access_payload(
            app_key=seg_key,
            iv_index=buf.iv_index,
            seq=buf.seq_auth,
            src=buf.src,
            dst=buf.dst,
            enc_access=full_enc,
            aszmic=buf.szmic,
            is_dev_key=buf.is_dev_key,
            ccm=seg_ccm,
        )
        if access is None:
            if source_bearer == "adv_0x2a" and not buf.is_dev_key:
                self.rx_adv_app_failed += 1
            return []
        if not self._check_replay(buf.src, buf.iv_index, buf.seq_auth):
            return []
        if buf.dst == self.unicast_address and 1 <= buf.src <= 0x7FFF:
            block_ack = (1 << (buf.seg_n + 1)) - 1
            ack_pdu = self.build_segment_ack_pdu(buf.src, buf.seq_auth & 0x1FFF, block_ack)
            if ack_pdu:
                self._pending_seg_acks.append(ack_pdu)
        decoded = decode_access_message(buf.src, buf.dst, access)
        if decoded is not None:
            decoded["bearer"] = source_bearer
            decoded["ttl"] = buf.ttl
            return [decoded]
        return []

    def ingest_adv_mesh_pdu(self, net_pdu: bytes) -> list[dict]:
        """Decrypt a passive `AD Type 0x2A` Mesh Message broadcast received via ESPHome proxy."""
        self.last_adv_dedup_hit = None
        if not self.keys_ready or not net_pdu:
            return []
        self.rx_adv_pdus += 1
        if len(net_pdu) < 14 or (net_pdu[0] & 0x7F) != (self.nid & 0x7F):
            self.rx_adv_unmatched += 1
            self.rx_adv_foreign_nid += 1
            return []
        raw_key = net_pdu if type(net_pdu) is bytes else bytes(net_pdu)
        hit = self._raw_adv_dedup.get(raw_key)
        if hit is not None:
            self._raw_adv_dedup.move_to_end(raw_key)
            self.last_adv_dedup_hit = hit
            return []
        return self._process_network_pdu(raw_key, source_bearer="adv_0x2a")

    def ingest_adv_beacon(self, beacon: bytes) -> dict | None:
        """Process a passive `AD Type 0x2B` Secure Network Beacon to track IV Index & IV Update state."""
        if not self.keys_ready or len(beacon) < 22 or beacon[0] != 0x01:
            return None
        b22 = beacon if (type(beacon) is bytes and len(beacon) == 22) else bytes(beacon[:22])
        if b22 == self._last_beacon22:
            flags = b22[1]
            return {
                "flags": flags,
                "key_refresh": bool(flags & 0x01),
                "iv_update": bool(flags & 0x02),
                "iv_index": _ST_U32_BE.unpack_from(b22, 10)[0],
            }
        info = verify_secure_network_beacon(b22, self.network_id, self.beacon_key)
        if info is None:
            return None
        self._last_beacon22 = b22
        new_iv = int(info["iv_index"])
        iv_upd = bool(info["iv_update"])
        # SIG Mesh 3.10.5.1: ignore beacons behind current IV or >42 steps ahead (IV Recovery bound)
        if new_iv < self.iv_index or new_iv > self.iv_index + 42:
            return info
        if new_iv > self.iv_index:
            self.iv_index = new_iv
            self.iv_update_in_progress = iv_upd
            self._raw_adv_dedup.clear()
            if not iv_upd:
                self.seq = 1
        elif self.iv_update_in_progress and not iv_upd:
            # Transition IV Update in Progress -> Normal Operation resets SEQ on new IV Index
            self.iv_update_in_progress = False
            self.seq = 1
        return info

    def ingest_proxy_pdu(self, mtype: int, payload: bytes) -> list[dict]:
        """Process one complete reassembled GATT Proxy PDU `(mtype, payload)`."""
        if not self.keys_ready or not payload:
            return []
        self.rx_pdus += 1

        if mtype == PROXY_MSG_BEACON:
            info = self.ingest_adv_beacon(payload)
            if info is not None:
                return [{"kind": "mesh_beacon", "iv_index": self.iv_index, "iv_update": self.iv_update_in_progress}]
            return []

        if mtype == PROXY_MSG_CONFIG:
            dec = decrypt_network_pdu(
                payload,
                nid=self.nid,
                enc_key=self.enc_key,
                priv_key=self.priv_key,
                iv_index=self.iv_index,
                is_proxy_config=True,
                enc_ccm4=self._enc_ccm4,
                enc_ccm8=self._enc_ccm8,
                priv_enc=self._priv_enc,
                scratch_in=self._priv_in,
                scratch_out=self._priv_out,
            )
            if dec is not None and len(dec.transport_pdu) >= 4 and dec.transport_pdu[0] == PROXY_CFG_FILTER_STATUS:
                return [
                    {
                        "kind": "proxy_filter_status",
                        "filter_type": dec.transport_pdu[1],
                        "list_size": _ST_U16_BE.unpack_from(dec.transport_pdu, 2)[0],
                    }
                ]
            return []

        if mtype != PROXY_MSG_NETWORK:
            return []
        return self._process_network_pdu(payload, source_bearer="gatt_proxy")

    def ingest_proxy_chunk(self, chunk: bytes) -> list[dict]:
        """Process one incoming `0x2ADE` GATT Proxy notification chunk via default SAR assembler."""
        if not self.keys_ready:
            return []
        assembled = self._sar.feed(chunk)
        if assembled is None:
            return []
        mtype, payload = assembled
        return self.ingest_proxy_pdu(mtype, payload)

    def resolve_decoded_event(self, evt: dict, now: float) -> tuple[MeshDevice | None, list[dict], dict | None]:
        """Translate a decoded Mesh Access event into `(device, property_updates, event_dict)`."""
        dev, props, ev_out, _meta_changed, _removed = self.resolve_decoded_event_with_meta(evt, now)
        return dev, props, ev_out

    def resolve_decoded_event_with_meta(
        self,
        evt: dict,
        now: float,
    ) -> tuple[MeshDevice | None, list[dict], dict | None, bool, tuple[str, ...]]:
        """Translate a decoded Mesh Access event and report `(dev, props, ev_out, meta_changed, removed_dids)`."""
        kind = str(evt.get("kind") or "")
        if kind.startswith("cfg_"):
            return None, [], None, False, ()
        src = evt.get("src")
        if not isinstance(src, int):
            return None, [], None, False, ()
        adv_mac = normalize_mac(str(evt.get("adv_mac") or ""))
        meta_changed = False
        removed_orphans: list[str] = []
        entry = self.addr_to_dev.get(src)
        if entry is None:
            is_prov = self.is_provisioner_address(src)
            # Bind a pending MAC-registered node or merge an adjacent switch element.
            mac_dev = self.devices_by_mac.get(adv_mac) if (adv_mac and not is_prov) else None
            if mac_dev is not None and mac_dev.pri_address == 0:
                mac_dev.pri_address = src
                mac_dev.factory_reset_pending = False
                mac_dev.last_seen = now
                self.register_device(mac_dev)
                dev, elem_idx = mac_dev, 0
                meta_changed = True
            elif (
                mac_dev is not None
                and mac_dev.saved
                and not mac_dev.is_group
                and mac_dev.factory_reset_pending
            ):
                ok_reb, reb_orphans = self.rebind_device_unicast_in_place(mac_dev, src)
                if ok_reb:
                    removed_orphans.extend(reb_orphans)
                    mac_dev.last_seen = now
                    dev, elem_idx = mac_dev, 0
                    meta_changed = True
                else:
                    mac_dev = None
            elif (
                mac_dev is not None
                and mac_dev.pri_address > 0
                and mac_dev.category in ("switch", "plug")
                and kind in ("gen_onoff_status", "miot_status", "miot_event")
            ):
                cur_lo = mac_dev.pri_address
                real_hi = max(mac_dev.seen_addrs) if mac_dev.seen_addrs else cur_lo
                new_lo = min(cur_lo, src)
                new_hi = max(real_hi, src)
                new_ele = max(mac_dev.ele_num, new_hi - new_lo + 1)
                span_hi = new_lo + new_ele - 1
                can_merge = new_ele <= 4 and span_hi <= 0x7FFF
                if can_merge:
                    for a in range(new_lo, span_hi + 1):
                        occ = self.addr_to_dev.get(a)
                        if (
                            occ is not None
                            and occ[0].did != mac_dev.did
                            and (occ[0].saved or (occ[0].mac and occ[0].mac != adv_mac))
                        ):
                            can_merge = False
                            break
                if can_merge:
                    # Clean up any stray unsaved duplicates inside the merged address block
                    for a in range(new_lo, span_hi + 1):
                        occ = self.addr_to_dev.get(a)
                        if occ is not None and occ[0].did != mac_dev.did and not occ[0].saved:
                            orphan_did = occ[0].did
                            if self.remove_device(orphan_did):
                                removed_orphans.append(orphan_did)
                    shift = cur_lo - new_lo
                    if shift > 0 and mac_dev.learned_rules:
                        shifted_rules: dict[tuple[int, int], MeshSpecRule] = {}
                        c5_keys: set[tuple[int, int]] = set()
                        for k, rr in mac_dev.learned_rules.items():
                            if rr.notify == "C5":
                                shifted_rules[k] = rr
                                c5_keys.add(k)
                        shifted_sig_keys: dict[tuple[int, int], tuple[int, int]] = {}
                        for (rs, rp), rr in mac_dev.learned_rules.items():
                            if (rs, rp) not in c5_keys:
                                ns = rs + shift
                                if (ns, rp) not in c5_keys:
                                    shifted_rules[(ns, rp)] = MeshSpecRule(
                                        siid=ns,
                                        piid=rp,
                                        fmt=rr.fmt,
                                        index=rr.index + shift,
                                        notify=rr.notify,
                                        name=rr.name,
                                    )
                                    shifted_sig_keys[(rs, rp)] = (ns, rp)
                        mac_dev.learned_rules = shifted_rules
                        if shifted_sig_keys and mac_dev.last_values:
                            mac_dev.last_values = {
                                shifted_sig_keys.get(vk, vk): vv for vk, vv in mac_dev.last_values.items()
                            }
                    mac_dev.pri_address = new_lo
                    mac_dev.ele_num = max(mac_dev.ele_num, new_ele)
                    mac_dev.last_seen = now
                    self.register_device(mac_dev)
                    dev, elem_idx = mac_dev, src - mac_dev.pri_address
                    meta_changed = True
                else:
                    mac_dev = None
            if mac_dev is None or (mac_dev.pri_address != 0 and src not in self.addr_to_dev):
                if is_prov:
                    return None, [], None, meta_changed, tuple(removed_orphans)
                # Auto-discover unknown Mesh node in our own network, stripping relay-hop MACs
                eff_mac = adv_mac
                if eff_mac:
                    owner = self.devices_by_mac.get(eff_mac)
                    if owner is not None and owner.pri_address > 0:
                        eff_mac = ""
                auto_did = f"mesh_{src:04x}"
                if kind == "light_hsl_status":
                    inferred_cat = "rgb_light"
                elif kind in ("ctl_status", "ctl_temp_status"):
                    inferred_cat = "cct_light"
                elif kind == "lightness_status":
                    inferred_cat = "light"
                elif kind == "miot_event":
                    inferred_cat = "sensor"
                else:
                    inferred_cat = "switch"
                label = f"Mesh {eff_mac[-5:]}" if eff_mac else f"Mesh 0x{src:04X}"
                dev = self.register_device(
                    MeshDevice(
                        did=auto_did,
                        name=label,
                        mac=eff_mac,
                        pri_address=src,
                        ele_num=1,
                        category=inferred_cat,
                        saved=False,
                        last_seen=now,
                    )
                )
                elem_idx = 0
                meta_changed = True
        else:
            dev, elem_idx = entry
            dev.last_seen = now
            if dev.factory_reset_pending:
                dev.factory_reset_pending = False
                self.topology_version += 1
                meta_changed = True
            if adv_mac and not dev.mac and adv_mac not in self.devices_by_mac:
                dev.mac = adv_mac
                self.devices_by_mac[adv_mac] = dev
                self._registered_spans[dev.did] = (
                    dev.pri_address,
                    max(1, min(16, dev.ele_num)),
                    adv_mac,
                )
                self.topology_version += 1
                meta_changed = True

        dev.seen_addrs.add(src)
        adv_rssi = evt.get("adv_rssi")
        if isinstance(adv_rssi, int) and not isinstance(adv_rssi, bool) and -127 <= adv_rssi <= 0:
            dev.last_rssi = adv_rssi
        bearer_val = evt.get("bearer")
        if bearer_val:
            dev.last_bearer = str(bearer_val)
        proxy_val = evt.get("proxy")
        if proxy_val:
            dev.last_proxy = str(proxy_val)
        props: list[dict] = []
        ev_out: dict | None = None

        def _ensure_learned_rule(
            key: tuple[int, int],
            s_id: int,
            p_id: int,
            fmt: str,
            index: int,
            notify: str,
            name: str,
        ) -> None:
            nonlocal meta_changed
            cur = dev.learned_rules.get(key)
            if (
                cur is not None
                and cur.siid == s_id
                and cur.piid == p_id
                and cur.fmt == fmt
                and cur.index == index
                and cur.notify == notify
                and cur.name == name
            ):
                return
            dev.learned_rules[key] = MeshSpecRule(
                siid=s_id,
                piid=p_id,
                fmt=fmt,
                index=index,
                notify=notify,
                name=name,
            )
            meta_changed = True

        def _apply_sig_prop(
            notify: str,
            default_piid: int,
            fmt: str,
            name: str,
            raw_val: object,
            *,
            alt_notify: str = "",
            is_lightness: bool = False,
            write_value: bool = True,
            preserve_nonzero_index: bool = False,
        ) -> None:
            nonlocal meta_changed
            notify_u = notify.upper()
            if not dev.learned_proto:
                dev.learned_proto = "sig"
                meta_changed = True
            rule = self.rules_by_notify.get((dev.pdid, elem_idx, notify_u))
            if rule is None and alt_notify:
                rule = self.rules_by_notify.get((dev.pdid, elem_idx, alt_notify.upper()))
            if rule is not None:
                s_id = rule.siid
                p_id = rule.piid
            elif (sig_target := _single_light_sig_target(dev, notify_u, default_piid)) is not None:
                s_id, p_id = sig_target
                stale_key = (2 + elem_idx, default_piid)
                if stale_key != (s_id, p_id):
                    if stale_key in dev.learned_rules:
                        dev.learned_rules.pop(stale_key, None)
                        meta_changed = True
                    dev.last_values.pop(stale_key, None)
                eff_idx = elem_idx
                if preserve_nonzero_index and elem_idx == 0:
                    cur_rule = dev.learned_rules.get((s_id, p_id))
                    if cur_rule is not None and cur_rule.notify == notify_u and cur_rule.index > 0:
                        eff_idx = cur_rule.index
                _ensure_learned_rule((s_id, p_id), s_id, p_id, fmt, eff_idx, notify_u, name)
            else:
                s_id = 2 + elem_idx
                p_id = default_piid
                eff_idx = elem_idx
                if preserve_nonzero_index and elem_idx == 0:
                    cur_rule = dev.learned_rules.get((s_id, p_id))
                    if cur_rule is not None and cur_rule.notify == notify_u and cur_rule.index > 0:
                        eff_idx = cur_rule.index
                _ensure_learned_rule((s_id, p_id), s_id, p_id, fmt, eff_idx, notify_u, name)
            eff_val = (
                _lightness_to_spec(int(raw_val or 0), rule.fmt if rule is not None else fmt)  # type: ignore[arg-type]
                if is_lightness
                else raw_val
            )
            if write_value or (s_id, p_id) not in dev.last_values:
                dev.last_values[(s_id, p_id)] = eff_val
            props.append({"did": dev.did, "siid": s_id, "piid": p_id, "value": dev.last_values[(s_id, p_id)], "src": src})

        if kind == "miot_status":
            siid = evt.get("siid")
            piid = evt.get("piid")
            raw_b = evt.get("_raw_data")
            raw = (
                raw_b
                if type(raw_b) is bytes
                else (bytes(raw_b) if isinstance(raw_b, bytearray) else bytes.fromhex(str(evt.get("data_hex") or "")))
            )
            if isinstance(siid, int) and isinstance(piid, int) and raw:
                spec_prop = dev.spec.get_property(siid, piid) if dev.spec is not None else None
                is_primary_spec = spec_prop is None or spec_prop.entity_kind == "primary"
                known_rule = self.rules_by_pdid.get(dev.pdid, {}).get((siid, piid))
                prev_learned = dev.learned_rules.get((siid, piid))
                inferred_fmt = spec_prop.fmt if (spec_prop is not None and spec_prop.fmt) else ""
                if known_rule is None and not inferred_fmt:
                    m_type = evt.get("miot_type")
                    if m_type == MIOT_TYPE_BOOL:
                        inferred_fmt = "bool"
                    elif m_type == MIOT_TYPE_FLOAT:
                        inferred_fmt = "float"
                    elif m_type == MIOT_TYPE_NUMBER and len(raw) == 4:
                        inferred_fmt = (
                            "int32" if (raw[3] & 0x80) and raw != b"\xff\xff\xff\xff" else "uint32"
                        )
                    elif len(raw) == 1:
                        inferred_fmt = (
                            "bool" if (piid == 1 and raw[0] in (0, 1) and dev.category != "curtain") else "uint8"
                        )
                    elif len(raw) == 2:
                        inferred_fmt = "uint16"
                    elif len(raw) == 4:
                        if prev_learned is not None and prev_learned.fmt == "float" and raw == b"\x00\x00\x00\x00":
                            inferred_fmt = "float"
                        elif piid == 1 and dev.category != "curtain" and raw[0] in (0, 1) and raw[1] == 0 and raw[2] == 0 and raw[3] == 0:
                            inferred_fmt = "bool"
                        elif _looks_like_ieee_float(raw):
                            inferred_fmt = "float"
                        else:
                            inferred_fmt = "uint32"
                    else:
                        inferred_fmt = "bool" if (piid == 1 and dev.category != "curtain") else ""
                eff_fmt = known_rule.fmt if known_rule is not None else inferred_fmt
                if not dev.saved and dev.spec is None:
                    if eff_fmt == "float":
                        if dev.category == "switch":
                            dev.category = "sensor"
                            meta_changed = True
                    elif siid == 2 and piid == 4:
                        if dev.category in ("switch", "light", "cct_light"):
                            dev.category = "rgb_light"
                            meta_changed = True
                    elif siid == 2 and piid in (2, 3) and dev.category in ("switch", "light"):
                        dev.category = "cct_light"
                        meta_changed = True
                # Promote device-wide learned_proto='miot' only on primary properties.
                if (
                    is_primary_spec
                    and (
                        (piid == 1 and 2 <= siid <= 9 and dev.learned_proto != "sig")
                        or (not dev.learned_proto and dev.category == "sensor")
                    )
                    and dev.learned_proto != "miot"
                ):
                    dev.learned_proto = "miot"
                    meta_changed = True
                if known_rule is None:
                    _ensure_learned_rule(
                        (siid, piid),
                        siid,
                        piid,
                        inferred_fmt,
                        elem_idx,
                        "C5",
                        spec_prop.name if spec_prop is not None else "",
                    )
                if (
                    not dev.saved
                    and dev.category == "switch"
                    and is_primary_spec
                    and piid == 1
                    and inferred_fmt == "bool"
                    and 2 <= siid <= 9
                    and siid - 1 > dev.ele_num
                ):
                    dev.ele_num = siid - 1
                    meta_changed = True
                val = decode_miot_value(eff_fmt, raw)
                if val is not None:
                    dev.last_values[(siid, piid)] = val
                    props.append({"did": dev.did, "siid": siid, "piid": piid, "value": val, "src": src})
                if (
                    evt.get("indication")
                    and evt.get("dst") == self.unicast_address
                    and 1 <= src <= 0x7FFF
                    and isinstance(evt.get("_raw_params"), (bytes, bytearray))
                ):
                    ack_access = OP_MIOT_INDICATION_ACK + bytes(evt["_raw_params"])
                    self._pending_seg_acks.extend(self.build_network_pdus_for_access(src, ack_access))
        elif kind == "gen_onoff_status":
            if (int(evt.get("remaining_time") or 0) & 0x3F) > 0 and "target_onoff" in evt:
                onoff_val = bool(evt["target_onoff"])
            else:
                onoff_val = bool(evt.get("present_onoff"))
            _apply_sig_prop("8204", 1, "bool", "on", onoff_val)
        elif kind == "lightness_status":
            if not dev.saved and dev.category == "switch":
                dev.category = "light"
                meta_changed = True
            has_target = (int(evt.get("remaining_time") or 0) & 0x3F) > 0 and "target_lightness" in evt
            eff_l = evt["target_lightness"] if has_target else evt.get("present_lightness")
            _apply_sig_prop("824E", 2, "uint8", "brightness", eff_l, is_lightness=True)
        elif kind == "ctl_temp_status":
            if not dev.saved and dev.category in ("switch", "light"):
                dev.category = "cct_light"
                meta_changed = True
            has_target = (int(evt.get("remaining_time") or 0) & 0x3F) > 0 and "target_temperature" in evt
            eff_ct = int((evt["target_temperature"] if has_target else evt.get("present_temperature")) or 0)
            _apply_sig_prop("8266", 3, "uint16", "color_temp", eff_ct)
        elif kind == "ctl_status":
            if not dev.saved and dev.category in ("switch", "light"):
                dev.category = "cct_light"
                meta_changed = True
            has_rem = (int(evt.get("remaining_time") or 0) & 0x3F) > 0
            eff_l = evt["target_lightness"] if (has_rem and "target_lightness" in evt) else evt.get("present_lightness")
            eff_ct = int((evt["target_temperature"] if (has_rem and "target_temperature" in evt) else evt.get("present_temperature")) or 0)
            _apply_sig_prop("824E", 2, "uint8", "brightness", eff_l, is_lightness=True)
            _apply_sig_prop(
                "8266",
                3,
                "uint16",
                "color_temp",
                eff_ct,
                alt_notify="8260",
                preserve_nonzero_index=True,
            )
        elif kind == "light_hsl_status":
            if not dev.saved and dev.category in ("switch", "light", "cct_light"):
                dev.category = "rgb_light"
                meta_changed = True
            present_l = int(evt.get("present_lightness") or 0)
            _apply_sig_prop("824E", 2, "uint8", "brightness", present_l, is_lightness=True)
            _apply_sig_prop(
                "8278",
                4,
                "uint32",
                "color",
                int(evt.get("rgb24") or 0),
                write_value=present_l > 0,
            )
        elif kind == "gen_level_status":
            _apply_sig_prop("8208", 2, "int16", "level", int(evt.get("present_level") or 0))
        elif kind == "miot_event":
            siid = evt.get("siid")
            eiid = evt.get("eiid")
            if isinstance(siid, int) and isinstance(eiid, int):
                dhex = str(evt.get("data_hex") or "")
                spec_ev = dev.spec.get_event(siid, eiid) if dev.spec is not None else None
                if spec_ev is not None:
                    dev.last_event = spec_ev.name + (f" ({dhex})" if dhex else "")
                else:
                    dev.last_event = f"{siid}:{eiid}" + (f"({dhex})" if dhex else "")
                ev_out = {
                    "did": dev.did,
                    "src": src,
                    "siid": siid,
                    "eiid": eiid,
                    "data_hex": dhex,
                }
                if spec_ev is not None:
                    ev_out["event_slug"] = spec_ev.slug
                    ev_out["event_name"] = spec_ev.name
                    ev_out["service_type"] = spec_ev.service_type
        if not dev.saved and not self.is_provisioner_address(src):
            self._record_unknown_source(src, dev, kind, props, now)
        return dev, props, ev_out, meta_changed, tuple(removed_orphans)

    def _record_unknown_source(
        self,
        src: int,
        dev: MeshDevice,
        kind: str,
        props: list[dict],
        now: float,
    ) -> None:
        """Record an unmapped or unsaved non-provisioner source hit for onboarding clustering."""
        prev = self.recent_unknown_sources.get(src)
        siids: set[int] = set(prev["siids"]) if prev is not None else set()
        for p in props:
            if p.get("piid") == 1 and isinstance(p.get("siid"), int):
                siids.add(int(p["siid"]))
        saw_miot = (prev is not None and prev["saw_miot"]) or kind == "miot_status" or dev.learned_proto == "miot"
        saw_sig = (
            (prev is not None and prev["saw_sig"])
            or kind in ("gen_onoff_status", "gen_level_status", "lightness_status", "ctl_status", "ctl_temp_status", "light_hsl_status")
            or dev.learned_proto == "sig"
        )
        summary = ", ".join(f"{p['siid']}:{p['piid']}={p['value']}" for p in props) if props else kind
        self.recent_unknown_sources[src] = {
            "src": src,
            "ts": now,
            "mac": dev.mac or (prev["mac"] if prev is not None else ""),
            "kind": kind,
            "category": dev.category,
            "siids": siids,
            "saw_miot": saw_miot,
            "saw_sig": saw_sig,
            "rssi": dev.last_rssi,
            "bearer": dev.last_bearer,
            "proxy": dev.last_proxy,
            "did": dev.did,
            "summary": summary,
        }
        self.recent_unknown_sources.move_to_end(src)
        while len(self.recent_unknown_sources) > _UNKNOWN_SOURCES_MAX:
            self.recent_unknown_sources.popitem(last=False)

    def recent_onboarding_candidates(self, now: float | None = None, *, window_s: float = 120.0) -> list[dict]:
        """Cluster recent unmapped/unsaved switch-press hits into onboarding candidates."""
        ref_now = time.monotonic() if now is None else float(now)
        win = max(1.0, float(window_s))
        active: list[dict[str, Any]] = []
        for h in self.recent_unknown_sources.values():
            src = int(h["src"])
            if self.is_provisioner_address(src):
                continue
            occ = self.addr_to_dev.get(src)
            if occ is not None and occ[0].saved:
                continue
            if (ref_now - float(h["ts"])) <= win:
                active.append(h)
        if not active:
            return []

        active.sort(key=lambda item: float(item["ts"]), reverse=True)
        remaining: dict[int, dict[str, Any]] = {int(h["src"]): h for h in active}
        candidates: list[dict] = []

        for anchor_hit in active:
            anchor = int(anchor_hit["src"])
            if anchor not in remaining:
                continue
            cluster_mac = str(anchor_hit.get("mac") or "")
            anchor_cat = str(anchor_hit.get("category") or "switch")
            matched: list[dict[str, Any]] = [anchor_hit]
            for h in active:
                h_src = int(h["src"])
                if h_src == anchor or h_src not in remaining:
                    continue
                if abs(h_src - anchor) > 3:
                    continue
                h_mac = str(h.get("mac") or "")
                if cluster_mac and h_mac and h_mac != cluster_mac:
                    continue
                h_cat = str(h.get("category") or "switch")
                same_mac = bool(cluster_mac and h_mac and h_mac == cluster_mac)
                if not _categories_compatible(anchor_cat, h_cat, same_mac=same_mac):
                    continue
                if not cluster_mac and h_mac:
                    cluster_mac = h_mac
                matched.append(h)

            matched.sort(key=lambda item: int(item["src"]))
            while len(matched) > 1 and (int(matched[-1]["src"]) - int(matched[0]["src"])) > 3:
                if abs(int(matched[0]["src"]) - anchor) >= abs(int(matched[-1]["src"]) - anchor):
                    matched.pop(0)
                else:
                    matched.pop()

            for m in matched:
                remaining.pop(int(m["src"]), None)

            lo = int(matched[0]["src"])
            hi = int(matched[-1]["src"])
            cat = anchor_cat
            best_prio = _CATEGORY_PRIORITY.get(cat, 0)
            mac = cluster_mac
            miot_gangs = 1
            saw_miot = False
            saw_sig = False
            latest_hit = max(matched, key=lambda item: float(item["ts"]))
            for m in matched:
                m_cat = str(m.get("category") or "switch")
                m_prio = _CATEGORY_PRIORITY.get(m_cat, 0)
                if m_prio > best_prio:
                    best_prio = m_prio
                    cat = m_cat
                if not mac and m.get("mac"):
                    mac = str(m["mac"])
                if m.get("saw_miot"):
                    saw_miot = True
                if m.get("saw_sig"):
                    saw_sig = True
                for s_id in m.get("siids") or ():
                    if isinstance(s_id, int) and 2 <= s_id <= 9:
                        miot_gangs = max(miot_gangs, s_id - 1)

            if saw_miot and saw_sig:
                proto = "auto"
            elif saw_miot:
                proto = "miot"
            elif saw_sig:
                proto = "sig"
            else:
                proto = "auto"

            latest_ts = float(latest_hit["ts"])
            candidates.append(
                {
                    "did": str(matched[0].get("did") or f"mesh_{lo:04x}"),
                    "pri_address": lo,
                    "pri_address_hex": f"0x{lo:04X}",
                    "ele_num": max(1, hi - lo + 1, miot_gangs if cat in ("switch", "plug") else 1),
                    "mac": mac,
                    "category": cat,
                    "proto": proto,
                    "channels_seen": [f"0x{int(m['src']):04X}" for m in matched],
                    "last_seen": latest_ts,
                    "age_s": round(max(0.0, ref_now - latest_ts), 1),
                    "rssi": latest_hit.get("rssi", -75),
                    "bearer": str(latest_hit.get("bearer") or ""),
                    "proxy": str(latest_hit.get("proxy") or ""),
                    "summary": str(latest_hit.get("summary") or ""),
                }
            )

        candidates.sort(key=lambda item: float(item["last_seen"]), reverse=True)
        return candidates


@dataclass(slots=True)
class PendingCommandVerify:
    """In-flight post-command state confirmation entry."""

    key: tuple[str, int, int]
    did: str
    siid: int
    piid: int
    category: str
    target: Any
    max_retries: int
    event: asyncio.Event = field(default_factory=asyncio.Event)
    matched: bool = False
    received_any: bool = False
    last_reported: Any = None
    cancelled: bool = False
    task: asyncio.Task[None] | None = None


class AsyncCommandVerifier:
    """Shared async post-command ACK verification, retry, and fallback GET coordinator."""

    __slots__ = ("pending", "stats", "tasks")

    def __init__(self) -> None:
        self.pending: dict[tuple[str, int, int], PendingCommandVerify] = {}
        self.tasks: set[asyncio.Task[None]] = set()
        self.stats: dict[str, int] = {
            "confirmed": 0,
            "retries": 0,
            "recovered": 0,
            "queries": 0,
            "mismatches": 0,
            "unacked": 0,
        }

    def prepare(
        self,
        did: str,
        siid: int,
        piid: int,
        *,
        category: str,
        target: Any,
        max_retries: int,
    ) -> PendingCommandVerify:
        """Register a pending verification before TX so synchronous ACKs are captured."""
        self.cancel(did, siid, piid)
        key = (did, siid, piid)
        entry = PendingCommandVerify(
            key=key,
            did=did,
            siid=siid,
            piid=piid,
            category=category,
            target=target,
            max_retries=max(0, int(max_retries)),
        )
        self.pending[key] = entry
        return entry

    def discard(self, entry: PendingCommandVerify | None) -> None:
        """Remove `entry` if it is still the active entry for its `(did, siid, piid)` key."""
        if entry is not None and self.pending.get(entry.key) is entry:
            self.pending.pop(entry.key, None)

    def cancel(self, did: str, siid: int | None = None, piid: int | None = None) -> None:
        """Cancel pending verification entries for a device or specific property."""
        if siid is not None and piid is not None:
            prev = self.pending.pop((did, siid, piid), None)
            if prev is not None:
                prev.cancelled = True
                prev.event.set()
                if prev.task is not None and not prev.task.done():
                    prev.task.cancel()
            return
        for key in [k for k in self.pending if k[0] == did]:
            prev = self.pending.pop(key, None)
            if prev is not None:
                prev.cancelled = True
                prev.event.set()
                if prev.task is not None and not prev.task.done():
                    prev.task.cancel()

    def clear(self) -> None:
        """Cancel all running verification tasks and reset pending waiters."""
        for prev in list(self.pending.values()):
            prev.cancelled = True
            prev.event.set()
        self.pending.clear()
        for task in list(self.tasks):
            if not task.done():
                task.cancel()
        self.tasks.clear()

    def observe_property(self, did: str, siid: int, piid: int, value: Any) -> None:
        """Record a property update and wake matching pending command verification."""
        pend = self.pending.get((did, siid, piid))
        if pend is None:
            return
        pend.received_any = True
        pend.last_reported = value
        if mesh_values_match(value, pend.target, category=pend.category, piid=piid):
            pend.matched = True
            pend.event.set()

    def observe_properties(self, did: str, props: list[dict]) -> None:
        """Wake matching pending command verifications from resolved Mesh property updates."""
        for p in props:
            siid = p.get("siid")
            piid = p.get("piid")
            if isinstance(siid, int) and isinstance(piid, int):
                self.observe_property(did, siid, piid, p.get("value"))

    def activate(
        self,
        entry: PendingCommandVerify,
        *,
        create_task: Callable[[Awaitable[None]], asyncio.Task[None]],
        ack_timeout_s: float,
        get_wait_s: float,
        send_retry: Callable[[PendingCommandVerify, int], Awaitable[bool | None]],
        send_get: Callable[[PendingCommandVerify], Awaitable[bool]],
        is_device_active: Callable[[], bool] | None = None,
        on_mismatch: Callable[[PendingCommandVerify], None] | None = None,
        on_unacked: Callable[[PendingCommandVerify], None] | None = None,
    ) -> bool:
        """Finalize immediate match or spawn background ACK retry + fallback GET verification."""
        if entry.matched:
            self.discard(entry)
            self.stats["confirmed"] += 1
            return True

        key = entry.key

        def _still_active() -> bool:
            return not entry.cancelled and self.pending.get(key) is entry

        async def _wait_match(timeout_s: float) -> bool:
            if entry.matched:
                return True
            if not _still_active():
                return False
            with contextlib.suppress(TimeoutError):
                await asyncio.wait_for(entry.event.wait(), timeout=timeout_s)
            return entry.matched

        async def _verify() -> None:
            try:
                if await _wait_match(ack_timeout_s):
                    self.stats["confirmed"] += 1
                    return
                if not _still_active():
                    return
                retried_any = False
                for attempt in range(1, entry.max_retries + 1):
                    if entry.matched:
                        self.stats["confirmed"] += 1
                        if retried_any:
                            self.stats["recovered"] += 1
                        return
                    if not _still_active():
                        break
                    if is_device_active is not None and not is_device_active():
                        return
                    entry.received_any = False
                    entry.event.clear()
                    retry_res = await send_retry(entry, attempt)
                    if retry_res is None:
                        break
                    if retry_res:
                        retried_any = True
                        self.stats["retries"] += 1
                    if await _wait_match(ack_timeout_s):
                        self.stats["confirmed"] += 1
                        self.stats["recovered"] += 1
                        return
                    if not _still_active():
                        return
                if is_device_active is not None and not is_device_active():
                    return
                entry.received_any = False
                entry.event.clear()
                if await send_get(entry):
                    self.stats["queries"] += 1
                if await _wait_match(get_wait_s):
                    self.stats["confirmed"] += 1
                    if retried_any:
                        self.stats["recovered"] += 1
                    return
                if entry.received_any and _still_active():
                    self.stats["mismatches"] += 1
                    if on_mismatch is not None:
                        on_mismatch(entry)
                elif _still_active():
                    self.stats["unacked"] += 1
                    if on_unacked is not None:
                        on_unacked(entry)
            except asyncio.CancelledError:
                return
            finally:
                self.discard(entry)

        task = create_task(_verify())
        entry.task = task
        self.tasks.add(task)
        task.add_done_callback(self.tasks.discard)
        return False
