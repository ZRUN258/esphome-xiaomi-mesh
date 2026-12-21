"""Pure-Python ESPHome Native API (:6053) client with Bluetooth Proxy & Noise NNpsk0.

Implements ESPHome Native API plaintext and Noise NNpsk0 framing, protobuf wire
helpers, and Bluetooth Proxy / User Service RPCs using stdlib and `cryptography`.
"""
from __future__ import annotations

import asyncio
import base64
import codecs
import collections
import contextlib
import hashlib
import hmac
import logging
import socket
import struct
import sys
import time
from collections.abc import Awaitable, Callable, Iterable, Iterator
from dataclasses import dataclass, field
from types import MappingProxyType
from typing import TypeVar

from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

try:
    from ._native_loader import load_native
    from .mibeacon import ParsedBleAdv, mac_int_to_str, parse_raw_ble_adv_fast
except ImportError:
    from ..core._native_loader import load_native
    from ..mesh._mibeacon import ParsedBleAdv, mac_int_to_str, parse_raw_ble_adv_fast

_NATIVE = load_native()
_DECODE_ESPHOME_RAW_ADVS = _NATIVE.decode_esphome_raw_advs
_NATIVE_STREAM_CODEC = getattr(_NATIVE, "EsphomeStreamCodec", None)
_EMPTY_DICT: MappingProxyType[int, bytes] = MappingProxyType({})

_LOGGER = logging.getLogger(__name__)
_T = TypeVar("_T")

# ESPHome Native API message IDs (esphome/components/api/api.proto)
MSG_HELLO_REQ = 1
MSG_HELLO_RESP = 2
MSG_CONNECT_REQ = 3
MSG_CONNECT_RESP = 4
MSG_DISCONNECT_REQ = 5
MSG_DISCONNECT_RESP = 6
MSG_PING_REQ = 7
MSG_PING_RESP = 8
MSG_DEVICE_INFO_REQ = 9
MSG_DEVICE_INFO_RESP = 10
MSG_LIST_ENTITIES_REQ = 11
MSG_LIST_ENTITIES_DONE = 19
MSG_LIST_ENTITIES_SERVICE_RESP = 41
MSG_EXECUTE_SERVICE_REQ = 42

MSG_BLE_SUB_ADV_REQ = 66
MSG_BLE_ADV_RESP = 67
MSG_BLE_DEVICE_REQ = 68
MSG_BLE_DEVICE_CONN_RESP = 69
MSG_BLE_GATT_SERVICES_REQ = 70
MSG_BLE_GATT_SERVICES_RESP = 71
MSG_BLE_GATT_SERVICES_DONE = 72
MSG_BLE_GATT_WRITE_REQ = 75
MSG_BLE_GATT_WRITE_DESC_REQ = 77
MSG_BLE_GATT_NOTIFY_REQ = 78
MSG_BLE_GATT_NOTIFY_DATA_RESP = 79
MSG_BLE_CONN_FREE_SUB_REQ = 80
MSG_BLE_CONN_FREE_RESP = 81
MSG_BLE_GATT_ERROR_RESP = 82
MSG_BLE_GATT_WRITE_RESP = 83
MSG_BLE_GATT_NOTIFY_RESP = 84
MSG_BLE_RAW_ADV_RESP = 93
MSG_BLE_SCANNER_STATE_RESP = 126
MSG_EXECUTE_SERVICE_RESP = 131

# BluetoothDeviceRequestType enum
BLE_REQ_DISCONNECT = 1
BLE_REQ_CONNECT_V3_WITH_CACHE = 4
BLE_REQ_CONNECT_V3_WITHOUT_CACHE = 5

# Common BLE HCI connection error codes
BLE_HCI_ERR_CONN_FAIL_TO_ESTABLISH = 0x3E  # 62

# BluetoothProxyFeature flags (esphome/components/bluetooth_proxy/bluetooth_proxy.h)
BLE_PROXY_FEATURE_ACTIVE_CONNECTIONS = 1 << 1  # 0x02
BLE_PROXY_FEATURE_REMOTE_CACHING = 1 << 2  # 0x04
FEATURE_STATE_AND_MODE = 1 << 6  # 0x40

# SubscribeBluetoothLEAdvertisementsRequest flags
BLE_ADV_FLAG_RAW = 1

NOISE_PROTOCOL_NAME = b"Noise_NNpsk0_25519_ChaChaPoly_SHA256"
NOISE_PROLOGUE = b"NoiseAPIInit\x00\x00"
NOISE_CLIENT_HELLO = b"\x01\x00\x00"
_NOISE_INIT_CK = hashlib.sha256(NOISE_PROTOCOL_NAME).digest()
_NOISE_DEFAULT_H = hashlib.sha256(_NOISE_INIT_CK + NOISE_PROLOGUE).digest()

_PING_INTERVAL_S = 15.0
_PING_TIMEOUT_S = 8.0
_RTT_EWMA_ALPHA = 0.3
_SUBSCRIPTION_RETRY_DELAYS = (10.0, 30.0, 60.0)

_SINGLE_BYTE_VARINTS = tuple(bytes([i]) for i in range(128))
_ST_U16_LE = struct.Struct("<H")
_ST_U32_LE = struct.Struct("<I")
_ST_NOISE_NONCE = struct.Struct("<IQ")
_ST_NOISE_DATA_HDR = struct.Struct(">HH")
_ST_NOISE_FRAME_HDR = struct.Struct(">BH")
_LARGE_BYTEARRAY_BYTES = 65536


def _decode_utf8(raw: bytes | bytearray | memoryview) -> str:
    return codecs.utf_8_decode(raw, "replace", True)[0]


def pb_decode_int32(val: int) -> int:
    v = int(val) & 0xFFFFFFFF
    return v - 0x100000000 if v >= 0x80000000 else v


def shrink_drained_bytearray(buf: object) -> None:
    """Release excess backing storage on drained >64 KiB `bytearray` buffers."""
    if isinstance(buf, bytearray) and not buf and sys.getsizeof(buf) > _LARGE_BYTEARRAY_BYTES:
        buf.clear()

_CLEANUPS: set[asyncio.Future[object]] = set()


def _retrieve_cleanup(fut: asyncio.Future[object]) -> None:
    _CLEANUPS.discard(fut)
    if not fut.cancelled():
        with contextlib.suppress(BaseException):
            fut.exception()


async def finish_cleanup(aw: Awaitable[_T], *, grace: float = 5.0) -> _T:
    """Await a cleanup coroutine shielded against a first cancellation."""
    fut: asyncio.Future[_T] = asyncio.ensure_future(aw)
    if not fut.done():
        _CLEANUPS.add(fut)  # type: ignore[arg-type]
    fut.add_done_callback(_retrieve_cleanup)  # type: ignore[arg-type]
    try:
        return await asyncio.shield(fut)
    except asyncio.CancelledError:
        if not fut.done():
            await asyncio.wait({fut}, timeout=grace)
        raise


def configure_tcp_socket(writer: asyncio.StreamWriter) -> None:
    """Enable `TCP_NODELAY` and `SO_KEEPALIVE` on a `StreamWriter` socket (best effort)."""
    sock = writer.get_extra_info("socket")
    if sock is None:
        return
    with contextlib.suppress(OSError, AttributeError):
        sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    with contextlib.suppress(OSError, AttributeError):
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_KEEPALIVE, 1)


# ---------------------------------------------------------------------------
# Minimal Protobuf Wire Codec (varint, zigzag, fixed32, length-delimited)
# ---------------------------------------------------------------------------

def pb_encode_varint(val: int) -> bytes:
    if 0 <= val < 128:
        return _SINGLE_BYTE_VARINTS[val]
    if 128 <= val < 0x4000:
        return bytes(((val & 0x7F) | 0x80, val >> 7))
    if val < 0:
        val &= 0xFFFFFFFFFFFFFFFF
    out = bytearray()
    while True:
        b = val & 0x7F
        val >>= 7
        if val:
            out.append(b | 0x80)
        else:
            out.append(b)
            break
    return bytes(out)


def pb_decode_varint(buf: bytes | memoryview, pos: int) -> tuple[int, int]:
    n = len(buf)
    if pos < n:
        b0 = buf[pos]
        if b0 < 0x80:
            return b0, pos + 1
        if pos + 1 < n:
            b1 = buf[pos + 1]
            if b1 < 0x80:
                return (b0 & 0x7F) | (b1 << 7), pos + 2
    result = 0
    shift = 0
    while pos < n:
        b = buf[pos]
        pos += 1
        result |= (b & 0x7F) << shift
        if (b & 0x80) == 0:
            return result, pos
        shift += 7
        if shift > 63:
            raise ValueError("protobuf varint overflow")
    raise ValueError("truncated protobuf varint")


def pb_zigzag_decode(val: int) -> int:
    return (val >> 1) ^ -(val & 1)


def pb_zigzag_encode(val: int) -> int:
    return (val << 1) ^ (val >> 31)


def pb_tag(field_num: int, wire_type: int) -> bytes:
    return pb_encode_varint((field_num << 3) | wire_type)


def pb_field_varint(field_num: int, val: int, *, force: bool = False) -> bytes:
    if not val and not force:
        return b""
    return pb_tag(field_num, 0) + pb_encode_varint(val)


def pb_field_sint32(field_num: int, val: int, *, force: bool = False) -> bytes:
    if not val and not force:
        return b""
    return pb_tag(field_num, 0) + pb_encode_varint(pb_zigzag_encode(val) & 0xFFFFFFFF)


def pb_field_fixed32(field_num: int, val: int, *, force: bool = False) -> bytes:
    if not val and not force:
        return b""
    return pb_tag(field_num, 5) + _ST_U32_LE.pack(val & 0xFFFFFFFF)


def pb_field_bytes(field_num: int, data: bytes | bytearray | memoryview, *, force: bool = False) -> bytes:
    if not data and not force:
        return b""
    return b"".join((pb_tag(field_num, 2), pb_encode_varint(len(data)), data))


def pb_field_str(field_num: int, text: str, *, force: bool = False) -> bytes:
    return pb_field_bytes(field_num, text.encode("utf-8"), force=force)


def pb_iter_views(data: bytes | memoryview) -> Iterator[tuple[int, int, int | memoryview]]:
    """Yield `(field_num, wire_type, value)` using zero-copy `memoryview` slices."""
    mv = data if isinstance(data, memoryview) else memoryview(data)
    pos = 0
    n = len(mv)
    while pos < n:
        b0 = mv[pos]
        if b0 < 0x80:
            tag = b0
            pos += 1
        else:
            tag, pos = pb_decode_varint(mv, pos)
        fnum = tag >> 3
        wtype = tag & 0x07
        if wtype == 0:
            if pos < n and mv[pos] < 0x80:
                val = mv[pos]
                pos += 1
            else:
                val, pos = pb_decode_varint(mv, pos)
            yield fnum, wtype, val
        elif wtype == 1:
            if pos + 8 > n:
                break
            yield fnum, wtype, mv[pos : pos + 8]
            pos += 8
        elif wtype == 2:
            if pos < n and mv[pos] < 0x80:
                length = mv[pos]
                pos += 1
            else:
                length, pos = pb_decode_varint(mv, pos)
            if pos + length > n:
                break
            yield fnum, wtype, mv[pos : pos + length]
            pos += length
        elif wtype == 5:
            if pos + 4 > n:
                break
            yield fnum, wtype, mv[pos : pos + 4]
            pos += 4
        else:
            break


def pb_iter_fields(data: bytes | memoryview) -> list[tuple[int, int, object]]:
    """Decode all `(field_num, wire_type, value)` tuples from a protobuf message."""
    return [
        (fnum, wtype, val if wtype == 0 else bytes(val))  # type: ignore[arg-type]
        for fnum, wtype, val in pb_iter_views(data)
    ]


# ---------------------------------------------------------------------------
# Pure-Python Noise_NNpsk0_25519_ChaChaPoly_SHA256 (Noise Spec Revision 34)
# ---------------------------------------------------------------------------

def _hmac_sha256(key: bytes, data: bytes) -> bytes:
    return hmac.new(key, data, hashlib.sha256).digest()


def _noise_hkdf2(chaining_key: bytes, ikm: bytes) -> tuple[bytes, bytes]:
    temp_key = _hmac_sha256(chaining_key, ikm)
    out1 = _hmac_sha256(temp_key, b"\x01")
    out2 = _hmac_sha256(temp_key, out1 + b"\x02")
    return out1, out2


def _noise_hkdf3(chaining_key: bytes, ikm: bytes) -> tuple[bytes, bytes, bytes]:
    temp_key = _hmac_sha256(chaining_key, ikm)
    out1 = _hmac_sha256(temp_key, b"\x01")
    out2 = _hmac_sha256(temp_key, out1 + b"\x02")
    out3 = _hmac_sha256(temp_key, out2 + b"\x03")
    return out1, out2, out3


def decode_noise_psk(psk_b64: str) -> bytes:
    raw = base64.b64decode(psk_b64.strip())
    if len(raw) != 32:
        raise ValueError(f"ESPHome Noise PSK must decode to 32 bytes (got {len(raw)})")
    return raw


class NoiseCipherState:
    """Noise ChaChaPoly CipherState with 64-bit little-endian counter nonce."""

    __slots__ = ("_aead", "n")
    _MAX_NONCE = (1 << 64) - 1

    def __init__(self, key: bytes | None = None) -> None:
        self._aead = ChaCha20Poly1305(key) if key is not None else None
        self.n: int = 0

    def initialize_key(self, key: bytes) -> None:
        self._aead = ChaCha20Poly1305(key)
        self.n = 0

    def encrypt_with_ad(self, ad: bytes, plaintext: bytes) -> bytes:
        aead = self._aead
        if aead is None:
            return plaintext
        n = self.n
        if n >= self._MAX_NONCE:
            raise ValueError("Noise cipher nonce exhausted; reconnect required")
        ct = aead.encrypt(_ST_NOISE_NONCE.pack(0, n), plaintext, ad)
        self.n = n + 1
        return ct

    def decrypt_with_ad(self, ad: bytes, ciphertext: bytes | memoryview) -> bytes:
        aead = self._aead
        if aead is None:
            return bytes(ciphertext) if isinstance(ciphertext, memoryview) else ciphertext
        n = self.n
        if n >= self._MAX_NONCE:
            raise ValueError("Noise cipher nonce exhausted; reconnect required")
        pt = aead.decrypt(_ST_NOISE_NONCE.pack(0, n), ciphertext, ad)
        self.n = n + 1
        return pt


class NoiseNNpsk0Handshake:
    """Noise_NNpsk0_25519_ChaChaPoly_SHA256 handshake (initiator and responder)."""

    __slots__ = ("_ck", "_cs", "_e_priv", "_h", "_initiator", "_psk", "_re_pub")

    def __init__(self, psk: bytes, *, initiator: bool = True, prologue: bytes = NOISE_PROLOGUE) -> None:
        if len(psk) != 32:
            raise ValueError("Noise PSK must be 32 bytes")
        self._psk = psk
        self._initiator = initiator
        self._e_priv: X25519PrivateKey | None = None
        self._re_pub: X25519PublicKey | None = None
        self._ck = _NOISE_INIT_CK
        self._cs = NoiseCipherState()
        if prologue == NOISE_PROLOGUE:
            self._h = _NOISE_DEFAULT_H
        else:
            self._h = _NOISE_INIT_CK
            self._mix_hash(prologue)

    def _mix_hash(self, data: bytes | memoryview) -> None:
        h = hashlib.sha256(self._h)
        h.update(data)
        self._h = h.digest()

    def _mix_key(self, ikm: bytes) -> None:
        self._ck, temp_k = _noise_hkdf2(self._ck, ikm)
        self._cs.initialize_key(temp_k)

    def _mix_key_and_hash(self, ikm: bytes) -> None:
        self._ck, temp_h, temp_k = _noise_hkdf3(self._ck, ikm)
        self._mix_hash(temp_h)
        self._cs.initialize_key(temp_k)

    def _encrypt_and_hash(self, plaintext: bytes) -> bytes:
        ct = self._cs.encrypt_with_ad(self._h, plaintext)
        self._mix_hash(ct)
        return ct

    def _decrypt_and_hash(self, ciphertext: bytes | memoryview) -> bytes:
        pt = self._cs.decrypt_with_ad(self._h, ciphertext)
        self._mix_hash(ciphertext)
        return pt

    def _split(self) -> tuple[NoiseCipherState, NoiseCipherState]:
        k1, k2 = _noise_hkdf2(self._ck, b"")
        c1 = NoiseCipherState(k1)
        c2 = NoiseCipherState(k2)
        return (c1, c2) if self._initiator else (c2, c1)

    def write_message_1(self, payload: bytes = b"") -> bytes:
        """Initiator message 1: `-> psk, e` (returns 48 bytes for empty payload)."""
        if not self._initiator:
            raise RuntimeError("only initiator writes message 1")
        self._mix_key_and_hash(self._psk)
        self._e_priv = X25519PrivateKey.generate()
        e_pub_bytes = self._e_priv.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
        self._mix_hash(e_pub_bytes)
        self._mix_key(e_pub_bytes)
        ct = self._encrypt_and_hash(payload)
        return e_pub_bytes + ct

    def read_message_1(self, message: bytes) -> bytes:
        """Responder reads message 1 (`-> psk, e`)."""
        if self._initiator:
            raise RuntimeError("only responder reads message 1")
        if len(message) < 48:
            raise ValueError("truncated Noise message 1")
        self._mix_key_and_hash(self._psk)
        re_pub_bytes = message[:32]
        self._re_pub = X25519PublicKey.from_public_bytes(re_pub_bytes)
        self._mix_hash(re_pub_bytes)
        self._mix_key(re_pub_bytes)
        return self._decrypt_and_hash(message[32:])

    def write_message_2(self, payload: bytes = b"") -> tuple[bytes, NoiseCipherState, NoiseCipherState]:
        """Responder writes message 2 (`<- e, ee`) and splits `(encrypt_cs, decrypt_cs)`."""
        if self._initiator or self._re_pub is None:
            raise RuntimeError("invalid state for message 2")
        self._e_priv = X25519PrivateKey.generate()
        e_pub_bytes = self._e_priv.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
        self._mix_hash(e_pub_bytes)
        self._mix_key(e_pub_bytes)
        dh_out = self._e_priv.exchange(self._re_pub)
        self._mix_key(dh_out)
        ct = self._encrypt_and_hash(payload)
        enc_cs, dec_cs = self._split()
        return e_pub_bytes + ct, enc_cs, dec_cs

    def read_message_2(self, message: bytes | memoryview) -> tuple[bytes, NoiseCipherState, NoiseCipherState]:
        """Initiator reads message 2 (`<- e, ee`) and splits `(encrypt_cs, decrypt_cs)`."""
        if not self._initiator or self._e_priv is None:
            raise RuntimeError("invalid state for message 2")
        if len(message) < 48:
            raise ValueError("truncated Noise message 2")
        mv = message if isinstance(message, memoryview) else memoryview(message)
        re_pub_bytes = bytes(mv[:32])
        re_pub = X25519PublicKey.from_public_bytes(re_pub_bytes)
        self._mix_hash(re_pub_bytes)
        self._mix_key(re_pub_bytes)
        dh_out = self._e_priv.exchange(re_pub)
        self._mix_key(dh_out)
        pt = self._decrypt_and_hash(mv[32:])
        enc_cs, dec_cs = self._split()
        return pt, enc_cs, dec_cs


# ---------------------------------------------------------------------------
# GATT Schema Structures
# ---------------------------------------------------------------------------

def _decode_esphome_uuid(parts: list[int], short_uuid: int) -> str:
    if short_uuid:
        return f"{short_uuid:08x}-0000-1000-8000-00805f9b34fb"
    if len(parts) == 2:
        h = f"{parts[0]:016x}{parts[1]:016x}"
        return f"{h[0:8]}-{h[8:12]}-{h[12:16]}-{h[16:20]}-{h[20:32]}"
    if len(parts) == 1:
        return f"{parts[0]:08x}-0000-1000-8000-00805f9b34fb"
    return ""


@dataclass(frozen=True, slots=True)
class GattDescriptor:
    uuid: str
    handle: int


@dataclass(frozen=True, slots=True)
class GattCharacteristic:
    uuid: str
    handle: int
    properties: int = 0
    descriptors: list[GattDescriptor] = field(default_factory=list)

    @property
    def cccd_handle(self) -> int:
        for d in self.descriptors:
            du = d.uuid.lower()
            if du.startswith("00002902-") or du in ("2902", "0x2902"):
                return d.handle
        return 0


@dataclass(frozen=True, slots=True)
class GattService:
    uuid: str
    handle: int
    characteristics: list[GattCharacteristic] = field(default_factory=list)


@dataclass(frozen=True, slots=True)
class EspHomeDeviceInfo:
    name: str = ""
    mac_address: str = ""
    esphome_version: str = ""
    bluetooth_proxy_feature_flags: int = 0
    bluetooth_mac_address: str = ""
    api_version_major: int = 1
    api_version_minor: int = 10


@dataclass(frozen=True, slots=True)
class EspHomeServiceDef:
    name: str
    key: int
    args: tuple[tuple[str, int], ...] = ()
    supports_response: int = 0


def _append_pb_uuids(uuids: list[int], wtype: int, val: int | memoryview) -> None:
    if wtype == 0:
        uuids.append(int(val))  # type: ignore[arg-type]
    elif wtype == 2:
        sub = val  # type: ignore[assignment]
        p = 0
        while p < len(sub):
            v, p = pb_decode_varint(sub, p)
            uuids.append(v)


def _parse_gatt_descriptor(raw: bytes | memoryview) -> GattDescriptor:
    uuids: list[int] | None = None
    handle = 0
    short_uuid = 0
    for fnum, wtype, val in pb_iter_views(raw):
        if fnum == 1:
            if uuids is None:
                uuids = []
            _append_pb_uuids(uuids, wtype, val)
        elif fnum == 2 and wtype == 0:
            handle = int(val)  # type: ignore[arg-type]
        elif fnum == 3 and wtype == 0:
            short_uuid = int(val)  # type: ignore[arg-type]
    return GattDescriptor(uuid=_decode_esphome_uuid(uuids or (), short_uuid), handle=handle)


def _parse_gatt_characteristic(raw: bytes | memoryview) -> GattCharacteristic:
    uuids: list[int] | None = None
    handle = 0
    props = 0
    descs: list[GattDescriptor] = []
    short_uuid = 0
    for fnum, wtype, val in pb_iter_views(raw):
        if fnum == 1:
            if uuids is None:
                uuids = []
            _append_pb_uuids(uuids, wtype, val)
        elif fnum == 2 and wtype == 0:
            handle = int(val)  # type: ignore[arg-type]
        elif fnum == 3 and wtype == 0:
            props = int(val)  # type: ignore[arg-type]
        elif fnum == 4 and wtype == 2:
            descs.append(_parse_gatt_descriptor(val))  # type: ignore[arg-type]
        elif fnum == 5 and wtype == 0:
            short_uuid = int(val)  # type: ignore[arg-type]
    return GattCharacteristic(
        uuid=_decode_esphome_uuid(uuids or (), short_uuid),
        handle=handle,
        properties=props,
        descriptors=descs,
    )


def _parse_gatt_service(raw: bytes | memoryview) -> GattService:
    uuids: list[int] | None = None
    handle = 0
    chars: list[GattCharacteristic] = []
    short_uuid = 0
    for fnum, wtype, val in pb_iter_views(raw):
        if fnum == 1:
            if uuids is None:
                uuids = []
            _append_pb_uuids(uuids, wtype, val)
        elif fnum == 2 and wtype == 0:
            handle = int(val)  # type: ignore[arg-type]
        elif fnum == 3 and wtype == 2:
            chars.append(_parse_gatt_characteristic(val))  # type: ignore[arg-type]
        elif fnum == 4 and wtype == 0:
            short_uuid = int(val)  # type: ignore[arg-type]
    return GattService(uuid=_decode_esphome_uuid(uuids or (), short_uuid), handle=handle, characteristics=chars)


def _parse_uuid16_str(raw_uuid: str) -> int | None:
    clean = raw_uuid.strip().lower()
    if clean.startswith("0x"):
        clean = clean[2:]
    if 1 <= len(clean) <= 4:
        with contextlib.suppress(ValueError):
            return int(clean, 16)
        return None
    if len(clean) == 36 and clean.startswith("0000") and clean.endswith("-0000-1000-8000-00805f9b34fb"):
        with contextlib.suppress(ValueError):
            return int(clean[4:8], 16)
    return None


def _parse_legacy_service_data(raw: bytes | memoryview) -> tuple[str, bytes]:
    uuid_str = ""
    legacy_data = b""
    data = b""
    for fnum, wtype, val in pb_iter_views(raw):
        if fnum == 1 and wtype == 2:
            uuid_str = _decode_utf8(val)  # type: ignore[arg-type]
        elif fnum == 2 and wtype == 2:
            legacy_data = bytes(val)  # type: ignore[arg-type]
        elif fnum == 3 and wtype == 2:
            data = bytes(val)  # type: ignore[arg-type]
    return uuid_str, data or legacy_data


def _parse_legacy_adv_msg(raw: bytes | memoryview, *, collect_adv: bool = True) -> tuple[bool, ParsedBleAdv | None]:
    """Decode legacy `BluetoothLEAdvertisementResponse` (msg 67) into synthetic raw AD bytes."""
    addr = 0
    rssi = -75
    addr_type = 0
    name_bytes = b""
    uuids16: list[int] = []
    svc_data: list[tuple[int, bytes]] = []
    mfr_data: list[tuple[int, bytes]] = []

    for fnum, wtype, val in pb_iter_views(raw):
        if fnum == 1 and wtype == 0:
            addr = int(val)  # type: ignore[arg-type]
        elif fnum == 2 and wtype == 2:
            name_bytes = bytes(val)  # type: ignore[arg-type]
        elif fnum == 3 and wtype == 0:
            v = int(val)  # type: ignore[arg-type]
            rssi = (v >> 1) ^ -(v & 1)
        elif fnum == 4 and wtype == 2:
            u16 = _parse_uuid16_str(_decode_utf8(val))  # type: ignore[arg-type]
            if u16 is not None:
                uuids16.append(u16)
        elif fnum == 5 and wtype == 2:
            u_str, payload = _parse_legacy_service_data(val)  # type: ignore[arg-type]
            u16 = _parse_uuid16_str(u_str)
            if u16 is not None and payload:
                svc_data.append((u16, payload))
        elif fnum == 6 and wtype == 2:
            u_str, payload = _parse_legacy_service_data(val)  # type: ignore[arg-type]
            cid = _parse_uuid16_str(u_str)
            if cid is not None:
                mfr_data.append((cid, payload))
        elif fnum == 7 and wtype == 0:
            addr_type = int(val)  # type: ignore[arg-type]

    if addr == 0:
        return False, None
    if not collect_adv:
        return True, None

    out = bytearray()

    def _append_ltv(ad_type: int, payload: bytes) -> None:
        if not payload or (1 + len(payload)) > 255:
            return
        out.append(1 + len(payload))
        out.append(ad_type)
        out.extend(payload)

    for u16, payload in svc_data:
        _append_ltv(0x16, _ST_U16_LE.pack(u16) + payload)
    if uuids16:
        _append_ltv(0x03, b"".join(_ST_U16_LE.pack(u) for u in uuids16[:12]))
    for cid, payload in mfr_data:
        _append_ltv(0xFF, _ST_U16_LE.pack(cid) + payload)
    if name_bytes:
        _append_ltv(0x09, name_bytes[:60])

    if not out:
        return True, None
    return True, parse_raw_ble_adv_fast(addr, rssi, out, address_type=addr_type)


# ---------------------------------------------------------------------------
# Async ESPHome Native API Client
# ---------------------------------------------------------------------------

class EspHomeApiError(Exception):
    """Raised on ESPHome API connection, handshake, or GATT errors."""

    def __init__(self, message: str, *, error_code: int = 0) -> None:
        super().__init__(message)
        self.error_code = int(error_code)


class EspHomeProxyClient:
    """Async client for one ESPHome node (`:6053`) with Bluetooth Proxy support."""

    def __init__(
        self,
        host: str,
        port: int = 6053,
        *,
        noise_psk: str = "",
        name: str = "",
        client_info: str = "esphome-xiaomi-mesh",
        on_raw_adv: Callable[[str, ParsedBleAdv], None] | None = None,
        on_gatt_notify: Callable[[str, int, int, bytes], None] | None = None,
        on_disconnect: Callable[[str, str], None] | None = None,
        on_scanner_state: Callable[[str, int, int, int], None] | None = None,
    ) -> None:
        self.host = host.strip()
        self.port = int(port)
        self.noise_psk = noise_psk.strip()
        self.name = name.strip() or f"{self.host}:{self.port}"
        self.client_info = client_info
        self._on_raw_adv = on_raw_adv
        self._on_gatt_notify = on_gatt_notify
        self._on_disconnect = on_disconnect
        self._on_scanner_state = on_scanner_state

        self._reader: asyncio.StreamReader | None = None
        self._writer: asyncio.StreamWriter | None = None
        self._enc_cs: NoiseCipherState | None = None
        self._dec_cs: NoiseCipherState | None = None
        self._codec: object | None = None
        self._rx_queue: collections.deque[tuple[int, bytes]] = collections.deque()
        self._rx_task: asyncio.Task | None = None
        self._ping_task: asyncio.Task | None = None
        self._sub_watchdog_task: asyncio.Task | None = None
        self._sub_retry_delays: tuple[float, ...] = _SUBSCRIPTION_RETRY_DELAYS
        self._bg_tasks: set[asyncio.Task] = set()
        self._write_lock = asyncio.Lock()
        self._reader_buf: bytearray | None = None
        self.device_info = EspHomeDeviceInfo(name=self.name)
        self.services: dict[str, EspHomeServiceDef] = {}
        self._sub_max_retries: int = 3
        self.rtt_ms: float | None = None
        self.adv_count: int = 0
        self.bad_adv_addr_dropped: int = 0
        self.last_error: str = ""
        self._ble_connected_addrs: set[int] = set()
        self._peer_disconnecting: bool = False
        self._reset_session_state()

        # Pending request futures & active peripheral BLE connections
        self._pending_one: dict[int, collections.deque[asyncio.Future[bytes]]] = {}
        self._pending_conn: dict[int, asyncio.Future] = {}
        self._pending_services: dict[int, tuple[list[GattService], asyncio.Future]] = {}
        self._pending_write: dict[tuple[int, int], asyncio.Future] = {}
        self._pending_notify: dict[tuple[int, int], asyncio.Future] = {}
        self._pending_list_services: asyncio.Future | None = None
        self._pending_service_calls: dict[int, asyncio.Future[tuple[bool, str]]] = {}
        self._next_service_call_id: int = 1

    def _reset_session_state(self) -> None:
        self._connected = False
        self._closing = False
        self._peer_disconnecting = False
        self._disconnect_fired = False
        self._ble_connected_addrs.clear()
        self._rx_queue.clear()
        self._codec = None
        self._reader_buf = None
        self.connections_free = 0
        self.connections_limit = 0
        self.connections_reported = False
        self.server_keepalive_interval = 0
        self.scanner_state = None
        self.scanner_mode = None
        self.scanner_configured_mode = None
        self.subscription_confirmed = False
        self.subscription_conflict = False
        self.last_ble_error = 0

    @property
    def connected(self) -> bool:
        return self._connected

    @property
    def ble_connected_addrs(self) -> frozenset[int]:
        return frozenset(self._ble_connected_addrs)

    @property
    def supports_active_ble(self) -> bool:
        """True if the node advertises active BLE proxy connections capability."""
        return bool(self.device_info.bluetooth_proxy_feature_flags & BLE_PROXY_FEATURE_ACTIVE_CONNECTIONS)

    @property
    def supports_remote_caching(self) -> bool:
        """True if the node advertises v3 remote GATT service caching capability."""
        return bool(self.device_info.bluetooth_proxy_feature_flags & BLE_PROXY_FEATURE_REMOTE_CACHING)

    @property
    def supports_scanner_state(self) -> bool:
        """True if the node advertises Bluetooth scanner state and mode reporting (`FEATURE_STATE_AND_MODE`)."""
        return bool(self.device_info.bluetooth_proxy_feature_flags & FEATURE_STATE_AND_MODE)

    @property
    def supports_adv_tx(self) -> bool:
        """True if ESPHome node exposes `send_mesh_pdu` service (optional 0x2A ADV component)."""
        return "send_mesh_pdu" in self.services

    def _record_rtt(self, rtt_ms: float) -> None:
        sample = max(0.0, float(rtt_ms))
        if self.rtt_ms is None:
            self.rtt_ms = sample
        else:
            self.rtt_ms = (1.0 - _RTT_EWMA_ALPHA) * self.rtt_ms + _RTT_EWMA_ALPHA * sample

    def _fire_disconnect(self, reason: str) -> None:
        if self._disconnect_fired or self._closing:
            return
        self._disconnect_fired = True
        if self._on_disconnect is not None:
            with contextlib.suppress(Exception):
                self._on_disconnect(self.name, reason)

    def _spawn_bg(self, coro: Awaitable[object], *, name: str = "") -> None:
        try:
            loop = asyncio.get_running_loop()
        except RuntimeError:
            if asyncio.iscoroutine(coro):
                coro.close()
            return
        task = loop.create_task(coro, name=name or None)
        self._bg_tasks.add(task)

        def _done(t: asyncio.Task) -> None:
            self._bg_tasks.discard(t)
            if not t.cancelled():
                with contextlib.suppress(BaseException):
                    t.exception()

        task.add_done_callback(_done)

    async def _send_control_reply(self, msg_type: int, payload: bytes, *, close_after: bool = False) -> None:
        with contextlib.suppress(Exception):
            await self._write_and_drain([(msg_type, payload)], timeout=3.0, allow_closing=close_after)
        if close_after:
            self._connected = False
            self._fire_disconnect("peer requested disconnect")
            await self.close()

    async def connect(self, timeout: float = 10.0) -> EspHomeDeviceInfo:
        """Connect, perform optional Noise NNpsk0 handshake, Hello, DeviceInfo & service list."""
        self._reset_session_state()
        try:
            self._reader, self._writer = await asyncio.wait_for(
                asyncio.open_connection(self.host, self.port),
                timeout=timeout,
            )
            rbuf = getattr(self._reader, "_buffer", None)
            self._reader_buf = rbuf if isinstance(rbuf, bytearray) else None
            configure_tcp_socket(self._writer)
            self._enc_cs = None
            self._dec_cs = None
            if _NATIVE_STREAM_CODEC is not None:
                self._codec = _NATIVE_STREAM_CODEC(bool(self.noise_psk))
            if self.noise_psk:
                await asyncio.wait_for(self._noise_handshake(), timeout=timeout)

            self._connected = True
            self._rx_task = asyncio.create_task(self._rx_loop(), name=f"esphome-rx-{self.name}")

            hello_pb = (
                pb_field_str(1, self.client_info)
                + pb_field_varint(2, 1)
                + pb_field_varint(3, 10)
            )
            t0 = time.monotonic()
            hello_resp = await self._request_one(MSG_HELLO_REQ, hello_pb, MSG_HELLO_RESP, timeout=timeout)
            self._record_rtt((time.monotonic() - t0) * 1000.0)
            api_maj, api_min, server_name = 1, 10, self.name
            for fnum, wtype, val in pb_iter_views(hello_resp):
                if fnum == 1 and wtype == 0:
                    api_maj = int(val)  # type: ignore[arg-type]
                elif fnum == 2 and wtype == 0:
                    api_min = int(val)  # type: ignore[arg-type]
                elif fnum == 4 and wtype == 2:
                    server_name = _decode_utf8(val) or server_name  # type: ignore[arg-type]
                elif fnum == 5 and wtype == 0:
                    self.server_keepalive_interval = int(val)  # type: ignore[arg-type]

            if (api_maj, api_min) < (1, 10):
                with contextlib.suppress(TimeoutError):
                    await self._request_one(MSG_CONNECT_REQ, b"", MSG_CONNECT_RESP, timeout=3.0)

            info_raw = await self._request_one(MSG_DEVICE_INFO_REQ, b"", MSG_DEVICE_INFO_RESP, timeout=timeout)
            name, mac, ver, bt_flags, bt_mac = server_name, "", "", 0, ""
            for fnum, wtype, val in pb_iter_views(info_raw):
                if fnum == 2 and wtype == 2:
                    name = _decode_utf8(val) or name  # type: ignore[arg-type]
                elif fnum == 3 and wtype == 2:
                    mac = _decode_utf8(val)  # type: ignore[arg-type]
                elif fnum == 4 and wtype == 2:
                    ver = _decode_utf8(val)  # type: ignore[arg-type]
                elif fnum == 15 and wtype == 0:
                    bt_flags = int(val)  # type: ignore[arg-type]
                elif fnum == 18 and wtype == 2:
                    bt_mac = _decode_utf8(val)  # type: ignore[arg-type]

            self.name = name or self.name
            self.device_info = EspHomeDeviceInfo(
                name=self.name,
                mac_address=mac,
                esphome_version=ver,
                bluetooth_proxy_feature_flags=bt_flags,
                bluetooth_mac_address=bt_mac,
                api_version_major=api_maj,
                api_version_minor=api_min,
            )

            await self._discover_services(timeout=min(timeout, 5.0))
            self._ping_task = asyncio.create_task(self._ping_loop(), name=f"esphome-ping-{self.name}")
            self.last_error = ""
            return self.device_info
        except asyncio.CancelledError:
            await self.close()
            raise
        except Exception as exc:
            self.last_error = str(exc)
            await self.close()
            raise EspHomeApiError(f"{self.name}: {exc}") from exc

    async def _noise_handshake(self) -> None:
        assert self._reader is not None and self._writer is not None
        codec = self._codec
        if codec is not None:
            try:
                init_bytes = codec.start_handshake(self.noise_psk)  # type: ignore[attr-defined]
            except ValueError as exc:
                raise EspHomeApiError(str(exc)) from exc
            self._writer.write(init_bytes)
            await self._writer.drain()
            while True:
                chunk = await self._reader.read(4096)
                if not chunk:
                    raise EspHomeApiError("EOF during Noise handshake")
                try:
                    done = codec.complete_handshake(chunk)  # type: ignore[attr-defined]
                except ValueError as exc:
                    raise EspHomeApiError(str(exc)) from exc
                if done:
                    try:
                        trailing = codec.feed_bytes(b"")  # type: ignore[attr-defined]
                    except ValueError as exc:
                        raise EspHomeApiError(str(exc)) from exc
                    for mt, pl in trailing:
                        self._rx_queue.append((int(mt), pl))
                    return

        psk = decode_noise_psk(self.noise_psk)
        hs = NoiseNNpsk0Handshake(psk, initiator=True)
        msg1 = hs.write_message_1(b"")
        frame1_hdr = _ST_NOISE_FRAME_HDR.pack(0x01, len(msg1) + 1)
        self._writer.write(NOISE_CLIENT_HELLO + frame1_hdr + b"\x00" + msg1)
        await self._writer.drain()

        srv_hello = await self._read_noise_raw_frame()
        if not srv_hello or srv_hello[0] != 0x01:
            raise EspHomeApiError("invalid Noise ServerHello from ESPHome")

        srv_hs = await self._read_noise_raw_frame()
        if not srv_hs:
            raise EspHomeApiError("empty Noise handshake response")
        if srv_hs[0] != 0x00:
            raise EspHomeApiError(f"Noise handshake rejected: {_decode_utf8(srv_hs[1:])}")
        _, self._enc_cs, self._dec_cs = hs.read_message_2(memoryview(srv_hs)[1:])

    async def _read_noise_raw_frame(self) -> bytes:
        assert self._reader is not None
        hdr = await self._reader.readexactly(3)
        if hdr[0] == 0x00:
            raise EspHomeApiError("device uses plaintext API; clear noise_psk to connect")
        if hdr[0] != 0x01:
            raise EspHomeApiError(f"unexpected Noise indicator byte: 0x{hdr[0]:02x}")
        length = (hdr[1] << 8) | hdr[2]
        return await self._reader.readexactly(length)

    async def _finish_varint_stream(self, first_byte: int, second_byte: int | None = None) -> int:
        assert self._reader is not None
        result = first_byte & 0x7F
        shift = 7
        if (first_byte & 0x80) == 0:
            return result
        if second_byte is not None:
            result |= (second_byte & 0x7F) << shift
            if (second_byte & 0x80) == 0:
                return result
            shift += 7
        while shift <= 21:
            b = (await self._reader.readexactly(1))[0]
            result |= (b & 0x7F) << shift
            if (b & 0x80) == 0:
                return result
            shift += 7
        raise EspHomeApiError("plaintext varint overflow")

    async def _read_packet(self) -> tuple[int, bytes | memoryview]:
        assert self._reader is not None
        codec = self._codec
        if codec is not None:
            while not self._rx_queue:
                chunk = await self._reader.read(16384)
                if not chunk:
                    raise asyncio.IncompleteReadError(b"", 1)
                try:
                    frames = codec.feed_bytes(chunk)  # type: ignore[attr-defined]
                except ValueError as exc:
                    raise EspHomeApiError(str(exc)) from exc
                if len(chunk) > 4096 and self._reader_buf is not None:
                    shrink_drained_bytearray(self._reader_buf)
                for mt, pl in frames:
                    self._rx_queue.append((int(mt), pl))
            msg_type, payload = self._rx_queue.popleft()
            if len(payload) > 65535:
                raise EspHomeApiError(f"frame too large: {len(payload)}")
            return msg_type, payload

        if self._dec_cs is not None:
            ct = await self._read_noise_raw_frame()
            plain = self._dec_cs.decrypt_with_ad(b"", ct)
            if len(ct) > 4096 and self._reader_buf is not None:
                shrink_drained_bytearray(self._reader_buf)
            if len(plain) < 4:
                raise EspHomeApiError("decrypted Noise frame too short")
            msg_type, msg_len = _ST_NOISE_DATA_HDR.unpack_from(plain, 0)
            if 4 + msg_len > len(plain):
                raise EspHomeApiError(f"truncated Noise payload ({len(plain) - 4} < {msg_len})")
            return msg_type, memoryview(plain)[4 : 4 + msg_len]

        # Plaintext frames have >= 3 bytes: [0x00][varint_len][varint_type]
        try:
            hdr = await self._reader.readexactly(3)
        except asyncio.IncompleteReadError as exc:
            if exc.partial and exc.partial[0] == 0x01:
                raise EspHomeApiError("device requires Noise encryption key") from exc
            raise
        preamble, b1, b2 = hdr[0], hdr[1], hdr[2]
        if preamble == 0x01:
            raise EspHomeApiError("device requires Noise encryption key")
        if preamble != 0x00:
            raise EspHomeApiError(f"invalid plaintext preamble: 0x{preamble:02x}")
        if (b1 & 0x80) == 0 and (b2 & 0x80) == 0:
            msg_len = b1
            msg_type = b2
        elif (b1 & 0x80) == 0:
            msg_len = b1
            msg_type = await self._finish_varint_stream(b2)
        else:
            msg_len = await self._finish_varint_stream(b1, b2)
            msg_type = await self._finish_varint_stream((await self._reader.readexactly(1))[0])
        if msg_len > 65535:
            raise EspHomeApiError(f"frame too large: {msg_len}")
        payload = await self._reader.readexactly(msg_len) if msg_len else b""
        if msg_len > 4096 and self._reader_buf is not None:
            shrink_drained_bytearray(self._reader_buf)
        return msg_type, payload

    def _send_packet(self, msg_type: int, payload: bytes, *, allow_closing: bool = False) -> None:
        if (not self._connected and not allow_closing) or self._writer is None:
            raise EspHomeApiError("not connected")
        if len(payload) > 65500:
            raise EspHomeApiError(f"payload too large: {len(payload)}")
        codec = self._codec
        if codec is not None:
            try:
                wire = codec.encode_frame(int(msg_type), payload if isinstance(payload, bytes) else bytes(payload))  # type: ignore[attr-defined]
            except ValueError as exc:
                raise EspHomeApiError(str(exc)) from exc
            self._writer.write(wire)
            return
        if self._enc_cs is not None:
            data_hdr = _ST_NOISE_DATA_HDR.pack(msg_type & 0xFFFF, len(payload) & 0xFFFF)
            ct = self._enc_cs.encrypt_with_ad(b"", data_hdr if not payload else data_hdr + payload)
            self._writer.write(_ST_NOISE_FRAME_HDR.pack(0x01, len(ct)) + ct)
        else:
            hdr = b"\x00" + pb_encode_varint(len(payload)) + pb_encode_varint(msg_type)
            self._writer.write(hdr if not payload else hdr + payload)

    async def _write_and_drain(
        self,
        packets: list[tuple[int, bytes]],
        *,
        timeout: float = 10.0,
        allow_closing: bool = False,
    ) -> None:
        async with self._write_lock:
            if (not self._connected and not allow_closing) or self._writer is None:
                raise EspHomeApiError("not connected")
            for msg_type, payload in packets:
                self._send_packet(msg_type, payload, allow_closing=allow_closing)
            await asyncio.wait_for(self._writer.drain(), timeout=timeout)

    async def _request_one(self, req_type: int, payload: bytes, resp_type: int, timeout: float = 5.0) -> bytes:
        loop = asyncio.get_running_loop()
        fut: asyncio.Future[bytes] = loop.create_future()
        self._pending_one.setdefault(resp_type, collections.deque()).append(fut)
        try:
            await self._write_and_drain([(req_type, payload)], timeout=timeout)
            return await asyncio.wait_for(fut, timeout=timeout)
        finally:
            q = self._pending_one.get(resp_type)
            if q is not None:
                with contextlib.suppress(ValueError):
                    q.remove(fut)
                if not q:
                    self._pending_one.pop(resp_type, None)

    async def ping(self, timeout: float = 3.0) -> float:
        """Send one live PingRequest and return measured round-trip latency in ms."""
        t0 = time.monotonic()
        await self._request_one(MSG_PING_REQ, b"", MSG_PING_RESP, timeout=timeout)
        rtt_ms = (time.monotonic() - t0) * 1000.0
        self._record_rtt(rtt_ms)
        return rtt_ms

    async def _discover_services(self, timeout: float = 5.0) -> None:
        loop = asyncio.get_running_loop()
        self.services.clear()
        fut: asyncio.Future[bool] = loop.create_future()
        self._pending_list_services = fut
        try:
            await self._write_and_drain([(MSG_LIST_ENTITIES_REQ, b"")], timeout=timeout)
            await asyncio.wait_for(fut, timeout=timeout)
        except TimeoutError:
            pass
        finally:
            if self._pending_list_services is fut:
                self._pending_list_services = None

    def _cancel_subscription_watchdog(self) -> None:
        task = self._sub_watchdog_task
        self._sub_watchdog_task = None
        if task is not None and not task.done():
            task.cancel()

    def _arm_subscription_watchdog(self) -> None:
        self._cancel_subscription_watchdog()
        if not self.supports_scanner_state or not self._connected or self._closing or self.subscription_confirmed:
            return
        task = asyncio.create_task(
            self._subscription_watchdog_loop(),
            name=f"esphome-adv-watchdog-{self.name}",
        )
        self._sub_watchdog_task = task

        def _done(t: asyncio.Task) -> None:
            if self._sub_watchdog_task is t:
                self._sub_watchdog_task = None
            if not t.cancelled():
                with contextlib.suppress(BaseException):
                    t.exception()

        task.add_done_callback(_done)

    async def _subscription_watchdog_loop(self) -> None:
        """Retry BLE advertisement subscribe briefly after connect, then yield if HA holds the slot."""
        attempt = 0
        delays = self._sub_retry_delays or _SUBSCRIPTION_RETRY_DELAYS
        max_retries = max(1, int(self._sub_max_retries or 3))
        try:
            while self._connected and not self._closing and not self.subscription_confirmed and attempt < max_retries:
                delay = delays[min(attempt, len(delays) - 1)]
                await asyncio.sleep(delay)
                if not self._connected or self._closing or self.subscription_confirmed:
                    return
                self.subscription_conflict = True
                if attempt == 0:
                    _LOGGER.warning(
                        "%s: no BluetoothScannerStateResponse %.0fs after subscribing; "
                        "another client or stale session may hold the single BLE advertisement subscriber slot; resubscribing",
                        self.name,
                        delay,
                    )
                else:
                    _LOGGER.debug(
                        "%s: awaiting BluetoothScannerStateResponse (attempt %d); resubscribing",
                        self.name,
                        attempt + 1,
                    )
                try:
                    await self._write_and_drain(
                        [(MSG_BLE_SUB_ADV_REQ, pb_field_varint(1, BLE_ADV_FLAG_RAW))],
                        timeout=5.0,
                    )
                except EspHomeApiError as exc:
                    _LOGGER.debug("%s: advertisement resubscribe stopped: %s", self.name, exc)
                    return
                except Exception as exc:
                    _LOGGER.debug("%s: advertisement resubscribe failed (%s); retrying", self.name, exc)
                attempt += 1
            if self._connected and not self._closing and not self.subscription_confirmed:
                self.subscription_conflict = True
                _LOGGER.warning(
                    "%s: stopping BLE advertisement resubscribe after %d attempts to avoid "
                    "interrupting another active client (such as HA's ESPHome Bluetooth proxy pipeline); "
                    "use HA integration mode to share HA's Bluetooth stack without conflict",
                    self.name,
                    attempt,
                )
        except asyncio.CancelledError:
            return

    async def _subscribe_ble(self, *, include_conn_free: bool) -> None:
        self._cancel_subscription_watchdog()
        self.subscription_confirmed = False
        self.subscription_conflict = False
        pkts: list[tuple[int, bytes]] = []
        if include_conn_free:
            pkts.append((MSG_BLE_CONN_FREE_SUB_REQ, b""))
        pkts.append((MSG_BLE_SUB_ADV_REQ, pb_field_varint(1, BLE_ADV_FLAG_RAW)))
        await self._write_and_drain(pkts, timeout=10.0)
        self._arm_subscription_watchdog()

    async def subscribe_ble_adv(self) -> None:
        """Subscribe to raw BLE advertisements (`flags=1`) and arm stale-slot watchdog when supported."""
        await self._subscribe_ble(include_conn_free=False)

    async def subscribe_bluetooth(self) -> None:
        """Subscribe to raw BLE advertisements (`flags=1`) and connection slot counts."""
        await self._subscribe_ble(include_conn_free=True)

    async def ble_connect(
        self,
        address: int,
        *,
        address_type: int = 0,
        use_cache: bool = False,
        timeout: float = 15.0,
    ) -> int:
        """Connect to a BLE peripheral via this ESPHome proxy. Returns negotiated MTU."""
        loop = asyncio.get_running_loop()
        prev_conn = self._pending_conn.get(address)
        if prev_conn is not None and not prev_conn.done():
            prev_conn.set_exception(EspHomeApiError("Superseded by a newer BLE connect request"))
        fut: asyncio.Future[tuple[bool, int, int]] = loop.create_future()
        self._pending_conn[address] = fut
        self.last_ble_error = 0
        req_type = BLE_REQ_CONNECT_V3_WITH_CACHE if use_cache else BLE_REQ_CONNECT_V3_WITHOUT_CACHE
        payload = (
            pb_field_varint(1, address)
            + pb_field_varint(2, req_type)
            + pb_field_varint(3, 1)
            + pb_field_varint(4, address_type, force=True)
        )
        request_sent = False
        try:
            await self._write_and_drain([(MSG_BLE_DEVICE_REQ, payload)], timeout=min(timeout, 10.0))
            request_sent = True
            connected, mtu, err = await asyncio.wait_for(fut, timeout=timeout)
            if not connected or err != 0:
                self.last_ble_error = err
                raise EspHomeApiError(
                    f"BLE connect failed (connected={connected}, err={err}, hci=0x{err & 0xFF:02X})",
                    error_code=err,
                )
            self.last_ble_error = 0
            return mtu or 23
        except TimeoutError:
            if request_sent and self._connected:
                with contextlib.suppress(Exception):
                    await self.ble_disconnect(address)
            raise
        except asyncio.CancelledError:
            if request_sent and self._connected:
                with contextlib.suppress(BaseException):
                    await finish_cleanup(self.ble_disconnect(address), grace=3.0)
            raise
        finally:
            if self._pending_conn.get(address) is fut:
                self._pending_conn.pop(address, None)

    async def ble_disconnect(self, address: int) -> None:
        """Disconnect a BLE peripheral on this proxy."""
        if not self._connected:
            return
        payload = pb_field_varint(1, address) + pb_field_varint(2, BLE_REQ_DISCONNECT)
        with contextlib.suppress(Exception):
            await self._write_and_drain([(MSG_BLE_DEVICE_REQ, payload)], timeout=5.0)

    async def ble_get_services(self, address: int, timeout: float = 10.0) -> list[GattService]:
        """Fetch GATT services & characteristics for a connected BLE peripheral."""
        loop = asyncio.get_running_loop()
        prev_entry = self._pending_services.get(address)
        if prev_entry is not None and not prev_entry[1].done():
            prev_entry[1].set_exception(EspHomeApiError("Superseded by a newer GATT services request"))
        fut: asyncio.Future[list[GattService]] = loop.create_future()
        self._pending_services[address] = ([], fut)
        try:
            await self._write_and_drain([(MSG_BLE_GATT_SERVICES_REQ, pb_field_varint(1, address))], timeout=timeout)
            return await asyncio.wait_for(fut, timeout=timeout)
        finally:
            entry = self._pending_services.get(address)
            if entry is not None and entry[1] is fut:
                self._pending_services.pop(address, None)

    async def _await_gatt_ack(
        self,
        pending: dict[tuple[int, int], asyncio.Future],
        key: tuple[int, int],
        msg_type: int,
        payload: bytes,
        timeout: float,
    ) -> None:
        prev = pending.get(key)
        if prev is not None and not prev.done():
            prev.set_exception(EspHomeApiError("Superseded by a newer GATT operation"))
        fut: asyncio.Future[None] = asyncio.get_running_loop().create_future()
        pending[key] = fut
        try:
            await self._write_and_drain([(msg_type, payload)], timeout=timeout)
            await asyncio.wait_for(fut, timeout=timeout)
        finally:
            if pending.get(key) is fut:
                pending.pop(key, None)

    async def ble_start_notify(self, address: int, handle: int, *, enable: bool = True, timeout: float = 6.0) -> None:
        """Enable or disable GATT notifications on `handle`."""
        payload = (
            pb_field_varint(1, address)
            + pb_field_varint(2, handle)
            + pb_field_varint(3, 1 if enable else 0)
        )
        await self._await_gatt_ack(self._pending_notify, (address, handle), MSG_BLE_GATT_NOTIFY_REQ, payload, timeout)

    async def ble_write_gatt(
        self,
        address: int,
        handle: int,
        data: bytes,
        *,
        response: bool = False,
        timeout: float = 6.0,
    ) -> None:
        """Write bytes to a GATT characteristic handle."""
        payload = (
            pb_field_varint(1, address)
            + pb_field_varint(2, handle)
            + pb_field_varint(3, 1 if response else 0)
            + pb_field_bytes(4, data, force=True)
        )
        if not response:
            await self._write_and_drain([(MSG_BLE_GATT_WRITE_REQ, payload)], timeout=timeout)
            return
        await self._await_gatt_ack(self._pending_write, (address, handle), MSG_BLE_GATT_WRITE_REQ, payload, timeout)

    async def ble_write_descriptor(
        self,
        address: int,
        handle: int,
        data: bytes,
        *,
        timeout: float = 6.0,
    ) -> None:
        """Write bytes to a GATT descriptor handle (e.g. `0x2902` CCCD)."""
        payload = (
            pb_field_varint(1, address)
            + pb_field_varint(2, handle)
            + pb_field_bytes(3, data, force=True)
        )
        await self._await_gatt_ack(
            self._pending_write, (address, handle), MSG_BLE_GATT_WRITE_DESC_REQ, payload, timeout
        )

    async def send_adv_mesh_pdu(
        self,
        net_pdu: bytes | Iterable[bytes],
        *,
        duration_ms: int | None = None,
        repeats: int | None = None,
    ) -> bool:
        """Invoke optional ESPHome `send_mesh_pdu` service to transmit raw `0x2A` Mesh ADV."""
        svc = self.services.get("send_mesh_pdu")
        if svc is None or not self._connected:
            return False
        if isinstance(net_pdu, (bytes, bytearray, memoryview)):
            pdu_hex = bytes(net_pdu).hex()
        else:
            pdu_hex = " ".join(bytes(p).hex() for p in net_pdu if p)
        if not pdu_hex:
            return False

        arg_chunks: list[bytes] = []
        if not svc.args:
            arg_chunks.append(pb_field_bytes(2, pb_field_str(4, pdu_hex, force=True)))
        else:
            eff_dur = 0 if duration_ms is None else max(20, min(500, int(duration_ms)))
            eff_rep = 1 if repeats is None else max(1, min(5, int(repeats)))
            hex_emitted = False
            for arg_name, arg_type in svc.args:
                lname = arg_name.strip().lower()
                if lname in ("pdu_hex", "raw_hex", "pdu", "hex") or (not hex_emitted and arg_type == 3):
                    arg_pb = pb_field_str(4, pdu_hex, force=True)
                    hex_emitted = True
                elif lname in ("duration_ms", "duration", "tx_duration_ms"):
                    arg_pb = pb_field_varint(2, eff_dur, force=True) + pb_field_sint32(5, eff_dur, force=True)
                elif lname in ("repeats", "repeat", "repeat_count"):
                    arg_pb = pb_field_varint(2, eff_rep, force=True) + pb_field_sint32(5, eff_rep, force=True)
                elif arg_type == 0:
                    arg_pb = pb_field_varint(1, 0, force=True)
                elif arg_type == 1:
                    arg_pb = pb_field_varint(2, 0, force=True) + pb_field_sint32(5, 0, force=True)
                elif arg_type == 2:
                    arg_pb = pb_field_fixed32(3, 0, force=True)
                else:
                    arg_pb = pb_field_str(4, "", force=True)
                arg_chunks.append(pb_field_bytes(2, arg_pb))

        req_pb = pb_field_fixed32(1, svc.key, force=True) + b"".join(arg_chunks)
        if not svc.supports_response:
            await self._write_and_drain([(MSG_EXECUTE_SERVICE_REQ, req_pb)], timeout=5.0)
            return True

        call_id = self._next_service_call_id
        self._next_service_call_id = (call_id + 1) & 0xFFFFFFFF or 1
        fut: asyncio.Future[tuple[bool, str]] = asyncio.get_running_loop().create_future()
        self._pending_service_calls[call_id] = fut
        req_pb += pb_field_varint(3, call_id, force=True) + pb_field_varint(4, 1, force=True)
        try:
            await self._write_and_drain([(MSG_EXECUTE_SERVICE_REQ, req_pb)], timeout=5.0)
            ok, err_msg = await asyncio.wait_for(fut, timeout=5.0)
            if not ok and err_msg:
                self.last_error = f"send_mesh_pdu failed: {err_msg}"
            return bool(ok)
        finally:
            if self._pending_service_calls.get(call_id) is fut:
                self._pending_service_calls.pop(call_id, None)

    def _effective_ping_timing(self) -> tuple[float, float]:
        """Return `(ping_interval_s, pong_timeout_s)` honoring `HelloResponse.keepalive_interval`."""
        if self.server_keepalive_interval > 0:
            ping_interval = max(15.0, float(self.server_keepalive_interval))
            pong_timeout = max(8.0, min(1.5 * ping_interval, 300.0))
            return ping_interval, pong_timeout
        return _PING_INTERVAL_S, _PING_TIMEOUT_S

    async def _ping_loop(self) -> None:
        try:
            while self._connected and not self._closing:
                ping_interval, pong_timeout = self._effective_ping_timing()
                await asyncio.sleep(ping_interval)
                if not self._connected or self._closing:
                    break
                t0 = time.monotonic()
                await self._request_one(MSG_PING_REQ, b"", MSG_PING_RESP, timeout=pong_timeout)
                self._record_rtt((time.monotonic() - t0) * 1000.0)
        except asyncio.CancelledError:
            return
        except Exception as exc:
            reason = f"ping timeout: {exc}"
            self.last_error = reason
            self._connected = False
            self._fire_disconnect(reason)
            await self.close()

    async def _rx_loop(self) -> None:
        reason = "closed"
        try:
            while self._connected and not self._closing:
                msg_type, payload = await self._read_packet()
                self._dispatch_packet(msg_type, payload)
        except asyncio.CancelledError:
            return
        except Exception as exc:
            reason = str(exc) or exc.__class__.__name__
            self.last_error = reason
        finally:
            self._connected = False
            self._fail_pending(EspHomeApiError(f"disconnected: {reason}"))
            self._fire_disconnect(reason)
            # Clean up ping task, subscription watchdog, and writer promptly on unexpected socket exit
            self._cancel_subscription_watchdog()
            ping = self._ping_task
            if ping is not None and not ping.done():
                ping.cancel()
            writer = self._writer
            if writer is not None and not self._closing and not self._peer_disconnecting:
                self._writer = None
                with contextlib.suppress(BaseException):
                    writer.close()
                    await asyncio.wait_for(writer.wait_closed(), timeout=1.0)

    def _dispatch_packet(self, msg_type: int, payload: bytes | memoryview) -> None:
        if msg_type == MSG_BLE_RAW_ADV_RESP:
            cb = self._on_raw_adv
            raw_bytes = payload if isinstance(payload, bytes) else bytes(payload)
            total_count, items = _DECODE_ESPHOME_RAW_ADVS(
                raw_bytes,
                relevant_only=True,
                collect_adv=(cb is not None),
            )
            if total_count:
                self.adv_count += total_count
            if cb is not None and items:
                for item in items:
                    addr_int = int(item["address"])
                    if not (0 <= addr_int <= 0xFFFFFFFFFFFF):
                        self.bad_adv_addr_dropped += 1
                        continue
                    adv = ParsedBleAdv(
                        mac=mac_int_to_str(addr_int),
                        rssi=int(item["rssi"]),
                        address_type=int(item["address_type"]),
                        address=addr_int,
                        local_name=str(item.get("local_name") or ""),
                        service_data_16=item.get("service_data_16") or _EMPTY_DICT,
                        mesh_pdus=item.get("mesh_message") or (),
                        mesh_beacons=item.get("mesh_beacon") or (),
                        service_uuids_16=tuple(item.get("uuids_16") or ()),
                        manufacturer_data=item.get("manufacturer_data") or _EMPTY_DICT,
                    )
                    with contextlib.suppress(Exception):
                        cb(self.name, adv)
            return

        if msg_type == MSG_BLE_ADV_RESP:
            cb = self._on_raw_adv
            has_addr, adv = _parse_legacy_adv_msg(payload, collect_adv=(cb is not None))
            if has_addr:
                self.adv_count += 1
                if adv is not None and cb is not None:
                    with contextlib.suppress(Exception):
                        cb(self.name, adv)
            return

        if msg_type == MSG_BLE_GATT_NOTIFY_DATA_RESP:
            addr, handle, data_mv = 0, 0, None
            for fnum, wtype, val in pb_iter_views(payload):
                if fnum == 1 and wtype == 0:
                    addr = int(val)  # type: ignore[arg-type]
                elif fnum == 2 and wtype == 0:
                    handle = int(val)  # type: ignore[arg-type]
                elif fnum == 3 and wtype == 2:
                    data_mv = val  # type: ignore[assignment]
            if self._on_gatt_notify is not None and addr and handle and data_mv is not None:
                with contextlib.suppress(Exception):
                    self._on_gatt_notify(self.name, addr, handle, bytes(data_mv))
            return

        if msg_type == MSG_PING_REQ:
            self._spawn_bg(self._send_control_reply(MSG_PING_RESP, b""), name=f"esphome-pong-{self.name}")
            return

        if msg_type == MSG_DISCONNECT_REQ:
            self._connected = False
            self._peer_disconnecting = True
            self._spawn_bg(
                self._send_control_reply(MSG_DISCONNECT_RESP, b"", close_after=True),
                name=f"esphome-disc-resp-{self.name}",
            )
            return

        if msg_type in self._pending_one:
            q = self._pending_one[msg_type]
            while q:
                fut = q.popleft()
                if not fut.done():
                    fut.set_result(payload if isinstance(payload, bytes) else bytes(payload))
                    break
            if not q:
                self._pending_one.pop(msg_type, None)
            return

        if msg_type == MSG_LIST_ENTITIES_SERVICE_RESP:
            sname, skey, supports_resp = "", 0, 0
            sargs: list[tuple[str, int]] = []
            for fnum, wtype, val in pb_iter_views(payload):
                if fnum == 1 and wtype == 2:
                    sname = _decode_utf8(val)  # type: ignore[arg-type]
                elif fnum == 2 and wtype == 5:
                    skey = _ST_U32_LE.unpack_from(val, 0)[0]  # type: ignore[arg-type]
                elif fnum == 3 and wtype == 2:
                    aname, atype = "", 0
                    for af, aw, aval in pb_iter_views(val):  # type: ignore[arg-type]
                        if af == 1 and aw == 2:
                            aname = _decode_utf8(aval)  # type: ignore[arg-type]
                        elif af == 2 and aw == 0:
                            atype = int(aval)  # type: ignore[arg-type]
                    if aname:
                        sargs.append((aname, atype))
                elif fnum == 4 and wtype == 0:
                    supports_resp = int(val)  # type: ignore[arg-type]
            if sname:
                self.services[sname] = EspHomeServiceDef(
                    name=sname,
                    key=skey,
                    args=tuple(sargs),
                    supports_response=supports_resp,
                )
            return

        if msg_type == MSG_EXECUTE_SERVICE_RESP:
            call_id, success, err_msg = 0, True, ""
            for fnum, wtype, val in pb_iter_views(payload):
                if fnum == 1 and wtype == 0:
                    call_id = int(val)  # type: ignore[arg-type]
                elif fnum == 2 and wtype == 0:
                    success = bool(val)
                elif fnum == 3 and wtype == 2:
                    err_msg = _decode_utf8(val)  # type: ignore[arg-type]
            fut = self._pending_service_calls.pop(call_id, None)
            if fut is not None and not fut.done():
                fut.set_result((success, err_msg))
            return

        if msg_type == MSG_LIST_ENTITIES_DONE:
            if self._pending_list_services is not None and not self._pending_list_services.done():
                self._pending_list_services.set_result(True)
            return

        if msg_type == MSG_BLE_SCANNER_STATE_RESP:
            state, mode, cfg_mode = 0, 0, 0
            for fnum, wtype, val in pb_iter_views(payload):
                if fnum == 1 and wtype == 0:
                    state = int(val)  # type: ignore[arg-type]
                elif fnum == 2 and wtype == 0:
                    mode = int(val)  # type: ignore[arg-type]
                elif fnum == 3 and wtype == 0:
                    cfg_mode = int(val)  # type: ignore[arg-type]
            self.scanner_state = state
            self.scanner_mode = mode
            self.scanner_configured_mode = cfg_mode
            self.subscription_confirmed = True
            self.subscription_conflict = False
            self._cancel_subscription_watchdog()
            if self._on_scanner_state is not None:
                with contextlib.suppress(Exception):
                    self._on_scanner_state(self.name, state, mode, cfg_mode)
            return

        if msg_type == MSG_BLE_CONN_FREE_RESP:
            for fnum, wtype, val in pb_iter_views(payload):
                if fnum == 1 and wtype == 0:
                    self.connections_free = int(val)  # type: ignore[arg-type]
                elif fnum == 2 and wtype == 0:
                    self.connections_limit = int(val)  # type: ignore[arg-type]
            self.connections_reported = True
            return

        if msg_type == MSG_BLE_DEVICE_CONN_RESP:
            addr, conn, mtu, err = 0, False, 23, 0
            for fnum, wtype, val in pb_iter_views(payload):
                if fnum == 1 and wtype == 0:
                    addr = int(val)  # type: ignore[arg-type]
                elif fnum == 2 and wtype == 0:
                    conn = bool(val)
                elif fnum == 3 and wtype == 0:
                    mtu = int(val)  # type: ignore[arg-type]
                elif fnum == 4 and wtype == 0:
                    err = pb_decode_int32(int(val))  # type: ignore[arg-type]
            self.last_ble_error = err
            if conn:
                self._ble_connected_addrs.add(addr)
            else:
                self._ble_connected_addrs.discard(addr)
            fut = self._pending_conn.pop(addr, None)
            if not conn:
                self._fail_pending_addr(
                    addr,
                    EspHomeApiError(f"BLE peripheral disconnected (err={err})", error_code=err),
                )
            if fut is not None and not fut.done():
                fut.set_result((conn, mtu, err))
            elif not conn and self._on_gatt_notify is not None:
                # Signal peripheral disconnect with empty handle=0 data=b""
                with contextlib.suppress(Exception):
                    self._on_gatt_notify(self.name, addr, 0, b"")
            return

        if msg_type == MSG_BLE_GATT_SERVICES_RESP:
            addr = 0
            svcs: list[GattService] = []
            for fnum, wtype, val in pb_iter_views(payload):
                if fnum == 1 and wtype == 0:
                    addr = int(val)  # type: ignore[arg-type]
                elif fnum == 2 and wtype == 2:
                    svcs.append(_parse_gatt_service(val))  # type: ignore[arg-type]
            entry = self._pending_services.get(addr)
            if entry is not None:
                entry[0].extend(svcs)
            return

        if msg_type == MSG_BLE_GATT_SERVICES_DONE:
            addr = 0
            for fnum, wtype, val in pb_iter_views(payload):
                if fnum == 1 and wtype == 0:
                    addr = int(val)  # type: ignore[arg-type]
            entry = self._pending_services.pop(addr, None)
            if entry is not None and not entry[1].done():
                entry[1].set_result(entry[0])
            return

        if msg_type in (MSG_BLE_GATT_WRITE_RESP, MSG_BLE_GATT_NOTIFY_RESP):
            addr, handle = 0, 0
            for fnum, wtype, val in pb_iter_views(payload):
                if fnum == 1 and wtype == 0:
                    addr = int(val)  # type: ignore[arg-type]
                elif fnum == 2 and wtype == 0:
                    handle = int(val)  # type: ignore[arg-type]
            mapping = self._pending_write if msg_type == MSG_BLE_GATT_WRITE_RESP else self._pending_notify
            fut = mapping.pop((addr, handle), None)
            if fut is not None and not fut.done():
                fut.set_result(None)
            return

        if msg_type == MSG_BLE_GATT_ERROR_RESP:
            addr, handle, err = 0, 0, 0
            for fnum, wtype, val in pb_iter_views(payload):
                if fnum == 1 and wtype == 0:
                    addr = int(val)  # type: ignore[arg-type]
                elif fnum == 2 and wtype == 0:
                    handle = int(val)  # type: ignore[arg-type]
                elif fnum == 3 and wtype == 0:
                    err = pb_decode_int32(int(val))  # type: ignore[arg-type]
            exc = EspHomeApiError(f"GATT error {err} on handle {handle}", error_code=err)
            for mapping in (self._pending_write, self._pending_notify):
                fut = mapping.pop((addr, handle), None)
                if fut is not None and not fut.done():
                    fut.set_exception(exc)
            svc_entry = self._pending_services.pop(addr, None)
            if svc_entry is not None and not svc_entry[1].done():
                svc_entry[1].set_exception(exc)

    def _fail_pending_addr(self, addr: int, exc: Exception) -> None:
        svc_entry = self._pending_services.pop(addr, None)
        if svc_entry is not None and not svc_entry[1].done():
            svc_entry[1].set_exception(exc)
        for mapping in (self._pending_write, self._pending_notify):
            for key in [k for k in mapping if k[0] == addr]:
                fut = mapping.pop(key, None)
                if fut is not None and not fut.done():
                    fut.set_exception(exc)

    def _fail_pending(self, exc: Exception) -> None:
        for q in list(self._pending_one.values()):
            for fut in q:
                if not fut.done():
                    fut.set_exception(exc)
        self._pending_one.clear()
        for d in (
            self._pending_conn,
            self._pending_write,
            self._pending_notify,
            self._pending_service_calls,
        ):
            for fut in list(d.values()):
                if not fut.done():
                    fut.set_exception(exc)
            d.clear()
        for _svcs, fut in list(self._pending_services.values()):
            if not fut.done():
                fut.set_exception(exc)
        self._pending_services.clear()
        if self._pending_list_services is not None and not self._pending_list_services.done():
            self._pending_list_services.set_exception(exc)

    async def _close_impl(self, *, caller: asyncio.Task | None = None) -> None:
        self._closing = True
        self._connected = False
        self._ble_connected_addrs.clear()
        self._fail_pending(EspHomeApiError("connection closed"))
        me = asyncio.current_task()
        to_await: list[asyncio.Task] = []
        for task in (self._ping_task, self._rx_task, self._sub_watchdog_task, *list(self._bg_tasks)):
            if task is not None and task is not me and task is not caller:
                if not task.done():
                    task.cancel()
                to_await.append(task)
        self._ping_task = None
        self._rx_task = None
        self._sub_watchdog_task = None
        self._bg_tasks.clear()
        if self._writer is not None:
            writer = self._writer
            self._writer = None
            with contextlib.suppress(Exception):
                writer.close()
                await asyncio.wait_for(writer.wait_closed(), timeout=2.0)
        self._reader = None
        self._reader_buf = None
        if to_await:
            await asyncio.gather(*to_await, return_exceptions=True)

    async def close(self) -> None:
        caller = asyncio.current_task()
        await finish_cleanup(self._close_impl(caller=caller), grace=5.0)
