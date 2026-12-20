"""Standalone ESPHome Native API (:6053) Bluetooth Proxy server for Linux / N1 / Raspberry Pi.

Exposes a local BlueZ/CoreBluetooth adapter (via `bleak`) and optional Linux raw
HCI `0x2A`/`0x2B` Mesh transport over the standard ESPHome Native API wire protocol
(both Plaintext and `Noise_NNpsk0_25519_ChaChaPoly_SHA256`), allowing Home Assistant
(`esphome_xiaomi_mesh` HACS integration or HA's built-in ESPHome integration) to use
an N1 box or Linux host's onboard/USB Bluetooth over the network with zero
dual-controller/SEQ conflicts.
"""
from __future__ import annotations

import asyncio
import base64
import collections
import contextlib
import ipaddress
import logging
import re
import secrets
import socket
import struct
import sys
import time
import uuid as _uuid_mod
from collections.abc import Awaitable, Callable, Iterable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Protocol

from . import __version__
from .ble_bleak import _install_macos_autorelease_loop, _trim_seen_devices
from .esphome_api import (
    BLE_PROXY_FEATURE_ACTIVE_CONNECTIONS,
    BLE_PROXY_FEATURE_REMOTE_CACHING,
    BLE_REQ_CONNECT_V3_WITH_CACHE,
    BLE_REQ_CONNECT_V3_WITHOUT_CACHE,
    BLE_REQ_DISCONNECT,
    FEATURE_STATE_AND_MODE,
    MSG_BLE_CONN_FREE_RESP,
    MSG_BLE_CONN_FREE_SUB_REQ,
    MSG_BLE_DEVICE_CONN_RESP,
    MSG_BLE_DEVICE_REQ,
    MSG_BLE_GATT_ERROR_RESP,
    MSG_BLE_GATT_NOTIFY_DATA_RESP,
    MSG_BLE_GATT_NOTIFY_REQ,
    MSG_BLE_GATT_NOTIFY_RESP,
    MSG_BLE_GATT_SERVICES_DONE,
    MSG_BLE_GATT_SERVICES_REQ,
    MSG_BLE_GATT_SERVICES_RESP,
    MSG_BLE_GATT_WRITE_DESC_REQ,
    MSG_BLE_GATT_WRITE_REQ,
    MSG_BLE_GATT_WRITE_RESP,
    MSG_BLE_RAW_ADV_RESP,
    MSG_BLE_SCANNER_STATE_RESP,
    MSG_BLE_SUB_ADV_REQ,
    MSG_CONNECT_REQ,
    MSG_CONNECT_RESP,
    MSG_DEVICE_INFO_REQ,
    MSG_DEVICE_INFO_RESP,
    MSG_DISCONNECT_REQ,
    MSG_DISCONNECT_RESP,
    MSG_EXECUTE_SERVICE_REQ,
    MSG_HELLO_REQ,
    MSG_HELLO_RESP,
    MSG_LIST_ENTITIES_DONE,
    MSG_LIST_ENTITIES_REQ,
    MSG_LIST_ENTITIES_SERVICE_RESP,
    MSG_PING_REQ,
    MSG_PING_RESP,
    NoiseCipherState,
    NoiseNNpsk0Handshake,
    configure_tcp_socket,
    decode_noise_psk,
    finish_cleanup,
    pb_encode_varint,
    pb_field_bytes,
    pb_field_fixed32,
    pb_field_sint32,
    pb_field_str,
    pb_field_varint,
    pb_iter_views,
    pb_zigzag_decode,
)
from .mibeacon import mac_int_to_str, mac_str_to_int

_LOGGER = logging.getLogger(__name__)

# Additional ESPHome Native API message & feature constants
MSG_BLE_GATT_READ_REQ = 73
MSG_BLE_GATT_READ_RESP = 74
MSG_BLE_GATT_READ_DESC_REQ = 76
MSG_BLE_UNSUB_ADV_REQ = 87
MSG_BLE_CLEAR_CACHE_RESP = 88
MSG_BLE_SCANNER_SET_MODE_REQ = 127

BLE_REQ_CONNECT = 0
BLE_REQ_CLEAR_CACHE = 6

BLE_PROXY_FEATURE_PASSIVE_SCAN = 1 << 0
BLE_PROXY_FEATURE_CACHE_CLEARING = 1 << 4
BLE_PROXY_FEATURE_RAW_ADVERTISEMENTS = 1 << 5
DEFAULT_PROXY_FEATURE_FLAGS = (
    BLE_PROXY_FEATURE_PASSIVE_SCAN
    | BLE_PROXY_FEATURE_ACTIVE_CONNECTIONS
    | BLE_PROXY_FEATURE_REMOTE_CACHING
    | BLE_PROXY_FEATURE_CACHE_CLEARING
    | BLE_PROXY_FEATURE_RAW_ADVERTISEMENTS
    | FEATURE_STATE_AND_MODE
)

SCANNER_STATE_RUNNING = 2
SCANNER_MODE_ACTIVE = 1

SERVICE_ARG_TYPE_STRING = 3
SEND_MESH_PDU_SERVICE_KEY = 0x584D4144  # "XMAD"

_MAX_RAW_AD_BYTES = 62
_MAX_ADV_BATCH = 16
_ADV_FLUSH_INTERVAL_S = 0.05
_MAX_CLIENT_QUEUE = 256
_HANDSHAKE_TIMEOUT_S = 10.0
_IDLE_READ_TIMEOUT_S = 90.0
_PDU_BATCH_SPLIT_RE = re.compile(r"[\s,;]+")
_BT_BASE_SUFFIX = "-0000-1000-8000-00805f9b34fb"
_MAC_PLAIN_RE = re.compile(r"^([0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}$")
_HCI_INDEX_RE = re.compile(r"hci(\d+)$", re.IGNORECASE)
_PRIORITY_SVC_UUID_PREFIXES = (
    "0000fe95",
    "0000fcd2",
    "0000fdcd",
    "0000181a",
    "0000fd3d",
    "00001828",
    "00001827",
)
_ST_U16_LE = struct.Struct("<H")
_ST_I8 = struct.Struct("<b")
_ST_NOISE_HDR = struct.Struct(">HH")
_ST_HCI_FILTER = struct.Struct("<IIIH2x")
_ST_HCI_CMD_HDR = struct.Struct("<BHB")

_GATT_PROP_BITS = {
    "broadcast": 0x01,
    "read": 0x02,
    "write-without-response": 0x04,
    "write_without_response": 0x04,
    "write": 0x08,
    "notify": 0x10,
    "indicate": 0x20,
    "authenticated-signed-writes": 0x40,
    "signed_write": 0x40,
    "extended-properties": 0x80,
}

# Standard Linux BlueZ HCI constants
_AF_BLUETOOTH = getattr(socket, "AF_BLUETOOTH", 31)
_BTPROTO_HCI = getattr(socket, "BTPROTO_HCI", 1)
_SOL_HCI = 0
_HCI_FILTER_OPT = 2
_HCI_PKT_COMMAND = 0x01
_HCI_PKT_EVENT = 0x04
_EVT_CMD_COMPLETE = 0x0E
_EVT_LE_META_EVENT = 0x3E
_LE_SUBEVT_ADV_REPORT = 0x02
_LE_SUBEVT_EXT_ADV_REPORT = 0x0D
_HCI_OGF_LE = 0x08
_HCI_OCF_LE_SET_ADV_PARAM = 0x0006
_HCI_OCF_LE_SET_ADV_DATA = 0x0008
_HCI_OCF_LE_SET_ADV_ENABLE = 0x000A
_HCI_OCF_LE_SET_EXT_ADV_PARAM = 0x0036
_HCI_OCF_LE_SET_EXT_ADV_DATA = 0x0037
_HCI_OCF_LE_SET_EXT_ADV_ENABLE = 0x0039
_HCI_OCF_LE_REMOVE_ADV_SET = 0x003C
_HCI_STATUS_COMMAND_DISALLOWED = 0x0C
_DEFAULT_EXT_ADV_HANDLE = 5
_DEFAULT_EXT_ADV_INTERVAL_UNITS = 0x000020  # 20 ms (32 * 0.625 ms)


def _hci_opcode(ogf: int, ocf: int) -> int:
    return ((ogf & 0x3F) << 10) | (ocf & 0x03FF)


_OP_LE_SET_ADV_PARAM = _hci_opcode(_HCI_OGF_LE, _HCI_OCF_LE_SET_ADV_PARAM)


def _hci_cmd(ogf: int, ocf: int, params: bytes) -> bytes:
    return _ST_HCI_CMD_HDR.pack(_HCI_PKT_COMMAND, _hci_opcode(ogf, ocf), len(params)) + params


@dataclass(slots=True)
class ProxyGattDescriptor:
    uuid: str
    handle: int


@dataclass(slots=True)
class ProxyGattCharacteristic:
    uuid: str
    handle: int
    properties: int = 0
    descriptors: list[ProxyGattDescriptor] = field(default_factory=list)


@dataclass(slots=True)
class ProxyGattService:
    uuid: str
    handle: int
    characteristics: list[ProxyGattCharacteristic] = field(default_factory=list)


class BleProxyError(Exception):
    """Raised when a proxy BLE operation fails with an optional HCI/GATT code."""

    def __init__(self, message: str, *, error_code: int = -1) -> None:
        super().__init__(message)
        self.error_code = int(error_code)


class ProxyBackendProtocol(Protocol):
    """Pluggable BLE adapter backend used by `EspHomeProxyServer`."""

    @property
    def adapter_mac(self) -> str: ...

    @property
    def connections_limit(self) -> int: ...

    @property
    def allocated_addresses(self) -> list[int]: ...

    @property
    def supports_adv_tx(self) -> bool: ...

    async def start(
        self,
        *,
        on_raw_adv: Callable[[int, int, int, bytes], None],
        on_gatt_notify: Callable[[int, int, bytes], None],
        on_peripheral_disconnect: Callable[[int, int], None],
    ) -> None: ...

    async def stop(self) -> None: ...

    async def set_scanner_mode(self, mode: int) -> None: ...

    async def connect(self, address: int, *, address_type: int = 0, use_cache: bool = False) -> int: ...

    async def disconnect(self, address: int) -> None: ...

    async def clear_cache(self, address: int) -> bool: ...

    async def get_services(self, address: int) -> list[ProxyGattService]: ...

    async def read_gatt(self, address: int, handle: int) -> bytes: ...

    async def write_gatt(self, address: int, handle: int, data: bytes, *, response: bool = False) -> None: ...

    async def read_descriptor(self, address: int, handle: int) -> bytes: ...

    async def write_descriptor(self, address: int, handle: int, data: bytes) -> None: ...

    async def set_notify(self, address: int, handle: int, *, enable: bool = True) -> None: ...

    async def send_mesh_pdu(self, net_pdu: bytes) -> bool: ...


def resolve_adapter_mac(adapter: str = "") -> str:
    """Resolve the local Bluetooth adapter MAC (`AA:BB:CC:DD:EE:FF`) with deterministic fallback."""
    hci_name = adapter.strip() or "hci0"
    if not hci_name.lower().startswith("hci"):
        hci_name = "hci0"
    sys_path = Path(f"/sys/class/bluetooth/{hci_name}/address")
    with contextlib.suppress(OSError):
        raw = sys_path.read_text(encoding="utf-8").strip().upper()
        if _MAC_PLAIN_RE.fullmatch(raw) and raw != "00:00:00:00:00:00":
            return raw
    node = _uuid_mod.getnode() & 0xFFFFFFFFFFFF
    b = bytearray(node.to_bytes(6, "big"))
    b[0] = (b[0] | 0x02) & 0xFE
    return ":".join(f"{x:02X}" for x in b)


def encode_gatt_properties(props: Iterable[str] | int) -> int:
    """Convert Bleak property names or int bitmask into standard 8-bit GATT properties."""
    if isinstance(props, int):
        return int(props) & 0xFF
    mask = 0
    for item in props:
        mask |= _GATT_PROP_BITS.get(str(item).strip().lower(), 0)
    return mask


def encode_esphome_uuid_fields(uuid_str: str, *, full_field: int, short_field: int) -> bytes:
    """Encode a GATT UUID into ESPHome `short_uuid` (16/32-bit SIG) or repeated `uint64`."""
    clean = str(uuid_str or "").strip().lower()
    if len(clean) in (4, 8) and all(ch in "0123456789abcdef" for ch in clean):
        return pb_field_varint(short_field, int(clean, 16), force=True)
    if clean.endswith(_BT_BASE_SUFFIX) and len(clean) == 36 and clean[:4] == "0000":
        short_val = int(clean[4:8], 16)
        return pb_field_varint(short_field, short_val, force=True)
    raw = _uuid_mod.UUID(clean).bytes
    hi, lo = struct.unpack(">QQ", raw)
    return pb_field_varint(full_field, hi, force=True) + pb_field_varint(full_field, lo, force=True)


def raw_ad_has_mesh_ad(raw_ad: bytes | memoryview) -> bool:
    """Return True if raw Bluetooth AD LTV bytes contain `0x2A` Mesh Message or `0x2B` Mesh Beacon."""
    mv = raw_ad if isinstance(raw_ad, memoryview) else memoryview(raw_ad)
    pos = 0
    n = len(mv)
    while pos < n:
        length = mv[pos]
        pos += 1
        if length == 0 or pos + length > n:
            break
        ad_type = mv[pos]
        if ad_type in (0x2A, 0x2B):
            return True
        pos += length
    return False


def build_raw_ad_from_bleak(adv_data: object, *, include_empty: bool = False) -> bytes:
    """Reconstruct Bluetooth Core Spec LTV AD bytes (`<= 62B`) from a Bleak `AdvertisementData`."""
    out = bytearray()

    def _append_ltv(ad_type: int, payload: bytes) -> None:
        if not payload:
            return
        total = 2 + len(payload)
        if total > 255 or len(out) + total > _MAX_RAW_AD_BYTES:
            return
        out.append(1 + len(payload))
        out.append(ad_type)
        out.extend(payload)

    sd = getattr(adv_data, "service_data", None)
    if isinstance(sd, dict) and sd:
        # Prioritize passive telemetry & SIG Mesh service UUIDs before auxiliary data
        ordered = (
            sorted(
                sd.items(),
                key=lambda kv: (0 if str(kv[0]).lower().startswith(_PRIORITY_SVC_UUID_PREFIXES) else 1),
            )
            if len(sd) > 1
            else sd.items()
        )
        for u_str, data_raw in ordered:
            u = str(u_str).strip().lower()
            raw_bytes = data_raw if isinstance(data_raw, (bytes, bytearray)) else bytes(data_raw or b"")
            if len(u) == 4 or (len(u) == 36 and u.endswith(_BT_BASE_SUFFIX) and u.startswith("0000")):
                if len(out) + 4 + len(raw_bytes) > _MAX_RAW_AD_BYTES:
                    continue
                u16 = int(u[:4], 16) if len(u) == 4 else int(u[4:8], 16)
                _append_ltv(0x16, _ST_U16_LE.pack(u16) + raw_bytes)
            elif len(out) + 18 + len(raw_bytes) <= _MAX_RAW_AD_BYTES:
                with contextlib.suppress(ValueError):
                    u128_le = _uuid_mod.UUID(u).bytes[::-1]
                    _append_ltv(0x21, u128_le + raw_bytes)

    su = getattr(adv_data, "service_uuids", None)
    if su:
        u16_list: list[int] = []
        u128_list: list[bytes] = []
        for u_str in su:
            u = str(u_str).strip().lower()
            if len(u) == 4 or (len(u) == 36 and u.endswith(_BT_BASE_SUFFIX) and u.startswith("0000")):
                with contextlib.suppress(ValueError):
                    u16_list.append(int(u[:4], 16) if len(u) == 4 else int(u[4:8], 16))
            else:
                with contextlib.suppress(ValueError):
                    u128_list.append(_uuid_mod.UUID(u).bytes[::-1])
        if u16_list:
            _append_ltv(0x03, b"".join(_ST_U16_LE.pack(x) for x in u16_list[:8]))
        if u128_list:
            _append_ltv(0x07, b"".join(u128_list[:2]))

    md = getattr(adv_data, "manufacturer_data", None)
    if isinstance(md, dict) and md:
        # Prioritize SwitchBot (0x0969) before other manufacturer frames
        md_ordered = (
            sorted(md.items(), key=lambda kv: (0 if (int(kv[0]) & 0xFFFF) == 0x0969 else 1))
            if len(md) > 1
            else md.items()
        )
        for cid, mbytes in md_ordered:
            raw_m = mbytes if isinstance(mbytes, (bytes, bytearray)) else bytes(mbytes or b"")
            if len(out) + 4 + len(raw_m) > _MAX_RAW_AD_BYTES:
                continue
            with contextlib.suppress(ValueError, TypeError):
                _append_ltv(0xFF, _ST_U16_LE.pack(int(cid) & 0xFFFF) + raw_m)

    lname = str(getattr(adv_data, "local_name", "") or "").strip()
    if lname:
        raw_name = lname.encode("utf-8", errors="ignore")
        avail = _MAX_RAW_AD_BYTES - len(out) - 2
        if avail >= 4 and raw_name:
            if len(raw_name) <= avail:
                _append_ltv(0x09, raw_name)
            else:
                _append_ltv(0x08, raw_name[:avail])

    if not out and not include_empty:
        return b""
    return bytes(out)


def _iter_hci_le_adv_reports(mv: memoryview):
    """Yield `(mac_le_mv, addr_type_bit, rssi, raw_ad_mv)` from an LE Meta Event packet."""
    plen = mv[2]
    if 3 + plen > len(mv) or plen < 2:
        return
    subevt = mv[3]
    num_reports = mv[4]
    if num_reports == 0:
        return
    pos = 5
    mv_len = len(mv)
    if subevt == _LE_SUBEVT_ADV_REPORT:
        for _ in range(num_reports):
            if pos + 9 > mv_len:
                break
            raw_addr_type = mv[pos + 1] & 0xFF
            mac_mv = mv[pos + 2 : pos + 8]
            dlen = mv[pos + 8]
            pos += 9
            if pos + dlen + 1 > mv_len:
                break
            raw_ad_mv = mv[pos : pos + dlen]
            pos += dlen
            rssi = _ST_I8.unpack_from(mv, pos)[0]
            pos += 1
            if dlen == 0 or rssi == 127:
                continue
            yield mac_mv, raw_addr_type & 1, int(rssi), raw_ad_mv
    elif subevt == _LE_SUBEVT_EXT_ADV_REPORT:
        for _ in range(num_reports):
            if pos + 24 > mv_len:
                break
            raw_addr_type = mv[pos + 2] & 0xFF
            mac_mv = mv[pos + 3 : pos + 9]
            rssi = _ST_I8.unpack_from(mv, pos + 13)[0]
            dlen = mv[pos + 23]
            pos += 24
            if pos + dlen > mv_len:
                break
            raw_ad_mv = mv[pos : pos + dlen]
            pos += dlen
            # 0xFF = anonymous Extended Advertising report (no valid advertiser address)
            if raw_addr_type == 0xFF or dlen == 0 or rssi == 127:
                continue
            yield mac_mv, raw_addr_type & 1, int(rssi), raw_ad_mv


def parse_hci_le_adv_event(pkt: bytes | memoryview) -> list[tuple[str, int, int, bytes]]:
    """Parse Linux raw HCI Event packet into `[(mac, addr_type, rssi, raw_ad), ...]`."""
    mv = pkt if isinstance(pkt, memoryview) else memoryview(pkt)
    if len(mv) < 5 or mv[0] != _HCI_PKT_EVENT or mv[1] != _EVT_LE_META_EVENT:
        return []
    out: list[tuple[str, int, int, bytes]] = []
    for mac_mv, addr_type, rssi, raw_ad_mv in _iter_hci_le_adv_reports(mv):
        mac = bytes(mac_mv)[::-1].hex(":").upper()
        out.append((mac, addr_type, rssi, bytes(raw_ad_mv)))
    return out


def build_hci_filter(
    type_mask: int,
    event_mask_lo: int,
    event_mask_hi: int,
    opcode: int = 0,
) -> bytes:
    """Pack Linux `<net/bluetooth/hci.h>` `struct hci_filter` (16 bytes with 2-byte tail alignment)."""
    return _ST_HCI_FILTER.pack(type_mask, event_mask_lo, event_mask_hi, opcode)


def build_hci_le_adv_commands(net_pdu: bytes) -> tuple[bytes, bytes, bytes, bytes]:
    """Build 4 raw HCI commands to broadcast one SIG Mesh `0x2A` ADV-Bearer PDU."""
    if not (14 <= len(net_pdu) <= 29):
        raise ValueError(f"BLE Mesh Network PDU must be 14..29 bytes (got {len(net_pdu)})")
    # Interval 0x00A0 (100ms), ADV_NONCONN_IND (0x03), own_addr=0x00, peer=0x00, ch=0x07, fp=0x00
    params_cmd = _hci_cmd(
        _HCI_OGF_LE,
        _HCI_OCF_LE_SET_ADV_PARAM,
        struct.pack("<HHBBB6sBB", 0x00A0, 0x00A0, 0x03, 0x00, 0x00, b"\x00" * 6, 0x07, 0x00),
    )
    ad_struct = bytes((1 + len(net_pdu), 0x2A)) + net_pdu
    ad_padded = ad_struct.ljust(31, b"\x00")
    data_cmd = _hci_cmd(_HCI_OGF_LE, _HCI_OCF_LE_SET_ADV_DATA, bytes((len(ad_struct),)) + ad_padded)
    enable_on = _hci_cmd(_HCI_OGF_LE, _HCI_OCF_LE_SET_ADV_ENABLE, b"\x01")
    enable_off = _hci_cmd(_HCI_OGF_LE, _HCI_OCF_LE_SET_ADV_ENABLE, b"\x00")
    return params_cmd, data_cmd, enable_on, enable_off


def build_hci_le_ext_adv_commands(
    net_pdu: bytes,
    *,
    handle: int = _DEFAULT_EXT_ADV_HANDLE,
    interval_units: int = _DEFAULT_EXT_ADV_INTERVAL_UNITS,
) -> tuple[bytes, bytes, bytes, bytes]:
    """Build 4 BLE 5.x Extended Advertising HCI commands emitting a legacy `ADV_NONCONN_IND` `0x2A` PDU."""
    if not (14 <= len(net_pdu) <= 29):
        raise ValueError(f"BLE Mesh Network PDU must be 14..29 bytes (got {len(net_pdu)})")
    h = int(handle) & 0xFF
    iv_int = max(0x000020, min(0xFFFFFF, int(interval_units)))
    iv_bytes = struct.pack("<I", iv_int)[:3]
    params_cmd = _hci_cmd(
        _HCI_OGF_LE,
        _HCI_OCF_LE_SET_EXT_ADV_PARAM,
        struct.pack(
            "<BH3s3sBBB6sBbBBBBB",
            h,
            0x0010,  # Legacy non-connectable non-scannable (ADV_NONCONN_IND)
            iv_bytes,
            iv_bytes,
            0x07,  # Primary channels 37, 38, 39
            0x00,  # Public own address
            0x00,
            b"\x00" * 6,
            0x00,  # Filter policy
            0x7F,  # Controller default TX power
            0x01,  # LE 1M primary PHY
            0x00,
            0x01,  # LE 1M secondary PHY
            0x00,
            0x00,
        ),
    )
    ad_struct = bytes((1 + len(net_pdu), 0x2A)) + net_pdu
    data_cmd = _hci_cmd(
        _HCI_OGF_LE,
        _HCI_OCF_LE_SET_EXT_ADV_DATA,
        struct.pack("<BBBB", h, 0x03, 0x01, len(ad_struct)) + ad_struct,
    )
    enable_on = _hci_cmd(
        _HCI_OGF_LE,
        _HCI_OCF_LE_SET_EXT_ADV_ENABLE,
        struct.pack("<BBBHB", 1, 1, h, 0, 0),
    )
    enable_off = _hci_cmd(
        _HCI_OGF_LE,
        _HCI_OCF_LE_SET_EXT_ADV_ENABLE,
        struct.pack("<BBBHB", 0, 1, h, 0, 0),
    )
    return params_cmd, data_cmd, enable_on, enable_off


def _parse_hci_index(adapter: str) -> int:
    m = _HCI_INDEX_RE.search(adapter.strip())
    return int(m.group(1)) if m else 0


class LinuxRawHciMeshTransport:
    """Best-effort Linux HCI raw socket for `0x2A`/`0x2B` Mesh ADV RX & non-connectable `0x2A` TX."""

    def __init__(self, *, adapter: str = "", tx_duration_ms: int = 120) -> None:
        self.hci_index = _parse_hci_index(adapter)
        self.tx_duration_ms = max(20, min(500, int(tx_duration_ms)))
        self._sock: socket.socket | None = None
        self._loop: asyncio.AbstractEventLoop | None = None
        self._on_raw_adv: Callable[[int, int, int, bytes], None] | None = None
        self._tx_lock = asyncio.Lock()
        self._use_ext_adv: bool = False
        self._adv_mode_probed: bool = False
        self._ext_adv_handle: int = _DEFAULT_EXT_ADV_HANDLE
        self._cmd_status_waiter: tuple[int, asyncio.Future[int]] | None = None
        self.available: bool = False

    def start(self, loop: asyncio.AbstractEventLoop, on_raw_adv: Callable[[int, int, int, bytes], None]) -> bool:
        if not sys.platform.startswith("linux"):
            return False
        if not hasattr(socket, "AF_BLUETOOTH"):
            return False
        try:
            sock = socket.socket(_AF_BLUETOOTH, socket.SOCK_RAW, _BTPROTO_HCI)
        except Exception as exc:
            _LOGGER.info(
                "Raw HCI Mesh socket on hci%d unavailable (%s); continuing with standard Bleak proxy (GATT/MiBeacon). "
                "Add CAP_NET_RAW/CAP_NET_ADMIN for direct 0x2A RX/TX.",
                self.hci_index,
                exc,
            )
            return False
        try:
            sock.bind((self.hci_index,))
            type_mask = 1 << _HCI_PKT_EVENT
            ev_lo = 1 << _EVT_CMD_COMPLETE
            ev_hi = 1 << (_EVT_LE_META_EVENT - 32)
            flt = build_hci_filter(type_mask, ev_lo, ev_hi, 0)
            sock.setsockopt(_SOL_HCI, _HCI_FILTER_OPT, flt)
            sock.setblocking(False)
        except Exception as exc:
            with contextlib.suppress(OSError):
                sock.close()
            _LOGGER.info(
                "Raw HCI Mesh socket on hci%d unavailable (%s); continuing with standard Bleak proxy (GATT/MiBeacon). "
                "Add CAP_NET_RAW/CAP_NET_ADMIN for direct 0x2A RX/TX.",
                self.hci_index,
                exc,
            )
            return False

        self._sock = sock
        self._loop = loop
        self._on_raw_adv = on_raw_adv
        loop.add_reader(sock.fileno(), self._on_readable)
        self.available = True
        _LOGGER.info("Linux raw HCI Mesh transport active on hci%d (0x2A RX + ADV TX enabled)", self.hci_index)
        return True

    def _on_readable(self) -> None:
        sock = self._sock
        cb = self._on_raw_adv
        if sock is None or cb is None:
            return
        for _ in range(16):
            try:
                pkt = sock.recv(512)
            except BlockingIOError:
                break
            except OSError as exc:
                _LOGGER.warning("Raw HCI socket on hci%d closed/errored (%s); stopping reader", self.hci_index, exc)
                self.stop()
                return
            if not pkt:
                _LOGGER.warning("Raw HCI socket on hci%d returned EOF; stopping reader", self.hci_index)
                self.stop()
                return
            mv = memoryview(pkt)
            if len(mv) < 5 or mv[0] != _HCI_PKT_EVENT:
                continue
            if mv[1] == _EVT_CMD_COMPLETE:
                if len(mv) >= 7:
                    opcode = _ST_U16_LE.unpack_from(mv, 4)[0]
                    status = mv[6]
                    if (
                        opcode == _OP_LE_SET_ADV_PARAM
                        and status == _HCI_STATUS_COMMAND_DISALLOWED
                        and not self._use_ext_adv
                    ):
                        self._use_ext_adv = True
                        self._adv_mode_probed = True
                    waiter = self._cmd_status_waiter
                    if waiter is not None and waiter[0] == opcode and not waiter[1].done():
                        waiter[1].set_result(status)
                continue
            if mv[1] != _EVT_LE_META_EVENT:
                continue
            for mac_mv, addr_type, rssi, raw_ad_mv in _iter_hci_le_adv_reports(mv):
                if not raw_ad_has_mesh_ad(raw_ad_mv):
                    continue
                addr_int = int.from_bytes(mac_mv, "little")
                cb(addr_int, addr_type, rssi, bytes(raw_ad_mv))

    async def send_mesh_pdu(
        self,
        net_pdu: bytes,
        *,
        duration_ms: int | None = None,
        repeats: int = 1,
    ) -> bool:
        if not self.available or self._sock is None or self._loop is None:
            return False
        eff_ms = self.tx_duration_ms if duration_ms is None else max(20, min(500, int(duration_ms)))
        eff_rep = max(1, min(5, int(repeats or 1)))
        async with self._tx_lock:
            sock = self._sock
            loop = self._loop
            if sock is None or loop is None:
                return False
            for _ in range(eff_rep):
                use_ext = self._use_ext_adv
                cmds = (
                    build_hci_le_ext_adv_commands(net_pdu, handle=self._ext_adv_handle)
                    if use_ext
                    else build_hci_le_adv_commands(net_pdu)
                )
                adv_enabled = False
                try:
                    if not use_ext and not self._adv_mode_probed and self._on_raw_adv is not None:
                        running_loop = asyncio.get_running_loop()
                        waiter_fut: asyncio.Future[int] = running_loop.create_future()
                        self._cmd_status_waiter = (_OP_LE_SET_ADV_PARAM, waiter_fut)
                        try:
                            await loop.sock_sendall(sock, cmds[0])
                            status = await asyncio.wait_for(waiter_fut, timeout=0.05)
                        except asyncio.TimeoutError:
                            status = -1
                        finally:
                            if self._cmd_status_waiter is not None and self._cmd_status_waiter[1] is waiter_fut:
                                self._cmd_status_waiter = None
                        self._adv_mode_probed = True
                        if status == _HCI_STATUS_COMMAND_DISALLOWED:
                            self._use_ext_adv = True
                            _LOGGER.info(
                                "Raw HCI hci%d rejected legacy LE_SET_ADV_PARAM (0x0C); "
                                "switching to BLE 5.x Extended Advertising (20ms legacy-PDU TX)",
                                self.hci_index,
                            )
                            cmds = build_hci_le_ext_adv_commands(net_pdu, handle=self._ext_adv_handle)
                            await loop.sock_sendall(sock, cmds[0])
                    else:
                        await loop.sock_sendall(sock, cmds[0])
                    await loop.sock_sendall(sock, cmds[1])
                    await loop.sock_sendall(sock, cmds[2])
                    adv_enabled = True
                    await asyncio.sleep(eff_ms / 1000.0)
                except Exception as exc:
                    _LOGGER.debug("Raw HCI 0x2A send failed on hci%d: %s", self.hci_index, exc)
                    return False
                finally:
                    if adv_enabled:
                        try:
                            await finish_cleanup(loop.sock_sendall(sock, cmds[3]), grace=1.5)
                        except BaseException:
                            with contextlib.suppress(OSError):
                                sock.send(cmds[3])
            return True

    def stop(self) -> None:
        self.available = False
        sock = self._sock
        loop = self._loop
        use_ext = self._use_ext_adv
        handle = self._ext_adv_handle
        waiter = self._cmd_status_waiter
        self._cmd_status_waiter = None
        if waiter is not None and not waiter[1].done():
            waiter[1].set_result(-1)
        self._sock = None
        self._loop = None
        if sock is not None:
            if use_ext:
                with contextlib.suppress(OSError):
                    sock.send(_hci_cmd(_HCI_OGF_LE, _HCI_OCF_LE_REMOVE_ADV_SET, bytes((handle & 0xFF,))))
            if loop is not None:
                with contextlib.suppress(Exception):
                    loop.remove_reader(sock.fileno())
            with contextlib.suppress(OSError):
                sock.close()


class BleakProxyBackend:
    """BlueZ / CoreBluetooth BLE Proxy backend built on `bleak` + optional `LinuxRawHciMeshTransport`."""

    def __init__(
        self,
        *,
        adapter: str = "",
        max_connections: int = 3,
        raw_hci_mode: str = "auto",
        tx_duration_ms: int = 120,
    ) -> None:
        self.adapter = adapter.strip()
        self._max_connections = max(1, min(8, int(max_connections)))
        self._raw_hci_mode = str(raw_hci_mode or "auto").strip().lower()
        self._tx_duration_ms = max(20, min(500, int(tx_duration_ms)))
        self._adapter_mac = resolve_adapter_mac(self.adapter)

        self._scanner = None
        self._ble_devices: collections.OrderedDict[int, object] = collections.OrderedDict()
        self._clients: dict[int, object] = {}
        self._connecting_addrs: set[int] = set()
        self._connect_locks: dict[int, asyncio.Lock] = {}
        self._char_uuids: dict[tuple[int, int], str] = {}
        self._desc_uuids: dict[tuple[int, int], str] = {}
        self._cccd_handles: set[tuple[int, int]] = set()
        self._raw_hci: LinuxRawHciMeshTransport | None = None
        self._trim_task: asyncio.Task | None = None
        self._running = False

        self._on_raw_adv: Callable[[int, int, int, bytes], None] | None = None
        self._on_gatt_notify: Callable[[int, int, bytes], None] | None = None
        self._on_peripheral_disconnect: Callable[[int, int], None] | None = None
        self._has_adv_subscribers: Callable[[], bool] | None = None

    def set_adv_subscriber_check(self, check: Callable[[], bool] | None) -> None:
        self._has_adv_subscribers = check

    @property
    def adapter_mac(self) -> str:
        return self._adapter_mac

    @property
    def connections_limit(self) -> int:
        return self._max_connections

    @property
    def allocated_addresses(self) -> list[int]:
        return list(self._clients.keys())

    @property
    def supports_adv_tx(self) -> bool:
        return bool(self._raw_hci is not None and self._raw_hci.available)

    async def start(
        self,
        *,
        on_raw_adv: Callable[[int, int, int, bytes], None],
        on_gatt_notify: Callable[[int, int, bytes], None],
        on_peripheral_disconnect: Callable[[int, int], None],
    ) -> None:
        from bleak import BleakScanner

        self._on_raw_adv = on_raw_adv
        self._on_gatt_notify = on_gatt_notify
        self._on_peripheral_disconnect = on_peripheral_disconnect
        self._running = True
        loop = asyncio.get_running_loop()
        _install_macos_autorelease_loop(loop)

        if self._raw_hci_mode != "false":
            raw_hci = LinuxRawHciMeshTransport(adapter=self.adapter, tx_duration_ms=self._tx_duration_ms)
            if raw_hci.start(loop, on_raw_adv):
                self._raw_hci = raw_hci

        def _on_scan(device, adv_data) -> None:
            mac = str(getattr(device, "address", "") or "").upper()
            if not mac:
                return
            with contextlib.suppress(ValueError):
                addr_int = mac_str_to_int(mac)
                self._ble_devices[addr_int] = device
                self._ble_devices.move_to_end(addr_int)
                while len(self._ble_devices) > 512:
                    self._ble_devices.popitem(last=False)
                if self._has_adv_subscribers is not None and not self._has_adv_subscribers():
                    return
                raw_ad = build_raw_ad_from_bleak(adv_data)
                if raw_ad:
                    raw_rssi = getattr(adv_data, "rssi", None)
                    rssi = -75 if raw_rssi is None else int(raw_rssi)
                    addr_type = 0
                    details = getattr(device, "details", None)
                    if isinstance(details, dict):
                        props = details.get("props")
                        if isinstance(props, dict) and str(props.get("AddressType", "")).lower() == "random":
                            addr_type = 1
                    on_raw_adv(addr_int, addr_type, rssi, raw_ad)

        kwargs = {"adapter": self.adapter} if self.adapter else {}
        scanner = None
        for scan_kw in ({"scanning_mode": "passive", **kwargs}, dict(kwargs)):
            try:
                scanner = BleakScanner(detection_callback=_on_scan, **scan_kw)
                await scanner.start()
                break
            except Exception as exc:
                if scanner is not None:
                    with contextlib.suppress(Exception):
                        await asyncio.wait_for(scanner.stop(), timeout=1.5)
                    _trim_seen_devices(scanner)
                    scanner = None
                if "scanning_mode" in scan_kw:
                    _LOGGER.debug("Passive BleakScanner unavailable (%s); falling back", exc)
                    continue
                if self._raw_hci is not None:
                    self._raw_hci.stop()
                    self._raw_hci = None
                self._running = False
                raise
        self._scanner = scanner
        self._trim_task = loop.create_task(self._maintenance_loop(), name="ble-proxy-maint")

    async def _maintenance_loop(self) -> None:
        try:
            while self._running:
                await asyncio.sleep(60.0)
                if self._scanner is not None:
                    _trim_seen_devices(self._scanner)
        except asyncio.CancelledError:
            return

    async def set_scanner_mode(self, mode: int) -> None:
        del mode

    async def stop(self) -> None:
        self._running = False
        if self._trim_task is not None:
            self._trim_task.cancel()
            with contextlib.suppress(BaseException):
                await self._trim_task
            self._trim_task = None
        if self._raw_hci is not None:
            self._raw_hci.stop()
            self._raw_hci = None
        for addr in list(self._clients.keys()):
            await self.disconnect(addr)
        for addr, lk in list(self._connect_locks.items()):
            if not lk.locked():
                self._connect_locks.pop(addr, None)
        if self._scanner is not None:
            with contextlib.suppress(Exception):
                await asyncio.wait_for(self._scanner.stop(), timeout=4.0)
            self._scanner = None

    def _clear_addr_state(self, address: int) -> None:
        for mapping in (self._char_uuids, self._desc_uuids):
            for k in [key for key in mapping if key[0] == address]:
                mapping.pop(k, None)
        for k in [key for key in self._cccd_handles if key[0] == address]:
            self._cccd_handles.discard(k)
        lk = self._connect_locks.get(address)
        if lk is not None and not lk.locked():
            self._connect_locks.pop(address, None)

    async def connect(self, address: int, *, address_type: int = 0, use_cache: bool = False) -> int:
        del use_cache
        from bleak import BleakClient

        lock = self._connect_locks.get(address)
        if lock is None:
            lock = asyncio.Lock()
            self._connect_locks[address] = lock
        async with lock:
            if address in self._clients:
                cl = self._clients[address]
                if getattr(cl, "is_connected", False):
                    return int(getattr(cl, "mtu_size", 23) or 23)
                await self.disconnect(address)

            if len(self._clients) + len(self._connecting_addrs) >= self._max_connections:
                raise BleProxyError("No free BLE connection slots", error_code=13)
            self._connecting_addrs.add(address)

            target = self._ble_devices.get(address) or mac_int_to_str(address)
            kwargs: dict[str, object] = {"adapter": self.adapter} if self.adapter else {}
            if address_type == 1 and sys.platform.startswith("linux"):
                kwargs["address_type"] = "random"

            client = None

            def _on_disc(cl) -> None:
                if self._clients.get(address) is cl:
                    self._clients.pop(address, None)
                    self._clear_addr_state(address)
                    if self._on_peripheral_disconnect is not None:
                        self._on_peripheral_disconnect(address, 0)

            try:
                client = BleakClient(target, disconnected_callback=_on_disc, **kwargs)
                await client.connect(timeout=10.0)
            except asyncio.CancelledError:
                if client is not None:
                    with contextlib.suppress(BaseException):
                        await finish_cleanup(client.disconnect(), grace=3.0)
                raise
            except Exception as exc:
                if client is not None:
                    with contextlib.suppress(Exception):
                        await asyncio.wait_for(client.disconnect(), timeout=3.0)
                raise BleProxyError(str(exc), error_code=0x3E) from exc
            finally:
                self._connecting_addrs.discard(address)

            self._clients[address] = client
            return int(getattr(client, "mtu_size", 23) or 23)

    async def disconnect(self, address: int) -> None:
        client = self._clients.pop(address, None)
        self._clear_addr_state(address)
        if client is not None:
            with contextlib.suppress(Exception):
                await asyncio.wait_for(client.disconnect(), timeout=4.0)

    async def clear_cache(self, address: int) -> bool:
        return True

    async def get_services(self, address: int) -> list[ProxyGattService]:
        client = self._clients.get(address)
        if client is None or not getattr(client, "is_connected", False):
            raise BleProxyError("Not connected", error_code=22)

        raw_svcs = getattr(client, "services", None)
        if raw_svcs is None:
            raise BleProxyError("No GATT services available", error_code=22)

        self._char_uuids = {k: v for k, v in self._char_uuids.items() if k[0] != address}
        self._desc_uuids = {k: v for k, v in self._desc_uuids.items() if k[0] != address}
        self._cccd_handles = {k for k in self._cccd_handles if k[0] != address}

        next_handle = 1
        out: list[ProxyGattService] = []
        for svc in raw_svcs:
            s_handle = int(getattr(svc, "handle", 0) or next_handle)
            next_handle = max(next_handle + 1, s_handle + 1)
            chars: list[ProxyGattCharacteristic] = []
            for ch in getattr(svc, "characteristics", ()) or ():
                c_handle = int(getattr(ch, "handle", 0) or next_handle)
                next_handle = max(next_handle + 1, c_handle + 1)
                c_uuid = str(getattr(ch, "uuid", "")).lower()
                self._char_uuids[(address, c_handle)] = c_uuid
                descs: list[ProxyGattDescriptor] = []
                for desc in getattr(ch, "descriptors", ()) or ():
                    d_handle = int(getattr(desc, "handle", 0) or next_handle)
                    next_handle = max(next_handle + 1, d_handle + 1)
                    d_uuid = str(getattr(desc, "uuid", "")).lower()
                    self._desc_uuids[(address, d_handle)] = d_uuid
                    if d_uuid.startswith("00002902-"):
                        self._cccd_handles.add((address, d_handle))
                    descs.append(ProxyGattDescriptor(uuid=d_uuid, handle=d_handle))
                chars.append(
                    ProxyGattCharacteristic(
                        uuid=c_uuid,
                        handle=c_handle,
                        properties=encode_gatt_properties(getattr(ch, "properties", 0)),
                        descriptors=descs,
                    )
                )
            out.append(ProxyGattService(uuid=str(getattr(svc, "uuid", "")).lower(), handle=s_handle, characteristics=chars))
        return out

    async def read_gatt(self, address: int, handle: int) -> bytes:
        client = self._clients.get(address)
        target = self._char_uuids.get((address, handle))
        if client is None or target is None:
            raise BleProxyError("Characteristic handle not found", error_code=1)
        return bytes(await client.read_gatt_char(target))

    async def write_gatt(self, address: int, handle: int, data: bytes, *, response: bool = False) -> None:
        client = self._clients.get(address)
        target = self._char_uuids.get((address, handle))
        if client is None or target is None:
            raise BleProxyError("Characteristic handle not found", error_code=1)
        await client.write_gatt_char(target, data, response=response)

    async def read_descriptor(self, address: int, handle: int) -> bytes:
        client = self._clients.get(address)
        if client is None or (address, handle) not in self._desc_uuids:
            raise BleProxyError("Descriptor handle not found", error_code=1)
        return bytes(await client.read_gatt_descriptor(handle))

    async def write_descriptor(self, address: int, handle: int, data: bytes) -> None:
        client = self._clients.get(address)
        if client is None:
            raise BleProxyError("Not connected", error_code=22)
        if (address, handle) in self._cccd_handles:
            # BlueZ forbids raw CCCD descriptor writes; start_notify/stop_notify manages 0x2902
            return
        if (address, handle) not in self._desc_uuids:
            raise BleProxyError("Descriptor handle not found", error_code=1)
        await client.write_gatt_descriptor(handle, data)

    async def set_notify(self, address: int, handle: int, *, enable: bool = True) -> None:
        client = self._clients.get(address)
        target = self._char_uuids.get((address, handle))
        if client is None or target is None:
            raise BleProxyError("Characteristic handle not found", error_code=1)
        if enable:
            def _on_notify(_sender, data: bytearray) -> None:
                if self._on_gatt_notify is not None:
                    self._on_gatt_notify(address, handle, bytes(data))

            await client.start_notify(target, _on_notify)
        else:
            await client.stop_notify(target)

    async def send_mesh_pdu(
        self,
        net_pdu: bytes,
        *,
        duration_ms: int | None = None,
        repeats: int = 1,
    ) -> bool:
        if self._raw_hci is None:
            return False
        return await self._raw_hci.send_mesh_pdu(net_pdu, duration_ms=duration_ms, repeats=repeats)


def _dns_encode_name(name: str) -> bytes:
    parts = [p.encode("utf-8") for p in name.strip(".").split(".") if p]
    out = bytearray()
    for part in parts:
        out.append(len(part) & 0x3F)
        out.extend(part)
    out.append(0)
    return bytes(out)


def _dns_decode_name(pkt: bytes, pos: int) -> tuple[str, int]:
    labels: list[str] = []
    jumped = False
    orig_pos = pos
    seen_offsets: set[int] = set()
    n = len(pkt)
    while 0 <= pos < n and len(seen_offsets) < 32:
        if pos in seen_offsets:
            break
        seen_offsets.add(pos)
        ln = pkt[pos]
        if ln == 0:
            pos += 1
            if not jumped:
                orig_pos = pos
            break
        if (ln & 0xC0) == 0xC0:
            if pos + 1 >= n:
                if not jumped:
                    orig_pos = n
                break
            ptr = ((ln & 0x3F) << 8) | pkt[pos + 1]
            if not jumped:
                orig_pos = pos + 2
                jumped = True
            if ptr >= n:
                break
            pos = ptr
            continue
        if (ln & 0xC0) != 0:
            break
        pos += 1
        if pos + ln > n:
            if not jumped:
                orig_pos = n
            break
        labels.append(pkt[pos : pos + ln].decode("utf-8", errors="replace"))
        pos += ln
        if not jumped:
            orig_pos = pos
    return ".".join(labels), orig_pos


def _detect_local_ipv4() -> str:
    with contextlib.suppress(OSError):
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            s.connect(("192.0.2.1", 80))
            ip = s.getsockname()[0]
            if ip and not ip.startswith("127."):
                return ip
        finally:
            s.close()
    return "127.0.0.1"


class EspHomeMdnsAdvertiser:
    """Minimal best-effort mDNS responder advertising `_esphomelib._tcp.local.`."""

    _MCAST_GRP = "224.0.0.251"
    _MCAST_PORT = 5353
    _SVC_TYPE = "_esphomelib._tcp.local."

    def __init__(self, *, name: str, port: int, mac: str, host_ip: str = "") -> None:
        clean = re.sub(r"[^a-zA-Z0-9_-]+", "-", name).strip("-") or "esphome-ble-proxy"
        self.instance_name = f"{clean}.{self._SVC_TYPE}"
        self.host_fqdn = f"{clean}.local."
        self.port = int(port)
        self.mac = mac.replace(":", "").lower()
        self.host_ip = host_ip or _detect_local_ipv4()
        self._sock: socket.socket | None = None
        self._loop: asyncio.AbstractEventLoop | None = None
        self._cached_ann: bytes | None = None

    def build_announcement_packet(self, *, ttl: int = 120) -> bytes:
        if ttl == 120 and self._cached_ann is not None:
            return self._cached_ann
        hdr = struct.pack(">HHHHHH", 0, 0x8400, 0, 4, 0, 0)
        ptr_rdata = _dns_encode_name(self.instance_name)
        ptr_rr = _dns_encode_name(self._SVC_TYPE) + struct.pack(">HHIH", 12, 1, ttl, len(ptr_rdata)) + ptr_rdata

        srv_rdata = struct.pack(">HHH", 0, 0, self.port) + _dns_encode_name(self.host_fqdn)
        srv_rr = _dns_encode_name(self.instance_name) + struct.pack(">HHIH", 33, 0x8001, ttl, len(srv_rdata)) + srv_rdata

        txt_items = [
            f"mac={self.mac}",
            f"version={__version__}",
            "platform=Linux",
            "board=ble_proxy",
            "network=ethernet",
        ]
        txt_rdata = b"".join(bytes((len(b),)) + b for b in (s.encode("utf-8") for s in txt_items))
        txt_rr = _dns_encode_name(self.instance_name) + struct.pack(">HHIH", 16, 0x8001, ttl, len(txt_rdata)) + txt_rdata

        a_rdata = socket.inet_aton(self.host_ip)
        a_rr = _dns_encode_name(self.host_fqdn) + struct.pack(">HHIH", 1, 0x8001, ttl, len(a_rdata)) + a_rdata
        pkt = hdr + ptr_rr + srv_rr + txt_rr + a_rr
        if ttl == 120:
            self._cached_ann = pkt
        return pkt

    def start(self, loop: asyncio.AbstractEventLoop) -> bool:
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_UDP)
        except OSError as exc:
            _LOGGER.debug("mDNS advertiser unavailable (%s); continuing without mDNS", exc)
            return False
        try:
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            with contextlib.suppress(AttributeError, OSError):
                sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEPORT, 1)
            sock.bind(("", self._MCAST_PORT))
            mreq = socket.inet_aton(self._MCAST_GRP) + socket.inet_aton("0.0.0.0")
            sock.setsockopt(socket.IPPROTO_IP, socket.IP_ADD_MEMBERSHIP, mreq)
            sock.setblocking(False)
        except OSError as exc:
            with contextlib.suppress(OSError):
                sock.close()
            _LOGGER.debug("mDNS advertiser unavailable (%s); continuing without mDNS", exc)
            return False

        self._sock = sock
        self._loop = loop
        loop.add_reader(sock.fileno(), self._on_readable)
        with contextlib.suppress(OSError):
            sock.sendto(self.build_announcement_packet(), (self._MCAST_GRP, self._MCAST_PORT))
        return True

    def _on_readable(self) -> None:
        sock = self._sock
        if sock is None:
            return
        try:
            pkt, addr = sock.recvfrom(2048)
        except OSError:
            return
        if len(pkt) < 12:
            return
        _tid, flags, qd, _an, _ns, _ar = struct.unpack_from(">HHHHHH", pkt, 0)
        if (flags & 0x8000) != 0 or qd <= 0:
            return
        pos = 12
        matched = False
        unicast = False
        for _ in range(qd):
            qname, pos = _dns_decode_name(pkt, pos)
            if pos + 4 > len(pkt):
                break
            _qtype, qclass = struct.unpack_from(">HH", pkt, pos)
            pos += 4
            qname_norm = qname.lower().rstrip(".")
            if qname_norm in (
                self._SVC_TYPE.rstrip("."),
                self.instance_name.lower().rstrip("."),
                self.host_fqdn.lower().rstrip("."),
            ):
                matched = True
                if qclass & 0x8000:
                    unicast = True
        if matched:
            resp = self.build_announcement_packet()
            with contextlib.suppress(OSError):
                target = addr if unicast else (self._MCAST_GRP, self._MCAST_PORT)
                sock.sendto(resp, target)

    def stop(self) -> None:
        sock = self._sock
        loop = self._loop
        self._sock = None
        self._loop = None
        if sock is not None:
            with contextlib.suppress(OSError):
                sock.sendto(self.build_announcement_packet(ttl=0), (self._MCAST_GRP, self._MCAST_PORT))
            if loop is not None:
                with contextlib.suppress(Exception):
                    loop.remove_reader(sock.fileno())
            with contextlib.suppress(OSError):
                sock.close()


class _ProxyClientSession:
    """Single connected ESPHome Native API TCP client session."""

    def __init__(
        self,
        server: EspHomeProxyServer,
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
    ) -> None:
        self.server = server
        self.reader = reader
        self.writer = writer
        self.enc_cs: NoiseCipherState | None = None
        self.dec_cs: NoiseCipherState | None = None
        self.write_lock = asyncio.Lock()
        self.closing = False
        self._closed: bool = False
        self.sub_adv = False
        self.sub_conn_free = False
        self.owned_addrs: set[int] = set()
        self.adv_queue: collections.deque[bytes] = collections.deque(maxlen=_MAX_CLIENT_QUEUE)
        self._flush_task: asyncio.Task | None = None
        self._flushing: bool = False
        self._tasks: set[asyncio.Task] = set()
        self._gatt_locks: dict[int, asyncio.Lock] = {}

    def _gatt_lock_for(self, addr: int) -> asyncio.Lock:
        lk = self._gatt_locks.get(addr)
        if lk is None:
            lk = asyncio.Lock()
            self._gatt_locks[addr] = lk
        return lk

    def _spawn(self, coro: Awaitable[object]) -> None:
        if self.closing or self._closed:
            if asyncio.iscoroutine(coro):
                coro.close()
            return
        task = asyncio.create_task(coro)
        self._tasks.add(task)

        def _done(t: asyncio.Task) -> None:
            self._tasks.discard(t)
            if not t.cancelled():
                with contextlib.suppress(BaseException):
                    t.exception()

        task.add_done_callback(_done)

    def _cancel_flush_timer(self) -> None:
        if self._flush_task is not None:
            if not self._flush_task.done():
                self._flush_task.cancel()
            self._flush_task = None

    def enqueue_adv(self, adv_pb: bytes) -> None:
        if not self.sub_adv or self.closing:
            return
        self.adv_queue.append(adv_pb)
        if len(self.adv_queue) >= _MAX_ADV_BATCH:
            self._cancel_flush_timer()
            if not self._flushing:
                self._flushing = True
                self._spawn(self._drain_advs())
        elif not self._flushing and (self._flush_task is None or self._flush_task.done()):
            self._flush_task = asyncio.create_task(self._delayed_flush())

    async def _delayed_flush(self) -> None:
        try:
            await asyncio.sleep(_ADV_FLUSH_INTERVAL_S)
            if not self._flushing:
                self._flushing = True
                await self._drain_advs()
        except asyncio.CancelledError:
            return
        except Exception:
            self._flushing = False
        finally:
            if self._flush_task is asyncio.current_task():
                self._flush_task = None

    async def _drain_advs(self) -> None:
        try:
            while self.adv_queue and not self.closing:
                chunks: list[bytes] = []
                while self.adv_queue and len(chunks) < _MAX_ADV_BATCH:
                    chunks.append(self.adv_queue.popleft())
                if chunks:
                    await self.send_packet(MSG_BLE_RAW_ADV_RESP, b"".join(chunks))
        finally:
            self._flushing = False
            if self.adv_queue and not self.closing and self.sub_adv:
                if len(self.adv_queue) >= _MAX_ADV_BATCH:
                    self._flushing = True
                    self._spawn(self._drain_advs())
                elif self._flush_task is None or self._flush_task.done():
                    self._flush_task = asyncio.create_task(self._delayed_flush())

    async def flush_advs(self) -> None:
        if self.closing or not self.adv_queue or self._flushing:
            return
        self._flushing = True
        await self._drain_advs()

    async def send_packet(self, msg_type: int, payload: bytes) -> None:
        if self.closing:
            return
        async with self.write_lock:
            if self.closing:
                return
            try:
                if self.enc_cs is not None:
                    hdr4 = _ST_NOISE_HDR.pack(msg_type & 0xFFFF, len(payload) & 0xFFFF)
                    ct = self.enc_cs.encrypt_with_ad(b"", hdr4 + payload)
                    self.writer.write(bytes((0x01, (len(ct) >> 8) & 0xFF, len(ct) & 0xFF)) + ct)
                else:
                    hdr = b"\x00" + pb_encode_varint(len(payload)) + pb_encode_varint(msg_type)
                    self.writer.write(hdr if not payload else hdr + payload)
                await asyncio.wait_for(self.writer.drain(), timeout=5.0)
            except Exception:
                self.closing = True
                with contextlib.suppress(Exception):
                    self.writer.close()

    async def _handshake_if_needed(self) -> bool:
        psk = self.server._noise_psk_bytes
        if psk is None:
            return True
        hello = await self.reader.readexactly(3)
        if hello != b"\x01\x00\x00":
            return False
        srv_hello = b"\x01" + self.server.name.encode("utf-8") + b"\x00" + self.server.backend.adapter_mac.encode("utf-8") + b"\x00"
        self.writer.write(bytes((0x01, (len(srv_hello) >> 8) & 0xFF, len(srv_hello) & 0xFF)) + srv_hello)
        await self.writer.drain()

        hdr = await self.reader.readexactly(3)
        if hdr[0] != 0x01:
            return False
        flen = (hdr[1] << 8) | hdr[2]
        frame = await self.reader.readexactly(flen)
        if not frame or frame[0] != 0x00:
            return False
        hs = NoiseNNpsk0Handshake(psk, initiator=False)
        try:
            hs.read_message_1(frame[1:])
        except Exception:
            err_msg = b"\x01Handshake MAC failure"
            self.writer.write(bytes((0x01, (len(err_msg) >> 8) & 0xFF, len(err_msg) & 0xFF)) + err_msg)
            await self.writer.drain()
            return False
        msg2, enc_cs, dec_cs = hs.write_message_2(b"")
        resp = b"\x00" + msg2
        self.writer.write(bytes((0x01, (len(resp) >> 8) & 0xFF, len(resp) & 0xFF)) + resp)
        await self.writer.drain()
        self.enc_cs = enc_cs
        self.dec_cs = dec_cs
        return True

    async def _read_varint(self) -> int:
        res = 0
        shift = 0
        while True:
            b = (await self.reader.readexactly(1))[0]
            res |= (b & 0x7F) << shift
            if (b & 0x80) == 0:
                return res
            shift += 7
            if shift > 63:
                raise ValueError("varint overflow")

    async def _read_packet(self) -> tuple[int, bytes]:
        if self.dec_cs is not None:
            hdr = await self.reader.readexactly(3)
            if hdr[0] != 0x01:
                raise ValueError("invalid Noise frame header")
            flen = (hdr[1] << 8) | hdr[2]
            ct = await self.reader.readexactly(flen)
            plain = self.dec_cs.decrypt_with_ad(b"", ct)
            if len(plain) < 4:
                raise ValueError("short Noise payload")
            msg_type = (plain[0] << 8) | plain[1]
            msg_len = (plain[2] << 8) | plain[3]
            if 4 + msg_len > len(plain):
                raise ValueError("truncated Noise payload")
            return msg_type, plain[4 : 4 + msg_len]

        pre = (await self.reader.readexactly(1))[0]
        if pre != 0x00:
            raise ValueError(f"unexpected plaintext preamble 0x{pre:02x}")
        msg_len = await self._read_varint()
        if msg_len > 65535:
            raise ValueError(f"frame too large: {msg_len}")
        msg_type = await self._read_varint()
        payload = await self.reader.readexactly(msg_len) if msg_len else b""
        return msg_type, payload

    async def run(self) -> None:
        try:
            configure_tcp_socket(self.writer)
            if not await asyncio.wait_for(self._handshake_if_needed(), timeout=_HANDSHAKE_TIMEOUT_S):
                return
            while not self.closing:
                msg_type, payload = await asyncio.wait_for(self._read_packet(), timeout=_IDLE_READ_TIMEOUT_S)
                await self._handle_message(msg_type, payload)
        except (
            asyncio.IncompleteReadError,
            ConnectionResetError,
            BrokenPipeError,
            asyncio.CancelledError,
            TimeoutError,
            ValueError,
            OSError,
        ):
            pass
        except Exception:
            pass
        finally:
            await self.close()

    async def _handle_message(self, msg_type: int, payload: bytes) -> None:
        if msg_type == MSG_HELLO_REQ:
            resp = pb_field_varint(1, 1) + pb_field_varint(2, 10) + pb_field_str(3, f"esphome-xiaomi-mesh {__version__}") + pb_field_str(4, self.server.name)
            await self.send_packet(MSG_HELLO_RESP, resp)
            return

        if msg_type == MSG_CONNECT_REQ:
            await self.send_packet(MSG_CONNECT_RESP, b"")
            return

        if msg_type == MSG_PING_REQ:
            await self.send_packet(MSG_PING_RESP, b"")
            return

        if msg_type == MSG_DISCONNECT_REQ:
            await self.send_packet(MSG_DISCONNECT_RESP, b"")
            self.closing = True
            return

        if msg_type == MSG_DEVICE_INFO_REQ:
            mac = self.server.backend.adapter_mac
            resp = (
                pb_field_str(2, self.server.name)
                + pb_field_str(3, mac)
                + pb_field_str(4, __version__)
                + pb_field_str(6, "Linux BLE Proxy")
                + pb_field_str(12, "esphome-xiaomi-mesh")
                + pb_field_str(13, self.server.name)
                + pb_field_varint(15, DEFAULT_PROXY_FEATURE_FLAGS)
                + pb_field_str(18, mac)
                + pb_field_varint(19, 1)
            )
            await self.send_packet(MSG_DEVICE_INFO_RESP, resp)
            return

        if msg_type == MSG_LIST_ENTITIES_REQ:
            if self.server.backend.supports_adv_tx:
                arg = pb_field_str(1, "pdu_hex") + pb_field_varint(2, SERVICE_ARG_TYPE_STRING, force=True)
                svc = (
                    pb_field_str(1, "send_mesh_pdu")
                    + pb_field_fixed32(2, SEND_MESH_PDU_SERVICE_KEY, force=True)
                    + pb_field_bytes(3, arg)
                    + pb_field_str(5, "Transmit raw 0x2A Mesh ADV PDU")
                )
                await self.send_packet(MSG_LIST_ENTITIES_SERVICE_RESP, svc)
            await self.send_packet(MSG_LIST_ENTITIES_DONE, b"")
            return

        if msg_type == MSG_EXECUTE_SERVICE_REQ:
            _LOGGER.debug("BLE proxy execute_service request from session")
            self._spawn(self._handle_execute_service(payload))
            return

        if msg_type == MSG_BLE_SUB_ADV_REQ:
            self.sub_adv = True
            await self.send_packet(MSG_BLE_SCANNER_STATE_RESP, _encode_scanner_state(SCANNER_STATE_RUNNING, SCANNER_MODE_ACTIVE, SCANNER_MODE_ACTIVE))
            return

        if msg_type == MSG_BLE_UNSUB_ADV_REQ:
            self.sub_adv = False
            self._cancel_flush_timer()
            self.adv_queue.clear()
            return

        if msg_type == MSG_BLE_SCANNER_SET_MODE_REQ:
            mode = _first_varint_field(payload, 1, default=SCANNER_MODE_ACTIVE)
            await self.server.backend.set_scanner_mode(mode)
            await self.send_packet(MSG_BLE_SCANNER_STATE_RESP, _encode_scanner_state(SCANNER_STATE_RUNNING, mode, mode))
            return

        if msg_type == MSG_BLE_CONN_FREE_SUB_REQ:
            self.sub_conn_free = True
            await self.send_packet(MSG_BLE_CONN_FREE_RESP, self.server.encode_connections_free())
            return

        if msg_type == MSG_BLE_DEVICE_REQ:
            self._spawn(self._handle_ble_device_req(payload))
            return

        if msg_type == MSG_BLE_GATT_SERVICES_REQ:
            addr = _first_varint_field(payload, 1, default=0)
            self._spawn(self._handle_gatt_services(addr))
            return

        if msg_type == MSG_BLE_GATT_READ_REQ:
            addr, handle = _two_varint_fields(payload, 1, 2)
            self._spawn(self._handle_gatt_read(addr, handle, is_desc=False))
            return

        if msg_type == MSG_BLE_GATT_READ_DESC_REQ:
            addr, handle = _two_varint_fields(payload, 1, 2)
            self._spawn(self._handle_gatt_read(addr, handle, is_desc=True))
            return

        if msg_type == MSG_BLE_GATT_WRITE_REQ:
            self._spawn(self._handle_gatt_write(payload))
            return

        if msg_type == MSG_BLE_GATT_WRITE_DESC_REQ:
            self._spawn(self._handle_desc_write(payload))
            return

        if msg_type == MSG_BLE_GATT_NOTIFY_REQ:
            self._spawn(self._handle_gatt_notify(payload))

    async def _handle_execute_service(self, payload: bytes) -> None:
        skey = 0
        pdu_hex = ""
        int_args: list[int] = []
        for fnum, wtype, val in pb_iter_views(payload):
            if fnum == 1 and wtype == 5:
                skey = struct.unpack_from("<I", val, 0)[0]  # type: ignore[arg-type]
            elif fnum == 2 and wtype == 2:
                arg_str = ""
                arg_int: int | None = None
                for af, aw, aval in pb_iter_views(val):  # type: ignore[arg-type]
                    if af == 4 and aw == 2:
                        arg_str = bytes(aval).decode("utf-8", errors="ignore").strip()  # type: ignore[arg-type]
                    elif af in (5, 9) and aw == 0:
                        arg_int = pb_zigzag_decode(int(aval))  # type: ignore[arg-type]
                    elif af == 2 and aw == 0 and arg_int is None:
                        arg_int = int(aval)  # type: ignore[arg-type]
                if arg_str and not pdu_hex:
                    pdu_hex = arg_str
                elif arg_int is not None:
                    int_args.append(arg_int)
        if skey != SEND_MESH_PDU_SERVICE_KEY or not pdu_hex:
            return
        duration_ms = int_args[0] if len(int_args) >= 1 and int_args[0] > 0 else None
        repeats = int_args[1] if len(int_args) >= 2 and int_args[1] > 0 else 1
        for tok in _PDU_BATCH_SPLIT_RE.split(pdu_hex):
            if not tok:
                continue
            with contextlib.suppress(ValueError):
                raw_pdu = bytes.fromhex(tok)
                if 14 <= len(raw_pdu) <= 29:
                    if duration_ms is None and repeats == 1:
                        await self.server.backend.send_mesh_pdu(raw_pdu)
                    else:
                        try:
                            await self.server.backend.send_mesh_pdu(
                                raw_pdu, duration_ms=duration_ms, repeats=repeats  # type: ignore[call-arg]
                            )
                        except TypeError:
                            await self.server.backend.send_mesh_pdu(raw_pdu)

    async def _handle_ble_device_req(self, payload: bytes) -> None:
        addr, rtype, addr_type = _parse_ble_device_req(payload)
        if rtype == BLE_REQ_CLEAR_CACHE:
            ok = await self.server.backend.clear_cache(addr)
            resp = pb_field_varint(1, addr) + pb_field_varint(2, 1 if ok else 0)
            await self.send_packet(MSG_BLE_CLEAR_CACHE_RESP, resp)
            return
        if rtype == BLE_REQ_DISCONNECT:
            if self.server.release_addr(self, addr):
                await self.server.backend.disconnect(addr)
            lk = self._gatt_locks.get(addr)
            if lk is not None and not lk.locked():
                self._gatt_locks.pop(addr, None)
            await self.send_packet(
                MSG_BLE_DEVICE_CONN_RESP,
                pb_field_varint(1, addr) + pb_field_varint(2, 0) + pb_field_varint(3, 23),
            )
            await self.server.broadcast_connections_free()
            return
        if rtype in (BLE_REQ_CONNECT, BLE_REQ_CONNECT_V3_WITH_CACHE, BLE_REQ_CONNECT_V3_WITHOUT_CACHE):
            use_cache = rtype == BLE_REQ_CONNECT_V3_WITH_CACHE
            reserved = False
            try:
                if not self.server.can_acquire_addr(self, addr):
                    raise BleProxyError("Address owned by another active session", error_code=11)
                self.server.acquire_addr(self, addr)
                reserved = True
                mtu = await self.server.backend.connect(addr, address_type=addr_type, use_cache=use_cache)
                await self.send_packet(
                    MSG_BLE_DEVICE_CONN_RESP,
                    pb_field_varint(1, addr) + pb_field_varint(2, 1) + pb_field_varint(3, mtu),
                )
            except asyncio.CancelledError:
                if reserved:
                    self.server.release_addr(self, addr)
                raise
            except BleProxyError as exc:
                if reserved:
                    self.server.release_addr(self, addr)
                await self.send_packet(
                    MSG_BLE_DEVICE_CONN_RESP,
                    pb_field_varint(1, addr) + pb_field_varint(2, 0) + pb_field_varint(3, 23) + pb_field_varint(4, exc.error_code),
                )
            except Exception:
                if reserved:
                    self.server.release_addr(self, addr)
                await self.send_packet(
                    MSG_BLE_DEVICE_CONN_RESP,
                    pb_field_varint(1, addr) + pb_field_varint(2, 0) + pb_field_varint(3, 23) + pb_field_varint(4, 0x3E),
                )
            await self.server.broadcast_connections_free()

    async def _send_gatt_error(self, addr: int, handle: int, exc: Exception) -> None:
        code = exc.error_code if isinstance(exc, BleProxyError) else -1
        await self.send_packet(
            MSG_BLE_GATT_ERROR_RESP,
            pb_field_varint(1, addr) + pb_field_varint(2, handle) + pb_field_varint(3, code),
        )

    async def _handle_gatt_services(self, addr: int) -> None:
        try:
            if addr not in self.owned_addrs:
                raise BleProxyError("Not connected", error_code=22)
            svcs = await self.server.backend.get_services(addr)
            for svc in svcs:
                svc_pb = _encode_gatt_service(svc)
                await self.send_packet(MSG_BLE_GATT_SERVICES_RESP, pb_field_varint(1, addr) + pb_field_bytes(2, svc_pb))
            await self.send_packet(MSG_BLE_GATT_SERVICES_DONE, pb_field_varint(1, addr))
        except Exception as exc:
            await self._send_gatt_error(addr, 0, exc)

    async def _handle_gatt_read(self, addr: int, handle: int, *, is_desc: bool) -> None:
        try:
            if addr not in self.owned_addrs:
                raise BleProxyError("Not connected", error_code=22)
            data = (
                await self.server.backend.read_descriptor(addr, handle)
                if is_desc
                else await self.server.backend.read_gatt(addr, handle)
            )
            await self.send_packet(
                MSG_BLE_GATT_READ_RESP,
                pb_field_varint(1, addr) + pb_field_varint(2, handle) + pb_field_bytes(3, data, force=True),
            )
        except Exception as exc:
            await self._send_gatt_error(addr, handle, exc)

    async def _handle_gatt_write(self, payload: bytes) -> None:
        addr, handle, resp_req, data = _parse_gatt_write_req(payload)
        try:
            async with self._gatt_lock_for(addr):
                if addr not in self.owned_addrs:
                    raise BleProxyError("Not connected", error_code=22)
                await self.server.backend.write_gatt(addr, handle, data, response=resp_req)
                if resp_req:
                    await self.send_packet(MSG_BLE_GATT_WRITE_RESP, pb_field_varint(1, addr) + pb_field_varint(2, handle))
        except Exception as exc:
            if resp_req:
                await self._send_gatt_error(addr, handle, exc)

    async def _handle_desc_write(self, payload: bytes) -> None:
        addr, handle, data = _parse_desc_write_req(payload)
        try:
            async with self._gatt_lock_for(addr):
                if addr not in self.owned_addrs:
                    raise BleProxyError("Not connected", error_code=22)
                await self.server.backend.write_descriptor(addr, handle, data)
                await self.send_packet(MSG_BLE_GATT_WRITE_RESP, pb_field_varint(1, addr) + pb_field_varint(2, handle))
        except Exception as exc:
            await self._send_gatt_error(addr, handle, exc)

    async def _handle_gatt_notify(self, payload: bytes) -> None:
        addr, handle, enable = _parse_gatt_notify_req(payload)
        try:
            async with self._gatt_lock_for(addr):
                if addr not in self.owned_addrs:
                    raise BleProxyError("Not connected", error_code=22)
                await self.server.backend.set_notify(addr, handle, enable=enable)
                await self.send_packet(MSG_BLE_GATT_NOTIFY_RESP, pb_field_varint(1, addr) + pb_field_varint(2, handle))
        except Exception as exc:
            await self._send_gatt_error(addr, handle, exc)

    async def close(self) -> None:
        if self._closed:
            return
        self._closed = True
        self.closing = True
        self.sub_adv = False
        self.sub_conn_free = False
        self._cancel_flush_timer()
        self.adv_queue.clear()
        to_await = list(self._tasks)
        self._tasks.clear()
        for task in to_await:
            if not task.done():
                task.cancel()
        if to_await:
            with contextlib.suppress(BaseException):
                await asyncio.wait_for(asyncio.gather(*to_await, return_exceptions=True), timeout=2.0)
        try:
            released_any = False
            for addr in list(self.owned_addrs):
                self._gatt_locks.pop(addr, None)
                released_any = True
                if self.server.release_addr(self, addr):
                    with contextlib.suppress(BaseException):
                        await finish_cleanup(self.server.backend.disconnect(addr), grace=3.0)
            if released_any:
                with contextlib.suppress(BaseException):
                    await self.server.broadcast_connections_free()
        finally:
            self._gatt_locks.clear()
            with contextlib.suppress(Exception):
                self.writer.close()
                await asyncio.wait_for(self.writer.wait_closed(), timeout=1.5)


def _encode_scanner_state(state: int, mode: int, cfg_mode: int) -> bytes:
    return (
        pb_field_varint(1, state, force=True)
        + pb_field_varint(2, mode, force=True)
        + pb_field_varint(3, cfg_mode, force=True)
    )


def _encode_gatt_service(svc: ProxyGattService) -> bytes:
    chunks: list[bytes] = [
        encode_esphome_uuid_fields(svc.uuid, full_field=1, short_field=4),
        pb_field_varint(2, svc.handle, force=True),
    ]
    for ch in svc.characteristics:
        ch_chunks: list[bytes] = [
            encode_esphome_uuid_fields(ch.uuid, full_field=1, short_field=5),
            pb_field_varint(2, ch.handle, force=True),
            pb_field_varint(3, ch.properties, force=True),
        ]
        for desc in ch.descriptors:
            d_pb = encode_esphome_uuid_fields(desc.uuid, full_field=1, short_field=3) + pb_field_varint(2, desc.handle, force=True)
            ch_chunks.append(pb_field_bytes(4, d_pb))
        chunks.append(pb_field_bytes(3, b"".join(ch_chunks)))
    return b"".join(chunks)


def _first_varint_field(payload: bytes, target_field: int, *, default: int = 0) -> int:
    for fnum, wtype, val in pb_iter_views(payload):
        if wtype == 0 and fnum == target_field:
            return int(val)
    return default


def _two_varint_fields(payload: bytes, f1: int, f2: int) -> tuple[int, int]:
    v1, v2 = 0, 0
    for fnum, wtype, val in pb_iter_views(payload):
        if wtype == 0:
            if fnum == f1:
                v1 = int(val)
            elif fnum == f2:
                v2 = int(val)
    return v1, v2


def _parse_ble_device_req(payload: bytes) -> tuple[int, int, int]:
    addr, rtype, addr_type = 0, 0, 0
    for fnum, wtype, val in pb_iter_views(payload):
        if wtype == 0:
            if fnum == 1:
                addr = int(val)
            elif fnum == 2:
                rtype = int(val)
            elif fnum == 4:
                addr_type = int(val)
    return addr, rtype, addr_type


def _parse_gatt_write_req(payload: bytes) -> tuple[int, int, bool, bytes]:
    addr, handle, resp, data = 0, 0, False, b""
    for fnum, wtype, val in pb_iter_views(payload):
        if wtype == 0:
            if fnum == 1:
                addr = int(val)
            elif fnum == 2:
                handle = int(val)
            elif fnum == 3:
                resp = bool(val)
        elif wtype == 2 and fnum == 4:
            data = bytes(val)  # type: ignore[arg-type]
    return addr, handle, resp, data


def _parse_desc_write_req(payload: bytes) -> tuple[int, int, bytes]:
    addr, handle, data = 0, 0, b""
    for fnum, wtype, val in pb_iter_views(payload):
        if wtype == 0:
            if fnum == 1:
                addr = int(val)
            elif fnum == 2:
                handle = int(val)
        elif wtype == 2 and fnum == 3:
            data = bytes(val)  # type: ignore[arg-type]
    return addr, handle, data


def _parse_gatt_notify_req(payload: bytes) -> tuple[int, int, bool]:
    addr, handle, enable = 0, 0, True
    for fnum, wtype, val in pb_iter_views(payload):
        if wtype == 0:
            if fnum == 1:
                addr = int(val)
            elif fnum == 2:
                handle = int(val)
            elif fnum == 3:
                enable = bool(val)
    return addr, handle, enable


def _is_loopback_host(host: str) -> bool:
    h = host.strip().lower().strip("[]")
    if h == "localhost":
        return True
    try:
        addr = ipaddress.ip_address(h)
    except ValueError:
        return False
    if addr.is_loopback:
        return True
    return isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None and addr.ipv4_mapped.is_loopback


def generate_noise_psk() -> str:
    """Generate a random 32-byte Base64 Noise NNpsk0 key."""
    return base64.b64encode(secrets.token_bytes(32)).decode("ascii")


class EspHomeProxyServer:
    """Async ESPHome Native API (:6053) Bluetooth Proxy server."""

    def __init__(
        self,
        backend: ProxyBackendProtocol,
        *,
        host: str = "0.0.0.0",
        port: int = 6053,
        name: str = "",
        noise_psk: str = "",
        advertise_mdns: bool = True,
        auto_generate_psk: bool = False,
        max_clients: int = 8,
        max_clients_per_ip: int = 4,
    ) -> None:
        self.backend = backend
        self.host = host.strip() or "0.0.0.0"
        self.port = int(port)
        self.name = (name or socket.gethostname() or "linux-ble-proxy").strip()
        self.noise_psk = noise_psk.strip()
        self._noise_psk_bytes = decode_noise_psk(self.noise_psk) if self.noise_psk else None
        self.auto_generated_psk = False
        if self._noise_psk_bytes is None and not _is_loopback_host(self.host):
            if auto_generate_psk:
                self.noise_psk = generate_noise_psk()
                self._noise_psk_bytes = decode_noise_psk(self.noise_psk)
                self.auto_generated_psk = True
                _LOGGER.warning(
                    "No EXM_PROXY_PSK supplied for non-loopback bind %s; auto-generated ephemeral Noise PSK: %s",
                    self.host,
                    self.noise_psk,
                )
            else:
                raise ValueError(
                    f"Refusing to bind unauthenticated BLE proxy on non-loopback host {self.host!r}; "
                    "set EXM_PROXY_PSK or pass --proxy-auto-psk / auto_generate_psk=True"
                )
        self.advertise_mdns = bool(advertise_mdns)
        self.max_clients = max(1, int(max_clients))
        self.max_clients_per_ip = max(1, int(max_clients_per_ip))

        self._server: asyncio.Server | None = None
        self._sessions: set[_ProxyClientSession] = set()
        self._clients_by_ip: dict[str, int] = {}
        self.rejected_clients: int = 0
        self._client_tasks: set[asyncio.Task[None]] = set()
        self._addr_owners: dict[int, set[_ProxyClientSession]] = {}
        self._mdns: EspHomeMdnsAdvertiser | None = None
        self.bound_port: int = 0

    def has_adv_subscribers(self) -> bool:
        return any(s.sub_adv and not s.closing for s in self._sessions)

    def can_acquire_addr(self, sess: _ProxyClientSession, addr: int) -> bool:
        owners = self._addr_owners.get(addr)
        if not owners:
            return True
        return all(o is sess or o.closing for o in owners)

    def acquire_addr(self, sess: _ProxyClientSession, addr: int) -> None:
        sess.owned_addrs.add(addr)
        self._addr_owners.setdefault(addr, set()).add(sess)

    def release_addr(self, sess: _ProxyClientSession, addr: int) -> bool:
        """Remove `sess` ownership of `addr`; return True if no active owners remain."""
        sess.owned_addrs.discard(addr)
        owners = self._addr_owners.get(addr)
        if owners is None:
            return True
        owners.discard(sess)
        if not owners:
            self._addr_owners.pop(addr, None)
            return True
        return False

    def encode_connections_free(self) -> bytes:
        allocated = self.backend.allocated_addresses
        limit = self.backend.connections_limit
        free = max(0, limit - len(allocated))
        chunks = [pb_field_varint(1, free, force=True), pb_field_varint(2, limit, force=True)]
        for addr in allocated:
            chunks.append(pb_field_varint(3, addr, force=True))
        return b"".join(chunks)

    def _on_raw_adv(self, address: int, address_type: int, rssi: int, raw_ad: bytes) -> None:
        if not self._sessions:
            return
        subs = [s for s in self._sessions if s.sub_adv and not s.closing]
        if not subs:
            return
        wrapped_pb = pb_field_bytes(
            1,
            pb_field_varint(1, address, force=True)
            + pb_field_sint32(2, rssi, force=True)
            + pb_field_varint(3, address_type, force=True)
            + pb_field_bytes(4, raw_ad),
        )
        for sess in subs:
            sess.enqueue_adv(wrapped_pb)

    def _on_gatt_notify(self, address: int, handle: int, data: bytes) -> None:
        if not self._sessions:
            return
        pb = pb_field_varint(1, address, force=True) + pb_field_varint(2, handle, force=True) + pb_field_bytes(3, data, force=True)
        for sess in list(self._sessions):
            if address in sess.owned_addrs:
                sess._spawn(sess.send_packet(MSG_BLE_GATT_NOTIFY_DATA_RESP, pb))

    def _on_peripheral_disconnect(self, address: int, err: int) -> None:
        pb = pb_field_varint(1, address) + pb_field_varint(2, 0) + pb_field_varint(3, 23)
        if err:
            pb += pb_field_varint(4, err)
        owners = self._addr_owners.pop(address, set())
        notified = False
        for sess in list(self._sessions):
            if address in sess.owned_addrs or sess in owners:
                sess.owned_addrs.discard(address)
                lk = sess._gatt_locks.get(address)
                if lk is not None and not lk.locked():
                    sess._gatt_locks.pop(address, None)
                sess._spawn(sess.send_packet(MSG_BLE_DEVICE_CONN_RESP, pb))
                notified = True
        if notified:
            for sess in list(self._sessions):
                if sess.sub_conn_free and not sess.closing:
                    sess._spawn(self.broadcast_connections_free())
                    break

    async def broadcast_connections_free(self) -> None:
        pb = self.encode_connections_free()
        for sess in list(self._sessions):
            if sess.sub_conn_free and not sess.closing:
                await sess.send_packet(MSG_BLE_CONN_FREE_RESP, pb)

    async def _handle_client(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        peer = writer.get_extra_info("peername")
        peer_ip = str(peer[0]) if isinstance(peer, tuple) and peer else "unknown"
        peer_port = int(peer[1]) if isinstance(peer, tuple) and len(peer) > 1 else 0
        ip_count = self._clients_by_ip.get(peer_ip, 0)
        if len(self._sessions) >= self.max_clients or ip_count >= self.max_clients_per_ip:
            self.rejected_clients += 1
            _LOGGER.warning(
                "BLE proxy rejecting client %s:%d (active=%d/%d, peer=%d/%d)",
                peer_ip,
                peer_port,
                len(self._sessions),
                self.max_clients,
                ip_count,
                self.max_clients_per_ip,
            )
            with contextlib.suppress(Exception):
                writer.close()
                await asyncio.wait_for(writer.wait_closed(), timeout=1.0)
            return

        task = asyncio.current_task()
        if task is not None:
            self._client_tasks.add(task)
        sess = _ProxyClientSession(self, reader, writer)
        self._sessions.add(sess)
        self._clients_by_ip[peer_ip] = ip_count + 1
        connected_at = time.monotonic()
        _LOGGER.info(
            "BLE proxy client connected: %s:%d (active=%d/%d, encrypted=%s)",
            peer_ip,
            peer_port,
            len(self._sessions),
            self.max_clients,
            bool(self._noise_psk_bytes),
        )
        try:
            await sess.run()
        finally:
            self._sessions.discard(sess)
            rem = self._clients_by_ip.get(peer_ip, 1) - 1
            if rem <= 0:
                self._clients_by_ip.pop(peer_ip, None)
            else:
                self._clients_by_ip[peer_ip] = rem
            if task is not None:
                self._client_tasks.discard(task)
            _LOGGER.info(
                "BLE proxy client disconnected: %s:%d (duration=%.1fs, active=%d)",
                peer_ip,
                peer_port,
                time.monotonic() - connected_at,
                len(self._sessions),
            )

    async def start(self) -> int:
        if hasattr(self.backend, "set_adv_subscriber_check"):
            self.backend.set_adv_subscriber_check(self.has_adv_subscribers)
        await self.backend.start(
            on_raw_adv=self._on_raw_adv,
            on_gatt_notify=self._on_gatt_notify,
            on_peripheral_disconnect=self._on_peripheral_disconnect,
        )
        try:
            self._server = await asyncio.start_server(self._handle_client, self.host, self.port)
            self.bound_port = self._server.sockets[0].getsockname()[1]
            if self.advertise_mdns:
                mdns = EspHomeMdnsAdvertiser(name=self.name, port=self.bound_port, mac=self.backend.adapter_mac)
                if mdns.start(asyncio.get_running_loop()):
                    self._mdns = mdns
        except BaseException:
            await self.stop()
            raise
        _LOGGER.info(
            "ESPHome BLE Proxy server %r listening on %s:%d (encryption=%s, adv_tx=%s, mac=%s)",
            self.name,
            self.host,
            self.bound_port,
            "Noise NNpsk0" if self._noise_psk_bytes else "plaintext",
            self.backend.supports_adv_tx,
            self.backend.adapter_mac,
        )
        return self.bound_port

    async def stop(self) -> None:
        if self._mdns is not None:
            self._mdns.stop()
            self._mdns = None
        server = self._server
        self._server = None
        if server is not None:
            server.close()
        for sess in list(self._sessions):
            await sess.close()
        self._sessions.clear()
        pending_tasks = [t for t in list(self._client_tasks) if not t.done()]
        for task in pending_tasks:
            task.cancel()
        if pending_tasks:
            with contextlib.suppress(TimeoutError):
                await asyncio.wait_for(
                    asyncio.gather(*pending_tasks, return_exceptions=True),
                    timeout=2.0,
                )
        self._client_tasks.clear()
        if server is not None:
            if hasattr(server, "close_clients"):
                server.close_clients()
            try:
                await asyncio.wait_for(server.wait_closed(), timeout=3.0)
            except TimeoutError:
                if hasattr(server, "abort_clients"):
                    server.abort_clients()
        await self.backend.stop()


async def run_ble_proxy_server(
    *,
    host: str = "0.0.0.0",
    port: int = 6053,
    name: str = "",
    noise_psk: str = "",
    adapter: str = "",
    raw_hci_mode: str = "auto",
    tx_duration_ms: int = 120,
    advertise_mdns: bool = True,
    auto_generate_psk: bool = False,
    max_clients: int = 8,
    max_clients_per_ip: int = 4,
    stop_event: asyncio.Event | None = None,
) -> None:
    """Start `EspHomeProxyServer` with `BleakProxyBackend` and run until `stop_event`."""
    backend = BleakProxyBackend(
        adapter=adapter,
        raw_hci_mode=raw_hci_mode,
        tx_duration_ms=tx_duration_ms,
    )
    server = EspHomeProxyServer(
        backend,
        host=host,
        port=port,
        name=name,
        noise_psk=noise_psk,
        advertise_mdns=advertise_mdns,
        auto_generate_psk=auto_generate_psk,
        max_clients=max_clients,
        max_clients_per_ip=max_clients_per_ip,
    )
    await server.start()
    try:
        if stop_event is not None:
            await stop_event.wait()
        else:
            await asyncio.Future()
    finally:
        await server.stop()
