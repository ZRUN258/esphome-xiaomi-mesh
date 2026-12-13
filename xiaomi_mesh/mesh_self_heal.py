"""BLE Mesh switch factory-reset self-healing and pure-Python miIO LAN gateway RPC.

Detects accidentally factory-reset switches/relays, recovers them via local
PB-GATT (`0x1827`) or LAN Xiaomi BLE Mesh gateways (`miIO` UDP `:54321`),
re-binds new unicast addresses in-place without recreating entities, and
restores pre-reset Flex Mode (`凌动开关`) and default power-on state.
"""
from __future__ import annotations

import asyncio
import collections
import contextlib
import hashlib
import hmac
import ipaddress
import json
import logging
import re
import socket
import struct
import threading
import time
from collections.abc import Awaitable, Callable, Iterable, Mapping, Sequence
from dataclasses import dataclass
from typing import Any

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

try:
    from .mesh_crypto import normalize_mac
    from .miot_spec import MiotDeviceSpec
except ImportError:  # pragma: no cover - HACS bundled copy uses `_mesh_crypto` & `_miot_spec`
    from ._mesh_crypto import normalize_mac  # type: ignore[no-redef]
    from ._miot_spec import MiotDeviceSpec  # type: ignore[no-redef]

_LOGGER = logging.getLogger(__name__)

GATEWAY_BAD_TTL_S = 3600.0
HEAL_MAC_COOLDOWN_S = 60.0
_MAC_COOLDOWN_SCHEDULE_S: tuple[float, ...] = (60.0, 120.0, 300.0, 900.0, 1800.0)
_MAX_PB_GATT_RETRIES = 5
WATCHDOG_INTERVAL_S = 90.0
PENDING_WATCHDOG_INTERVAL_S = 25.0
MIIO_UDP_PORT = 54321

_MIIO_MAGIC = 0x2131
_HELLO_PACKET = b"\x21\x31\x00\x20" + (b"\xff" * 28)
_HEX32_RE = re.compile(r"^[0-9a-fA-F]{32}$")
_TRAILING_COMMA_RE = re.compile(r",\s*,")
_MIIO_UDP_LOCK = threading.Lock()
_MIIO_UDP_SEQ = (int(time.time()) % 100_000_000) + 100

_GATEWAY_MODEL_MARKERS: tuple[str, ...] = (
    ".router.",
    "router.rd08",
    "router.be",
    ".gateway.",
    ".wifispeaker.",
    ".soundbox.",
    "xiaomi.hub.",
)
_FLEX_PROP_TYPES: frozenset[str] = frozenset(
    {
        "flex-switch",
        "flex_switch",
        "flex-mode",
        "flex_mode",
        "inteligent-switch",
        "intelligent-switch",
        "lingdong",
    }
)
_POWER_ON_PROP_TYPES: frozenset[str] = frozenset(
    {
        "default-power-on-state",
        "default_power_on_state",
        "power-on-state",
        "power_on_state",
        "default",
    }
)
_UNSUPPORTED_ERR_CODES: frozenset[int] = frozenset({-32601, -10000, -4001, -4004})


def _next_miio_msg_id(step: int = 1) -> int:
    """Return a process-wide monotonic miIO UDP request ID."""
    global _MIIO_UDP_SEQ
    with _MIIO_UDP_LOCK:
        _MIIO_UDP_SEQ += max(1, int(step))
        if _MIIO_UDP_SEQ >= 2_000_000_000:
            _MIIO_UDP_SEQ = 100
        return _MIIO_UDP_SEQ

RpcFn = Callable[[str, str, str, Any, float], Awaitable[dict[str, Any]]]


class MiioRpcError(OSError):
    """Raised when a local miIO UDP `:54321` RPC request fails."""


def is_ble_mesh_gateway_model(model: str) -> bool:
    """Return True if *model* is a Xiaomi BLE Mesh capable router/gateway/hub."""
    m = str(model or "").strip().lower()
    if not m:
        return False
    return any(marker in m for marker in _GATEWAY_MODEL_MARKERS)


def is_valid_gateway_ip(ip: str) -> bool:
    """Validate a local LAN or loopback IPv4 address for miIO UDP `:54321` RPC."""
    s = str(ip or "").strip()
    if not s:
        return False
    try:
        addr = ipaddress.ip_address(s)
    except ValueError:
        return False
    return (
        addr.version == 4
        and (addr.is_private or addr.is_loopback)
        and not addr.is_multicast
        and not addr.is_unspecified
    )


def is_valid_miio_token(token: str) -> bool:
    """Validate a 32-hex miIO device token (rejecting all-zero/all-F placeholders)."""
    s = str(token or "").strip().lower()
    if not _HEX32_RE.fullmatch(s):
        return False
    if len(set(s)) == 1 and s[0] in ("0", "f"):
        return False
    return True


def normalize_gateway_list(raw: Any) -> list[dict[str, Any]]:
    """Normalize and deduplicate LAN Xiaomi Mesh gateway entries by IP/DID."""
    if not isinstance(raw, Iterable) or isinstance(raw, (str, bytes, Mapping)):
        return []
    out: list[dict[str, Any]] = []
    by_ip: dict[str, int] = {}
    by_did: dict[str, int] = {}
    for item in raw:
        if not isinstance(item, Mapping):
            continue
        ip = str(item.get("ip") or item.get("host") or "").strip()
        tok = str(item.get("token") or "").strip().lower()
        if not is_valid_gateway_ip(ip) or not is_valid_miio_token(tok):
            continue
        did = str(item.get("did") or "").strip()[:64]
        model = str(item.get("model") or "").strip()[:64]
        name = str(item.get("name") or model or ip).strip()[:64]
        rec = {
            "did": did,
            "name": name,
            "model": model,
            "ip": ip,
            "token": tok,
            "enabled": bool(item.get("enabled", True)),
        }
        idx = by_ip.get(ip)
        if idx is None and did:
            idx = by_did.get(did)
        if idx is not None:
            out[idx] = rec
            by_ip[ip] = idx
            if did:
                by_did[did] = idx
        else:
            idx = len(out)
            out.append(rec)
            by_ip[ip] = idx
            if did:
                by_did[did] = idx
    return out


def merge_gateway_lists(
    base: Iterable[Mapping[str, Any]],
    extra: Iterable[Mapping[str, Any]],
) -> list[dict[str, Any]]:
    """Merge existing and newly discovered/edited LAN gateway configs."""
    return normalize_gateway_list([*list(base or ()), *list(extra or ())])


def redact_gateway_list(gateways: Iterable[Mapping[str, Any]]) -> list[dict[str, Any]]:
    """Return secret-free gateway metadata (`has_token` only, never raw `token`)."""
    out: list[dict[str, Any]] = []
    for item in gateways or ():
        if not isinstance(item, Mapping):
            continue
        ip = str(item.get("ip") or item.get("host") or "").strip()
        if not ip:
            continue
        tok = str(item.get("token") or "").strip()
        out.append(
            {
                "did": str(item.get("did") or "").strip()[:64],
                "name": str(item.get("name") or item.get("model") or ip).strip()[:64],
                "model": str(item.get("model") or "").strip()[:64],
                "ip": ip,
                "enabled": bool(item.get("enabled", True)),
                "has_token": bool(item.get("has_token", False)) or is_valid_miio_token(tok),
            }
        )
    return out


def _pkcs7_pad(data: bytes) -> bytes:
    pad_len = 16 - (len(data) % 16)
    return data + bytes([pad_len]) * pad_len


def _pkcs7_unpad(data: bytes) -> bytes:
    if not data or len(data) % 16 != 0:
        raise MiioRpcError("invalid miIO padded response length")
    pad_len = data[-1]
    if pad_len < 1 or pad_len > 16 or data[-pad_len:] != bytes([pad_len]) * pad_len:
        raise MiioRpcError("invalid miIO PKCS7 padding")
    return data[:-pad_len]


def _derive_miio_key_iv(token_bytes: bytes) -> tuple[bytes, bytes]:
    key = hashlib.md5(token_bytes).digest()
    iv = hashlib.md5(key + token_bytes).digest()
    return key, iv


def _miio_roundtrip_once(
    ip: str,
    port: int,
    token_bytes: bytes,
    method: str,
    params: Any,
    msg_id: int,
    timeout: float,
) -> dict[str, Any]:
    key, iv = _derive_miio_key_iv(token_bytes)
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.settimeout(max(0.2, float(timeout)))
        sock.connect((ip, port))
        sock.send(_HELLO_PACKET)
        hello = sock.recv(4096)
        if len(hello) < 32 or struct.unpack_from(">H", hello, 0)[0] != _MIIO_MAGIC:
            raise MiioRpcError(f"invalid miIO HELLO reply from {ip}:{port}")
        device_id = hello[8:12]
        stamp = (struct.unpack_from(">I", hello, 12)[0] + 1) & 0xFFFFFFFF

        payload = json.dumps(
            {"id": msg_id, "method": method, "params": params},
            separators=(",", ":"),
            ensure_ascii=False,
        ).encode("utf-8") + b"\x00"
        encryptor = Cipher(algorithms.AES(key), modes.CBC(iv)).encryptor()
        ciphertext = encryptor.update(_pkcs7_pad(payload)) + encryptor.finalize()

        pkt_len = 32 + len(ciphertext)
        header = struct.pack(">HH4s4sI", _MIIO_MAGIC, pkt_len, b"\x00\x00\x00\x00", device_id, stamp)
        checksum = hashlib.md5(header + token_bytes + ciphertext).digest()
        sock.send(header + checksum + ciphertext)

        resp = sock.recv(65535)
        if len(resp) < 32:
            raise MiioRpcError(f"short miIO reply ({len(resp)} bytes) from {ip}:{port}")
        magic, resp_len = struct.unpack_from(">HH", resp, 0)
        if magic != _MIIO_MAGIC or resp_len < 32 or resp_len > len(resp):
            raise MiioRpcError(f"malformed miIO packet header from {ip}:{port}")
        expected_md5 = hashlib.md5(resp[:16] + token_bytes + resp[32:resp_len]).digest()
        if not hmac.compare_digest(resp[16:32], expected_md5):
            raise MiioRpcError(f"miIO checksum mismatch from {ip}:{port}")

        enc_body = resp[32:resp_len]
        if not enc_body:
            return {"id": msg_id, "result": {}}
        if len(enc_body) % 16 != 0:
            raise MiioRpcError(f"invalid miIO encrypted payload length ({len(enc_body)}) from {ip}:{port}")
        decryptor = Cipher(algorithms.AES(key), modes.CBC(iv)).decryptor()
        plain = _pkcs7_unpad(decryptor.update(enc_body) + decryptor.finalize())
        text = plain.rstrip(b"\x00").decode("utf-8", errors="replace").strip()
        if not text:
            return {"id": msg_id, "result": {}}
        text = _TRAILING_COMMA_RE.sub(",", text)
        parsed = json.loads(text)
        return parsed if isinstance(parsed, dict) else {"id": msg_id, "result": parsed}


def send_miio_rpc(
    ip: str,
    token: str,
    method: str,
    params: Any = None,
    *,
    port: int = MIIO_UDP_PORT,
    timeout: float = 4.0,
) -> dict[str, Any]:
    """Execute a synchronous local miIO v2 encrypted UDP RPC call with monotonic ID & retry."""
    if not is_valid_gateway_ip(ip):
        raise ValueError(f"invalid local gateway IPv4 address: {ip!r}")
    if not is_valid_miio_token(token):
        raise ValueError("invalid 32-hex miIO gateway token")
    token_bytes = bytes.fromhex(token.strip())
    msg_id = _next_miio_msg_id()
    eff_params = {} if params is None else params
    last_exc: Exception | None = None
    for attempt in range(2):
        try:
            reply = _miio_roundtrip_once(ip.strip(), int(port), token_bytes, method, eff_params, msg_id, timeout)
        except TimeoutError as exc:
            last_exc = exc
            msg_id = _next_miio_msg_id()
            if attempt == 0:
                time.sleep(0.12)
                continue
        except json.JSONDecodeError as exc:
            raise MiioRpcError(f"invalid miIO JSON reply from {ip}: {exc}") from exc
        else:
            err = reply.get("error") if isinstance(reply, Mapping) else None
            if attempt == 0 and isinstance(err, Mapping) and err.get("code") == -9999:
                msg_id = _next_miio_msg_id(100)
                time.sleep(0.05)
                continue
            return reply
    raise MiioRpcError(f"miIO RPC {method} to {ip}:{port} timed out: {last_exc}")


async def async_send_miio_rpc(
    ip: str,
    token: str,
    method: str,
    params: Any = None,
    *,
    port: int = MIIO_UDP_PORT,
    timeout: float = 4.0,
) -> dict[str, Any]:
    """Run local miIO v2 UDP RPC off the asyncio event loop."""
    return await asyncio.to_thread(
        send_miio_rpc,
        ip,
        token,
        method,
        params,
        port=port,
        timeout=timeout,
    )


def is_unsupported_miio_error(reply: Mapping[str, Any] | None) -> bool:
    """Return True when a miIO reply indicates the gateway lacks `miot_scan_device`."""
    if not isinstance(reply, Mapping):
        return False
    err = reply.get("error")
    if not isinstance(err, Mapping):
        return False
    with contextlib.suppress(TypeError, ValueError):
        if int(err.get("code")) in _UNSUPPORTED_ERR_CODES:  # type: ignore[arg-type]
            return True
    msg = str(err.get("message") or "").lower()
    return "method not found" in msg or "not support" in msg or "unknown method" in msg


def find_switch_flex_prop(
    spec: MiotDeviceSpec | None,
    model: str = "",
) -> tuple[int, int, Any] | None:
    """Locate the writable Flex Mode (`凌动开关`) property as `(siid, piid, enable_val)`."""
    is_switch = False
    if spec is not None:
        dtype = str(getattr(spec, "device_type", "") or "").lower()
        switches = getattr(spec, "switch_siids", ()) or ()
        is_switch = ("switch" in dtype or "relay" in dtype or bool(switches)) and "remote" not in dtype
    if not is_switch and model:
        ml = model.strip().lower()
        is_switch = (".switch." in ml or ".relay." in ml) and ".remote." not in ml
    if not is_switch or spec is None:
        return None

    props = getattr(spec, "properties", None)
    if not isinstance(props, Mapping):
        return None

    for prop in props.values():
        if not getattr(prop, "writable", False):
            continue
        siid = int(prop.siid)
        piid = int(prop.piid)
        ptype = str(getattr(prop, "prop_type", "") or getattr(prop, "type", "") or "").strip().lower()
        pname = str(getattr(prop, "name", "") or getattr(prop, "description", "") or "").strip().lower()
        fmt = str(getattr(prop, "fmt", "") or getattr(prop, "format", "") or "").strip().lower()
        vlist = tuple(getattr(prop, "value_list", ()) or ())

        if ptype in _FLEX_PROP_TYPES or any(
            k in pname for k in ("灵动", "凌动", "flex switch", "flex-switch", "inteligent switch", "intelligent switch")
        ):
            if fmt == "bool":
                return (siid, piid, True)
            for opt_val, raw_lbl in vlist:
                lbl = str(raw_lbl or "").strip().lower()
                if any(k in lbl for k in ("开", "启", "灵动", "凌动", "enable", "on", "flex")) and not any(
                    k in lbl for k in ("关", "禁", "普通", "off", "disable")
                ):
                    return (siid, piid, opt_val)
            return (siid, piid, 1)

        if ptype in {"mode", "switch-mode", "button-mode"} and vlist:
            for opt_val, raw_lbl in vlist:
                lbl = str(raw_lbl or "").strip().lower()
                if any(k in lbl for k in ("灵动", "凌动", "flex")):
                    return (siid, piid, opt_val)
    return None


def is_flex_value_enabled(val: Any, enable_val: Any = None) -> bool:
    """Return True if *val* enables Flex Mode (`凌动开关`) for a device."""
    if val is None:
        return False
    if isinstance(enable_val, bool):
        if isinstance(val, bool):
            return val is enable_val
        if isinstance(val, (int, float)):
            return bool(int(val)) is enable_val
        return False
    if isinstance(enable_val, int):
        if isinstance(val, bool):
            return enable_val == 1 and val is True
        if isinstance(val, (int, float)):
            return int(val) == enable_val
        return False
    if isinstance(val, bool):
        return val is True
    if isinstance(val, (int, float)):
        return int(val) > 0
    return str(val).strip().lower() in ("1", "true", "on", "flex")


def find_default_power_on_prop(spec: MiotDeviceSpec | None) -> tuple[int, int] | None:
    """Locate the primary writable `default-power-on-state` / `default` property `(siid, piid)`."""
    if spec is None:
        return None
    props = getattr(spec, "properties", None)
    if not isinstance(props, Mapping):
        return None
    for prop in sorted(props.values(), key=lambda p: (int(p.siid), int(p.piid))):
        if not getattr(prop, "writable", False):
            continue
        ptype = str(getattr(prop, "prop_type", "") or getattr(prop, "type", "") or "").strip().lower()
        pname = str(getattr(prop, "name", "") or getattr(prop, "description", "") or "").strip().lower()
        if ptype in _POWER_ON_PROP_TYPES or any(
            k in pname for k in ("power on state", "power-on state", "上电", "通电状态")
        ):
            return (int(prop.siid), int(prop.piid))
    return None


def update_device_restore_prefs(
    spec: MiotDeviceSpec | None,
    last_values: Mapping[tuple[int, int], Any] | None,
    *,
    model: str = "",
    prev_prefs: Mapping[str, Any] | None = None,
    frozen: bool = False,
) -> dict[str, Any]:
    """Compute persisted pre-reset restore preferences without overwriting while *frozen*."""
    out: dict[str, Any] = dict(prev_prefs) if isinstance(prev_prefs, Mapping) else {}
    if frozen:
        return out
    vals = last_values if isinstance(last_values, Mapping) else {}
    flex_hit = find_switch_flex_prop(spec, model)
    if flex_hit is not None:
        f_siid, f_piid, f_en = flex_hit
        out["flex_siid"] = int(f_siid)
        out["flex_piid"] = int(f_piid)
        out["flex_enable_val"] = f_en
        if (f_siid, f_piid) in vals:
            out["flex_enabled"] = is_flex_value_enabled(vals[(f_siid, f_piid)], f_en)
    pon_hit = find_default_power_on_prop(spec)
    if pon_hit is not None:
        p_siid, p_piid = pon_hit
        out["power_on_siid"] = int(p_siid)
        out["power_on_piid"] = int(p_piid)
        if (p_siid, p_piid) in vals and vals[(p_siid, p_piid)] is not None:
            raw_pon = vals[(p_siid, p_piid)]
            if isinstance(raw_pon, (bool, int, float, str)):
                out["power_on_val"] = raw_pon
    return out


def build_restore_writes(
    prefs: Mapping[str, Any] | None,
    spec: MiotDeviceSpec | None = None,
    model: str = "",
) -> list[tuple[int, int, Any]]:
    """Build ordered `(siid, piid, value)` property writes to restore after reset recovery."""
    if not isinstance(prefs, Mapping):
        return []
    writes: list[tuple[int, int, Any]] = []
    seen_keys: set[tuple[int, int]] = set()

    if prefs.get("flex_enabled"):
        f_siid = prefs.get("flex_siid")
        f_piid = prefs.get("flex_piid")
        f_val = prefs.get("flex_enable_val")
        if f_siid is None or f_piid is None or f_val is None:
            hit = find_switch_flex_prop(spec, model)
            if hit is not None:
                f_siid, f_piid, f_val = hit
        if isinstance(f_siid, int) and isinstance(f_piid, int) and f_siid > 0 and f_piid > 0 and f_val is not None:
            key = (f_siid, f_piid)
            writes.append((f_siid, f_piid, f_val))
            seen_keys.add(key)

    p_siid = prefs.get("power_on_siid")
    p_piid = prefs.get("power_on_piid")
    p_val = prefs.get("power_on_val")
    if p_val is not None and (p_siid is None or p_piid is None):
        pon_hit = find_default_power_on_prop(spec)
        if pon_hit is not None:
            p_siid, p_piid = pon_hit
    if isinstance(p_siid, int) and isinstance(p_piid, int) and p_siid > 0 and p_piid > 0 and p_val is not None:
        key = (p_siid, p_piid)
        if key not in seen_keys:
            writes.append((p_siid, p_piid, p_val))
    return writes


@dataclass(slots=True)
class GatewayScanHit:
    """Single unprovisioned `miIO.miot_scan_device` observation from a LAN gateway."""

    gw_did: str
    gw_name: str
    gw_ip: str
    gw_token: str
    scan_did: str
    pdid: int
    raw_mac: str
    norm_mac: str
    rssi: int


class MeshSelfHealCoordinator:
    """Coordinates frozen switch snapshots, LAN gateway `miot_scan_device`/`miot_bind_device`, and history."""

    __slots__ = (
        "_bad_gateways",
        "_cooldown_by_mac",
        "_cooldown_step_by_mac",
        "_frozen_prefs",
        "_lock",
        "_max_rescans",
        "_pb_attempts_by_mac",
        "_rescan_delay_s",
        "_rpc_fn",
        "_warn_cache",
        "history",
    )

    def __init__(
        self,
        *,
        rpc_fn: RpcFn | None = None,
        rescan_delay_s: float = 2.0,
        max_rescans: int = 1,
    ) -> None:
        self._rpc_fn: RpcFn = rpc_fn or _default_async_rpc
        self._rescan_delay_s = max(0.0, float(rescan_delay_s))
        self._max_rescans = max(0, int(max_rescans))
        self._bad_gateways: dict[str, float] = {}
        self._cooldown_by_mac: dict[str, float] = {}
        self._cooldown_step_by_mac: dict[str, int] = {}
        self._pb_attempts_by_mac: dict[str, int] = {}
        self._warn_cache: dict[str, str] = {}
        self._frozen_prefs: collections.OrderedDict[str, dict[str, Any]] = collections.OrderedDict()
        self._lock = asyncio.Lock()
        self.history: collections.deque[dict[str, Any]] = collections.deque(maxlen=20)

    def _cooldown_duration_for(self, mac: str) -> float:
        step = self._cooldown_step_by_mac.get(mac, 0)
        idx = max(0, min(len(_MAC_COOLDOWN_SCHEDULE_S) - 1, step))
        return _MAC_COOLDOWN_SCHEDULE_S[idx]

    def can_attempt_mac(
        self,
        mac: str,
        *,
        kind: str = "gw",
        force: bool = False,
        now: float | None = None,
    ) -> bool:
        """Return True if *mac* is not cooling down (and under PB-GATT retry cap when `kind == 'pb'`)."""
        norm = normalize_mac(mac) if mac else ""
        if not norm or force:
            return True
        if kind == "pb" and self._pb_attempts_by_mac.get(norm, 0) >= _MAX_PB_GATT_RETRIES:
            return False
        last = self._cooldown_by_mac.get(norm)
        if last is None:
            return True
        cur = time.monotonic() if now is None else float(now)
        return (cur - last) >= self._cooldown_duration_for(norm)

    def record_mac_attempt(self, mac: str, *, kind: str = "gw", now: float | None = None) -> None:
        """Record a gateway or PB-GATT self-heal attempt and advance escalating cooldown."""
        norm = normalize_mac(mac) if mac else ""
        if not norm:
            return
        cur = time.monotonic() if now is None else float(now)
        self._cooldown_by_mac[norm] = cur
        prev_step = self._cooldown_step_by_mac.get(norm, -1)
        self._cooldown_step_by_mac[norm] = min(len(_MAC_COOLDOWN_SCHEDULE_S) - 1, prev_step + 1)
        if kind == "pb":
            self._pb_attempts_by_mac[norm] = self._pb_attempts_by_mac.get(norm, 0) + 1

    def reset_mac_backoff(self, mac: str) -> None:
        """Clear cooldown and retry counters when a fresh reset beacon arrives or recovery completes."""
        norm = normalize_mac(mac) if mac else ""
        if not norm:
            return
        self._cooldown_by_mac.pop(norm, None)
        self._cooldown_step_by_mac.pop(norm, None)
        self._pb_attempts_by_mac.pop(norm, None)

    def warn_once_per_change(self, key: str, state: str, log_fn: Callable[[], None]) -> None:
        """Invoke *log_fn* only when *state* changes for *key* to avoid watchdog log spam."""
        if self._warn_cache.get(key) == state:
            return
        self._warn_cache[key] = state
        if len(self._warn_cache) > 256:
            self._warn_cache.pop(next(iter(self._warn_cache)))
        log_fn()

    def freeze_device_prefs(self, did: str, prefs: Mapping[str, Any] | None) -> dict[str, Any]:
        """Freeze a device's pre-reset settings snapshot so post-reset defaults cannot overwrite it."""
        if not did:
            return {}
        existing = self._frozen_prefs.get(did)
        if existing is not None:
            self._frozen_prefs.move_to_end(did)
            return dict(existing)
        snap = dict(prefs) if isinstance(prefs, Mapping) else {}
        self._frozen_prefs[did] = snap
        self._frozen_prefs.move_to_end(did)
        while len(self._frozen_prefs) > 128:
            self._frozen_prefs.popitem(last=False)
        return dict(snap)

    def has_pending_restore(self, did: str) -> bool:
        """Return True if *did* holds a frozen pre-reset settings snapshot."""
        return did in self._frozen_prefs

    def peek_frozen_prefs(self, did: str) -> dict[str, Any] | None:
        """Inspect frozen pre-reset preferences without removing them."""
        snap = self._frozen_prefs.get(did)
        return dict(snap) if snap is not None else None

    def pop_frozen_prefs(self, did: str) -> dict[str, Any] | None:
        """Consume and return frozen pre-reset preferences for *did*."""
        snap = self._frozen_prefs.pop(did, None)
        return dict(snap) if snap is not None else None

    def forget_device(self, *, did: str = "", mac: str = "") -> None:
        """Clear frozen restore snapshot and bind cooldown for a removed device."""
        if did:
            self._frozen_prefs.pop(did, None)
        norm = normalize_mac(mac) if mac else ""
        if norm:
            self.reset_mac_backoff(norm)
            for wk in [k for k in self._warn_cache if norm in k]:
                self._warn_cache.pop(wk, None)

    def export_state(self) -> dict[str, Any]:
        """Serialize secret-free frozen prefs and bounded recovery history for restart persistence."""
        return {
            "frozen_prefs": {str(k): dict(v) for k, v in self._frozen_prefs.items() if k},
            "history": [dict(item) for item in self.history],
        }

    def import_state(self, data: Mapping[str, Any] | None) -> None:
        """Restore frozen prefs and recovery history from persisted storage."""
        if not isinstance(data, Mapping):
            return
        raw_fp = data.get("frozen_prefs")
        if isinstance(raw_fp, Mapping):
            for k, v in raw_fp.items():
                ks = str(k or "").strip()
                if ks and isinstance(v, Mapping):
                    self.freeze_device_prefs(ks, v)
        raw_hist = data.get("history")
        if isinstance(raw_hist, list):
            self.history.clear()
            for item in raw_hist[-20:]:
                if isinstance(item, Mapping):
                    self.history.append(dict(item))

    def record_recovery(
        self,
        *,
        did: str,
        mac: str,
        name: str,
        path: str,
        gateway: str = "",
        old_pri: int = 0,
        new_pri: int = 0,
        restored_flex: bool = False,
        restored_power_on: bool = False,
    ) -> dict[str, Any]:
        """Append a secret-free recovery record to the bounded ring buffer."""
        entry: dict[str, Any] = {
            "ts": int(time.time()),
            "did": str(did),
            "mac": normalize_mac(mac) or str(mac),
            "name": str(name),
            "path": str(path),
            "gateway": str(gateway),
            "old_pri": int(old_pri or 0),
            "new_pri": int(new_pri or 0),
            "restored_flex": bool(restored_flex),
            "restored_power_on": bool(restored_power_on),
        }
        self.history.append(entry)
        return entry

    async def _scan_once(
        self,
        gateways: list[dict[str, Any]],
        known_macs: set[str],
        now: float,
    ) -> dict[str, list[GatewayScanHit]]:
        async def _probe_one(gw: dict[str, Any]) -> tuple[dict[str, Any], dict[str, Any] | None]:
            try:
                reply = await self._rpc_fn(
                    gw["ip"],
                    gw["token"],
                    "miIO.miot_scan_device",
                    {"connect_type": 16, "rssi_threshold": -95, "time_offset": 180, "limit_num": 16},
                    5.0,
                )
                return gw, reply if isinstance(reply, dict) else None
            except Exception as exc:
                _LOGGER.debug("miIO scan to %s failed: %s", gw["ip"], exc)
                return gw, None

        results = await asyncio.gather(*(_probe_one(g) for g in gateways))
        hits_by_mac: dict[str, list[GatewayScanHit]] = {}
        for gw, reply in results:
            if reply is None:
                continue
            if is_unsupported_miio_error(reply):
                self._bad_gateways[gw["ip"]] = time.monotonic()
                continue
            rows = reply.get("result")
            if isinstance(rows, dict):
                rows = rows.get("list") or rows.get("devices") or []
            if not isinstance(rows, list):
                continue
            for row in rows:
                if not isinstance(row, Mapping):
                    continue
                raw_mac = str(row.get("mac") or "").strip()
                norm_mac = normalize_mac(raw_mac)
                if not norm_mac or norm_mac not in known_macs:
                    continue
                scan_did = str(row.get("did") or "").strip()
                if not scan_did:
                    continue
                with contextlib.suppress(TypeError, ValueError):
                    pdid = int(row.get("pdid") or 0)
                    rssi = int(row.get("rssi") if row.get("rssi") is not None else -99)
                    hits_by_mac.setdefault(norm_mac, []).append(
                        GatewayScanHit(
                            gw_did=gw.get("did", ""),
                            gw_name=gw.get("name", gw["ip"]),
                            gw_ip=gw["ip"],
                            gw_token=gw["token"],
                            scan_did=scan_did,
                            pdid=pdid,
                            raw_mac=raw_mac or norm_mac,
                            norm_mac=norm_mac,
                            rssi=rssi,
                        )
                    )
        for hits in hits_by_mac.values():
            hits.sort(key=lambda h: h.rssi, reverse=True)
        return hits_by_mac

    async def async_scan_and_bind(
        self,
        gateways: Sequence[Mapping[str, Any]],
        known_by_mac: Mapping[str, Any],
        *,
        target_mac: str = "",
        force: bool = False,
    ) -> dict[str, Any]:
        """Scan eligible LAN Xiaomi gateways and re-bind reset known Mesh devices."""
        async with self._lock:
            now = time.monotonic()
            if force:
                self._bad_gateways.clear()
            else:
                for bg_ip in [k for k, ts in self._bad_gateways.items() if (now - ts) >= GATEWAY_BAD_TTL_S]:
                    self._bad_gateways.pop(bg_ip, None)
            max_cd = _MAC_COOLDOWN_SCHEDULE_S[-1]
            for cd_mac in [k for k, ts in self._cooldown_by_mac.items() if (now - ts) >= max_cd]:
                self._cooldown_by_mac.pop(cd_mac, None)
                self._cooldown_step_by_mac.pop(cd_mac, None)
            eligible_gws = [
                gw
                for gw in normalize_gateway_list(gateways)
                if gw.get("enabled", True)
                and (force or (now - self._bad_gateways.get(gw["ip"], -99999.0)) >= GATEWAY_BAD_TTL_S)
            ]
            norm_target = normalize_mac(target_mac) if target_mac else ""
            norm_known: dict[str, Any] = {}
            for raw_k, dev in known_by_mac.items():
                mk = normalize_mac(raw_k)
                if mk:
                    norm_known[mk] = dev
            if not eligible_gws or not norm_known:
                return {
                    "ok": bool(eligible_gws),
                    "scanned_gateways": len(eligible_gws),
                    "matched_macs": [],
                    "bound": [],
                }

            hits_by_mac = await self._scan_once(eligible_gws, set(norm_known.keys()), now)
            if norm_target and norm_target in norm_known and norm_target not in hits_by_mac:
                for _ in range(self._max_rescans):
                    if self._rescan_delay_s > 0:
                        await asyncio.sleep(self._rescan_delay_s)
                    hits_by_mac = await self._scan_once(eligible_gws, set(norm_known.keys()), now)
                    if norm_target in hits_by_mac:
                        break

            bound: list[dict[str, Any]] = []
            for mac, hits in hits_by_mac.items():
                if not hits:
                    continue
                cur_now = time.monotonic()
                if not self.can_attempt_mac(mac, kind="gw", force=force, now=cur_now):
                    continue
                chosen: GatewayScanHit | None = None
                for cand in hits[:2]:
                    try:
                        bind_reply = await self._rpc_fn(
                            cand.gw_ip,
                            cand.gw_token,
                            "miIO.miot_bind_device",
                            {
                                "connect_type": 16,
                                "list": [{"did": cand.scan_did, "mac": cand.raw_mac, "pdid": cand.pdid}],
                            },
                            12.0,
                        )
                    except Exception as exc:
                        _LOGGER.debug("miIO bind to %s via %s failed: %s", mac, cand.gw_ip, exc)
                        continue
                    if isinstance(bind_reply, Mapping) and not bind_reply.get("error"):
                        res_obj = bind_reply.get("result")
                        unknown_raw = res_obj.get("unknown_dev") if isinstance(res_obj, Mapping) else None
                        unknown_set = (
                            {str(x).strip() for x in unknown_raw if str(x).strip()}
                            if isinstance(unknown_raw, (list, tuple, set))
                            else set()
                        )
                        if cand.scan_did in unknown_set:
                            _LOGGER.debug(
                                "Gateway %s returned unknown_dev for %s (%s); skipping",
                                cand.gw_ip,
                                cand.scan_did,
                                mac,
                            )
                            continue
                        chosen = cand
                        break
                self.record_mac_attempt(mac, kind="gw")
                if chosen is None:
                    continue
                dev_obj = norm_known.get(mac)
                dev_did = str(getattr(dev_obj, "did", "") or (dev_obj.get("did") if isinstance(dev_obj, Mapping) else "") or "")
                bound.append(
                    {
                        "mac": mac,
                        "did": dev_did,
                        "scan_did": chosen.scan_did,
                        "pdid": chosen.pdid,
                        "rssi": chosen.rssi,
                        "gateway_did": chosen.gw_did,
                        "gateway_ip": chosen.gw_ip,
                        "gateway_name": chosen.gw_name,
                    }
                )
            return {
                "ok": True,
                "scanned_gateways": len(eligible_gws),
                "matched_macs": sorted(hits_by_mac.keys()),
                "bound": bound,
            }


def maybe_update_restore_prefs(dev: Any, self_healer: MeshSelfHealCoordinator) -> bool:
    """Update *dev.restore_prefs* from live *last_values* when the device is healthy and not pending restore."""
    if dev is None or dev.factory_reset_pending or dev.is_group or self_healer.has_pending_restore(dev.did):
        return False
    merged = update_device_restore_prefs(
        dev.spec,
        dev.last_values,
        model=dev.model,
        prev_prefs=dev.restore_prefs,
        frozen=False,
    )
    if merged == dev.restore_prefs:
        return False
    dev.restore_prefs = merged
    return True


async def _default_async_rpc(
    ip: str,
    token: str,
    method: str,
    params: Any,
    timeout: float,
) -> dict[str, Any]:
    return await async_send_miio_rpc(ip, token, method, params, timeout=timeout)


__all__ = [
    "GATEWAY_BAD_TTL_S",
    "HEAL_MAC_COOLDOWN_S",
    "MIIO_UDP_PORT",
    "WATCHDOG_INTERVAL_S",
    "GatewayScanHit",
    "MeshSelfHealCoordinator",
    "MiioRpcError",
    "async_send_miio_rpc",
    "build_restore_writes",
    "find_default_power_on_prop",
    "find_switch_flex_prop",
    "is_ble_mesh_gateway_model",
    "is_flex_value_enabled",
    "is_unsupported_miio_error",
    "is_valid_gateway_ip",
    "is_valid_miio_token",
    "maybe_update_restore_prefs",
    "merge_gateway_lists",
    "normalize_gateway_list",
    "redact_gateway_list",
    "send_miio_rpc",
    "update_device_restore_prefs",
]
