"""Atomic 0600 configuration, key management, and Mesh/MiBeacon importer.

Supports three clean ways to obtain Xiaomi BLE Mesh & MiBeacon keys:
  1. Import from existing Xiaomi Hub / Xiaomi Gateway 3 / XiaomiHub JSON dump
     (`primary_netkey`, `ctl_appkey`, `iv_index`, `devices`, `bindkeys`).
  2. Manual paste of `NetKey` + `AppKey` + unicast addresses or MiBeacon `bindkey`s.
  3. Zero-cloud standalone mode: generate a fresh local random `NetKey` + `AppKey`
     (ideal for pure local Mesh networks with zero cloud dependency).

Security invariants:
  - Bounded `O_NOFOLLOW` JSON reads (`<= 256 KiB`).
  - Atomic `0600` config persistence (`tempfile.mkstemp` + `fsync` + `os.replace`).
  - Public API snapshots always redact `net_key`, `app_key`, `noise_psk`,
    `beaconkey`, and MQTT `password` (`has_*` booleans instead of raw secrets).
"""
from __future__ import annotations

import contextlib
import json
import logging
import os
import re
import secrets
import stat
import tempfile
import threading
import time
from collections.abc import Iterable
from pathlib import Path
from typing import Any

from .mesh_crypto import (
    MeshDevice,
    find_device_routing_conflicts,
    generate_local_mesh_keys,
    is_group_address,
    normalize_mac,
    parse_mesh_address,
    validate_device_unicast_span,
)
from .mesh_self_heal import (
    is_valid_gateway_ip,
    is_valid_miio_token,
    merge_gateway_lists,
    normalize_gateway_list,
    redact_gateway_list,
)
from ._native_loader import load_native
from .mibeacon import is_placeholder_beaconkey

_LOGGER = logging.getLogger(__name__)
_NATIVE_ATOMIC_WRITE = getattr(load_native(), "atomic_write_if_changed", None)
_MAX_CONFIG_BYTES = 256 * 1024
_MAX_SEQ_JOURNAL_BYTES = 4096


class SeqJournalCorruptError(OSError):
    """Raised when the dedicated `.seq.json` journal exists on disk but is corrupt or unreadable."""


def _read_seq_journal_strict(path: Path, max_bytes: int = _MAX_SEQ_JOURNAL_BYTES) -> tuple[str, dict[str, int] | None, str]:
    """Read and validate `.seq.json` fail-closed: distinguish missing vs corrupt."""
    flags = os.O_RDONLY | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(path, flags)
    except FileNotFoundError:
        return "missing", None, ""
    except OSError as exc:
        return "corrupt", None, f"open failed: {exc}"

    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            return "corrupt", None, "not a regular file"
        if st.st_size <= 0 or st.st_size > max_bytes:
            return "corrupt", None, f"invalid size {st.st_size}"
        chunks: list[bytes] = []
        total = 0
        while total <= max_bytes:
            chunk = os.read(fd, (max_bytes + 1) - total)
            if not chunk:
                break
            chunks.append(chunk)
            total += len(chunk)
        if total > max_bytes:
            return "corrupt", None, "exceeded size cap"
        raw = b"".join(chunks)
    except OSError as exc:
        return "corrupt", None, f"read failed: {exc}"
    finally:
        with contextlib.suppress(OSError):
            os.close(fd)

    try:
        parsed = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        return "corrupt", None, f"invalid JSON: {exc}"
    if not isinstance(parsed, dict):
        return "corrupt", None, "journal root must be a JSON object"
    s_iv = parsed.get("iv_index")
    s_seq = parsed.get("seq")
    if (
        isinstance(s_iv, bool)
        or not isinstance(s_iv, int)
        or isinstance(s_seq, bool)
        or not isinstance(s_seq, int)
        or not (0 <= s_iv <= 0xFFFFFFFF)
        or not (1 <= s_seq <= 0xFFFFFF)
    ):
        return "corrupt", None, "invalid seq/iv_index field"
    return "ok", {"seq": int(s_seq), "iv_index": int(s_iv)}, ""
_HEX8_RE = re.compile(r"^[0-9a-fA-F]{8}$")
_HEX32_RE = re.compile(r"^[0-9a-fA-F]{32}$")
_HEX24_OR_32_RE = re.compile(r"^[0-9a-fA-F]{24}$|^[0-9a-fA-F]{32}$")
VALID_CATEGORIES = frozenset(
    {"switch", "plug", "light", "dimmer", "cct_light", "rgb_light", "sensor", "curtain", "climate"}
)
_VALID_PROTOS = frozenset({"auto", "sig", "miot"})
_ZERO_ADDR_STRS = frozenset({"0", "0x0", "0x00", "0x000", "0x0000"})


def default_config() -> dict:
    return {
        "proxies": [],
        "local_ble": {
            "enabled": True,
            "adapter": "",
        },
        "mesh": {
            "net_key": "",
            "app_key": "",
            "iv_index": 0,
            "unicast_address": 1,
            "seq": 1,
            "auto_assign_room": True,
            "auto_self_heal": True,
            "devices": [],
        },
        "mesh_gateways": [],
        "mibeacon": {
            "auto_discover_ble": False,
            "suppressed_macs": [],
            "devices": [],
        },
        "mqtt": {
            "enabled": False,
            "host": "",
            "port": 1883,
            "tls": False,
            "username": "",
            "password": "",
            "discovery_prefix": "homeassistant",
            "topic_prefix": "esphome_xiaomi_mesh",
        },
        "web": {
            "host": "127.0.0.1",
            "port": 18090,
            "auth_token": "",
        },
    }


def _read_json_capped(path: Path, max_bytes: int = _MAX_CONFIG_BYTES) -> dict | None:
    flags = (
        os.O_RDONLY
        | getattr(os, "O_CLOEXEC", 0)
        | getattr(os, "O_NOFOLLOW", 0)
    )
    try:
        fd = os.open(path, flags)
    except OSError:
        return None
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            return None
        chunks: list[bytes] = []
        total = 0
        limit = max_bytes + 1
        while total < limit:
            part = os.read(fd, limit - total)
            if not part:
                break
            chunks.append(part)
            total += len(part)
        raw = chunks[0] if len(chunks) == 1 else b"".join(chunks)
    except OSError:
        return None
    finally:
        with contextlib.suppress(OSError):
            os.close(fd)
    if not raw or len(raw) > max_bytes:
        return None
    try:
        obj = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError, RecursionError):
        return None
    return obj if isinstance(obj, dict) else None


def _serialize_json_bytes(
    payload: Any,
    *,
    indent: int | None = 2,
    ensure_ascii: bool = False,
    sort_keys: bool = True,
    separators: tuple[str, str] | None = None,
) -> bytes:
    text = json.dumps(
        payload,
        indent=indent,
        ensure_ascii=ensure_ascii,
        sort_keys=sort_keys,
        separators=separators,
    )
    return (text + "\n").encode("utf-8")


def _matches_existing_nofollow(
    path: Path,
    raw: bytes,
    *,
    mode: int,
    fsync: bool,
) -> bool:
    """Return True if regular non-symlink `path` already has identical bytes (applying fchmod/fsync on open fd)."""
    expected_len = len(raw)
    if expected_len > 1024 * 1024:
        return False
    flags = (
        os.O_RDONLY
        | getattr(os, "O_CLOEXEC", 0)
        | getattr(os, "O_NOFOLLOW", 0)
    )
    fd: int | None = None
    try:
        fd = os.open(path, flags)
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_size != expected_len:
            return False
        if expected_len == 0:
            existing = b""
        else:
            chunks: list[bytes] = []
            rem = expected_len
            while rem > 0:
                part = os.read(fd, rem)
                if not part:
                    break
                chunks.append(part)
                rem -= len(part)
            if rem != 0:
                return False
            existing = chunks[0] if len(chunks) == 1 else b"".join(chunks)
        if os.read(fd, 1):
            return False
        if existing != raw:
            return False
        if (st.st_mode & 0o777) != (mode & 0o777):
            with contextlib.suppress(OSError, AttributeError):
                os.fchmod(fd, mode)
        if fsync:
            with contextlib.suppress(OSError):
                os.fsync(fd)
        return True
    except OSError:
        return False
    finally:
        if fd is not None:
            with contextlib.suppress(OSError):
                os.close(fd)


def _atomic_write_bytes(
    path: str | os.PathLike[str],
    raw: bytes,
    *,
    mode: int = 0o600,
    fsync: bool = True,
) -> Path:
    target = Path(path)
    try:
        st = os.lstat(target)
    except FileNotFoundError:
        st = None
    if st is not None and stat.S_ISLNK(st.st_mode):
        raise OSError(f"refusing to write symlink: {target.name}")
    if (
        _NATIVE_ATOMIC_WRITE is not None
        and getattr(os.fsync, "__module__", "") in ("posix", "nt")
        and getattr(os.replace, "__module__", "") in ("posix", "nt")
    ):
        _NATIVE_ATOMIC_WRITE(os.fspath(target), bytes(raw), int(mode), bool(fsync))
        return target
    if st is not None and stat.S_ISREG(st.st_mode) and st.st_size == len(raw):
        if _matches_existing_nofollow(target, raw, mode=mode, fsync=fsync):
            return target
    if st is None:
        target.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(prefix=f".{target.name}-", suffix=".tmp", dir=str(target.parent))
    fd_open = True
    try:
        with contextlib.suppress(OSError, AttributeError):
            os.fchmod(fd, mode)
        mv = memoryview(raw)
        try:
            written = 0
            total = len(raw)
            while written < total:
                n = os.write(fd, mv[written:])
                if n <= 0:
                    raise OSError(f"short write on {tmp}")
                written += n
        finally:
            mv.release()
        if fsync:
            os.fsync(fd)
        fd_open = False
        os.close(fd)
        os.replace(tmp, target)
    except BaseException:
        if fd_open:
            with contextlib.suppress(OSError):
                os.close(fd)
        with contextlib.suppress(OSError):
            os.unlink(tmp)
        raise
    if fsync:
        with contextlib.suppress(OSError):
            dir_fd = os.open(target.parent, os.O_RDONLY)
            try:
                os.fsync(dir_fd)
            finally:
                os.close(dir_fd)
    return target


def atomic_write_json(
    path: str | os.PathLike[str],
    payload: Any,
    *,
    mode: int = 0o600,
    indent: int | None = 2,
    ensure_ascii: bool = False,
    sort_keys: bool = True,
    fsync: bool = True,
    separators: tuple[str, str] | None = None,
) -> Path:
    """Atomically write *payload* as UTF-8 JSON (`0o600` temp file + `fsync` + `os.replace`)."""
    raw = _serialize_json_bytes(
        payload,
        indent=indent,
        ensure_ascii=ensure_ascii,
        sort_keys=sort_keys,
        separators=separators,
    )
    return _atomic_write_bytes(path, raw, mode=mode, fsync=fsync)


def _clamp_ele_num(val: object, default: int = 1) -> int:
    if val is None or (isinstance(val, str) and not val.strip()):
        return max(1, min(16, default))
    return max(1, min(16, int(val)))  # type: ignore[arg-type]


def _safe_nonneg_int(val: object, default: int = 0) -> int:
    if val is None or isinstance(val, bool):
        return default
    if isinstance(val, int):
        return max(0, val)
    if isinstance(val, str):
        s = val.strip()
        if s.isdigit():
            return max(0, int(s))
    return default


def _norm_split_names(raw: object) -> dict[str, str]:
    if not isinstance(raw, dict):
        return {}
    out: dict[str, str] = {}
    for k, v in raw.items():
        ks = str(k).strip()
        vs = str(v or "").strip()[:64]
        if ks.isdigit() and int(ks) >= 1 and vs:
            out[str(int(ks))] = vs
    return out


def _norm_restore_prefs(raw: object) -> dict[str, Any]:
    if not isinstance(raw, dict):
        return {}
    allowed = (
        "flex_siid",
        "flex_piid",
        "flex_enable_val",
        "flex_enabled",
        "power_on_siid",
        "power_on_piid",
        "power_on_val",
    )
    out: dict[str, Any] = {}
    for k in allowed:
        if k not in raw or raw[k] is None:
            continue
        v = raw[k]
        if isinstance(v, (bool, int, float, str)):
            out[k] = v
    return out


def _norm_member_dids(raw: object) -> list[str]:
    if not isinstance(raw, (list, tuple, set)):
        return []
    seen: list[str] = []
    seen_set: set[str] = set()
    for item in raw:
        s = str(item or "").strip()[:64]
        if s and s not in seen_set:
            seen_set.add(s)
            seen.append(s)
            if len(seen) >= 64:
                break
    return seen


def _parse_iv_index(raw: object) -> int:
    if isinstance(raw, bool):
        raise ValueError(f"invalid iv_index: {raw!r}")
    if isinstance(raw, str):
        s = raw.strip()
        if not s:
            raise ValueError(f"invalid iv_index: {raw!r}")
        iv_val = int(s, 16) if (s.lower().startswith("0x") or _HEX8_RE.fullmatch(s)) else int(s, 10)
    elif isinstance(raw, int):
        iv_val = raw
    else:
        raise ValueError(f"invalid iv_index: {raw!r}")
    if not (0 <= iv_val <= 0xFFFFFFFF):
        raise ValueError("iv_index must be in 0..0xFFFFFFFF")
    return iv_val


_PLACEHOLDER_MESH_NAME_RE = re.compile(
    r"^(?:"
    r"(?:Mesh|BLE|Group)\s+(?:0x[0-9a-f]+|[0-9a-f]{2}:[0-9a-f]{2}|\d+|Device)"
    r"|miot\.(?:mesh|ble)(?:\.[0-9a-z_.-]+)?"
    r")$",
    re.IGNORECASE,
)
_PLACEHOLDER_MESH_MODEL_PREFIXES = ("miot.ble", "miot.mesh", "xiaomi.unknown")


def _is_placeholder_mesh_name(name: object, *, did: str = "") -> bool:
    s = str(name or "").strip()
    if not s or (did and s == did):
        return True
    return bool(_PLACEHOLDER_MESH_NAME_RE.fullmatch(s))


def _is_placeholder_mesh_model(model: object) -> bool:
    m = str(model or "").strip().lower()
    return not m or m.startswith(_PLACEHOLDER_MESH_MODEL_PREFIXES)


def _merge_mesh_device_fields(
    prev: dict[str, Any],
    incoming: dict[str, Any],
    *,
    explicit_user_edit: bool = False,
) -> dict[str, Any]:
    """Merge mesh device identity, capability, and control fields without destructive overwrites."""
    out = dict(incoming)
    eff_did = str(out.get("did") or prev.get("did") or "").strip()

    # Identity plane: never let empty or placeholder fields overwrite established identity
    in_name = str(out.get("name") or "").strip()
    prev_name = str(prev.get("name") or "").strip()
    if not in_name:
        if prev_name:
            out["name"] = prev_name[:64]
    elif (
        not explicit_user_edit
        and prev_name
        and not _is_placeholder_mesh_name(prev_name, did=eff_did)
        and _is_placeholder_mesh_name(in_name, did=eff_did)
    ):
        out["name"] = prev_name[:64]

    in_mac = normalize_mac(str(out.get("mac") or ""))
    prev_mac = normalize_mac(str(prev.get("mac") or ""))
    out["mac"] = in_mac or prev_mac

    in_model = str(out.get("model") or "").strip()
    prev_model = str(prev.get("model") or "").strip()
    if not in_model or (
        not _is_placeholder_mesh_model(prev_model) and _is_placeholder_mesh_model(in_model)
    ):
        if prev_model:
            out["model"] = prev_model[:64]

    if not out.get("urn") and prev.get("urn"):
        out["urn"] = str(prev["urn"]).strip()[:128]
    if int(out.get("pdid") or 0) <= 0 and int(prev.get("pdid") or 0) > 0:
        out["pdid"] = int(prev["pdid"])
    for loc_key in ("room", "area", "home_id"):
        if not str(out.get(loc_key) or "").strip() and str(prev.get(loc_key) or "").strip():
            out[loc_key] = str(prev[loc_key]).strip()[:64]

    # Control plane: preserve existing unicast/group address & secret dev_key when omitted
    if int(out.get("pri_address") or 0) == 0 and int(prev.get("pri_address") or 0) > 0:
        out["pri_address"] = int(prev["pri_address"])
    if not out.get("dev_key") and prev.get("dev_key"):
        out["dev_key"] = str(prev["dev_key"]).strip().lower()

    # Capability plane: preserve higher element count & learned protocol/category on non-explicit syncs
    if not explicit_user_edit:
        if int(out.get("ele_num") or 1) < int(prev.get("ele_num") or 1):
            out["ele_num"] = int(prev["ele_num"])
        in_cat = str(out.get("category") or "").strip().lower()
        prev_cat = str(prev.get("category") or "").strip().lower()
        if (not in_cat or in_cat == "switch") and prev_cat in VALID_CATEGORIES and prev_cat != "switch":
            out["category"] = prev_cat
    if int(out.get("mesh_type") or 0) == 0 and int(prev.get("mesh_type") or 0) != 0:
        out["mesh_type"] = int(prev["mesh_type"])
    in_proto = str(out.get("proto") or "auto").strip().lower()
    if in_proto in ("", "auto") and prev.get("proto") in ("miot", "sig"):
        out["proto"] = str(prev["proto"])

    if not explicit_user_edit:
        prev_sn = _norm_split_names(prev.get("split_names"))
        new_sn = _norm_split_names(out.get("split_names"))
        merged_sn = {**prev_sn, **new_sn}
        if merged_sn:
            out["split_names"] = merged_sn
        prev_rp = _norm_restore_prefs(prev.get("restore_prefs"))
        new_rp = _norm_restore_prefs(out.get("restore_prefs"))
        merged_rp = {**prev_rp, **new_rp}
        if merged_rp:
            out["restore_prefs"] = merged_rp
        if is_group_address(int(out.get("pri_address") or 0)):
            m_list = _norm_member_dids(out.get("members") or out.get("member_dids") or prev.get("members"))
            if m_list:
                out["members"] = m_list

    # Preserve non-conflicting auxiliary metadata keys from prev
    for k, v in prev.items():
        if k not in out and v not in (None, "", []):
            out[k] = v
    return out


def _norm_category(val: object, default: str = "switch") -> str:
    cat = str(val or default).strip().lower()
    return cat if cat in VALID_CATEGORIES else "switch"


def _norm_proto(val: object, default: str = "auto") -> str:
    if val is None or (isinstance(val, str) and not val.strip()):
        proto = default.strip().lower()
    else:
        proto = str(val).strip().lower()
    return proto if proto in _VALID_PROTOS else "auto"


def _find_mesh_dev(
    devices: Iterable[dict],
    *,
    did: str = "",
    mac: str = "",
    pri: int = 0,
) -> dict | None:
    items = [d for d in devices if isinstance(d, dict)]
    if did:
        hit = next((d for d in items if d.get("did") == did), None)
        if hit is not None:
            return hit
    if mac:
        hit = next((d for d in items if normalize_mac(d.get("mac", "")) == mac), None)
        if hit is not None:
            return hit
    if pri > 0:
        return next((d for d in items if int(d.get("pri_address") or 0) == pri), None)
    return None


def parse_address(val: object, *, allow_group: bool = True) -> int:
    """Parse hex or decimal SIG Mesh unicast (and optional group) address."""
    return parse_mesh_address(val, allow_group=allow_group)


def _extract_bundle_key(src: dict, obj_key: str, str_keys: tuple[str, ...], list_key: str) -> str:
    obj = src.get(obj_key)
    if isinstance(obj, dict):
        val = str(obj.get("key") or "").strip()
        if val:
            return val
    for key_name in str_keys:
        raw = src.get(key_name)
        if isinstance(raw, str):
            val = raw.strip()
            if val:
                return val
    lst = src.get(list_key)
    if isinstance(lst, list):
        for item in lst:
            if isinstance(item, dict):
                val = str(item.get("key") or "").strip()
                if val:
                    return val
            elif isinstance(item, str):
                val = item.strip()
                if val:
                    return val
    return ""


def parse_import_bundle(payload: dict) -> dict:
    """Parse XiaomiHub / Gateway3 / native JSON export into normalized mesh + mibeacon updates.

    Accepts multiple community formats:
      - Native: `{"net_key": "...", "app_key": "...", "iv_index": 0, "devices": [...]}`
      - Xiaomi `_sync.ble_mesh_ctl_info`: `{"primary_netkey": {"key": "..."}, "ctl_appkey": {"key": "..."}, "iv_index": "00000000", "uni_address": 1}`
      - Gateway3 / MiCloud bindkey list: `{"mibeacon": [{"mac": "...", "beaconkey": "...", "name": "..."}]}`
    """
    if not isinstance(payload, dict):
        raise ValueError("import payload must be a JSON object")

    mesh_out: dict = {}
    src_mesh = payload.get("mesh") if isinstance(payload.get("mesh"), dict) else payload

    # Extract NetKey & AppKey (native, Xiaomi _sync.ble_mesh_ctl_info, or Gateway3/SIG JSON format)
    nk = _extract_bundle_key(src_mesh, "primary_netkey", ("net_key", "netkey"), "net_keys")
    ak = _extract_bundle_key(src_mesh, "ctl_appkey", ("app_key", "appkey"), "app_keys")

    if nk:
        if not _HEX32_RE.fullmatch(nk):
            raise ValueError("net_key must be 32 hex characters (16 bytes)")
        mesh_out["net_key"] = nk.lower()
    if ak:
        if not _HEX32_RE.fullmatch(ak):
            raise ValueError("app_key must be 32 hex characters (16 bytes)")
        mesh_out["app_key"] = ak.lower()

    if "iv_index" in src_mesh and src_mesh["iv_index"] is not None:
        mesh_out["iv_index"] = _parse_iv_index(src_mesh["iv_index"])

    for uni_key in ("unicast_address", "uni_address"):
        if uni_key in src_mesh and src_mesh[uni_key] is not None:
            uni = parse_address(src_mesh[uni_key], allow_group=False)
            if not (1 <= uni <= 0x7FFF):
                raise ValueError("unicast_address must be in 0x0001..0x7FFF")
            mesh_out["unicast_address"] = uni
            break

    # Extract Mesh devices (supports both unicast-addressed and MAC-first pri_address=0 entries)
    raw_devs = src_mesh.get("devices") if isinstance(src_mesh.get("devices"), list) else []
    parsed_mesh_devs: list[dict] = []
    for item in raw_devs:
        if not isinstance(item, dict):
            continue
        mac = normalize_mac(str(item.get("mac") or ""))
        addr_raw = None
        for k_addr in ("pri_address", "unicast_address", "uni_address", "addr", "address"):
            if item.get(k_addr) is not None:
                addr_raw = item.get(k_addr)
                break
        if (
            addr_raw is None
            or (isinstance(addr_raw, str) and not addr_raw.strip())
            or (addr_raw == 0 and not isinstance(addr_raw, bool))
            or (isinstance(addr_raw, str) and addr_raw.strip().lower() in _ZERO_ADDR_STRS)
        ):
            pri = 0
        elif isinstance(addr_raw, bool):
            continue
        else:
            pri = parse_address(addr_raw, allow_group=True)
            if pri == 0:
                continue
        if pri == 0 and not mac:
            continue
        is_grp = is_group_address(pri)
        default_did = f"mesh_{pri:04x}" if pri > 0 else f"mesh_{mac.replace(':', '').lower()}"
        default_name = f"Group 0x{pri:04X}" if is_grp else (f"Mesh 0x{pri:04X}" if pri > 0 else f"Mesh {mac[-5:]}")
        did = str(item.get("did") or default_did).strip()
        name = str(item.get("name") or default_name).strip()[:64]
        cat = _norm_category(item.get("category"))
        ele_num = 1 if is_grp else _clamp_ele_num(item.get("ele_num"), 1)
        pdid = _safe_nonneg_int(item.get("pdid"))
        dkey = str(item.get("dev_key") or item.get("device_key") or "").strip().lower()
        if dkey and not _HEX32_RE.fullmatch(dkey):
            dkey = ""
        proto = _norm_proto(item.get("proto"))
        rec: dict[str, Any] = {
            "did": did,
            "name": name,
            "mac": mac,
            "pdid": pdid,
            "model": str(item.get("model") or "").strip()[:64],
            "urn": str(item.get("urn") or item.get("spec_type") or "").strip()[:128],
            "pri_address": pri,
            "ele_num": ele_num,
            "mesh_type": _safe_nonneg_int(item.get("mesh_type")),
            "category": cat,
            "proto": proto,
            "dev_key": dkey,
        }
        room_s = str(item.get("room") or item.get("room_name") or "").strip()[:64]
        if room_s:
            rec["room"] = room_s
        s_names = _norm_split_names(item.get("split_names"))
        if s_names:
            rec["split_names"] = s_names
        r_prefs = _norm_restore_prefs(item.get("restore_prefs"))
        if r_prefs:
            rec["restore_prefs"] = r_prefs
        if is_grp:
            members = _norm_member_dids(item.get("members") or item.get("member_dids"))
            if members:
                rec["members"] = members
        parsed_mesh_devs.append(rec)
    if parsed_mesh_devs:
        bundle_conflicts = find_device_routing_conflicts(
            parsed_mesh_devs,
            controller_addr=int(mesh_out.get("unicast_address") or 0),
        )
        if bundle_conflicts:
            raise ValueError("Bundle device routing conflicts: " + "; ".join(bundle_conflicts))
        mesh_out["devices"] = parsed_mesh_devs

    # Extract MiBeacon devices / bindkeys
    raw_mb = []
    if isinstance(payload.get("mibeacon"), dict) and isinstance(payload["mibeacon"].get("devices"), list):
        raw_mb = payload["mibeacon"]["devices"]
    elif isinstance(payload.get("mibeacon"), list):
        raw_mb = payload["mibeacon"]
    elif isinstance(payload.get("bindkeys"), list):
        raw_mb = payload["bindkeys"]

    parsed_mb: list[dict] = []
    for item in raw_mb:
        if not isinstance(item, dict):
            continue
        mac = normalize_mac(str(item.get("mac") or ""))
        if not mac:
            continue
        key = str(item.get("beaconkey") or item.get("bindkey") or item.get("key") or "").strip().lower()
        if key and not _HEX24_OR_32_RE.fullmatch(key):
            raise ValueError(f"invalid beaconkey for {mac}: expected 24 or 32 hex chars")
        if is_placeholder_beaconkey(key):
            key = ""
        mb_item = {
            "mac": mac,
            "name": str(item.get("name") or f"MiBeacon {mac[-5:]}").strip()[:64],
            "beaconkey": key,
            "did": str(item.get("did") or f"ble_{mac.replace(':', '').lower()}").strip(),
            "model": str(item.get("model") or "").strip()[:64],
        }
        mb_room = str(item.get("room") or item.get("room_name") or "").strip()[:64]
        if mb_room:
            mb_item["room"] = mb_room
        parsed_mb.append(mb_item)

    out: dict = {}
    if mesh_out:
        out["mesh"] = mesh_out
    if parsed_mb:
        out["mibeacon"] = {"devices": parsed_mb}
    gws = normalize_gateway_list(payload.get("mesh_gateways"))
    if gws:
        out["mesh_gateways"] = gws
    return out


class KeyStore:
    """Manages persistent 0600 configuration & secrets for `esphome-xiaomi-mesh`."""

    def __init__(self, path: str | Path, *, allow_corrupt_seq: bool = False) -> None:
        self.path = Path(path)
        self.seq_path = self.path.with_name(f"{self.path.stem}.seq.json")
        self._lock = threading.RLock()
        self._write_lock = threading.Lock()
        self._seq_write_lock = threading.Lock()
        self._last_saved_raw: bytes | None = None
        self._last_saved_fsynced: bool = False
        self._persisted_seq_iv: tuple[int, int] | None = None
        self._seq_fsynced: bool = False
        self._last_seq_raw: bytes | None = None
        self.seq_journal_corrupt: bool = False
        self.seq_journal_error: str = ""
        self._allow_corrupt_seq: bool = bool(allow_corrupt_seq)
        self.config: dict = default_config()
        self._mb_cache: dict[str, tuple[dict, bytes]] | None = None
        self._suppressed_macs_cache: frozenset[str] | None = None
        self.load()

    def _backup_path(self) -> Path:
        return self.path.with_name(f"{self.path.name}.bak")

    def load(self) -> dict:
        with self._write_lock, self._lock:
            base = default_config()
            raw = _read_json_capped(self.path)
            if raw is not None:
                for section in ("local_ble", "mesh", "mibeacon", "mqtt", "web"):
                    if isinstance(raw.get(section), dict):
                        base[section].update(raw[section])
                if isinstance(raw.get("proxies"), list):
                    base["proxies"] = raw["proxies"]
                if isinstance(raw.get("mesh_gateways"), list):
                    base["mesh_gateways"] = normalize_gateway_list(raw["mesh_gateways"])
            elif self.path.exists() and not self.path.is_symlink():
                backup = self.path.with_name(f"{self.path.name}.corrupt.{int(time.time())}")
                try:
                    raw_corrupt = b""
                    flags = os.O_RDONLY | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOFOLLOW", 0)
                    bfd = os.open(self.path, flags)
                    try:
                        bst = os.fstat(bfd)
                        if stat.S_ISREG(bst.st_mode):
                            chunks_b: list[bytes] = []
                            tot_b = 0
                            while tot_b < _MAX_CONFIG_BYTES:
                                p_b = os.read(bfd, _MAX_CONFIG_BYTES - tot_b)
                                if not p_b:
                                    break
                                chunks_b.append(p_b)
                                tot_b += len(p_b)
                            raw_corrupt = b"".join(chunks_b)
                    finally:
                        with contextlib.suppress(OSError):
                            os.close(bfd)
                    if raw_corrupt:
                        _atomic_write_bytes(backup, raw_corrupt, mode=0o600, fsync=False)
                        _LOGGER.warning("Config file %s could not be parsed; backed up to %s", self.path, backup)
                except OSError as exc:
                    _LOGGER.warning("Config file %s could not be parsed and backup failed: %s", self.path, exc)
            seq_state, seq_raw, seq_err = _read_seq_journal_strict(self.seq_path)
            if seq_state == "corrupt":
                self.seq_journal_corrupt = True
                self.seq_journal_error = seq_err
                _LOGGER.error(
                    "SEQ journal %s is corrupt (%s); refusing silent fallback to stale config.json",
                    self.seq_path,
                    seq_err,
                )
                if not self._allow_corrupt_seq:
                    raise SeqJournalCorruptError(
                        f"SEQ journal {self.seq_path} is corrupt ({seq_err}); manual recovery required"
                    )
            else:
                self.seq_journal_corrupt = False
                self.seq_journal_error = ""
                if seq_state == "ok" and isinstance(seq_raw, dict):
                    s_iv_clamped = seq_raw["iv_index"]
                    s_seq_clamped = seq_raw["seq"]
                    cfg_iv = max(0, min(0xFFFFFFFF, int(base["mesh"].get("iv_index", 0) or 0)))
                    cfg_seq = max(1, min(0xFFFFFF, int(base["mesh"].get("seq", 1) or 1)))
                    if s_iv_clamped > cfg_iv or (s_iv_clamped == cfg_iv and s_seq_clamped > cfg_seq):
                        base["mesh"]["iv_index"] = s_iv_clamped
                        base["mesh"]["seq"] = s_seq_clamped
            self.config = base
            self._mb_cache = None
            self._suppressed_macs_cache = None
            self._last_saved_raw = None
            self._last_saved_fsynced = False
            self._persisted_seq_iv = (
                max(1, min(0xFFFFFF, int(base["mesh"].get("seq", 1) or 1))),
                max(0, min(0xFFFFFFFF, int(base["mesh"].get("iv_index", 0) or 0))),
            )
            self._seq_fsynced = False
            self._last_seq_raw = None
            return self.config

    def save(self, *, fsync: bool = True) -> None:
        with self._write_lock:
            with self._lock:
                raw_bytes = _serialize_json_bytes(self.config)
            if (
                self._last_saved_raw == raw_bytes
                and (not fsync or self._last_saved_fsynced)
                and self.path.exists()
            ):
                return
            _atomic_write_bytes(self.path, raw_bytes, mode=0o600, fsync=fsync)
            self._last_saved_raw = raw_bytes
            self._last_saved_fsynced = bool(fsync)

    def generate_offline_mesh(self, *, force: bool = False) -> dict:
        with self._write_lock:
            bak_bytes: bytes | None = None
            with self._lock:
                m = self.config["mesh"]
                cur_nk = str(m.get("net_key") or "").strip().lower()
                cur_ak = str(m.get("app_key") or "").strip().lower()
                has_dev_key = any(
                    isinstance(d, dict) and bool(str(d.get("dev_key") or "").strip())
                    for d in m.get("devices", [])
                )
                if (cur_nk or cur_ak or has_dev_key) and not force:
                    raise ValueError(
                        "已有 Mesh 密钥或已配网设备（含 dev_key），重新生成会覆盖当前网络；请确认后传入 force=True"
                    )
                if cur_nk and cur_ak:
                    bak_bytes = _serialize_json_bytes(self.config)
                keys = generate_local_mesh_keys()
                used = self._collect_used_unicast_locked(include_gateway=False)
                if 1 in used:
                    chosen = 0x7E88
                    if chosen in used:
                        chosen = next((cand for cand in range(0x7E00, 0x7EFF) if cand not in used), 0)
                    if chosen == 0:
                        chosen = next((cand for cand in range(2, 0x8000) if cand not in used), 0x7EFE)
                    keys["unicast_address"] = chosen
                m["net_key"] = keys["net_key"]
                m["app_key"] = keys["app_key"]
                m["iv_index"] = keys["iv_index"]
                m["unicast_address"] = keys["unicast_address"]
                m["seq"] = 1
                raw_bytes = _serialize_json_bytes(self.config)
            if bak_bytes is not None:
                _atomic_write_bytes(self._backup_path(), bak_bytes, mode=0o600, fsync=True)
            _atomic_write_bytes(self.path, raw_bytes, mode=0o600, fsync=True)
            self._last_saved_raw = raw_bytes
            self._last_saved_fsynced = True
            self.persist_seq_iv(1, keys["iv_index"], fsync=True, _allow_recovery=True)
            return keys

    def set_mesh_keys(
        self,
        net_key: str | None = None,
        app_key: str | None = None,
        *,
        iv_index: int | str | None = None,
        unicast_address: int | str | None = None,
        seq: int | None = None,
    ) -> dict[str, Any]:
        """Validate and persist explicit UI edits to Mesh keys, IV index, and controller unicast."""
        with self._write_lock:
            bak_bytes: bytes | None = None
            with self._lock:
                m = self.config["mesh"]
                cur_nk = str(m.get("net_key") or "").strip().lower()
                cur_ak = str(m.get("app_key") or "").strip().lower()
                nk = str(net_key).strip().lower() if (net_key is not None and str(net_key).strip()) else cur_nk
                ak = str(app_key).strip().lower() if (app_key is not None and str(app_key).strip()) else cur_ak
                if not nk or not ak:
                    raise ValueError("net_key 和 app_key 均不能为空")
                if not _HEX32_RE.fullmatch(nk):
                    raise ValueError("net_key must be 32 hex characters (16 bytes)")
                if not _HEX32_RE.fullmatch(ak):
                    raise ValueError("app_key must be 32 hex characters (16 bytes)")
                iv_val = _parse_iv_index(iv_index) if iv_index is not None else int(m.get("iv_index", 0))
                if unicast_address is not None:
                    uni_val = parse_address(unicast_address, allow_group=False)
                    if not (1 <= uni_val <= 0x7FFF):
                        raise ValueError("unicast_address must be in 0x0001..0x7FFF")
                    for d in m.get("devices", []):
                        if not isinstance(d, dict):
                            continue
                        p = int(d.get("pri_address") or 0)
                        if not (1 <= p <= 0x7FFF):
                            continue
                        n = max(1, min(16, int(d.get("ele_num") or 1)))
                        if p <= uni_val <= p + n - 1:
                            raise ValueError(
                                f"网关单播地址 0x{uni_val:04X} 与设备「{d.get('name') or d.get('did')}」(0x{p:04X}) 冲突"
                            )
                else:
                    uni_val = int(m.get("unicast_address") or 1)
                seq_val = max(1, min(0xFFFFFF, int(seq))) if seq is not None else max(1, int(m.get("seq") or 1))
                if cur_nk and cur_ak and (nk != cur_nk or ak != cur_ak):
                    bak_bytes = _serialize_json_bytes(self.config)
                m["net_key"] = nk
                m["app_key"] = ak
                m["iv_index"] = iv_val
                m["unicast_address"] = uni_val
                m["seq"] = seq_val
                raw_bytes = _serialize_json_bytes(self.config)
                result = {
                    "net_key": nk,
                    "app_key": ak,
                    "iv_index": iv_val,
                    "unicast_address": uni_val,
                    "seq": seq_val,
                }
            if bak_bytes is not None:
                _atomic_write_bytes(self._backup_path(), bak_bytes, mode=0o600, fsync=True)
            if self._last_saved_raw != raw_bytes or not self._last_saved_fsynced or not self.path.exists():
                _atomic_write_bytes(self.path, raw_bytes, mode=0o600, fsync=True)
                self._last_saved_raw = raw_bytes
                self._last_saved_fsynced = True
            self.persist_seq_iv(seq_val, iv_val, fsync=True, _allow_recovery=True)
            return result

    def persist_seq_iv(
        self,
        seq: int,
        iv_index: int,
        *,
        fsync: bool = False,
        _allow_recovery: bool = False,
    ) -> None:
        """Persist SEQ and IV index to dedicated tiny journal without rewriting full `config.json`."""
        s_val = max(1, min(0xFFFFFF, int(seq)))
        iv_val = max(0, min(0xFFFFFFFF, int(iv_index)))
        with self._seq_write_lock:
            if self.seq_journal_corrupt and not _allow_recovery:
                raise SeqJournalCorruptError(
                    f"Refusing to overwrite corrupt SEQ journal {self.seq_path}: {self.seq_journal_error}"
                )
            if (
                not _allow_recovery
                and self._persisted_seq_iv == (s_val, iv_val)
                and (not fsync or self._seq_fsynced)
                and self.seq_path.exists()
            ):
                with self._lock:
                    m = self.config["mesh"]
                    m["seq"] = s_val
                    m["iv_index"] = iv_val
                return
            seq_bytes = _serialize_json_bytes({"iv_index": iv_val, "seq": s_val})
            if (
                not _allow_recovery
                and self._last_seq_raw == seq_bytes
                and (not fsync or self._seq_fsynced)
                and self.seq_path.exists()
            ):
                self._persisted_seq_iv = (s_val, iv_val)
                with self._lock:
                    m = self.config["mesh"]
                    m["seq"] = s_val
                    m["iv_index"] = iv_val
                return
            _atomic_write_bytes(self.seq_path, seq_bytes, mode=0o600, fsync=fsync)
            with self._lock:
                m = self.config["mesh"]
                m["seq"] = s_val
                m["iv_index"] = iv_val
            self._last_seq_raw = seq_bytes
            self._seq_fsynced = bool(fsync)
            self._persisted_seq_iv = (s_val, iv_val)
            self.seq_journal_corrupt = False
            self.seq_journal_error = ""

    def recover_seq_journal(self, *, seq: int, iv_index: int) -> tuple[int, int]:
        """Explicitly replace a corrupt SEQ journal with operator-confirmed `(seq, iv_index)`."""
        s_val = max(1, min(0xFFFFFF, int(seq)))
        iv_val = max(0, min(0xFFFFFFFF, int(iv_index)))
        self.persist_seq_iv(s_val, iv_val, fsync=True, _allow_recovery=True)
        return s_val, iv_val

    def set_mqtt(self, cfg: dict[str, Any]) -> dict[str, Any]:
        """Validate, update, and persist MQTT bridge settings."""
        if not isinstance(cfg, dict):
            raise ValueError("mqtt config must be a JSON object")
        with self._lock:
            new_mq = dict(self.config["mqtt"])
            new_mq["enabled"] = bool(cfg.get("enabled", new_mq.get("enabled", False)))
            if "host" in cfg:
                new_mq["host"] = str(cfg["host"] or "").strip()
            if "port" in cfg:
                port_val = int(cfg["port"] or 1883)
                if not (1 <= port_val <= 65535):
                    raise ValueError("MQTT 端口必须在 1..65535 之间")
                new_mq["port"] = port_val
            if "tls" in cfg:
                new_mq["tls"] = bool(cfg["tls"])
            if "username" in cfg:
                new_mq["username"] = str(cfg["username"] or "").strip()
            if str(cfg.get("password") or ""):
                new_mq["password"] = str(cfg["password"])
            if "discovery_prefix" in cfg and str(cfg["discovery_prefix"]).strip():
                new_mq["discovery_prefix"] = str(cfg["discovery_prefix"]).strip()
            if "topic_prefix" in cfg and str(cfg["topic_prefix"]).strip():
                new_mq["topic_prefix"] = str(cfg["topic_prefix"]).strip()
            if new_mq["enabled"] and not new_mq.get("host"):
                raise ValueError("启用 MQTT 时必须填写 Broker 地址")
            self.config["mqtt"] = new_mq
            out = dict(new_mq)
        self.save()
        return out

    def import_bundle(self, payload: dict) -> dict:
        parsed = parse_import_bundle(payload)
        with self._write_lock:
            bak_bytes: bytes | None = None
            with self._lock:
                if "mesh" in parsed:
                    m = parsed["mesh"]
                    cur_mesh = self.config["mesh"]
                    cur_nk = str(cur_mesh.get("net_key") or "").strip().lower()
                    cur_ak = str(cur_mesh.get("app_key") or "").strip().lower()
                    cur_uni = int(cur_mesh.get("unicast_address") or 1)
                    keep_cur_uni = cur_uni != 1
                    new_uni = cur_uni if keep_cur_uni else int(m.get("unicast_address", cur_uni))

                    existing_list = [
                        d for d in cur_mesh.get("devices", []) if isinstance(d, dict) and d.get("did")
                    ]
                    by_did: dict[str, dict] = {}
                    did_by_mac: dict[str, str] = {}
                    did_by_pri: dict[int, str] = {}
                    for d in existing_list:
                        d_id = str(d["did"])
                        d_copy = dict(d)
                        by_did[d_id] = d_copy
                        d_mac = normalize_mac(str(d_copy.get("mac") or ""))
                        if d_mac:
                            did_by_mac.setdefault(d_mac, d_id)
                        d_pri = int(d_copy.get("pri_address") or 0)
                        if d_pri > 0:
                            did_by_pri.setdefault(d_pri, d_id)

                    if "devices" in m:
                        for dev in m["devices"]:
                            dev_copy = dict(dev)
                            prev_did = dev_copy["did"] if dev_copy["did"] in by_did else ""
                            if not prev_did and dev_copy.get("mac"):
                                prev_did = did_by_mac.get(dev_copy["mac"], "")
                            if not prev_did and int(dev_copy.get("pri_address") or 0) > 0:
                                prev_did = did_by_pri.get(int(dev_copy["pri_address"]), "")
                            prev = by_did.get(prev_did) if prev_did else None
                            if prev is not None:
                                dev_copy = _merge_mesh_device_fields(prev, dev_copy, explicit_user_edit=False)
                                old_mac = normalize_mac(str(prev.get("mac") or ""))
                                if old_mac and did_by_mac.get(old_mac) == prev["did"]:
                                    did_by_mac.pop(old_mac, None)
                                old_pri = int(prev.get("pri_address") or 0)
                                if old_pri > 0 and did_by_pri.get(old_pri) == prev["did"]:
                                    did_by_pri.pop(old_pri, None)
                                if prev["did"] != dev_copy["did"]:
                                    by_did.pop(prev["did"], None)
                            by_did[dev_copy["did"]] = dev_copy
                            new_mac = normalize_mac(str(dev_copy.get("mac") or ""))
                            if new_mac:
                                did_by_mac[new_mac] = dev_copy["did"]
                            new_pri = int(dev_copy.get("pri_address") or 0)
                            if new_pri > 0:
                                did_by_pri[new_pri] = dev_copy["did"]

                    if "unicast_address" in m and not keep_cur_uni:
                        for d in by_did.values():
                            p = int(d.get("pri_address") or 0)
                            if not (1 <= p <= 0x7FFF):
                                continue
                            n = max(1, min(16, int(d.get("ele_num") or 1)))
                            if p <= new_uni <= p + n - 1:
                                raise ValueError(
                                    f"网关单播地址 0x{new_uni:04X} 与设备「{d.get('name') or d.get('did')}」(0x{p:04X}) 冲突"
                                )

                    new_nk = str(m.get("net_key") or cur_nk).strip().lower()
                    new_ak = str(m.get("app_key") or cur_ak).strip().lower()
                    if cur_nk and cur_ak and (new_nk != cur_nk or new_ak != cur_ak):
                        bak_bytes = _serialize_json_bytes(self.config)

                    for k in ("net_key", "app_key", "iv_index"):
                        if k in m:
                            cur_mesh[k] = m[k]
                    if "unicast_address" in m and not keep_cur_uni:
                        cur_mesh["unicast_address"] = m["unicast_address"]
                    if "devices" in m:
                        cur_mesh["devices"] = list(by_did.values())
                if "mibeacon" in parsed:
                    by_mac = {
                        normalize_mac(d.get("mac", "")): dict(d)
                        for d in self.config["mibeacon"].get("devices", [])
                        if isinstance(d, dict) and normalize_mac(d.get("mac", ""))
                    }
                    for dev in parsed["mibeacon"]["devices"]:
                        dev_copy = dict(dev)
                        prev_mb = by_mac.get(dev_copy["mac"])
                        # Preserve existing non-placeholder beaconkey & model when re-importing
                        if prev_mb is not None:
                            prev_bk = str(prev_mb.get("beaconkey") or "").strip().lower()
                            if not dev_copy.get("beaconkey") and prev_bk and not is_placeholder_beaconkey(prev_bk):
                                dev_copy["beaconkey"] = prev_bk
                            if not dev_copy.get("model") and prev_mb.get("model"):
                                dev_copy["model"] = str(prev_mb["model"]).strip()[:64]
                            if not dev_copy.get("room") and prev_mb.get("room"):
                                dev_copy["room"] = str(prev_mb["room"]).strip()[:64]
                        by_mac[dev_copy["mac"]] = dev_copy
                    self.config["mibeacon"]["devices"] = list(by_mac.values())
                    self._mb_cache = None
                if "mesh_gateways" in parsed:
                    self.config["mesh_gateways"] = merge_gateway_lists(
                        self.config.get("mesh_gateways", []),
                        parsed["mesh_gateways"],
                    )
                raw_bytes = _serialize_json_bytes(self.config)
            if bak_bytes is not None:
                _atomic_write_bytes(self._backup_path(), bak_bytes, mode=0o600, fsync=True)
            if self._last_saved_raw != raw_bytes or not self._last_saved_fsynced or not self.path.exists():
                _atomic_write_bytes(self.path, raw_bytes, mode=0o600, fsync=True)
                self._last_saved_raw = raw_bytes
                self._last_saved_fsynced = True
            self.persist_seq_iv(
                max(1, int(self.config["mesh"].get("seq") or 1)),
                max(0, int(self.config["mesh"].get("iv_index") or 0)),
                fsync=True,
                _allow_recovery=True,
            )
            return parsed

    def upsert_proxy(
        self,
        host: str,
        port: int = 6053,
        *,
        noise_psk: str = "",
        name: str = "",
        enabled: bool = True,
        room: str | None = None,
    ) -> dict:
        with self._lock:
            h = host.strip()
            if not h:
                raise ValueError("proxy host cannot be empty")
            p = int(port)
            if not (1 <= p <= 65535):
                raise ValueError("proxy port must be 1..65535")
            proxies = [x for x in self.config.get("proxies", []) if isinstance(x, dict)]
            existing = next((x for x in proxies if x.get("host") == h and int(x.get("port", 6053)) == p), None)
            if existing is not None:
                existing["name"] = name.strip() or existing.get("name", "")
                existing["enabled"] = bool(enabled)
                if noise_psk.strip():
                    existing["noise_psk"] = noise_psk.strip()
                if room is not None:
                    clean_r = str(room).strip()[:64]
                    if clean_r:
                        existing["room"] = clean_r
                    else:
                        existing.pop("room", None)
                entry = existing
            else:
                entry = {
                    "host": h,
                    "port": p,
                    "noise_psk": noise_psk.strip(),
                    "name": name.strip() or f"{h}:{p}",
                    "enabled": bool(enabled),
                }
                if room is not None and str(room).strip():
                    entry["room"] = str(room).strip()[:64]
                proxies.append(entry)
            self.config["proxies"] = proxies
        self.save()
        return entry

    def remove_proxy(self, host: str, port: int = 6053) -> bool:
        with self._lock:
            before = len(self.config.get("proxies", []))
            self.config["proxies"] = [
                x
                for x in self.config.get("proxies", [])
                if not (isinstance(x, dict) and x.get("host") == host.strip() and int(x.get("port", 6053)) == int(port))
            ]
            changed = len(self.config["proxies"]) != before
        if changed:
            self.save()
        return changed

    def advance_seq_stride(self, stride: int = 64) -> int:
        """Advance persisted SEQ by a safety stride so unclean restarts never trigger replay drops."""
        with self._lock:
            if self.seq_journal_corrupt:
                raise SeqJournalCorruptError(
                    f"Refusing advance_seq_stride with corrupt SEQ journal {self.seq_path}"
                )
            m = self.config["mesh"]
            cur = max(1, int(m.get("seq") or 1))
            iv_val = max(0, min(0xFFFFFFFF, int(m.get("iv_index", 0) or 0)))
            changed = bool(m.get("net_key") and m.get("app_key"))
            if changed:
                bumped = min(0xFFFFFF, cur + max(1, int(stride)))
                res = bumped
            else:
                res = cur
        if changed:
            self.persist_seq_iv(res, iv_val, fsync=True)
        return res

    def _collect_used_unicast_locked(
        self,
        *,
        exclude_did: str = "",
        extra_used: set[int] | None = None,
        include_gateway: bool = False,
    ) -> set[int]:
        used: set[int] = {a for a in (extra_used or ()) if 1 <= a <= 0x7FFF}
        if include_gateway:
            used.add(int(self.config["mesh"].get("unicast_address") or 1))
        for d in self.config["mesh"].get("devices", []):
            if not isinstance(d, dict) or (exclude_did and d.get("did") == exclude_did):
                continue
            p = int(d.get("pri_address") or 0)
            n = max(1, min(16, int(d.get("ele_num") or 1)))
            if 1 <= p <= 0x7FFF:
                used.update(range(p, p + n))
        return used

    def rotate_controller_address(
        self,
        addr: int | None = None,
        *,
        extra_used: set[int] | None = None,
    ) -> int:
        """Switch controller unicast address to an unused high slot (`0x7E00..0x7EFE`) and reset SEQ=1.

        Avoids Replay Protection List (RPL) collisions when importing keys from an active
        Xiaomi gateway whose `uni_address=0x0001` already has a much higher SEQ counter.
        """
        with self._lock:
            used = self._collect_used_unicast_locked(extra_used=extra_used)
            cur_addr = int(self.config["mesh"].get("unicast_address") or 1)

            if addr is not None:
                chosen = parse_address(addr, allow_group=False)
                if not (1 <= chosen <= 0x7FFF):
                    raise ValueError("unicast_address must be in 0x0001..0x7FFF")
                if chosen in used:
                    raise ValueError(f"单播地址 0x{chosen:04X} 已被已有设备占用")
            else:
                avoid = used | {cur_addr}
                preferred = 0x7E88
                if preferred not in avoid:
                    chosen = preferred
                else:
                    chosen = 0
                    for _ in range(32):
                        cand = 0x7E00 + secrets.randbelow(0xEF)
                        if cand not in avoid:
                            chosen = cand
                            break
                    if chosen == 0:
                        for cand in range(0x7E00, 0x7EFF):
                            if cand not in avoid:
                                chosen = cand
                                break
                    if chosen == 0:
                        chosen = 0x7EFE

            self.config["mesh"]["unicast_address"] = chosen
            self.config["mesh"]["seq"] = 1
            cur_iv = max(0, min(0xFFFFFFFF, int(self.config["mesh"].get("iv_index", 0) or 0)))
        self.save()
        self.persist_seq_iv(1, cur_iv, fsync=True, _allow_recovery=True)
        return chosen

    def next_free_unicast_address(
        self,
        *,
        start: int = 0x0010,
        ele_num: int = 1,
        exclude_did: str = "",
        extra_used: set[int] | None = None,
    ) -> int:
        """Return the lowest free contiguous unicast range `[addr, addr + ele_num - 1]`."""
        with self._lock:
            need = max(1, min(16, int(ele_num)))
            used = self._collect_used_unicast_locked(
                exclude_did=exclude_did,
                extra_used=extra_used,
                include_gateway=True,
            )
            cand = max(2, min(0x7FFF, int(start)))
            while cand + need - 1 <= 0x7FFF:
                if all((cand + off) not in used for off in range(need)):
                    return cand
                cand += 1
            return 0x0010

    def find_address_conflict(
        self,
        pri_address: int,
        ele_num: int = 1,
        *,
        exclude_did: str = "",
        exclude_dids: set[str] | None = None,
        allow_group: bool = True,
    ) -> str | None:
        """Check whether `[pri_address, pri_address + ele_num - 1]` overlaps gateway or another saved device."""
        with self._lock:
            skip = set(exclude_dids or ())
            if exclude_did:
                skip.add(exclude_did)
            if is_group_address(pri_address):
                if not allow_group:
                    return f"单播地址 0x{pri_address:04X} 超出有效单播范围 (0x0001..0x7FFF)"
                for d in self.config["mesh"].get("devices", []):
                    if not isinstance(d, dict) or (skip and d.get("did") in skip):
                        continue
                    p = int(d.get("pri_address") or 0)
                    if p == pri_address:
                        other_name = str(d.get("name") or d.get("did") or f"0x{p:04X}")
                        return f"组控地址 0x{pri_address:04X} 已被已有设备「{other_name}」占用"
                return None

            n = max(1, min(16, int(ele_num)))
            lo = pri_address
            hi = pri_address + n - 1
            gw_addr = int(self.config["mesh"].get("unicast_address") or 1)
            span_err = validate_device_unicast_span(pri_address, n, controller_addr=gw_addr)
            if span_err:
                if lo < 0x0002 or hi > 0x7FFF:
                    if allow_group:
                        return f"地址 0x{lo:04X} 超出有效范围（设备单播 0x0002..0x7EFF 或组控 0xC000..0xFEFF）"
                    return f"单播地址范围 0x{lo:04X}..0x{hi:04X} 超出有效设备范围 (0x0002..0x7EFF)"
                if hi >= 0x7F00:
                    return f"单播地址范围 0x{lo:04X}..0x{hi:04X} 与预留地址段 0x7F00..0x7FFF 冲突"
                return f"单播地址 0x{lo:04X} 与网关自身地址 0x{gw_addr:04X} 冲突"
            for d in self.config["mesh"].get("devices", []):
                if not isinstance(d, dict) or (skip and d.get("did") in skip):
                    continue
                p = int(d.get("pri_address") or 0)
                dn = max(1, min(16, int(d.get("ele_num") or 1)))
                if not (1 <= p <= 0x7FFF):
                    continue
                d_hi = p + dn - 1
                if not (hi < p or lo > d_hi):
                    other_name = str(d.get("name") or d.get("did") or f"0x{p:04X}")
                    span = f"0x{p:04X}" if dn == 1 else f"0x{p:04X}..0x{d_hi:04X}"
                    return f"单播地址与已有设备「{other_name}」({span}) 冲突"
            return None

    def upsert_mesh_device(self, dev: dict, *, fsync: bool = True) -> dict:
        with self._lock:
            raw_mac = str(dev.get("mac") or "").strip()
            mac = normalize_mac(raw_mac)
            if raw_mac and not mac:
                raise ValueError("MAC 地址格式无效（应为 AA:BB:CC:DD:EE:FF）")
            pri_raw = dev.get("pri_address")
            if isinstance(pri_raw, bool):
                raise ValueError("pri_address must be in 0x0001..0x7FFF or 0xC000..0xFEFF")
            if (
                pri_raw is None
                or (isinstance(pri_raw, str) and not pri_raw.strip())
                or pri_raw == 0
                or (isinstance(pri_raw, str) and pri_raw.strip().lower() in _ZERO_ADDR_STRS)
            ):
                pri = 0
            else:
                pri = parse_address(pri_raw)
                if pri == 0:
                    raise ValueError("pri_address must be in 0x0001..0x7FFF or 0xC000..0xFEFF")
            if pri == 0 and not mac:
                raise ValueError("请填写设备 MAC 地址（或展开高级选项填写单播 / 组控地址）")

            explicit_did = str(dev.get("did") or "").strip()
            existing = _find_mesh_dev(
                self.config["mesh"].get("devices", []),
                did=explicit_did,
                mac=mac,
                pri=pri,
            )

            # Keep existing pri_address when editing a MAC-first device without changing address
            if pri == 0 and existing is not None and int(existing.get("pri_address") or 0) > 0:
                pri = int(existing["pri_address"])

            is_grp = is_group_address(pri)
            ele_num = 1 if is_grp else _clamp_ele_num(dev.get("ele_num"), int((existing.get("ele_num") if existing else 1) or 1))

            if explicit_did:
                did = explicit_did
            elif existing is not None and existing.get("did"):
                did = str(existing["did"])
            elif pri > 0:
                did = f"mesh_{pri:04x}"
            else:
                did = f"mesh_{mac.replace(':', '').lower()}"

            remove_dids = {did}
            if existing is not None and existing.get("did"):
                remove_dids.add(str(existing["did"]))

            if pri > 0:
                conflict = self.find_address_conflict(pri, ele_num, exclude_dids=remove_dids, allow_group=True)
                if conflict:
                    raise ValueError(conflict)

            cat = _norm_category(dev.get("category"), str((existing.get("category") if existing else "switch") or "switch"))
            proto = _norm_proto(dev.get("proto"), str((existing.get("proto") if existing else "auto") or "auto"))
            dkey = str(dev.get("dev_key") or dev.get("device_key") or "").strip().lower()
            if dkey and not _HEX32_RE.fullmatch(dkey):
                raise ValueError("dev_key must be 32 hex characters")
            if not dkey and existing is not None:
                dkey = str(existing.get("dev_key") or "").strip().lower()
            default_name = f"Mesh {mac[-5:]}" if mac else (f"Group 0x{pri:04X}" if is_grp else f"Mesh 0x{pri:04X}")
            rec: dict[str, Any] = {
                "did": did,
                "name": str(dev.get("name") or (existing.get("name") if existing else "") or default_name).strip()[:64],
                "mac": mac or (normalize_mac(str(existing.get("mac") or "")) if existing else ""),
                "pdid": _safe_nonneg_int(dev.get("pdid"), int(existing.get("pdid") or 0) if existing else 0),
                "model": str(dev.get("model") or (existing.get("model") if existing else "") or "").strip()[:64],
                "urn": str(dev.get("urn") or dev.get("spec_type") or (existing.get("urn") if existing else "") or "").strip()[:128],
                "pri_address": pri,
                "ele_num": ele_num,
                "mesh_type": _safe_nonneg_int(dev.get("mesh_type"), int(existing.get("mesh_type") or 0) if existing else 0),
                "category": cat,
                "proto": proto,
                "dev_key": dkey,
            }
            if "room" in dev:
                clean_room = str(dev.get("room") or "").strip()[:64]
                if clean_room:
                    rec["room"] = clean_room
            elif existing is not None and existing.get("room"):
                rec["room"] = str(existing["room"]).strip()[:64]
            if "split_names" in dev:
                s_names = _norm_split_names(dev.get("split_names"))
            elif existing is not None:
                s_names = _norm_split_names(existing.get("split_names"))
            else:
                s_names = {}
            if s_names:
                rec["split_names"] = s_names
            r_prefs = _norm_restore_prefs(
                dev.get("restore_prefs") if "restore_prefs" in dev else (existing.get("restore_prefs") if existing else None)
            )
            if r_prefs:
                rec["restore_prefs"] = r_prefs
            if is_grp:
                m_raw = (
                    dev.get("members")
                    if dev.get("members") is not None
                    else (
                        dev.get("member_dids")
                        if dev.get("member_dids") is not None
                        else (existing.get("members") if existing else None)
                    )
                )
                members = _norm_member_dids(m_raw)
                if members:
                    rec["members"] = members
            if existing is not None:
                rec = _merge_mesh_device_fields(existing, rec, explicit_user_edit=True)
            devs = [
                d
                for d in self.config["mesh"].get("devices", [])
                if isinstance(d, dict) and d.get("did") not in remove_dids
            ]
            devs.append(rec)
            self.config["mesh"]["devices"] = devs
        self.save(fsync=fsync)
        return rec

    def remove_mesh_device(self, did: str) -> bool:
        with self._lock:
            before = len(self.config["mesh"].get("devices", []))
            self.config["mesh"]["devices"] = [
                d for d in self.config["mesh"].get("devices", []) if not (isinstance(d, dict) and d.get("did") == did)
            ]
            changed = len(self.config["mesh"]["devices"]) != before
        if changed:
            self.save()
        return changed

    def remove_mibeacon_device(self, mac: str) -> bool:
        with self._lock:
            norm = normalize_mac(mac)
            if not norm:
                return False
            before = len(self.config["mibeacon"].get("devices", []))
            self.config["mibeacon"]["devices"] = [
                d
                for d in self.config["mibeacon"].get("devices", [])
                if not (isinstance(d, dict) and normalize_mac(d.get("mac", "")) == norm)
            ]
            changed = len(self.config["mibeacon"]["devices"]) != before
            if changed:
                self._mb_cache = None
        if changed:
            self.save()
        return changed

    def export_bundle(self, *, include_secrets: bool = False) -> dict:
        """Export a portable JSON bundle compatible with HACS `import_json`, backups & nRF Mesh."""
        with self._lock:
            m = self.config["mesh"]
            mesh_devs = []
            for d in m.get("devices", []):
                if not isinstance(d, dict):
                    continue
                item: dict[str, Any] = {
                    "did": d.get("did", ""),
                    "name": d.get("name", ""),
                    "mac": d.get("mac", ""),
                    "pdid": int(d.get("pdid") or 0),
                    "model": d.get("model", ""),
                    "urn": d.get("urn", ""),
                    "pri_address": int(d.get("pri_address") or 0),
                    "ele_num": int(d.get("ele_num") or 1),
                    "mesh_type": int(d.get("mesh_type") or 0),
                    "category": d.get("category", "switch"),
                    "proto": str(d.get("proto") or "auto"),
                }
                if d.get("room"):
                    item["room"] = str(d["room"]).strip()[:64]
                s_names = _norm_split_names(d.get("split_names"))
                if s_names:
                    item["split_names"] = s_names
                r_prefs = _norm_restore_prefs(d.get("restore_prefs"))
                if r_prefs:
                    item["restore_prefs"] = r_prefs
                if is_group_address(int(d.get("pri_address") or 0)):
                    members = _norm_member_dids(d.get("members") or d.get("member_dids"))
                    if members:
                        item["members"] = members
                if include_secrets and d.get("dev_key"):
                    item["dev_key"] = d["dev_key"]
                mesh_devs.append(item)

            mesh_out: dict = {
                "iv_index": int(m.get("iv_index", 0)),
                "unicast_address": int(m.get("unicast_address", 1)),
                "devices": mesh_devs,
            }
            if include_secrets:
                mesh_out["net_key"] = str(m.get("net_key") or "")
                mesh_out["app_key"] = str(m.get("app_key") or "")

            mb_devs = []
            for d in self.config["mibeacon"].get("devices", []):
                if not isinstance(d, dict):
                    continue
                mb_item = {
                    "mac": d.get("mac", ""),
                    "did": d.get("did", ""),
                    "name": d.get("name", ""),
                    "model": d.get("model", ""),
                }
                if d.get("room"):
                    mb_item["room"] = str(d["room"]).strip()[:64]
                if include_secrets and d.get("beaconkey") and not is_placeholder_beaconkey(d.get("beaconkey")):
                    mb_item["beaconkey"] = d["beaconkey"]
                mb_devs.append(mb_item)

            out_bundle: dict[str, Any] = {"mesh": mesh_out, "mibeacon": {"devices": mb_devs}}
            gws = self.config.get("mesh_gateways", [])
            if gws:
                out_bundle["mesh_gateways"] = (
                    normalize_gateway_list(gws) if include_secrets else redact_gateway_list(gws)
                )
            return out_bundle

    def upsert_mibeacon_device(
        self,
        mac: str,
        *,
        name: str = "",
        beaconkey: str = "",
        model: str = "",
        room: str | None = None,
    ) -> dict:
        with self._lock:
            norm = normalize_mac(mac)
            if not norm:
                raise ValueError("invalid MAC address")
            key = beaconkey.strip().lower()
            if key and not _HEX24_OR_32_RE.fullmatch(key):
                raise ValueError("beaconkey must be 24 or 32 hex chars")
            if is_placeholder_beaconkey(key):
                raise ValueError("beaconkey cannot be a placeholder (all 0s or all Fs)")
            devs = [d for d in self.config["mibeacon"].get("devices", []) if isinstance(d, dict)]
            existing = next((d for d in devs if normalize_mac(d.get("mac", "")) == norm), None)
            if existing is not None:
                if name.strip():
                    existing["name"] = name.strip()[:64]
                if key:
                    existing["beaconkey"] = key
                elif is_placeholder_beaconkey(existing.get("beaconkey")):
                    existing["beaconkey"] = ""
                if model.strip():
                    existing["model"] = model.strip()[:64]
                if room is not None:
                    clean_r = str(room).strip()[:64]
                    if clean_r:
                        existing["room"] = clean_r
                    else:
                        existing.pop("room", None)
                rec = existing
            else:
                rec = {
                    "mac": norm,
                    "did": f"ble_{norm.replace(':', '').lower()}",
                    "name": name.strip()[:64] or f"MiBeacon {norm[-5:]}",
                    "beaconkey": key,
                    "model": model.strip()[:64],
                }
                if room is not None and str(room).strip():
                    rec["room"] = str(room).strip()[:64]
                devs.append(rec)
            self.config["mibeacon"]["devices"] = devs
            supp = self.config["mibeacon"].get("suppressed_macs")
            if isinstance(supp, list):
                filtered_supp = [m for m in supp if normalize_mac(str(m)) != norm]
                if len(filtered_supp) != len(supp):
                    self.config["mibeacon"]["suppressed_macs"] = filtered_supp
            self._suppressed_macs_cache = None
            self._mb_cache = None
        self.save()
        return rec

    def mesh_devices(self) -> list[MeshDevice]:
        with self._lock:
            out: list[MeshDevice] = []
            for d in self.config["mesh"].get("devices", []):
                if not isinstance(d, dict) or not d.get("did"):
                    continue
                out.append(
                    MeshDevice(
                        did=str(d["did"]),
                        name=str(d.get("name") or d["did"]),
                        mac=normalize_mac(str(d.get("mac") or "")),
                        pdid=int(d.get("pdid") or 0),
                        model=str(d.get("model") or ""),
                        urn=str(d.get("urn") or ""),
                        pri_address=int(d.get("pri_address") or 0),
                        ele_num=int(d.get("ele_num") or 1),
                        mesh_type=int(d.get("mesh_type") or 0),
                        category=str(d.get("category") or "switch"),
                        proto=str(d.get("proto") or "auto"),
                        dev_key=str(d.get("dev_key") or "").strip().lower(),
                        room=str(d.get("room") or "").strip()[:64],
                        restore_prefs=_norm_restore_prefs(d.get("restore_prefs")),
                        member_dids=tuple(_norm_member_dids(d.get("members") or d.get("member_dids"))),
                        saved=True,
                    )
                )
            return out

    def _ensure_mb_cache_locked(self) -> dict[str, tuple[dict, bytes]]:
        if self._mb_cache is not None:
            return self._mb_cache
        cache: dict[str, tuple[dict, bytes]] = {}
        for d in self.config["mibeacon"].get("devices", []):
            if not isinstance(d, dict):
                continue
            mac = normalize_mac(str(d.get("mac") or ""))
            if not mac:
                continue
            bkey = b""
            raw_key = str(d.get("beaconkey") or "").strip()
            if raw_key and not is_placeholder_beaconkey(raw_key):
                with contextlib.suppress(ValueError):
                    bkey = bytes.fromhex(raw_key)
            cache[mac] = (dict(d), bkey)
        self._mb_cache = cache
        return cache

    def mibeacon_entry_for_mac(self, mac: str) -> tuple[dict, bytes] | None:
        """Fast cached lookup returning `(device_dict, decoded_beaconkey_bytes)` for normalized MAC."""
        cache = self._mb_cache
        if cache is not None:
            return cache.get(mac)
        with self._lock:
            return self._ensure_mb_cache_locked().get(mac)

    def mibeacon_keys_by_mac(self) -> dict[str, dict]:
        with self._lock:
            return {mac: dict(meta) for mac, (meta, _bkey) in self._ensure_mb_cache_locked().items()}

    def redacted_config(
        self,
        *,
        include_devices: bool = True,
        include_mibeacon_devices: bool | None = None,
    ) -> dict:
        """Return safe UI/API view of config with all cryptographic secrets redacted."""
        with self._lock:
            cfg = self.config
            mesh = cfg["mesh"]
            mqtt = cfg["mqtt"]
            mesh_out: dict[str, Any] = {
                "has_net_key": bool(mesh.get("net_key")),
                "has_app_key": bool(mesh.get("app_key")),
                "iv_index": int(mesh.get("iv_index", 0)),
                "unicast_address": int(mesh.get("unicast_address", 1)),
                "auto_assign_room": bool(mesh.get("auto_assign_room", True)),
                "auto_self_heal": bool(mesh.get("auto_self_heal", True)),
            }
            if include_devices:
                mesh_out["devices"] = [
                    {
                        **{k: v for k, v in d.items() if k != "dev_key"},
                        "has_dev_key": bool(d.get("dev_key")),
                        "is_group": is_group_address(int(d.get("pri_address") or 0)),
                    }
                    for d in mesh.get("devices", [])
                    if isinstance(d, dict)
                ]
            mb_out: dict[str, Any] = {
                "auto_discover_ble": bool(cfg.get("mibeacon", {}).get("auto_discover_ble", False)),
            }
            if include_devices if include_mibeacon_devices is None else include_mibeacon_devices:
                mb_out["devices"] = [
                    {
                        "mac": d.get("mac", ""),
                        "did": d.get("did", ""),
                        "name": d.get("name", ""),
                        "model": d.get("model", ""),
                        "room": d.get("room", ""),
                        "has_beaconkey": bool(d.get("beaconkey")) and not is_placeholder_beaconkey(d.get("beaconkey")),
                        "placeholder_beaconkey": is_placeholder_beaconkey(d.get("beaconkey")),
                    }
                    for d in cfg["mibeacon"].get("devices", [])
                    if isinstance(d, dict)
                ]
            return {
                "proxies": [
                    {
                        "host": p.get("host", ""),
                        "port": int(p.get("port", 6053)),
                        "name": p.get("name", ""),
                        "room": p.get("room", ""),
                        "enabled": bool(p.get("enabled", True)),
                        "has_noise_psk": bool(p.get("noise_psk")),
                    }
                    for p in cfg.get("proxies", [])
                    if isinstance(p, dict)
                ],
                "local_ble": dict(cfg.get("local_ble", {})),
                "mesh": mesh_out,
                "mibeacon": mb_out,
                "mqtt": {
                    "enabled": bool(mqtt.get("enabled", False)),
                    "host": mqtt.get("host", ""),
                    "port": int(mqtt.get("port", 1883)),
                    "tls": bool(mqtt.get("tls", False)),
                    "username": mqtt.get("username", ""),
                    "has_password": bool(mqtt.get("password")),
                    "discovery_prefix": mqtt.get("discovery_prefix", "homeassistant"),
                    "topic_prefix": mqtt.get("topic_prefix", "esphome_xiaomi_mesh"),
                },
                "web": {
                    "host": str(cfg.get("web", {}).get("host", "127.0.0.1")),
                    "port": int(cfg.get("web", {}).get("port", 18090)),
                    "has_auth_token": bool(cfg.get("web", {}).get("auth_token")),
                },
                "mesh_gateways": redact_gateway_list(cfg.get("mesh_gateways", [])),
            }

    def suppressed_mibeacon_macs(self) -> frozenset[str]:
        """Return cached normalized frozenset of user-suppressed MiBeacon MACs."""
        cached = self._suppressed_macs_cache
        if cached is not None:
            return cached
        with self._lock:
            supp = self.config["mibeacon"].get("suppressed_macs")
            out = frozenset(
                n for x in supp if (n := normalize_mac(str(x)))
            ) if isinstance(supp, list) else frozenset()
            self._suppressed_macs_cache = out
            return out

    def set_local_ble(self, *, enabled: bool, adapter: str = "") -> dict[str, Any]:
        """Update and persist local host Bluetooth configuration."""
        clean_adapter = "".join(ch for ch in str(adapter or "").strip() if ch.isalnum() or ch in "-_:.")[:32]
        with self._lock:
            self.config["local_ble"] = {
                "enabled": bool(enabled),
                "adapter": clean_adapter,
            }
            res = dict(self.config["local_ble"])
        self.save()
        return res

    def suppress_mibeacon_mac(self, mac: str) -> None:
        """Remember a deleted passive BLE MAC so optional auto-discovery does not re-add it."""
        norm = normalize_mac(mac)
        if not norm:
            return
        with self._lock:
            supp = self.config["mibeacon"].get("suppressed_macs")
            items = [normalize_mac(str(x)) for x in supp if normalize_mac(str(x))] if isinstance(supp, list) else []
            if norm not in items:
                items.append(norm)
            self.config["mibeacon"]["suppressed_macs"] = items[-128:]
            self._suppressed_macs_cache = None
        self.save()

    def set_discovery_options(
        self,
        *,
        auto_assign_room: bool | None = None,
        auto_discover_ble: bool | None = None,
        auto_self_heal: bool | None = None,
    ) -> dict[str, bool]:
        """Update and persist nearest-room assignment, BLE auto-join, and self-heal flags."""
        with self._lock:
            if auto_assign_room is not None:
                self.config["mesh"]["auto_assign_room"] = bool(auto_assign_room)
            if auto_discover_ble is not None:
                self.config["mibeacon"]["auto_discover_ble"] = bool(auto_discover_ble)
            if auto_self_heal is not None:
                self.config["mesh"]["auto_self_heal"] = bool(auto_self_heal)
            res = {
                "auto_assign_room": bool(self.config["mesh"].get("auto_assign_room", True)),
                "auto_discover_ble": bool(self.config["mibeacon"].get("auto_discover_ble", False)),
            }
            if auto_self_heal is not None:
                res["auto_self_heal"] = bool(self.config["mesh"].get("auto_self_heal", True))
        self.save()
        return res

    def upsert_mesh_gateway(
        self,
        ip: str,
        token: str = "",
        *,
        name: str = "",
        did: str = "",
        model: str = "",
        enabled: bool = True,
    ) -> dict[str, Any]:
        """Add or update a LAN Xiaomi BLE Mesh gateway (`IP` + 32-hex `token`)."""
        clean_ip = str(ip or "").strip()
        if not is_valid_gateway_ip(clean_ip):
            raise ValueError("网关 IP 格式无效（需为局域网 IPv4 地址）")
        clean_tok = str(token or "").strip().lower()
        if clean_tok and not is_valid_miio_token(clean_tok):
            raise ValueError("网关 Token 必须为 32 位有效十六进制字符")
        with self._lock:
            existing_list = [dict(x) for x in self.config.get("mesh_gateways", []) if isinstance(x, dict)]
            cur = next((x for x in existing_list if str(x.get("ip") or "").strip() == clean_ip), None)
            if not clean_tok and cur is not None:
                clean_tok = str(cur.get("token") or "").strip().lower()
            if not is_valid_miio_token(clean_tok):
                raise ValueError("首次添加局域网小米网关需要填写 32 位 Token")
            entry = {
                "did": str(did or (cur.get("did") if cur else "") or "").strip()[:64],
                "name": str(name or (cur.get("name") if cur else "") or model or clean_ip).strip()[:64],
                "model": str(model or (cur.get("model") if cur else "") or "").strip()[:64],
                "ip": clean_ip,
                "token": clean_tok,
                "enabled": bool(enabled),
            }
            self.config["mesh_gateways"] = merge_gateway_lists(existing_list, [entry])
        self.save()
        return redact_gateway_list([entry])[0]

    def remove_mesh_gateway(self, ip_or_did: str) -> bool:
        """Remove a saved LAN Xiaomi gateway by IP or DID."""
        key = str(ip_or_did or "").strip()
        if not key:
            return False
        with self._lock:
            cur = [x for x in self.config.get("mesh_gateways", []) if isinstance(x, dict)]
            kept = [x for x in cur if str(x.get("ip") or "").strip() != key and str(x.get("did") or "").strip() != key]
            changed = len(kept) != len(cur)
            if changed:
                self.config["mesh_gateways"] = kept
        if changed:
            self.save()
        return changed
