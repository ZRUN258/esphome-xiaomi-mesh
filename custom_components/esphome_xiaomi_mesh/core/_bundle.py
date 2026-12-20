"""Reusable bundle parsing, validation, proxy merging, and unicast address helpers for config flows."""
from __future__ import annotations

import json
import re
import secrets
from typing import Any

from ..const import (
    CONF_APP_KEY,
    CONF_DEVICES,
    CONF_IV_INDEX,
    CONF_MESH_GATEWAYS,
    CONF_MIBEACON_DEVICES,
    CONF_NET_KEY,
    CONF_PROXIES,
    CONF_UNICAST_ADDRESS,
)
from ..mesh import is_placeholder_beaconkey, merge_gateway_lists, normalize_gateway_list
from ..mesh._mesh_crypto import (
    RESERVED_UNICAST_START,
    find_device_routing_conflicts,
    is_group_address,
    k3,
    normalize_mac as _mc_normalize_mac,
    parse_mesh_address as _mc_parse_mesh_address,
    validate_device_unicast_span,
)

HEX8_RE = re.compile(r"^[0-9a-fA-F]{8}$")
HEX32_RE = re.compile(r"^[0-9a-fA-F]{32}$")
HEX24_OR_32_RE = re.compile(r"^[0-9a-fA-F]{24}$|^[0-9a-fA-F]{32}$")
VALID_CATEGORIES: tuple[str, ...] = (
    "switch",
    "plug",
    "light",
    "dimmer",
    "cct_light",
    "rgb_light",
    "sensor",
    "curtain",
    "climate",
)
VALID_PROTOS: tuple[str, ...] = ("auto", "miot", "sig")
_ZERO_ADDR_STRS = frozenset({"0", "0x0", "0x00", "0x000", "0x0000"})


def compute_controller_unique_id(net_key_hex: str, unicast_address: int) -> str:
    """Return canonical `(network_id, controller_address)` unique ID for a Mesh controller entry."""
    nk = str(net_key_hex or "").strip().lower()
    raw = bytes.fromhex(nk)
    if len(raw) != 16:
        raise ValueError("net_key must be 16 bytes (32 hex chars)")
    uni = max(1, min(0x7FFF, int(unicast_address or 1)))
    return f"{k3(raw).hex()}:0x{uni:04x}"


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


def parse_hex32(val: str) -> str:
    s = val.strip().lower()
    if not HEX32_RE.fullmatch(s):
        raise ValueError("must be 32 hex characters")
    return s


def normalize_mac(mac: str) -> str:
    res = _mc_normalize_mac(str(mac or ""))
    if not res:
        raise ValueError("invalid MAC address")
    return res


def parse_unicast(raw: object, *, allow_group: bool = False) -> int:
    val = _mc_parse_mesh_address(raw, allow_group=allow_group)
    if val > 0:
        return val
    if allow_group:
        raise ValueError("mesh address out of 0x0001..0x7FFF or group 0xC000..0xFEFF")
    raise ValueError("unicast address out of 0x0001..0x7FFF")


def parse_mesh_address(raw: object) -> int:
    """Parse a Mesh unicast (`0x0001..0x7FFF`) or group (`0xC000..0xFEFF`) address."""
    return parse_unicast(raw, allow_group=True)


def fmt_unicast(addr: int) -> str:
    return f"0x{addr:04X}" if addr > 1 else str(addr)


def collect_used_unicast(cur: dict[str, Any], extra_used: set[int] | None = None) -> set[int]:
    used: set[int] = {a for a in (extra_used or ()) if 1 <= int(a) <= 0x7FFF} | {
        int(cur.get(CONF_UNICAST_ADDRESS, 1))
    }
    for d in cur.get(CONF_DEVICES, []):
        if isinstance(d, dict) and d.get("pri_address"):
            p = int(d["pri_address"])
            n = max(1, min(16, int(d.get("ele_num") or 1)))
            if 1 <= p <= 0x7FFF:
                used.update(range(p, p + n))
    return used


def next_free_addr(cur: dict[str, Any], ele_num: int = 1) -> int:
    used = collect_used_unicast(cur)
    used.add(0x0001)
    cand = 0x0010
    while cand + ele_num - 1 < RESERVED_UNICAST_START:
        if all((cand + off) not in used for off in range(ele_num)):
            return cand
        cand += 1
    return 0x0010


def pick_rotated_controller_addr(cur: dict[str, Any], extra_used: set[int] | None = None) -> int:
    used = collect_used_unicast(cur, extra_used=extra_used)
    if 0x7E88 not in used:
        return 0x7E88
    for _ in range(32):
        cand = 0x7E00 + secrets.randbelow(0xEF)
        if cand not in used:
            return cand
    for cand in range(0x7E00, 0x7EFF):
        if cand not in used:
            return cand
    return 0x7EFE


def has_addr_conflict(
    cur: dict[str, Any],
    pri: int,
    ele_num: int,
    *,
    exclude_did: str = "",
    exclude_dids: set[str] | None = None,
) -> bool:
    skip = set(exclude_dids or ())
    if exclude_did:
        skip.add(exclude_did)
    if is_group_address(pri):
        for d in cur.get(CONF_DEVICES, []):
            if not isinstance(d, dict) or (skip and d.get("did") in skip):
                continue
            if int(d.get("pri_address") or 0) == pri:
                return True
        return False
    gw = int(cur.get(CONF_UNICAST_ADDRESS, 1))
    if validate_device_unicast_span(pri, ele_num, controller_addr=gw) is not None:
        return True
    lo = pri
    hi = pri + ele_num - 1
    for d in cur.get(CONF_DEVICES, []):
        if not isinstance(d, dict) or (skip and d.get("did") in skip):
            continue
        p = int(d.get("pri_address") or 0)
        n = max(1, min(16, int(d.get("ele_num") or 1)))
        if 1 <= p <= 0x7FFF and not (hi < p or lo > p + n - 1):
            return True
    return False


def parse_proxy_host_port(raw: str) -> tuple[str, int]:
    s = str(raw or "").strip()
    if not s:
        raise ValueError("empty proxy host")
    port = 6053
    if s.startswith("[") and "]:" in s:
        h, p_str = s[1:].split("]:", 1)
        host = h.strip()
        port = int(p_str.strip())
    elif ":" in s and s.count(":") == 1:
        h, p_str = s.split(":", 1)
        host = h.strip()
        port = int(p_str.strip())
    else:
        host = s.strip("[]")
    if not host or not (1 <= port <= 65535):
        raise ValueError("invalid proxy host or port")
    return host, port


def merge_proxy_lists(base: list[dict[str, Any]], extra: list[dict[str, Any]]) -> list[dict[str, Any]]:
    merged: dict[str, dict[str, Any]] = {}
    for item in [*base, *extra]:
        if not isinstance(item, dict):
            continue
        host = str(item.get("host") or "").strip()
        if not host:
            continue
        port = int(item.get("port") or 6053)
        if not (1 <= port <= 65535):
            port = 6053
        key = f"{host.lower()}:{port}"
        prev = merged.get(key, {})
        psk = str(item.get("noise_psk") or prev.get("noise_psk") or "").strip()
        p_entry: dict[str, Any] = {
            "host": host,
            "port": port,
            "noise_psk": psk,
            "name": str(item.get("name") or prev.get("name") or host).strip()[:64],
            "enabled": bool(item.get("enabled", True)),
        }
        room_s = str(item.get("room") or prev.get("room") or "").strip()[:64]
        if room_s:
            p_entry["room"] = room_s
        merged[key] = p_entry
    return list(merged.values())


def _extract_bundle_key(src: dict[str, Any], obj_key: str, str_keys: tuple[str, ...], list_key: str) -> str:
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


def parse_json_bundle(raw_json: str) -> dict[str, Any]:
    return parse_bundle_dict(json.loads(raw_json))


def parse_bundle_dict(obj: Any) -> dict[str, Any]:
    if not isinstance(obj, dict):
        raise ValueError("JSON root must be an object")
    src = obj.get("mesh") if isinstance(obj.get("mesh"), dict) else obj
    out: dict[str, Any] = {}

    nk = _extract_bundle_key(src, "primary_netkey", ("net_key", "netkey"), "net_keys")
    ak = _extract_bundle_key(src, "ctl_appkey", ("app_key", "appkey"), "app_keys")
    if nk:
        out["net_key"] = parse_hex32(nk)
    if ak:
        out["app_key"] = parse_hex32(ak)

    if "iv_index" in src and src["iv_index"] is not None:
        iv_raw = src["iv_index"]
        if isinstance(iv_raw, bool):
            raise ValueError("invalid iv_index")
        if isinstance(iv_raw, str):
            s = iv_raw.strip()
            if not s:
                raise ValueError("invalid iv_index")
            iv_val = int(s, 16) if (s.lower().startswith("0x") or HEX8_RE.fullmatch(s)) else int(s, 10)
        elif isinstance(iv_raw, int):
            iv_val = iv_raw
        else:
            raise ValueError("invalid iv_index")
        if not (0 <= iv_val <= 0xFFFFFFFF):
            raise ValueError("iv_index out of range")
        out["iv_index"] = iv_val
    for uni_key in ("unicast_address", "uni_address"):
        if uni_key in src and src[uni_key] is not None:
            out["unicast_address"] = parse_unicast(src[uni_key])
            break

    if isinstance(src.get("devices"), list):
        devs = []
        for d in src["devices"]:
            if not isinstance(d, dict):
                continue
            mac_raw = str(d.get("mac") or "").strip()
            mac = ""
            if mac_raw:
                try:
                    mac = normalize_mac(mac_raw)
                except ValueError:
                    mac = ""
            addr_raw = None
            for k in ("pri_address", "unicast_address", "uni_address", "addr", "address"):
                if d.get(k) is not None:
                    addr_raw = d.get(k)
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
                try:
                    pri = parse_unicast(addr_raw, allow_group=True)
                except ValueError:
                    continue
            if pri == 0 and not mac:
                continue
            is_grp = is_group_address(pri)
            ele_num = 1 if is_grp else max(1, min(16, int(d.get("ele_num") or 1)))
            cat = str(d.get("category") or "switch").strip().lower()
            if cat not in VALID_CATEGORIES:
                cat = "switch"
            proto = str(d.get("proto") or "auto").strip().lower()
            if proto not in VALID_PROTOS:
                proto = "auto"
            dkey = str(d.get("dev_key") or d.get("device_key") or "").strip().lower()
            if dkey and not HEX32_RE.fullmatch(dkey):
                dkey = ""
            default_did = f"mesh_{pri:04x}" if pri > 0 else f"mesh_{mac.replace(':', '').lower()}"
            default_name = (
                f"Mesh Group 0x{pri:04X}"
                if is_grp
                else (f"Mesh 0x{pri:04X}" if pri > 0 else f"Mesh {mac[-5:]}")
            )
            rec: dict[str, Any] = {
                "did": str(d.get("did") or default_did).strip(),
                "name": str(d.get("name") or default_name).strip()[:64],
                "mac": mac,
                "pdid": _safe_nonneg_int(d.get("pdid")),
                "model": str(d.get("model") or "").strip()[:64],
                "urn": str(d.get("urn") or d.get("spec_type") or "").strip()[:128],
                "pri_address": pri,
                "ele_num": ele_num,
                "mesh_type": _safe_nonneg_int(d.get("mesh_type")),
                "category": cat,
                "proto": proto,
                "dev_key": dkey,
            }
            room_s = str(d.get("room") or d.get("room_name") or "").strip()[:64]
            if room_s:
                rec["room"] = room_s
            s_names = _norm_split_names(d.get("split_names"))
            if s_names:
                rec["split_names"] = s_names
            r_prefs = _norm_restore_prefs(d.get("restore_prefs"))
            if r_prefs:
                rec["restore_prefs"] = r_prefs
            if is_grp:
                members = [
                    str(x or "").strip()[:64]
                    for x in (d.get("members") or d.get("member_dids") or ())
                    if str(x or "").strip()
                ][:64]
                if members:
                    rec["members"] = members
            devs.append(rec)
        conflicts = find_device_routing_conflicts(
            devs,
            controller_addr=int(out.get("unicast_address") or 0),
        )
        if conflicts:
            raise ValueError("Bundle device routing conflicts: " + "; ".join(conflicts))
        out["devices"] = devs

    mb_raw: list[Any] = []
    if isinstance(obj.get("mibeacon"), dict) and isinstance(obj["mibeacon"].get("devices"), list):
        mb_raw = obj["mibeacon"]["devices"]
    elif isinstance(obj.get("mibeacon"), list):
        mb_raw = obj["mibeacon"]
    elif isinstance(obj.get("bindkeys"), list):
        mb_raw = obj["bindkeys"]
    if mb_raw:
        parsed_mb = []
        for item in mb_raw:
            if not isinstance(item, dict):
                continue
            try:
                mac = normalize_mac(str(item.get("mac") or ""))
            except ValueError:
                continue
            bkey = str(item.get("beaconkey") or item.get("bindkey") or item.get("key") or "").strip().lower()
            if bkey and not HEX24_OR_32_RE.fullmatch(bkey):
                raise ValueError("invalid beaconkey")
            if is_placeholder_beaconkey(bkey):
                bkey = ""
            mb_entry: dict[str, Any] = {
                "mac": mac,
                "did": str(item.get("did") or f"ble_{mac.replace(':', '').lower()}").strip(),
                "name": str(item.get("name") or f"MiBeacon {mac[-5:]}").strip()[:64],
                "beaconkey": bkey,
                "model": str(item.get("model") or "").strip()[:64],
            }
            mb_room = str(item.get("room") or item.get("room_name") or "").strip()[:64]
            if mb_room:
                mb_entry["room"] = mb_room
            parsed_mb.append(mb_entry)
        if parsed_mb:
            out["mibeacon"] = parsed_mb

    if isinstance(obj.get("proxies"), list):
        parsed_proxies = []
        for item in obj["proxies"]:
            if not isinstance(item, dict):
                continue
            host = str(item.get("host") or "").strip()
            if not host:
                continue
            try:
                port = int(item.get("port") or 6053)
            except (ValueError, TypeError):
                port = 6053
            if not (1 <= port <= 65535):
                port = 6053
            px_entry: dict[str, Any] = {
                "host": host,
                "port": port,
                "noise_psk": str(item.get("noise_psk") or "").strip(),
                "name": str(item.get("name") or host).strip()[:64],
                "enabled": bool(item.get("enabled", True)),
            }
            px_room = str(item.get("room") or "").strip()[:64]
            if px_room:
                px_entry["room"] = px_room
            parsed_proxies.append(px_entry)
        if parsed_proxies:
            out["proxies"] = parsed_proxies
    gws = normalize_gateway_list(obj.get("mesh_gateways"))
    if gws:
        out["mesh_gateways"] = gws
    return out


def merge_parsed_bundle(updated: dict[str, Any], parsed: dict[str, Any]) -> dict[str, Any]:
    """Merge a parsed JSON/MiCloud bundle into `updated`, keeping existing dev_keys & learned addrs."""
    out = dict(updated)
    if "net_key" in parsed:
        out[CONF_NET_KEY] = parsed["net_key"]
    if "app_key" in parsed:
        out[CONF_APP_KEY] = parsed["app_key"]
    if "iv_index" in parsed:
        out[CONF_IV_INDEX] = int(parsed["iv_index"])
    if "unicast_address" in parsed:
        cur_uni = int(out.get(CONF_UNICAST_ADDRESS, 1) or 1)
        inc_uni = int(parsed["unicast_address"])
        if cur_uni == 1 or CONF_UNICAST_ADDRESS not in out:
            out[CONF_UNICAST_ADDRESS] = inc_uni
    if "devices" in parsed:
        by_did: dict[str, dict[str, Any]] = {}
        did_by_mac: dict[str, str] = {}
        did_by_pri: dict[int, str] = {}
        for d in out.get(CONF_DEVICES, []):
            if not isinstance(d, dict) or not d.get("did"):
                continue
            d_id = str(d["did"])
            d_obj = dict(d)
            by_did[d_id] = d_obj
            d_mac = _mc_normalize_mac(str(d_obj.get("mac") or ""))
            if d_mac:
                did_by_mac.setdefault(d_mac, d_id)
            d_pri = int(d_obj.get("pri_address") or 0)
            if d_pri > 0:
                did_by_pri.setdefault(d_pri, d_id)

        for d in parsed["devices"]:
            d_copy = dict(d)
            prev_did = d_copy["did"] if d_copy["did"] in by_did else ""
            if not prev_did and d_copy.get("mac"):
                prev_did = did_by_mac.get(_mc_normalize_mac(str(d_copy["mac"])), "")
            if not prev_did and int(d_copy.get("pri_address") or 0) > 0:
                prev_did = did_by_pri.get(int(d_copy["pri_address"]), "")
            prev = by_did.get(prev_did) if prev_did else None
            if prev is not None:
                if not d_copy.get("dev_key") and prev.get("dev_key"):
                    d_copy["dev_key"] = str(prev["dev_key"]).strip().lower()
                if not d_copy.get("model") and prev.get("model"):
                    d_copy["model"] = str(prev["model"]).strip()[:64]
                if not d_copy.get("urn") and prev.get("urn"):
                    d_copy["urn"] = str(prev["urn"]).strip()[:128]
                if int(d_copy.get("pri_address") or 0) == 0 and int(prev.get("pri_address") or 0) > 0:
                    d_copy["pri_address"] = int(prev["pri_address"])
                if int(d_copy.get("ele_num") or 1) < int(prev.get("ele_num") or 1):
                    d_copy["ele_num"] = int(prev["ele_num"])
                if int(d_copy.get("pdid") or 0) <= 0 and int(prev.get("pdid") or 0) > 0:
                    d_copy["pdid"] = int(prev["pdid"])
                if int(d_copy.get("mesh_type") or 0) == 0 and int(prev.get("mesh_type") or 0) != 0:
                    d_copy["mesh_type"] = int(prev["mesh_type"])
                if d_copy.get("proto") == "auto" and prev.get("proto") in ("miot", "sig"):
                    d_copy["proto"] = str(prev["proto"])
                if not d_copy.get("room") and prev.get("room"):
                    d_copy["room"] = str(prev["room"]).strip()[:64]
                prev_sn = _norm_split_names(prev.get("split_names"))
                new_sn = _norm_split_names(d_copy.get("split_names"))
                merged_sn = {**prev_sn, **new_sn}
                if merged_sn:
                    d_copy["split_names"] = merged_sn
                prev_rp = _norm_restore_prefs(prev.get("restore_prefs"))
                new_rp = _norm_restore_prefs(d_copy.get("restore_prefs"))
                merged_rp = {**prev_rp, **new_rp}
                if merged_rp:
                    d_copy["restore_prefs"] = merged_rp
                old_mac = _mc_normalize_mac(str(prev.get("mac") or ""))
                if old_mac and did_by_mac.get(old_mac) == prev["did"]:
                    did_by_mac.pop(old_mac, None)
                old_pri = int(prev.get("pri_address") or 0)
                if old_pri > 0 and did_by_pri.get(old_pri) == prev["did"]:
                    did_by_pri.pop(old_pri, None)
                if prev["did"] != d_copy["did"]:
                    by_did.pop(prev["did"], None)
            by_did[d_copy["did"]] = d_copy
            new_mac = _mc_normalize_mac(str(d_copy.get("mac") or ""))
            if new_mac:
                did_by_mac[new_mac] = d_copy["did"]
            new_pri = int(d_copy.get("pri_address") or 0)
            if new_pri > 0:
                did_by_pri[new_pri] = d_copy["did"]
        out[CONF_DEVICES] = list(by_did.values())
    if "mibeacon" in parsed:
        by_mac = {
            str(d["mac"]).upper(): dict(d)
            for d in out.get(CONF_MIBEACON_DEVICES, [])
            if isinstance(d, dict) and d.get("mac")
        }
        for d in parsed["mibeacon"]:
            d_copy = dict(d)
            prev_mb = by_mac.get(d_copy["mac"])
            if prev_mb is not None:
                prev_bk = str(prev_mb.get("beaconkey") or "").strip().lower()
                if not d_copy.get("beaconkey") and prev_bk and not is_placeholder_beaconkey(prev_bk):
                    d_copy["beaconkey"] = prev_bk
                if not d_copy.get("model") and prev_mb.get("model"):
                    d_copy["model"] = str(prev_mb["model"]).strip()[:64]
                if not d_copy.get("room") and prev_mb.get("room"):
                    d_copy["room"] = str(prev_mb["room"]).strip()[:64]
            by_mac[d_copy["mac"]] = d_copy
        out[CONF_MIBEACON_DEVICES] = list(by_mac.values())
    if "proxies" in parsed:
        out[CONF_PROXIES] = merge_proxy_lists(out.get(CONF_PROXIES, []), parsed["proxies"])
    if "mesh_gateways" in parsed:
        out[CONF_MESH_GATEWAYS] = merge_gateway_lists(out.get(CONF_MESH_GATEWAYS, []), parsed["mesh_gateways"])
    return out
