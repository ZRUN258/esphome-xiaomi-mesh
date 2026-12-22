"""Home Assistant integration and device diagnostics with layered secret redaction."""
from __future__ import annotations

import ipaddress
import re
import time
from collections.abc import Mapping
from typing import Any

from homeassistant.components.diagnostics import REDACTED, async_redact_data
from homeassistant.core import HomeAssistant
from homeassistant.helpers import device_registry as dr

from .const import DOMAIN
from .core import XiaomiMeshConfigEntry, XiaomiMeshCoordinator
from .mesh import is_placeholder_beaconkey

TO_REDACT: frozenset[str] = frozenset(
    {
        "net_key",
        "app_key",
        "dev_key",
        "device_key",
        "beaconkey",
        "bindkey",
        "noise_psk",
        "psk",
        "password",
        "token",
        "servicetoken",
        "service_token",
        "ssecurity",
        "passtoken",
        "pass_token",
        "cookie",
        "cookies",
        "secret",
        "authorization",
        "encryption_key",
        "import_json",
        "mac",
    }
)

_SECRET_KEY_RE = re.compile(
    r"(?i)(net_?key|app_?key|dev(?:ice)?_?key|beaconkey|bindkey|noise_?psk|psk|"
    r"token|ssecurity|passw|cookie|secret|authorization|encryption_?key)"
)
_IP_VALUE_KEYS = frozenset({"host", "ip", "proxy_key", "local_ip", "last_proxy", "last_tx_proxy"})
_MAC_RE = re.compile(r"\b[0-9A-Fa-f]{2}([:-][0-9A-Fa-f]{2}){5}\b")
_HEX_SECRET_RE = re.compile(r"\b[0-9a-fA-F]{24,}\b")
_IPV4_INLINE_RE = re.compile(r"(?<![0-9.])(?:\d{1,3}\.){3}\d{1,3}(?![0-9.])")
_IPV6_BRACKET_RE = re.compile(r"\[([0-9A-Fa-f:]+)\]")


def _mask_ip(raw: str) -> str:
    """Mask IPv4 addresses to `/24` (`a.b.c.x`) and IPv6 addresses to `/64`."""
    try:
        ip = ipaddress.ip_address(raw)
    except ValueError:
        return raw
    if ip.version == 4:
        return ".".join([*str(ip).split(".")[:3], "x"])
    return f"{ipaddress.ip_network(f'{ip}/64', strict=False).network_address}x"


def _mask_host_port(raw: str) -> str:
    masked = _mask_ip(raw)
    if masked != raw:
        return masked
    if raw.startswith("[") and "]:" in raw:
        inner, _, port = raw[1:].partition("]:")
        if port.isdigit():
            m_inner = _mask_ip(inner)
            if m_inner != inner:
                return f"[{m_inner}]:{port}"
    host, sep, port = raw.rpartition(":")
    if sep and port.isdigit():
        m_host = _mask_ip(host)
        if m_host != host:
            return f"{m_host}:{port}"
    return raw


def _scrub_text(text: str) -> str:
    text = _IPV4_INLINE_RE.sub(lambda m: _mask_ip(m.group(0)), text)
    text = _IPV6_BRACKET_RE.sub(
        lambda m: f"[{_mask_ip(m.group(1))}]" if _mask_ip(m.group(1)) != m.group(1) else m.group(0),
        text,
    )
    text = _MAC_RE.sub(REDACTED, text)
    return _HEX_SECRET_RE.sub(REDACTED, text)


def _redact_layered(obj: Any) -> Any:
    """Apply layered key, IP, MAC, and >=24-char hex token redaction recursively."""
    if isinstance(obj, Mapping):
        out: dict[Any, Any] = {}
        for k, v in obj.items():
            ks = str(k)
            lk = ks.lower()
            out_k = _scrub_text(_mask_host_port(ks)) if isinstance(k, str) else k
            if v in (None, "", [], {}, ()):
                out[out_k] = v
                continue
            if lk in TO_REDACT or (
                isinstance(v, (str, bytes, Mapping, list, tuple)) and _SECRET_KEY_RE.search(lk)
            ):
                out[out_k] = REDACTED
            elif lk in _IP_VALUE_KEYS and isinstance(v, str):
                out[out_k] = _scrub_text(_mask_host_port(v))
            else:
                out[out_k] = _redact_layered(v)
        return out
    if isinstance(obj, (list, tuple)):
        return [_redact_layered(item) for item in obj]
    if isinstance(obj, set):
        return [_redact_layered(item) for item in sorted(obj, key=str)]
    if isinstance(obj, str):
        return _scrub_text(obj)
    return obj


def _device_rssi_by_keys(
    coordinator: XiaomiMeshCoordinator, *keys: str
) -> dict[str, dict[str, Any]]:
    raw_map = getattr(coordinator.pool, "_device_proxy_rssi", None)
    if not isinstance(raw_map, Mapping):
        return {}
    pmap = None
    for k in keys:
        if k:
            pmap = raw_map.get(k) or raw_map.get(k.upper())
            if isinstance(pmap, Mapping):
                break
    if not isinstance(pmap, Mapping):
        return {}
    now = time.monotonic()
    out: dict[str, dict[str, Any]] = {}
    for pkey, sample in pmap.items():
        out[str(pkey)] = {
            "ema_rssi": round(sample.ema_rssi, 1),
            "last_rssi": sample.last_rssi,
            "age_s": round(max(0.0, now - sample.last_seen), 1),
            "source": sample.source,
        }
    return out


def _device_rssi_summary(coordinator: XiaomiMeshCoordinator, dev: Any) -> dict[str, dict[str, Any]]:
    return _device_rssi_by_keys(coordinator, str(getattr(dev, "did", "") or ""), str(getattr(dev, "mac", "") or ""))


def _device_last_tx(coordinator: XiaomiMeshCoordinator, did: str) -> tuple[str, str]:
    pool = getattr(coordinator, "pool", None)
    if pool is None or not did:
        return "", ""
    for attr in ("_tx_diag_history", "_last_tx_proxy"):
        tbl = getattr(pool, attr, None)
        if isinstance(tbl, Mapping):
            rec = tbl.get(did)
            if isinstance(rec, tuple) and len(rec) >= 2:
                return str(rec[0] or ""), str(rec[1] or "")
    return "", ""


def _build_mesh_device_diag(coordinator: XiaomiMeshCoordinator, did: str) -> dict[str, Any] | None:
    dev = coordinator.mesh.devices_by_did.get(did)
    if dev is None:
        return None
    last_tx_proxy, last_tx_bearer = _device_last_tx(coordinator, dev.did)
    return {
        "did": dev.did,
        "name": dev.name,
        "mac": dev.mac,
        "model": dev.model,
        "category": dev.category,
        "pri_address": f"0x{dev.pri_address:04X}",
        "is_group": dev.is_group,
        "ele_num": dev.ele_num,
        "proto": dev.proto,
        "learned_proto": dev.learned_proto,
        "saved": dev.saved,
        "exposed": coordinator.is_device_exposed(dev),
        "has_dev_key": bool(dev.dev_key),
        "factory_reset_pending": dev.factory_reset_pending,
        "unreachable": dev.did in getattr(coordinator, "_unreachable_dids", ()),
        "last_rssi": dev.last_rssi,
        "last_bearer": dev.last_bearer,
        "last_proxy": dev.last_proxy,
        "last_tx_bearer": last_tx_bearer,
        "last_tx_proxy": last_tx_proxy,
        "device_rssi": _device_rssi_summary(coordinator, dev),
        "last_event": dev.last_event,
        "last_values": {f"{s}:{p}": v for (s, p), v in dev.last_values.items()},
        "learned_rule_keys": [f"{s}:{p}" for s, p in sorted(dev.learned_rules.keys())],
        "spec": (
            {
                "urn": dev.spec.urn,
                "switch_siids": list(dev.spec.switch_siids),
                "light_count": len(dev.spec.light_specs()),
                "curtain_count": len(dev.spec.curtain_specs()),
                "climate_count": len(dev.spec.climate_specs()),
                "extended_prop_count": len(dev.spec.extended_properties),
                "event_group_count": len(dev.spec.event_groups),
            }
            if dev.spec is not None
            else None
        ),
    }


def _collect_runtime_snapshot(coordinator: XiaomiMeshCoordinator) -> dict[str, Any]:
    return coordinator.get_diagnostics_snapshot()


async def async_get_config_entry_diagnostics(
    hass: HomeAssistant,
    entry: XiaomiMeshConfigEntry,
) -> dict[str, Any]:
    """Return redacted diagnostics for an ESPHome Xiaomi BLE Mesh config entry."""
    coordinator = getattr(entry, "runtime_data", None)
    payload: dict[str, Any] = {
        "entry": {
            "entry_id": entry.entry_id,
            "version": entry.version,
            "title": entry.title,
            "data": dict(entry.data),
            "options": dict(entry.options),
        },
        "runtime": _collect_runtime_snapshot(coordinator) if coordinator is not None else None,
    }
    ha_redacted = async_redact_data(payload, TO_REDACT)
    return _redact_layered(ha_redacted)


async def async_get_device_diagnostics(
    hass: HomeAssistant,
    entry: XiaomiMeshConfigEntry,
    device: dr.DeviceEntry,
) -> dict[str, Any]:
    """Return redacted diagnostics for a single Mesh, MiBeacon, or Hub device."""
    coordinator = getattr(entry, "runtime_data", None)
    idents = [ident for domain, ident in device.identifiers if domain == DOMAIN and ident]
    if f"hub_{entry.entry_id}" in idents:
        return await async_get_config_entry_diagnostics(hass, entry)

    device_payload: dict[str, Any] = {
        "device_entry": {
            "id": device.id,
            "name": device.name,
            "manufacturer": device.manufacturer,
            "model": device.model,
            "identifiers": idents,
        },
        "mesh_device": None,
        "mibeacon_device": None,
    }
    if coordinator is not None:
        for ident in idents:
            if ident.startswith("ble_"):
                target_hex = ident[4:].lower()
                for mac, meta in coordinator.mibeacon_keys.items():
                    if mac.replace(":", "").lower() == target_hex:
                        unhandled = getattr(coordinator, "_mibeacon_unhandled_eids", {}).get(mac.upper(), {})
                        device_payload["mibeacon_device"] = {
                            "mac": mac,
                            "name": str(meta.get("name") or ""),
                            "model": str(meta.get("model") or ""),
                            "has_beaconkey": bool(meta.get("beaconkey"))
                            and not is_placeholder_beaconkey(meta.get("beaconkey")),
                            "placeholder_beaconkey": is_placeholder_beaconkey(meta.get("beaconkey")),
                            "states": dict(coordinator.mibeacon_states.get(mac, {})),
                            "device_rssi": _device_rssi_by_keys(coordinator, ident, mac),
                            "unhandled_eids": dict(unhandled) if isinstance(unhandled, Mapping) else {},
                        }
                        break
            else:
                mesh_diag = _build_mesh_device_diag(coordinator, ident)
                if mesh_diag is not None:
                    device_payload["mesh_device"] = mesh_diag

    ha_redacted = async_redact_data(device_payload, TO_REDACT)
    return _redact_layered(ha_redacted)
