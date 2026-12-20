"""Config flow and menu-based Options flow for ESPHome Xiaomi BLE Mesh."""
from __future__ import annotations

import logging
import time
from collections.abc import Mapping, Sequence
from functools import partial
from typing import Any

from homeassistant import config_entries
from homeassistant.config_entries import ConfigFlowResult
from homeassistant.core import HomeAssistant, callback
from homeassistant.helpers import device_registry as dr, selector
import voluptuous as vol

from .cloud import CLOUD_REGIONS, MiCloudError, MiCloudQrManager, MiCloudQrSession
from .const import (
    CONF_APP_KEY,
    CONF_AUTO_ASSIGN_ROOM,
    CONF_AUTO_DISCOVER,
    CONF_AUTO_DISCOVER_BLE,
    CONF_AUTO_SELF_HEAL,
    CONF_COMMAND_RETRIES,
    CONF_COMMAND_VERIFY,
    CONF_DEVICES,
    CONF_IMPORT_JSON,
    CONF_IV_INDEX,
    CONF_MESH_GATEWAYS,
    CONF_MIBEACON_DEVICES,
    CONF_NET_KEY,
    CONF_PROXIES,
    CONF_SEQ,
    CONF_UNICAST_ADDRESS,
    DOMAIN,
)
from .core import XiaomiMeshConfigEntry, XiaomiMeshCoordinator
from .core._bundle import (
    HEX24_OR_32_RE as _HEX24_OR_32_RE,
    VALID_CATEGORIES as _VALID_CATEGORIES,
    VALID_PROTOS as _VALID_PROTOS,
    compute_controller_unique_id as _compute_controller_unique_id,
    fmt_unicast as _fmt_unicast,
    has_addr_conflict as _has_addr_conflict,
    is_group_address as _is_group_address,
    merge_parsed_bundle as _merge_parsed_bundle,
    merge_proxy_lists as _merge_proxy_lists,
    next_free_addr as _next_free_addr,
    normalize_mac as _normalize_mac,
    parse_bundle_dict as _parse_bundle_dict,
    parse_hex32 as _parse_hex32,
    parse_json_bundle as _parse_json_bundle,
    parse_proxy_host_port as _parse_proxy_host_port,
    parse_unicast as _parse_unicast,
    pick_rotated_controller_addr as _pick_rotated_controller_addr,
)
from .esphome import BOARD_PROFILES, discover_esphome_mdns, generate_esphome_adv_yaml
from .mesh import (
    find_device_routing_conflicts,
    generate_local_mesh_keys,
    is_placeholder_beaconkey,
    is_valid_gateway_ip,
    is_valid_miio_token,
    merge_gateway_lists,
    normalize_gateway_list,
)
from .mesh._mesh_crypto import k3

_LOGGER = logging.getLogger(__name__)
_QR_MANAGER = MiCloudQrManager()
_MDNS_CACHE: tuple[float, list[Any]] = (0.0, [])
_MDNS_CACHE_TTL_S = 30.0
_MDNS_QUICK_TIMEOUT_S = 0.35
_NONE_DISPLAY = "—"

__all__ = [
    "_HEX24_OR_32_RE",
    "_QR_MANAGER",
    "_VALID_CATEGORIES",
    "_VALID_PROTOS",
    "EspHomeXiaomiMeshConfigFlow",
    "EspHomeXiaomiMeshOptionsFlow",
    "_fmt_unicast",
    "_has_addr_conflict",
    "_is_group_address",
    "_merge_parsed_bundle",
    "_merge_proxy_lists",
    "_next_free_addr",
    "_normalize_mac",
    "_parse_bundle_dict",
    "_parse_hex32",
    "_parse_json_bundle",
    "_parse_proxy_host_port",
    "_parse_unicast",
    "_pick_rotated_controller_addr",
]


def _password_field() -> Any:
    return selector.TextSelector(
        selector.TextSelectorConfig(type=selector.TextSelectorType.PASSWORD)
    )


def _multiline_field() -> Any:
    return selector.TextSelector(selector.TextSelectorConfig(multiline=True))


def _select_field(
    options: Sequence[str] | Mapping[str, str],
    *,
    translation_key: str | None = None,
) -> Any:
    if isinstance(options, Mapping):
        opts: Any = [selector.SelectOptionDict(value=str(k), label=str(v)) for k, v in options.items()]
        cfg = selector.SelectSelectorConfig(
            options=opts,
            mode=selector.SelectSelectorMode.DROPDOWN,
        )
    else:
        cfg_kwargs: dict[str, Any] = {
            "options": list(options),
            "mode": selector.SelectSelectorMode.DROPDOWN,
        }
        if translation_key:
            cfg_kwargs["translation_key"] = translation_key
        cfg = selector.SelectSelectorConfig(**cfg_kwargs)
    return selector.SelectSelector(cfg)


async def _run_blocking(hass: HomeAssistant, fn: Any, *args: Any, **kwargs: Any) -> Any:
    return await hass.async_add_executor_job(partial(fn, *args, **kwargs))


def _prune_and_drop_qr_session(flow_id: str = "") -> None:
    """Trigger TTL cleanup of expired QR sessions and immediately cancel a replaced flow."""
    _QR_MANAGER.get_session("")
    if flow_id:
        _QR_MANAGER.cancel_session(flow_id)


async def _try_start_qr_session(
    hass: HomeAssistant,
    region: str,
    *,
    replace_flow_id: str = "",
    known_bindkeys: Mapping[str, str] | None = None,
) -> tuple[MiCloudQrSession | None, str]:
    _prune_and_drop_qr_session(replace_flow_id)
    try:
        return (
            await _run_blocking(
                hass,
                _QR_MANAGER.start_session,
                region,
                known_bindkeys=known_bindkeys,
            ),
            "",
        )
    except Exception as exc:
        _LOGGER.warning("Failed to start Mi Cloud QR session (%s): %s", region, exc)
        return None, str(exc)


async def _discover_mdns_cached(hass: HomeAssistant) -> list[Any]:
    global _MDNS_CACHE
    now = time.monotonic()
    cached_at, cached_items = _MDNS_CACHE
    if cached_at > 0.0 and (now - cached_at) < _MDNS_CACHE_TTL_S:
        return list(cached_items)
    try:
        found = list(await hass.async_add_executor_job(discover_esphome_mdns, _MDNS_QUICK_TIMEOUT_S))
    except Exception:
        found = []
    _MDNS_CACHE = (now, found)
    return list(found)


def _apply_proxy_form_input(
    proxies: list[dict[str, Any]],
    user_input: dict[str, Any],
    *,
    default_auto_discover: bool = True,
) -> tuple[list[dict[str, Any]], bool]:
    """Apply remove/add proxy and auto_discover inputs shared by reconfigure & manage_proxies."""
    auto_discover = bool(user_input.get(CONF_AUTO_DISCOVER, default_auto_discover))
    updated = [dict(p) for p in proxies]
    rm_key = str(user_input.get("remove_proxy") or "").strip()
    if rm_key:
        updated = [
            p
            for p in updated
            if f"{str(p.get('host') or '').lower()}:{int(p.get('port') or 6053)}" != rm_key
        ]
    proxy_raw = str(user_input.get("esphome_proxy") or "").strip()
    noise_psk = str(user_input.get("noise_psk") or "").strip()
    proxy_room = str(user_input.get("proxy_room") or "").strip()[:64]
    if proxy_raw:
        host, port = _parse_proxy_host_port(proxy_raw)
        rec_p: dict[str, Any] = {
            "host": host,
            "port": port,
            "noise_psk": noise_psk,
            "name": host,
            "enabled": True,
        }
        if proxy_room:
            rec_p["room"] = proxy_room
        updated = _merge_proxy_lists(updated, [rec_p])
    return updated, auto_discover


def _parse_command_options(cur: Mapping[str, Any], user_input: Mapping[str, Any]) -> tuple[bool, int]:
    """Parse post-command ACK verification flag and clamped retry count (0..3)."""
    cmd_verify = bool(user_input.get(CONF_COMMAND_VERIFY, cur.get(CONF_COMMAND_VERIFY, True)))
    raw_retries = user_input.get(CONF_COMMAND_RETRIES, cur.get(CONF_COMMAND_RETRIES, 2))
    try:
        cmd_retries = int(raw_retries)
    except (ValueError, TypeError):
        cmd_retries = 2
    return cmd_verify, max(0, min(3, cmd_retries))


def _apply_gateway_form_input(
    gateways: list[dict[str, Any]],
    user_input: Mapping[str, Any],
) -> list[dict[str, Any]]:
    """Apply optional LAN Xiaomi Mesh gateway removal/add inputs cleanly."""
    updated = normalize_gateway_list(gateways)
    rm_gw = str(user_input.get("remove_gateway") or "").strip()
    if rm_gw:
        updated = [
            g
            for g in updated
            if str(g.get("ip") or "").strip() != rm_gw and str(g.get("did") or "").strip() != rm_gw
        ]
    gw_ip = str(user_input.get("gateway_ip") or "").strip()
    gw_tok = str(user_input.get("gateway_token") or "").strip().lower()
    if gw_ip or gw_tok:
        if not is_valid_gateway_ip(gw_ip):
            raise ValueError("invalid gateway ip")
        existing = next((g for g in updated if g.get("ip") == gw_ip), None)
        if not gw_tok and existing is not None:
            gw_tok = str(existing.get("token") or "")
        if not is_valid_miio_token(gw_tok):
            raise ValueError("invalid gateway token")
        updated = merge_gateway_lists(
            updated,
            [
                {
                    "did": str(existing.get("did") or "") if existing else "",
                    "name": str(existing.get("name") or gw_ip) if existing else gw_ip,
                    "model": str(existing.get("model") or "") if existing else "",
                    "ip": gw_ip,
                    "token": gw_tok,
                    "enabled": True,
                }
            ],
        )
    return updated


async def _build_proxy_form(
    hass: HomeAssistant,
    cur: dict[str, Any],
    proxies: list[dict[str, Any]],
) -> tuple[vol.Schema, dict[str, str]]:
    """Build proxy management form schema and description placeholders."""
    mdns_found = await _discover_mdns_cached(hass)
    cur_text = (
        ", ".join(
            f"{p['host']}:{int(p.get('port') or 6053)}" + (f" [{p['room']}]" if p.get("room") else "")
            for p in proxies
        )
        if proxies
        else _NONE_DISPLAY
    )
    mdns_text = (
        ", ".join(f"{d.name} ({d.host}:{d.port})" for d in mdns_found[:8])
        if mdns_found
        else _NONE_DISPLAY
    )
    suggested_proxy = f"{mdns_found[0].host}:{mdns_found[0].port}" if (not proxies and mdns_found) else ""
    _, default_retries = _parse_command_options(cur, {})
    gateways = normalize_gateway_list(cur.get(CONF_MESH_GATEWAYS, []))
    fields: dict[Any, Any] = {
        vol.Optional(CONF_AUTO_DISCOVER, default=bool(cur.get(CONF_AUTO_DISCOVER, True))): bool,
        vol.Optional(CONF_AUTO_DISCOVER_BLE, default=bool(cur.get(CONF_AUTO_DISCOVER_BLE, False))): bool,
        vol.Optional(CONF_AUTO_ASSIGN_ROOM, default=bool(cur.get(CONF_AUTO_ASSIGN_ROOM, True))): bool,
        vol.Optional(CONF_AUTO_SELF_HEAL, default=bool(cur.get(CONF_AUTO_SELF_HEAL, True))): bool,
        vol.Optional(CONF_COMMAND_VERIFY, default=bool(cur.get(CONF_COMMAND_VERIFY, True))): bool,
        vol.Optional(CONF_COMMAND_RETRIES, default=default_retries): int,
        vol.Optional("esphome_proxy", default=suggested_proxy): str,
        vol.Optional("proxy_room", default=""): str,
        vol.Optional("noise_psk", default=""): _password_field(),
        vol.Optional("gateway_ip", default=""): str,
        vol.Optional("gateway_token", default=""): _password_field(),
    }
    if proxies:
        rm_choices: dict[str, str] = {"": _NONE_DISPLAY}
        for p in proxies:
            k = f"{str(p['host']).lower()}:{int(p.get('port') or 6053)}"
            rm_choices[k] = f"{p.get('name') or p['host']} ({k})"
        fields[vol.Optional("remove_proxy", default="")] = _select_field(rm_choices)
    if gateways:
        gw_rm_choices: dict[str, str] = {"": _NONE_DISPLAY}
        for gw in gateways:
            gw_ip = str(gw["ip"])
            gw_label = f"{gw.get('name') or gw_ip} ({gw_ip})"
            gw_rm_choices[gw_ip] = gw_label
        fields[vol.Optional("remove_gateway", default="")] = _select_field(gw_rm_choices)
    return vol.Schema(fields), {"configured_proxies": cur_text, "mdns_proxies": mdns_text}


def _qr_description_placeholders(
    sess: MiCloudQrSession | None,
    *,
    region: str,
    detail: str = "",
) -> dict[str, str]:
    parts: list[str] = []
    if sess is not None:
        # Prefer HTTPS QR URL because Home Assistant's Markdown sanitizer strips `data:` image URIs
        img_src = sess.qr_image_url or sess.qr_data_uri
        if img_src:
            parts.append(f"![Xiaomi Account QR]({img_src})")
        links: list[str] = []
        if sess.login_url:
            links.append(f"**[Open Confirmation Link]({sess.login_url})**")
        if sess.qr_image_url:
            links.append(f"[QR Image]({sess.qr_image_url})")
        if links:
            parts.append(" · ".join(links))
    if detail:
        parts.append(f"> {detail}")
    return {"qr_markdown": "\n\n".join(parts), "region": sess.region if sess is not None else region}


def _build_qr_summary_placeholders(
    parsed: Mapping[str, Any],
    summary: Mapping[str, Any],
    warn_msg: str = "",
) -> dict[str, str]:
    mesh_count = len(parsed.get("devices") or ())
    mibeacon_count = len(parsed.get("mibeacon") or ())
    skipped_raw = summary.get("skipped_non_ble_devices", summary.get("skipped_wifi_devices", 0))
    try:
        skipped_count = max(0, int(skipped_raw or 0))
    except (TypeError, ValueError):
        skipped_count = 0
    network_id = str(summary.get("network_id") or "").strip()
    if not network_id and parsed.get("net_key"):
        try:
            network_id = k3(bytes.fromhex(str(parsed["net_key"]))).hex()
        except ValueError:
            network_id = ""
    return {
        "mesh_count": str(mesh_count),
        "mibeacon_count": str(mibeacon_count),
        "skipped_count": str(skipped_count),
        "network_id": network_id or _NONE_DISPLAY,
        "warning": warn_msg or str(summary.get("warning") or "").strip() or _NONE_DISPLAY,
    }


async def _handle_qr_step(
    hass: HomeAssistant,
    *,
    flow_id: str,
    region: str,
    user_input: dict[str, Any] | None,
    allow_region_switch: bool,
    log_prefix: str,
    require_mesh_keys_when_devices_present: bool = False,
    known_bindkeys: Mapping[str, str] | None = None,
) -> tuple[dict[str, Any] | None, str, str, MiCloudQrSession | None, dict[str, str], str, dict[str, str] | None]:
    """Shared QR start/refresh/poll state machine for ConfigFlow and OptionsFlow."""
    errors: dict[str, str] = {}
    detail = ""
    _prune_and_drop_qr_session()
    sess = _QR_MANAGER.get_session(flow_id) if flow_id else None

    if user_input is None:
        if sess is None:
            sess, start_err = await _try_start_qr_session(hass, region, known_bindkeys=known_bindkeys)
            if sess is not None:
                flow_id = sess.flow_id
            else:
                errors["base"] = "cloud_sync_failed"
                detail = start_err
        return None, flow_id, region, sess, errors, detail, None

    req_region = region
    if allow_region_switch:
        cand = str(user_input.get("cloud_region") or region).strip().lower()
        if cand in CLOUD_REGIONS:
            req_region = cand

    rescan = bool(user_input.get("rescan"))
    region_changed = allow_region_switch and req_region != region
    if rescan or region_changed or sess is None:
        was_expired = not rescan and not region_changed and sess is None
        region = req_region
        sess, start_err = await _try_start_qr_session(
            hass, region, replace_flow_id=flow_id, known_bindkeys=known_bindkeys
        )
        if sess is not None:
            flow_id = sess.flow_id
            if was_expired:
                errors["base"] = "qr_expired"
        else:
            flow_id = ""
            errors["base"] = "cloud_sync_failed"
            detail = start_err
        return None, flow_id, region, sess, errors, detail, None

    res = await _run_blocking(hass, _QR_MANAGER.poll_and_extract, flow_id, poll_timeout=8.0)
    state = str(res.get("state") or "")
    if state == "done":
        summary = res.get("summary") if isinstance(res.get("summary"), dict) else {}
        warn_msg = str(summary.get("warning") or "").strip()
        if warn_msg:
            _LOGGER.warning("%s warning (%s): %s", log_prefix, region, warn_msg)
        parsed = _parse_bundle_dict(res["bundle"])
        has_keys = bool(parsed.get("net_key") and parsed.get("app_key"))
        if require_mesh_keys_when_devices_present and parsed.get("devices") and not has_keys:
            detail = warn_msg or (
                "云端已发现 Mesh 设备，但未返回该家庭的 NetKey/AppKey（如当前账号为共享家庭成员，请改用家庭创建者账号扫码或手动导入密钥）。"
            )
            errors["base"] = "cloud_sync_failed"
            sess, start_err = await _try_start_qr_session(
                hass, region, replace_flow_id=flow_id, known_bindkeys=known_bindkeys
            )
            if sess is not None:
                flow_id = sess.flow_id
            else:
                flow_id = ""
                if not detail:
                    detail = start_err
            return None, flow_id, region, sess, errors, detail, None
        qr_summary = _build_qr_summary_placeholders(parsed, summary, warn_msg)
        _prune_and_drop_qr_session(flow_id)
        return parsed, "", region, None, errors, detail, qr_summary
    if state == "pending":
        errors["base"] = "qr_pending"
        detail = str(res.get("warning") or "")
        return None, flow_id, region, sess, errors, detail, None

    err_msg = str(res.get("error") or "")
    if err_msg:
        _LOGGER.warning("%s %s (%s): %s", log_prefix, state, region, err_msg)
        detail = err_msg
    errors["base"] = "qr_expired" if state == "expired" else "cloud_sync_failed"
    sess, start_err = await _try_start_qr_session(
        hass, region, replace_flow_id=flow_id, known_bindkeys=known_bindkeys
    )
    if sess is not None:
        flow_id = sess.flow_id
    else:
        flow_id = ""
        if state == "expired":
            errors["base"] = "cloud_sync_failed"
        if not detail:
            detail = start_err
    return None, flow_id, region, sess, errors, detail, None


def _find_conflicting_entry(
    hass: HomeAssistant | None,
    net_key_hex: str,
    unicast_address: int,
    *,
    exclude_entry_id: str | None = None,
) -> Any | None:
    """Return an existing config entry with matching `(network_id, controller_address)`."""
    if hass is None:
        return None
    target_uid = _compute_controller_unique_id(net_key_hex, unicast_address)
    for other in hass.config_entries.async_entries(DOMAIN):
        if exclude_entry_id and other.entry_id == exclude_entry_id:
            continue
        if other.unique_id == target_uid:
            return other
        merged = {**other.data, **other.options}
        other_nk = str(merged.get(CONF_NET_KEY) or "").strip()
        if not other_nk:
            continue
        other_uni = int(merged.get(CONF_UNICAST_ADDRESS, 1) or 1)
        try:
            other_uid = _compute_controller_unique_id(other_nk, other_uni)
        except ValueError:
            continue
        if other_uid == target_uid:
            return other
    return None


class EspHomeXiaomiMeshConfigFlow(config_entries.ConfigFlow, domain=DOMAIN):
    """Handle a config flow for ESPHome Xiaomi BLE Mesh."""

    VERSION = 1

    def __init__(self) -> None:
        self._qr_flow_id: str = ""
        self._qr_region: str = "cn"
        self._pending_proxies: list[dict[str, Any]] = []
        self._pending_auto_discover: bool = True

    async def async_step_user(self, user_input: dict[str, Any] | None = None) -> ConfigFlowResult:
        errors: dict[str, str] = {}
        if user_input is not None:
            raw_json = str(user_input.get(CONF_IMPORT_JSON) or "").strip()
            net_key = str(user_input.get(CONF_NET_KEY) or "").strip()
            app_key = str(user_input.get(CONF_APP_KEY) or "").strip()
            proxy_raw = str(user_input.get("esphome_proxy") or "").strip()
            noise_psk = str(user_input.get("noise_psk") or "").strip()
            auto_discover = bool(user_input.get(CONF_AUTO_DISCOVER, True))
            qr_sync = bool(user_input.get("qr_cloud_sync", False))
            cloud_region = str(user_input.get("cloud_region") or "cn").strip().lower()
            devices: list[dict[str, Any]] = []
            mb_devices: list[dict[str, Any]] = []
            proxies: list[dict[str, Any]] = []
            mesh_gateways: list[dict[str, Any]] = []

            try:
                if proxy_raw:
                    host, port = _parse_proxy_host_port(proxy_raw)
                    proxies = [{"host": host, "port": port, "noise_psk": noise_psk, "name": host, "enabled": True}]

                if qr_sync:
                    self._qr_region = cloud_region if cloud_region in CLOUD_REGIONS else "cn"
                    self._pending_proxies = proxies
                    self._pending_auto_discover = auto_discover
                    _prune_and_drop_qr_session(self._qr_flow_id)
                    sess = await _run_blocking(self.hass, _QR_MANAGER.start_session, self._qr_region)
                    self._qr_flow_id = sess.flow_id
                    return await self.async_step_cloud_qr()

                iv_index = max(0, int(user_input.get(CONF_IV_INDEX, 0)))
                uni_addr = _parse_unicast(user_input.get(CONF_UNICAST_ADDRESS, "1"))
                if raw_json:
                    parsed = _parse_json_bundle(raw_json)
                    net_key = str(parsed.get("net_key") or net_key)
                    app_key = str(parsed.get("app_key") or app_key)
                    if "iv_index" in parsed:
                        iv_index = int(parsed["iv_index"])
                    if "unicast_address" in parsed:
                        uni_addr = int(parsed["unicast_address"])
                    if "devices" in parsed:
                        devices = list(parsed["devices"])
                    if "mibeacon" in parsed:
                        mb_devices = list(parsed["mibeacon"])
                    if "proxies" in parsed:
                        proxies = _merge_proxy_lists(parsed["proxies"], proxies)
                    if "mesh_gateways" in parsed:
                        mesh_gateways = list(parsed["mesh_gateways"])

                if not net_key and not app_key:
                    gen = generate_local_mesh_keys()
                    net_key = gen["net_key"]
                    app_key = gen["app_key"]
                else:
                    net_key = _parse_hex32(net_key)
                    app_key = _parse_hex32(app_key)

                if devices and find_device_routing_conflicts(devices, controller_addr=uni_addr):
                    errors["base"] = "address_conflict"
                elif _find_conflicting_entry(self.hass, net_key, uni_addr) is not None:
                    return self.async_abort(reason="already_configured")
                else:
                    uid = _compute_controller_unique_id(net_key, uni_addr)
                    await self.async_set_unique_id(uid)
                    self._abort_if_unique_id_configured()

                    return self.async_create_entry(
                        title="ESPHome Xiaomi BLE Mesh",
                        data={
                            CONF_NET_KEY: net_key,
                            CONF_APP_KEY: app_key,
                            CONF_IV_INDEX: iv_index,
                            CONF_UNICAST_ADDRESS: uni_addr,
                            CONF_DEVICES: devices,
                            CONF_MIBEACON_DEVICES: mb_devices,
                            CONF_PROXIES: proxies,
                            CONF_AUTO_DISCOVER: auto_discover,
                            **({CONF_MESH_GATEWAYS: mesh_gateways} if mesh_gateways else {}),
                        },
                    )
            except MiCloudError as exc:
                _LOGGER.warning("Mi Cloud QR start failed (%s): %s", self._qr_region, exc)
                errors["base"] = "cloud_sync_failed"
            except Exception:
                errors["base"] = "invalid_keys"

        schema = vol.Schema(
            {
                vol.Optional("qr_cloud_sync", default=False): bool,
                vol.Optional("cloud_region", default="cn"): _select_field(
                    CLOUD_REGIONS, translation_key="cloud_region"
                ),
                vol.Optional(CONF_NET_KEY, default=""): _password_field(),
                vol.Optional(CONF_APP_KEY, default=""): _password_field(),
                vol.Optional(CONF_IV_INDEX, default=0): int,
                vol.Optional(CONF_UNICAST_ADDRESS, default="1"): str,
                vol.Optional("esphome_proxy", default=""): str,
                vol.Optional("noise_psk", default=""): _password_field(),
                vol.Optional(CONF_AUTO_DISCOVER, default=True): bool,
                vol.Optional(CONF_IMPORT_JSON, default=""): _multiline_field(),
            }
        )
        return self.async_show_form(step_id="user", data_schema=schema, errors=errors)

    async def async_step_cloud_qr(self, user_input: dict[str, Any] | None = None) -> ConfigFlowResult:
        parsed, self._qr_flow_id, self._qr_region, sess, errors, detail, qr_summary = await _handle_qr_step(
            self.hass,
            flow_id=self._qr_flow_id,
            region=self._qr_region,
            user_input=user_input,
            allow_region_switch=False,
            log_prefix="Mi Cloud QR sync",
            require_mesh_keys_when_devices_present=True,
        )
        if parsed is not None:
            nk = str(parsed.get("net_key") or "")
            ak = str(parsed.get("app_key") or "")
            if not (nk and ak):
                gen = generate_local_mesh_keys()
                nk = gen["net_key"]
                ak = gen["app_key"]
            proxies = _merge_proxy_lists(parsed.get("proxies", []), self._pending_proxies)
            mesh_gws = list(parsed.get("mesh_gateways", []))
            uni_addr = int(parsed.get("unicast_address", 0x7E88))
            qr_devices = list(parsed.get("devices", []))
            if qr_devices and find_device_routing_conflicts(qr_devices, controller_addr=uni_addr):
                return self.async_abort(reason="address_conflict")
            if _find_conflicting_entry(self.hass, nk, uni_addr) is not None:
                return self.async_abort(reason="already_configured")
            uid = _compute_controller_unique_id(nk, uni_addr)
            await self.async_set_unique_id(uid)
            self._abort_if_unique_id_configured()
            return self.async_create_entry(
                title="ESPHome Xiaomi BLE Mesh",
                data={
                    CONF_NET_KEY: nk,
                    CONF_APP_KEY: ak,
                    CONF_IV_INDEX: int(parsed.get("iv_index", 0)),
                    CONF_UNICAST_ADDRESS: uni_addr,
                    CONF_DEVICES: list(parsed.get("devices", [])),
                    CONF_MIBEACON_DEVICES: list(parsed.get("mibeacon", [])),
                    CONF_PROXIES: proxies,
                    CONF_AUTO_DISCOVER: self._pending_auto_discover,
                    **({CONF_MESH_GATEWAYS: mesh_gws} if mesh_gws else {}),
                },
                description="cloud_qr_summary",
                description_placeholders=qr_summary,
            )

        placeholders = _qr_description_placeholders(sess, region=self._qr_region, detail=detail)
        schema = vol.Schema({vol.Optional("rescan", default=False): bool})
        return self.async_show_form(
            step_id="cloud_qr",
            data_schema=schema,
            errors=errors,
            description_placeholders=placeholders,
        )

    async def async_step_reconfigure(self, user_input: dict[str, Any] | None = None) -> ConfigFlowResult:
        """Reconfigure connection mode (auto-discover) and direct ESPHome proxy list."""
        errors: dict[str, str] = {}
        entry = self._get_reconfigure_entry()
        cur = {**entry.data, **entry.options}
        cur_nk = str(cur.get(CONF_NET_KEY) or "").strip()
        cur_uni = int(cur.get(CONF_UNICAST_ADDRESS, 1) or 1)
        if cur_nk:
            try:
                if (
                    _find_conflicting_entry(
                        self.hass,
                        cur_nk,
                        cur_uni,
                        exclude_entry_id=entry.entry_id,
                    )
                    is not None
                ):
                    return self.async_abort(reason="already_configured")
            except ValueError:
                pass
        proxies = [dict(p) for p in cur.get(CONF_PROXIES, []) if isinstance(p, dict) and p.get("host")]

        if user_input is not None:
            try:
                updated_proxies, auto_discover = _apply_proxy_form_input(
                    proxies,
                    user_input,
                    default_auto_discover=bool(cur.get(CONF_AUTO_DISCOVER, True)),
                )
                auto_discover_ble = bool(
                    user_input.get(CONF_AUTO_DISCOVER_BLE, cur.get(CONF_AUTO_DISCOVER_BLE, False))
                )
                auto_assign_room = bool(
                    user_input.get(CONF_AUTO_ASSIGN_ROOM, cur.get(CONF_AUTO_ASSIGN_ROOM, True))
                )
                auto_self_heal = bool(
                    user_input.get(CONF_AUTO_SELF_HEAL, cur.get(CONF_AUTO_SELF_HEAL, True))
                )
                updated_gateways = _apply_gateway_form_input(cur.get(CONF_MESH_GATEWAYS, []), user_input)
                cmd_verify, cmd_retries = _parse_command_options(cur, user_input)
                kwargs: dict[str, Any] = {
                    "data_updates": {
                        CONF_PROXIES: updated_proxies,
                        CONF_AUTO_DISCOVER: auto_discover,
                        CONF_AUTO_DISCOVER_BLE: auto_discover_ble,
                        CONF_AUTO_ASSIGN_ROOM: auto_assign_room,
                        CONF_AUTO_SELF_HEAL: auto_self_heal,
                        CONF_MESH_GATEWAYS: updated_gateways,
                        CONF_COMMAND_VERIFY: cmd_verify,
                        CONF_COMMAND_RETRIES: cmd_retries,
                    }
                }
                if any(
                    k in entry.options
                    for k in (
                        CONF_PROXIES,
                        CONF_AUTO_DISCOVER,
                        CONF_AUTO_DISCOVER_BLE,
                        CONF_AUTO_ASSIGN_ROOM,
                        CONF_AUTO_SELF_HEAL,
                        CONF_MESH_GATEWAYS,
                        CONF_COMMAND_VERIFY,
                        CONF_COMMAND_RETRIES,
                    )
                ):
                    kwargs["options"] = {
                        **entry.options,
                        CONF_PROXIES: updated_proxies,
                        CONF_AUTO_DISCOVER: auto_discover,
                        CONF_AUTO_DISCOVER_BLE: auto_discover_ble,
                        CONF_AUTO_ASSIGN_ROOM: auto_assign_room,
                        CONF_AUTO_SELF_HEAL: auto_self_heal,
                        CONF_MESH_GATEWAYS: updated_gateways,
                        CONF_COMMAND_VERIFY: cmd_verify,
                        CONF_COMMAND_RETRIES: cmd_retries,
                    }
                return self.async_update_reload_and_abort(entry, **kwargs)
            except Exception:
                errors["base"] = "invalid_proxy"

        schema, placeholders = await _build_proxy_form(self.hass, cur, proxies)
        return self.async_show_form(
            step_id="reconfigure",
            data_schema=schema,
            errors=errors,
            description_placeholders=placeholders,
        )

    @callback
    def async_remove(self) -> None:
        _prune_and_drop_qr_session(self._qr_flow_id)
        self._qr_flow_id = ""

    @staticmethod
    @callback
    def async_get_options_flow(config_entry: XiaomiMeshConfigEntry) -> EspHomeXiaomiMeshOptionsFlow:
        return EspHomeXiaomiMeshOptionsFlow()


class EspHomeXiaomiMeshOptionsFlow(config_entries.OptionsFlow):
    """Menu-based OptionsFlow to add/edit/remove/provision Mesh devices, MiBeacon sensors & keys."""

    def __init__(self) -> None:
        self._qr_flow_id: str = ""
        self._qr_region: str = "cn"
        self._edit_did: str = ""
        self._learn_candidates: list[dict[str, Any]] = []
        self._generated_yaml: dict[str, Any] = {}

    def _coordinator(self) -> XiaomiMeshCoordinator | None:
        return getattr(self.config_entry, "runtime_data", None)

    def _current(self) -> dict[str, Any]:
        entry = self.config_entry
        merged = {**entry.data, **entry.options}
        merged.pop(CONF_SEQ, None)
        return merged

    def _remove_device_registry_entry(self, ident: str) -> None:
        dev_reg = dr.async_get(self.hass)
        dev_entry = dev_reg.async_get_device(identifiers={(DOMAIN, ident)})
        if dev_entry is not None:
            dev_reg.async_remove_device(dev_entry.id)

    async def async_step_init(self, user_input: dict[str, Any] | None = None) -> ConfigFlowResult:
        return self.async_show_menu(
            step_id="init",
            menu_options=[
                "cloud_qr_sync",
                "learn_mesh_switch",
                "add_mesh_device",
                "edit_mesh_device",
                "provision_sig_device",
                "remove_mesh_device",
                "manage_proxies",
                "generate_esphome_yaml",
                "add_mibeacon",
                "remove_mibeacon",
                "rotate_controller_address",
                "update_keys",
            ],
        )

    async def async_step_cloud_qr_sync(self, user_input: dict[str, Any] | None = None):
        cur = self._current()
        coord = self._coordinator()
        known_bindkeys = {
            k: bk
            for d in cur.get(CONF_MIBEACON_DEVICES, [])
            if isinstance(d, dict) and (bk := str(d.get("beaconkey") or d.get("bindkey") or ""))
            for k in (str(d.get("mac") or ""), str(d.get("did") or ""))
            if k
        }
        parsed, self._qr_flow_id, self._qr_region, sess, errors, detail, qr_summary = await _handle_qr_step(
            self.hass,
            flow_id=self._qr_flow_id,
            region=self._qr_region,
            user_input=user_input,
            allow_region_switch=True,
            log_prefix="Mi Cloud QR options sync",
            known_bindkeys=known_bindkeys,
        )
        if parsed is not None:
            updated = _merge_parsed_bundle(cur, parsed)
            if coord is not None:
                for d in updated.get(CONF_DEVICES, []):
                    if isinstance(d, dict) and d.get("did"):
                        coord.suppressed_dids.discard(str(d["did"]))
            return self.async_create_entry(
                title="",
                data=updated,
                description="cloud_qr_summary",
                description_placeholders=qr_summary,
            )

        placeholders = _qr_description_placeholders(sess, region=self._qr_region, detail=detail)
        schema = vol.Schema(
            {
                vol.Optional("cloud_region", default=self._qr_region): _select_field(
                    CLOUD_REGIONS, translation_key="cloud_region"
                ),
                vol.Optional("rescan", default=False): bool,
            }
        )
        return self.async_show_form(
            step_id="cloud_qr_sync",
            data_schema=schema,
            errors=errors,
            description_placeholders=placeholders,
        )

    async def async_step_learn_mesh_switch(
        self, user_input: dict[str, Any] | None = None
    ) -> ConfigFlowResult:
        """Auto-detect recent physical switch presses and pre-fill Mesh onboarding."""
        errors: dict[str, str] = {}
        cur = self._current()
        coord = self._coordinator()

        if user_input is None or bool(user_input.get("refresh")):
            self._learn_candidates = (
                await coord.async_learn_mesh_switch(window_s=45.0)
                if coord is not None
                else []
            )
            if user_input is not None and bool(user_input.get("refresh")) and not self._learn_candidates:
                errors["base"] = "no_switch_press_detected"
        elif user_input is not None:
            try:
                picked_key = str(user_input.get("pick_candidate") or "").strip()
                picked = next(
                    (c for c in self._learn_candidates if str(c.get("pri_address")) == picked_key),
                    self._learn_candidates[0] if self._learn_candidates else None,
                )
                name = str(user_input.get("device_name") or "").strip()
                mac_raw = str(user_input.get("mac") or (picked.get("mac") if picked else "") or "").strip()
                model_raw = str(user_input.get("model") or "").strip()[:64]
                addr_raw = str(
                    user_input.get("pri_address")
                    or (picked.get("pri_address_hex") if picked else "")
                    or ""
                ).strip()
                cat = str(
                    user_input.get("category")
                    or (picked.get("category") if picked else "switch")
                    or "switch"
                ).strip().lower()
                proto = str(
                    user_input.get("proto")
                    or (picked.get("proto") if picked else "auto")
                    or "auto"
                ).strip().lower()
                ele_num = max(
                    1,
                    min(
                        16,
                        int(user_input.get("ele_num") or (picked.get("ele_num") if picked else 1) or 1),
                    ),
                )
                if not name:
                    if mac_raw:
                        name = f"Mesh {mac_raw[-5:]}"
                    elif addr_raw:
                        name = f"Mesh {addr_raw}"
                    else:
                        raise ValueError("missing name")
                mac = _normalize_mac(mac_raw) if mac_raw else ""
                pri = _parse_unicast(addr_raw, allow_group=True) if addr_raw else 0
                if pri == 0 and not mac:
                    raise ValueError("need mac or pri_address")
                if _is_group_address(pri):
                    ele_num = 1

                existing_list = [d for d in cur.get(CONF_DEVICES, []) if isinstance(d, dict)]
                existing = None
                if picked is not None and picked.get("did"):
                    existing = next(
                        (d for d in existing_list if str(d.get("did") or "") == str(picked["did"])),
                        None,
                    )
                if existing is None and mac:
                    existing = next(
                        (d for d in existing_list if str(d.get("mac") or "").upper() == mac),
                        None,
                    )
                if existing is None and pri > 0:
                    existing = next(
                        (d for d in existing_list if int(d.get("pri_address") or 0) == pri),
                        None,
                    )

                did = (
                    str(picked["did"])
                    if (picked is not None and picked.get("did"))
                    else (
                        str(existing["did"])
                        if (existing is not None and existing.get("did"))
                        else (f"mesh_{pri:04x}" if pri > 0 else f"mesh_{mac.replace(':', '').lower()}")
                    )
                )
                if coord is not None:
                    coord.suppressed_dids.discard(did)

                exclude_dids = {did}
                if existing is not None and existing.get("did"):
                    exclude_dids.add(str(existing["did"]))

                if pri > 0 and not _is_group_address(pri) and _has_addr_conflict(
                    cur, pri, ele_num, exclude_dids=exclude_dids
                ):
                    errors["base"] = "address_conflict"
                else:
                    devices = [
                        d
                        for d in existing_list
                        if d.get("did") not in exclude_dids
                        and (not mac or str(d.get("mac") or "").upper() != mac)
                    ]
                    item_learn: dict[str, Any] = {
                        "did": did,
                        "name": name[:64],
                        "mac": mac or (str(existing.get("mac") or "").upper() if existing else ""),
                        "model": model_raw or (str(existing.get("model") or "").strip()[:64] if existing else ""),
                        "urn": str(existing.get("urn") or "").strip()[:128] if existing else "",
                        "pri_address": pri,
                        "category": cat if cat in _VALID_CATEGORIES else "switch",
                        "ele_num": ele_num,
                        "proto": proto if proto in _VALID_PROTOS else "auto",
                        "dev_key": str(existing.get("dev_key") or "").strip().lower() if existing else "",
                    }
                    learn_room = str(existing.get("room") or "").strip()[:64] if existing else ""
                    if not learn_room and coord is not None and picked is not None:
                        pred_l = coord.predict_nearest_room(
                            did=did,
                            mac=mac,
                            fallback_proxy=str(picked.get("proxy") or ""),
                            fallback_rssi=picked.get("rssi"),
                        )
                        if pred_l is not None:
                            learn_room = pred_l[0][:64]
                    if learn_room:
                        item_learn["room"] = learn_room
                    devices.append(item_learn)
                    return self.async_create_entry(title="", data={**cur, CONF_DEVICES: devices})
            except Exception:
                errors["base"] = "invalid_device"

        cands = self._learn_candidates
        if not cands:
            schema = vol.Schema({vol.Optional("refresh", default=True): bool})
            return self.async_show_form(
                step_id="learn_mesh_switch",
                data_schema=schema,
                errors=errors,
                description_placeholders={"candidates": _NONE_DISPLAY, "count": "0"},
            )

        top = cands[0]
        cand_choices: dict[str, str] = {}
        for c in cands[:12]:
            c_addr = str(c.get("pri_address_hex") or f"0x{int(c.get('pri_address') or 0):04X}")
            c_mac = f" · {c['mac']}" if c.get("mac") else ""
            c_age = f"{c.get('age_s', 0)}s"
            pred_tag = ""
            if coord is not None:
                pred_c = coord.predict_nearest_room(
                    did=str(c.get("did") or ""),
                    mac=str(c.get("mac") or ""),
                    fallback_proxy=str(c.get("proxy") or ""),
                    fallback_rssi=c.get("rssi"),
                )
                if pred_c is not None:
                    pred_tag = f" · [{pred_c[0]}]"
            cand_choices[str(c["pri_address"])] = (
                f"{c_addr}{c_mac} · {c.get('category', 'switch')} · {c.get('ele_num', 1)}ch ({c.get('proto', 'auto')}, {c_age}){pred_tag}"
            )
        top_cat = str(top.get("category") or "switch").lower()
        if top_cat not in _VALID_CATEGORIES:
            top_cat = "switch"
        top_proto = str(top.get("proto") or "auto").lower()
        if top_proto not in _VALID_PROTOS:
            top_proto = "auto"
        top_mac = str(top.get("mac") or "")
        top_addr = str(top.get("pri_address_hex") or f"0x{int(top.get('pri_address') or 0):04X}")
        default_name = f"Mesh {top_mac[-5:]}" if top_mac else f"Mesh {top_addr}"

        schema = vol.Schema(
            {
                vol.Required("pick_candidate", default=str(top["pri_address"])): _select_field(cand_choices),
                vol.Required("device_name", default=default_name): str,
                vol.Optional("mac", default=top_mac): str,
                vol.Optional("model", default=""): str,
                vol.Optional("category", default=top_cat): _select_field(
                    _VALID_CATEGORIES, translation_key="category"
                ),
                vol.Optional("ele_num", default=max(1, min(16, int(top.get("ele_num") or 1)))): int,
                vol.Optional("pri_address", default=top_addr): str,
                vol.Optional("proto", default=top_proto): _select_field(
                    _VALID_PROTOS, translation_key="proto"
                ),
                vol.Optional("refresh", default=False): bool,
            }
        )
        return self.async_show_form(
            step_id="learn_mesh_switch",
            data_schema=schema,
            errors=errors,
            description_placeholders={
                "candidates": ", ".join(cand_choices.values()),
                "count": str(len(cands)),
            },
        )

    async def async_step_add_mesh_device(self, user_input: dict[str, Any] | None = None):
        errors: dict[str, str] = {}
        cur = self._current()
        coord = self._coordinator()
        discovered = coord.discovered_unsaved_devices if coord is not None else []
        disc_text = (
            ", ".join(
                f"{d.mac + ' / ' if d.mac else ''}0x{d.pri_address:04X} ({d.category})"
                for d in discovered[:8]
            )
            if discovered
            else _NONE_DISPLAY
        )
        suggested_mac = discovered[0].mac if (discovered and discovered[0].mac) else ""
        suggested_addr = f"0x{discovered[0].pri_address:04X}" if discovered else ""
        disc_by_did = {d.did: d for d in discovered}
        disc_choices: dict[str, str] = {"": _NONE_DISPLAY}
        room_ctx = coord._collect_room_context() if coord is not None else None
        for d in discovered[:12]:
            pred_d = (
                coord._predict_with_ctx(
                    room_ctx,
                    did=d.did,
                    mac=d.mac,
                    fallback_proxy=d.last_proxy,
                    fallback_rssi=d.last_rssi,
                )
                if (coord is not None and room_ctx is not None and not d.room and not d.is_group)
                else None
            )
            room_label = d.room or (pred_d[0] if pred_d else "")
            room_suffix = f" · [{room_label}]" if room_label else ""
            disc_choices[d.did] = (
                f"{d.name} ({d.mac + ' / ' if d.mac else ''}0x{d.pri_address:04X} · {d.category}){room_suffix}"
            )

        if user_input is not None:
            try:
                picked_did = str(user_input.get("pick_discovered") or "").strip()
                picked = disc_by_did.get(picked_did)
                name = str(user_input.get("device_name") or "").strip()
                mac_raw = str(user_input.get("mac") or "").strip()
                model_raw = str(user_input.get("model") or "").strip()[:64]
                addr_str = str(user_input.get("pri_address") or "").strip()
                cat = str(user_input.get("category") or "switch").strip().lower()
                proto = str(user_input.get("proto") or "auto").strip().lower()
                ele_num = max(1, min(16, int(user_input.get("ele_num") or 1)))
                if picked is not None:
                    if not name:
                        name = picked.name or picked.did
                    if (not mac_raw or mac_raw == suggested_mac) and picked.mac:
                        mac_raw = picked.mac
                    if (not addr_str or addr_str == suggested_addr) and picked.pri_address > 0:
                        addr_str = f"0x{picked.pri_address:04X}"
                    if cat == "switch" and picked.category != "switch":
                        cat = picked.category
                    if ele_num == 1 and picked.ele_num > 1:
                        ele_num = picked.ele_num
                if not name:
                    raise ValueError("missing name")
                mac = _normalize_mac(mac_raw) if mac_raw else ""
                pri = _parse_unicast(addr_str, allow_group=True) if addr_str else 0
                if pri == 0 and not mac:
                    raise ValueError("need mac or pri_address")
                if _is_group_address(pri):
                    ele_num = 1

                existing_list = [d for d in cur.get(CONF_DEVICES, []) if isinstance(d, dict)]
                existing = None
                if picked is not None:
                    existing = next((d for d in existing_list if str(d.get("did") or "") == picked.did), None)
                if existing is None and mac:
                    existing = next((d for d in existing_list if str(d.get("mac") or "").upper() == mac), None)
                if existing is None and pri > 0:
                    existing = next((d for d in existing_list if int(d.get("pri_address") or 0) == pri), None)

                did = (
                    picked.did
                    if picked is not None
                    else (
                        str(existing["did"])
                        if (existing is not None and existing.get("did"))
                        else (f"mesh_{pri:04x}" if pri > 0 else f"mesh_{mac.replace(':', '').lower()}")
                    )
                )
                if pri == 0 and existing is not None and int(existing.get("pri_address") or 0) > 0:
                    pri = int(existing["pri_address"])
                if coord is not None:
                    coord.suppressed_dids.discard(did)

                exclude_dids = {did}
                if existing is not None and existing.get("did"):
                    exclude_dids.add(str(existing["did"]))

                if pri > 0 and not _is_group_address(pri) and _has_addr_conflict(cur, pri, ele_num, exclude_dids=exclude_dids):
                    errors["base"] = "address_conflict"
                else:
                    devices = [
                        d
                        for d in existing_list
                        if d.get("did") not in exclude_dids
                        and (not mac or str(d.get("mac") or "").upper() != mac)
                    ]
                    item_add: dict[str, Any] = {
                        "did": did,
                        "name": name,
                        "mac": mac or (str(existing.get("mac") or "").upper() if existing else ""),
                        "model": model_raw or (str(existing.get("model") or "").strip()[:64] if existing else ""),
                        "urn": str(existing.get("urn") or "").strip()[:128] if existing else "",
                        "pri_address": pri,
                        "category": cat if cat in _VALID_CATEGORIES else "switch",
                        "ele_num": ele_num,
                        "proto": proto if proto in _VALID_PROTOS else "auto",
                        "dev_key": str(existing.get("dev_key") or "").strip().lower() if existing else "",
                    }
                    add_room = str(existing.get("room") or "").strip()[:64] if existing else ""
                    if not add_room and picked is not None:
                        add_room = str(picked.room or "").strip()[:64]
                    if not add_room and coord is not None and not _is_group_address(pri):
                        pred_a = coord.predict_nearest_room(did=did, mac=mac)
                        if pred_a is not None:
                            add_room = pred_a[0][:64]
                    if add_room:
                        item_add["room"] = add_room
                    devices.append(item_add)
                    return self.async_create_entry(title="", data={**cur, CONF_DEVICES: devices})
            except Exception:
                errors["base"] = "invalid_device"

        fields: dict[Any, Any] = {}
        if len(disc_choices) > 1:
            fields[vol.Optional("pick_discovered", default="")] = _select_field(disc_choices)
        fields.update(
            {
                vol.Required("device_name", default=""): str,
                vol.Optional("mac", default=suggested_mac): str,
                vol.Optional("model", default=""): str,
                vol.Optional("category", default="switch"): _select_field(
                    _VALID_CATEGORIES, translation_key="category"
                ),
                vol.Optional("ele_num", default=1): int,
                vol.Optional("pri_address", default=suggested_addr): str,
                vol.Optional("proto", default="auto"): _select_field(_VALID_PROTOS, translation_key="proto"),
            }
        )
        return self.async_show_form(
            step_id="add_mesh_device",
            data_schema=vol.Schema(fields),
            errors=errors,
            description_placeholders={
                "suggested_addr": suggested_addr or f"0x{_next_free_addr(cur):04X}",
                "discovered": disc_text,
            },
        )

    def _editable_device_records(self) -> tuple[dict[str, dict[str, Any]], dict[str, str]]:
        cur = self._current()
        coord = self._coordinator()
        records: dict[str, dict[str, Any]] = {}
        choices: dict[str, str] = {}
        for d in cur.get(CONF_DEVICES, []):
            if not isinstance(d, dict) or not d.get("did"):
                continue
            did_s = str(d["did"])
            records[did_s] = dict(d)
            label_id = d.get("mac") or f"0x{int(d.get('pri_address') or 0):04X}"
            choices[did_s] = f"{d.get('name') or did_s} ({label_id})"
        if coord is not None:
            for dev in coord.mesh.devices_by_did.values():
                if dev.did not in records and coord.is_device_exposed(dev):
                    records[dev.did] = {
                        "did": dev.did,
                        "name": dev.name or dev.did,
                        "mac": dev.mac,
                        "model": dev.model,
                        "urn": dev.urn,
                        "pri_address": dev.pri_address,
                        "category": dev.category,
                        "ele_num": dev.ele_num,
                        "proto": dev.proto,
                        "dev_key": dev.dev_key,
                    }
                    label_id = dev.mac or f"0x{dev.pri_address:04X}"
                    choices[dev.did] = f"{dev.name or dev.did} ({label_id})"
        return records, choices

    async def async_step_edit_mesh_device(self, user_input: dict[str, Any] | None = None):
        """Select an existing Mesh device to edit."""
        records, choices = self._editable_device_records()
        if not choices:
            return self.async_abort(reason="no_devices")
        if user_input is not None:
            did = str(user_input.get("did") or self._edit_did or "").strip()
            if did in records:
                self._edit_did = did
                if any(k in user_input for k in ("device_name", "category", "ele_num", "pri_address", "proto", "model")):
                    return await self.async_step_edit_mesh_device_detail(user_input)
                return await self.async_step_edit_mesh_device_detail()
        schema = vol.Schema({vol.Required("did"): _select_field(choices)})
        return self.async_show_form(step_id="edit_mesh_device", data_schema=schema)

    async def async_step_edit_mesh_device_detail(self, user_input: dict[str, Any] | None = None):
        """Edit name, category, channels, address, and protocol of a selected Mesh device."""
        errors: dict[str, str] = {}
        cur = self._current()
        coord = self._coordinator()
        records, _ = self._editable_device_records()
        target = records.get(self._edit_did)
        if target is None:
            return self.async_abort(reason="no_devices")

        cur_name = str(target.get("name") or self._edit_did)
        cur_cat = str(target.get("category") or "switch").strip().lower()
        if cur_cat not in _VALID_CATEGORIES:
            cur_cat = "switch"
        cur_ele = max(1, min(16, int(target.get("ele_num") or 1)))
        cur_pri = int(target.get("pri_address") or 0)
        cur_addr_str = f"0x{cur_pri:04X}" if cur_pri > 0 else ""
        cur_proto = str(target.get("proto") or "auto").strip().lower()
        if cur_proto not in _VALID_PROTOS:
            cur_proto = "auto"
        cur_model = str(target.get("model") or "").strip()[:64]

        if user_input is not None:
            try:
                name = str(user_input.get("device_name") or "").strip()
                if not name:
                    raise ValueError("missing name")
                cat = str(user_input.get("category") or cur_cat).strip().lower()
                if cat not in _VALID_CATEGORIES:
                    cat = cur_cat
                proto = str(user_input.get("proto") or cur_proto).strip().lower()
                if proto not in _VALID_PROTOS:
                    proto = cur_proto
                model_raw = (
                    str(user_input.get("model") or "").strip()[:64]
                    if "model" in user_input
                    else cur_model
                )
                addr_str = str(user_input.get("pri_address") or "").strip()
                pri = _parse_unicast(addr_str, allow_group=True) if addr_str else 0
                mac = str(target.get("mac") or "").strip().upper()
                if pri == 0 and not mac:
                    raise ValueError("need mac or pri_address")
                ele_num = 1 if _is_group_address(pri) else max(1, min(16, int(user_input.get("ele_num") or cur_ele)))

                if pri > 0 and not _is_group_address(pri) and _has_addr_conflict(cur, pri, ele_num, exclude_did=self._edit_did):
                    errors["base"] = "address_conflict"
                else:
                    updates = {
                        "name": name[:64],
                        "model": model_raw,
                        "category": cat,
                        "ele_num": ele_num,
                        "pri_address": pri,
                        "proto": proto,
                    }
                    if coord is not None and self._edit_did in coord.mesh.devices_by_did:
                        ok = await coord.async_update_mesh_device(self._edit_did, updates)
                        if not ok:
                            errors["base"] = "address_conflict"
                    if not errors:
                        existing_list = [dict(d) for d in cur.get(CONF_DEVICES, []) if isinstance(d, dict)]
                        updated_rec = {**target, **updates, "did": self._edit_did}
                        replaced = False
                        for idx, item in enumerate(existing_list):
                            if str(item.get("did") or "") == self._edit_did:
                                existing_list[idx] = {**item, **updated_rec}
                                replaced = True
                                break
                        if not replaced:
                            existing_list.append(updated_rec)
                        return self.async_create_entry(title="", data={**cur, CONF_DEVICES: existing_list})
            except Exception:
                errors["base"] = "invalid_device"

        schema = vol.Schema(
            {
                vol.Required("device_name", default=cur_name): str,
                vol.Optional("model", default=cur_model): str,
                vol.Optional("category", default=cur_cat): _select_field(
                    _VALID_CATEGORIES, translation_key="category"
                ),
                vol.Optional("ele_num", default=cur_ele): int,
                vol.Optional("pri_address", default=cur_addr_str): str,
                vol.Optional("proto", default=cur_proto): _select_field(
                    _VALID_PROTOS, translation_key="proto"
                ),
            }
        )
        return self.async_show_form(
            step_id="edit_mesh_device_detail",
            data_schema=schema,
            errors=errors,
            description_placeholders={
                "device_name": cur_name,
                "did": self._edit_did,
            },
        )

    async def async_step_provision_sig_device(self, user_input: dict[str, Any] | None = None) -> ConfigFlowResult:
        errors: dict[str, str] = {}
        cur = self._current()
        coord = self._coordinator()
        if coord is not None:
            coord._refresh_bt_discovered(include_raw=False)
        nearby = list(coord.all_nearby_unprov_sig.values()) if coord is not None else []
        nearby_xiaomi = list(coord.all_nearby_unprov_xiaomi.values()) if coord is not None else []
        nearby_text = (
            ", ".join(f"{u['mac']} ({u['rssi']}dBm)" for u in nearby[:6])
            if nearby
            else _NONE_DISPLAY
        )
        nearby_xiaomi_text = (
            ", ".join(
                f"{u['mac']} (PDID {u.get('pdid', 0)}, {u.get('rssi', -75)}dBm)"
                for u in nearby_xiaomi[:6]
            )
            if nearby_xiaomi
            else _NONE_DISPLAY
        )
        default_mac = nearby[0]["mac"] if nearby else ""
        default_addr = f"0x{_next_free_addr(cur):04X}"

        form_mac = str(user_input.get("mac") or "").strip() if user_input is not None else default_mac
        form_name = str(user_input.get("device_name") or "").strip() if user_input is not None else ""
        form_addr = str(user_input.get("pri_address") or default_addr).strip() if user_input is not None else default_addr
        form_cat = str(user_input.get("category") or "switch").strip() if user_input is not None else "switch"
        if form_cat not in _VALID_CATEGORIES:
            form_cat = "switch"

        if user_input is not None:
            if coord is None:
                errors["base"] = "provision_failed"
            else:
                try:
                    mac = _normalize_mac(str(user_input.get("mac") or ""))
                    name = str(user_input.get("device_name") or "").strip()
                    pri = _parse_unicast(str(user_input.get("pri_address") or default_addr))
                    cat = str(user_input.get("category") or "switch").strip()
                    existing_devs = [d for d in cur.get(CONF_DEVICES, []) if isinstance(d, dict)]
                    existing_by_mac = next(
                        (d for d in existing_devs if str(d.get("mac") or "").upper() == mac),
                        None,
                    )
                    excl_did = str(existing_by_mac["did"]) if (existing_by_mac and existing_by_mac.get("did")) else ""
                    if mac in coord.all_nearby_unprov_xiaomi and mac not in coord.all_nearby_unprov_sig:
                        errors["base"] = "xiaomi_unprov_not_sig"
                    elif _has_addr_conflict(cur, pri, 1, exclude_did=excl_did):
                        errors["base"] = "address_conflict"
                    else:
                        res = await coord.async_provision_sig_device(
                            mac,
                            pri_address=pri,
                            category=cat,
                            name=name,
                        )
                        did = str(res.get("did") or excl_did or f"mesh_{res['pri_address']:04x}")
                        devices = [
                            d
                            for d in existing_devs
                            if d.get("did") != did and str(d.get("mac") or "").upper() != mac
                        ]
                        prov_item: dict[str, Any] = {
                            "did": did,
                            "name": name or (str(existing_by_mac.get("name") or "") if existing_by_mac else "") or f"SIG Mesh 0x{res['pri_address']:04X}",
                            "mac": mac,
                            "pri_address": res["pri_address"],
                            "ele_num": res["ele_num"],
                            "category": res["category"],
                            "proto": str(existing_by_mac.get("proto") or "auto") if existing_by_mac else "auto",
                            "dev_key": res["dev_key"],
                        }
                        if not res.get("configured"):
                            prov_item["provisioning_pending"] = True
                        if existing_by_mac:
                            for keep_k in ("room", "model", "urn", "split_names", "restore_prefs"):
                                if existing_by_mac.get(keep_k):
                                    prov_item[keep_k] = existing_by_mac[keep_k]
                        devices.append(prov_item)
                        return self.async_create_entry(title="", data={**cur, CONF_DEVICES: devices})
                except Exception:
                    errors["base"] = "provision_failed"

        schema = vol.Schema(
            {
                vol.Required("mac", default=form_mac): str,
                vol.Optional("device_name", default=form_name): str,
                vol.Required("pri_address", default=form_addr): str,
                vol.Optional("category", default=form_cat): _select_field(
                    _VALID_CATEGORIES, translation_key="category"
                ),
            }
        )
        return self.async_show_form(
            step_id="provision_sig_device",
            data_schema=schema,
            errors=errors,
            description_placeholders={
                "nearby_sig": nearby_text,
                "nearby_xiaomi": nearby_xiaomi_text,
                "suggested_addr": default_addr,
            },
        )

    async def async_step_remove_mesh_device(self, user_input: dict[str, Any] | None = None):
        cur = self._current()
        coord = self._coordinator()
        devices = [d for d in cur.get(CONF_DEVICES, []) if isinstance(d, dict) and d.get("did")]
        choices: dict[str, str] = {}
        for d in devices:
            did_s = str(d["did"])
            label_id = d.get("mac") or f"0x{int(d.get('pri_address', 0)):04X}"
            choices[did_s] = f"{d.get('name') or did_s} ({label_id})"
        if coord is not None:
            for dev in coord.mesh.devices_by_did.values():
                if dev.did not in choices and coord.is_device_exposed(dev):
                    label_id = dev.mac or f"0x{dev.pri_address:04X}"
                    choices[dev.did] = f"{dev.name or dev.did} ({label_id})"
        if not choices:
            return self.async_abort(reason="no_devices")
        if user_input is not None:
            target = str(user_input.get("did") or "")
            kept = [d for d in devices if str(d.get("did")) != target]
            if coord is not None and target:
                await coord.async_remove_device_identifiers({target})
            self._remove_device_registry_entry(target)
            return self.async_create_entry(title="", data={**cur, CONF_DEVICES: kept})

        schema = vol.Schema({vol.Required("did"): _select_field(choices)})
        return self.async_show_form(step_id="remove_mesh_device", data_schema=schema)

    async def async_step_manage_proxies(self, user_input: dict[str, Any] | None = None):
        errors: dict[str, str] = {}
        cur = self._current()
        proxies = [dict(p) for p in cur.get(CONF_PROXIES, []) if isinstance(p, dict) and p.get("host")]

        if user_input is not None:
            try:
                proxies, auto_discover = _apply_proxy_form_input(
                    proxies,
                    user_input,
                    default_auto_discover=bool(cur.get(CONF_AUTO_DISCOVER, True)),
                )
                auto_discover_ble = bool(
                    user_input.get(CONF_AUTO_DISCOVER_BLE, cur.get(CONF_AUTO_DISCOVER_BLE, False))
                )
                auto_assign_room = bool(
                    user_input.get(CONF_AUTO_ASSIGN_ROOM, cur.get(CONF_AUTO_ASSIGN_ROOM, True))
                )
                auto_self_heal = bool(
                    user_input.get(CONF_AUTO_SELF_HEAL, cur.get(CONF_AUTO_SELF_HEAL, True))
                )
                updated_gateways = _apply_gateway_form_input(cur.get(CONF_MESH_GATEWAYS, []), user_input)
                cmd_verify, cmd_retries = _parse_command_options(cur, user_input)
                return self.async_create_entry(
                    title="",
                    data={
                        **cur,
                        CONF_PROXIES: proxies,
                        CONF_AUTO_DISCOVER: auto_discover,
                        CONF_AUTO_DISCOVER_BLE: auto_discover_ble,
                        CONF_AUTO_ASSIGN_ROOM: auto_assign_room,
                        CONF_AUTO_SELF_HEAL: auto_self_heal,
                        CONF_MESH_GATEWAYS: updated_gateways,
                        CONF_COMMAND_VERIFY: cmd_verify,
                        CONF_COMMAND_RETRIES: cmd_retries,
                    },
                )
            except Exception:
                errors["base"] = "invalid_proxy"

        schema, placeholders = await _build_proxy_form(self.hass, cur, proxies)
        return self.async_show_form(
            step_id="manage_proxies",
            data_schema=schema,
            errors=errors,
            description_placeholders=placeholders,
        )

    async def async_step_generate_esphome_yaml(
        self, user_input: dict[str, Any] | None = None
    ) -> ConfigFlowResult:
        """Generate ready-to-flash ESPHome `xiaomi_mesh_adv` firmware YAML."""
        if user_input is not None:
            self._generated_yaml = generate_esphome_adv_yaml(
                board_profile=str(user_input.get("board_profile") or "esp32dev"),
                node_name=str(user_input.get("node_name") or "xiaomi-mesh-adv-proxy"),
                friendly_name=str(user_input.get("friendly_name") or "Xiaomi Mesh ADV Proxy"),
                mode=str(user_input.get("mode") or "full"),
                source_mode=str(user_input.get("source_mode") or "github"),
                api_syntax=str(user_input.get("api_syntax") or "actions"),
                wifi_ssid=str(user_input.get("wifi_ssid") or ""),
                wifi_password=str(user_input.get("wifi_password") or ""),
                api_key=str(user_input.get("api_key") or ""),
                ota_password=str(user_input.get("ota_password") or ""),
                tx_duration_ms=int(user_input.get("tx_duration_ms") or 120),
                repeat_count=int(user_input.get("repeat_count") or 1),
                active_scan=bool(user_input.get("active_scan", True)),
            )
            return await self.async_step_generate_esphome_yaml_result()

        board_choices = {k: prof.label for k, prof in BOARD_PROFILES.items()}
        schema = vol.Schema(
            {
                vol.Required("board_profile", default="esp32dev"): _select_field(board_choices),
                vol.Optional("node_name", default="xiaomi-mesh-adv-proxy"): str,
                vol.Optional("friendly_name", default="Xiaomi Mesh ADV Proxy"): str,
                vol.Optional("mode", default="full"): _select_field(
                    ("full", "snippet"), translation_key="yaml_mode"
                ),
                vol.Optional("source_mode", default="github"): _select_field(
                    ("github", "offline_local"), translation_key="yaml_source_mode"
                ),
                vol.Optional("api_syntax", default="actions"): _select_field(
                    ("actions", "services"), translation_key="yaml_api_syntax"
                ),
                vol.Optional("wifi_ssid", default=""): str,
                vol.Optional("wifi_password", default=""): _password_field(),
                vol.Optional("api_key", default=""): _password_field(),
                vol.Optional("ota_password", default=""): _password_field(),
                vol.Optional("tx_duration_ms", default=120): int,
                vol.Optional("repeat_count", default=1): int,
                vol.Optional("active_scan", default=True): bool,
            }
        )
        return self.async_show_form(step_id="generate_esphome_yaml", data_schema=schema)

    async def async_step_generate_esphome_yaml_result(
        self, user_input: dict[str, Any] | None = None
    ) -> ConfigFlowResult:
        """Display generated ESPHome `xiaomi_mesh_adv` YAML in a read-only multiline block."""
        if not self._generated_yaml:
            return await self.async_step_generate_esphome_yaml()
        if user_input is not None:
            return self.async_abort(
                reason="esphome_yaml_generated",
                description_placeholders={
                    "node_name": str(self._generated_yaml.get("node_name") or ""),
                    "board": str(self._generated_yaml.get("board") or ""),
                    "api_key": str(self._generated_yaml.get("api_key") or _NONE_DISPLAY),
                },
            )
        schema = vol.Schema(
            {
                vol.Optional(
                    "yaml_output",
                    default=str(self._generated_yaml.get("yaml") or ""),
                ): selector.TextSelector(
                    selector.TextSelectorConfig(multiline=True, read_only=True)
                ),
            }
        )
        return self.async_show_form(
            step_id="generate_esphome_yaml_result",
            data_schema=schema,
            description_placeholders={
                "node_name": str(self._generated_yaml.get("node_name") or ""),
                "board": str(self._generated_yaml.get("board") or ""),
                "api_key": str(self._generated_yaml.get("api_key") or _NONE_DISPLAY),
            },
        )

    async def async_step_add_mibeacon(self, user_input: dict[str, Any] | None = None):
        errors: dict[str, str] = {}
        cur = self._current()
        coord = self._coordinator()
        if user_input is None and coord is not None:
            coord._refresh_bt_discovered(include_raw=False)

        existing_list = [d for d in cur.get(CONF_MIBEACON_DEVICES, []) if isinstance(d, dict)]
        saved_macs = {str(d.get("mac") or "").strip().upper() for d in existing_list if d.get("mac")}
        nearby_all = list(coord.all_nearby_mibeacon.values()) if coord is not None else []
        nearby = [b for b in nearby_all if str(b.get("mac") or "").strip().upper() not in saved_macs]

        nearby_by_mac: dict[str, dict[str, Any]] = {}
        nearby_options: list[selector.SelectOptionDict] = []
        nearby_summary_parts: list[str] = []
        room_ctx_mb = coord._collect_room_context() if coord is not None else None
        for b in nearby[:25]:
            b_mac = str(b.get("mac") or "").strip().upper()
            if not b_mac:
                continue
            nearby_by_mac[b_mac] = b
            b_name = str(b.get("local_name") or b.get("brand") or "").strip()
            b_proto = str(b.get("protocol") or ("mibeacon" if b.get("pdid") else "ble")).strip()
            b_pdid = int(b.get("pdid") or 0)
            b_rssi = int(b.get("rssi") or -75)
            status_tag = (
                "[Encrypted · Needs Bindkey / QR Sync]"
                if b.get("encrypted")
                else "[Plaintext · Ready]"
            )
            title_part = b_name or (f"PDID {b_pdid}" if b_pdid else b_proto)
            pred_room = ""
            if coord is not None and room_ctx_mb is not None:
                pred_mb = coord._predict_with_ctx(
                    room_ctx_mb,
                    did=f"ble_{b_mac.replace(':', '').lower()}",
                    mac=b_mac,
                    fallback_rssi=b_rssi,
                )
                if pred_mb is not None:
                    pred_room = pred_mb[0]
            room_tag = f" [{pred_room}]" if pred_room else ""
            if pred_room:
                b["predicted_room"] = pred_room
            label = f"{title_part} ({b_mac} · {b_proto}, {b_rssi}dBm){room_tag} {status_tag}"
            nearby_options.append(selector.SelectOptionDict(value=b_mac, label=label))
            if len(nearby_summary_parts) < 8:
                nearby_summary_parts.append(f"{b_mac} ({title_part})")
        nearby_text = ", ".join(nearby_summary_parts) if nearby_summary_parts else _NONE_DISPLAY

        if user_input is not None:
            try:
                raw_picked = user_input.get("pick_nearby") or []
                if isinstance(raw_picked, str):
                    picked_list = [raw_picked] if raw_picked.strip() else []
                elif isinstance(raw_picked, Sequence):
                    picked_list = [str(x) for x in raw_picked if str(x).strip()]
                else:
                    picked_list = []

                manual_mac_raw = str(user_input.get("mac") or "").strip()
                target_macs: list[str] = []
                for item_mac in picked_list:
                    norm_m = _normalize_mac(item_mac)
                    if norm_m not in target_macs:
                        target_macs.append(norm_m)
                if manual_mac_raw:
                    norm_manual = _normalize_mac(manual_mac_raw)
                    if norm_manual not in target_macs:
                        target_macs.append(norm_manual)
                if not target_macs:
                    raise ValueError("missing mac")

                bkey = str(user_input.get("beaconkey") or "").strip().lower()
                if bkey and not _HEX24_OR_32_RE.fullmatch(bkey):
                    raise ValueError("invalid beaconkey")
                if is_placeholder_beaconkey(bkey):
                    errors["base"] = "placeholder_beaconkey"
                else:
                    custom_name = str(user_input.get("device_name") or "").strip()
                    batch_entries: list[dict[str, Any]] = []
                    for idx, mac in enumerate(target_macs):
                        nb_meta = nearby_by_mac.get(mac, {})
                        entry_name = (
                            custom_name
                            if (custom_name and (len(target_macs) == 1 or (manual_mac_raw and idx == len(target_macs) - 1)))
                            else str(nb_meta.get("local_name") or "").strip()
                        )
                        batch_entries.append(
                            {
                                "mac": mac,
                                "device_name": entry_name,
                                "beaconkey": bkey,
                                "model": str(nb_meta.get("brand") or "").strip(),
                                "room": str(nb_meta.get("predicted_room") or "").strip(),
                            }
                        )
                    if coord is not None:
                        mb_list = await coord.async_batch_add_mibeacon(
                            batch_entries, update_entry=False
                        )
                    else:
                        by_mac = {
                            str(d["mac"]).upper(): dict(d)
                            for d in existing_list
                            if d.get("mac")
                        }
                        for be in batch_entries:
                            mac = be["mac"]
                            existing = by_mac.get(mac)
                            eff_bk = be["beaconkey"]
                            if not eff_bk and existing is not None:
                                prev_bk = str(existing.get("beaconkey") or "").strip().lower()
                                if prev_bk and not is_placeholder_beaconkey(prev_bk):
                                    eff_bk = prev_bk
                            eff_name = (
                                be["device_name"]
                                or (str(existing.get("name") or "") if existing else "")
                                or f"MiBeacon {mac[-5:]}"
                            )[:64]
                            eff_model = (
                                be["model"]
                                or (str(existing.get("model") or "").strip() if existing else "")
                            )[:64]
                            item_mb: dict[str, Any] = {
                                "mac": mac,
                                "did": f"ble_{mac.replace(':', '').lower()}",
                                "name": eff_name,
                                "beaconkey": eff_bk,
                            }
                            if eff_model:
                                item_mb["model"] = eff_model
                            by_mac[mac] = item_mb
                        mb_list = list(by_mac.values())
                    return self.async_create_entry(
                        title="", data={**cur, CONF_MIBEACON_DEVICES: mb_list}
                    )
            except Exception as exc:
                if "placeholder" in str(exc).lower():
                    errors["base"] = "placeholder_beaconkey"
                else:
                    errors["base"] = "invalid_mibeacon"

        fields: dict[Any, Any] = {}
        if nearby_options:
            fields[vol.Optional("pick_nearby", default=[])] = selector.SelectSelector(
                selector.SelectSelectorConfig(
                    options=nearby_options,
                    multiple=True,
                    mode=selector.SelectSelectorMode.LIST,
                )
            )
        fields.update(
            {
                vol.Optional("mac", default=""): str,
                vol.Optional("device_name", default=""): str,
                vol.Optional("beaconkey", default=""): _password_field(),
            }
        )
        return self.async_show_form(
            step_id="add_mibeacon",
            data_schema=vol.Schema(fields),
            errors=errors,
            description_placeholders={"nearby_mibeacon": nearby_text},
        )

    async def async_step_remove_mibeacon(self, user_input: dict[str, Any] | None = None):
        cur = self._current()
        coord = self._coordinator()
        devices = [d for d in cur.get(CONF_MIBEACON_DEVICES, []) if isinstance(d, dict) and d.get("mac")]
        choices = {
            str(d["mac"]).upper(): f"{d.get('name') or d['mac']} ({str(d['mac']).upper()})"
            for d in devices
        }
        if coord is not None:
            for mac, meta in coord.mibeacon_keys.items():
                if mac not in choices:
                    disp = meta.get("name") if isinstance(meta, dict) else mac
                    choices[mac] = f"{disp or mac} ({mac})"
        if not choices:
            return self.async_abort(reason="no_mibeacon")
        if user_input is not None:
            target = str(user_input.get("mac") or "").upper()
            kept = [d for d in devices if str(d.get("mac") or "").upper() != target]
            coord = self._coordinator()
            ident = f"ble_{target.replace(':', '').lower()}"
            if coord is not None and target:
                await coord.async_remove_device_identifiers({ident})
            self._remove_device_registry_entry(ident)
            return self.async_create_entry(title="", data={**cur, CONF_MIBEACON_DEVICES: kept})

        schema = vol.Schema({vol.Required("mac"): _select_field(choices)})
        return self.async_show_form(step_id="remove_mibeacon", data_schema=schema)

    async def async_step_rotate_controller_address(self, user_input: dict[str, Any] | None = None) -> ConfigFlowResult:
        cur = self._current()
        coord = self._coordinator()
        extra_used = set(coord.mesh.addr_to_dev.keys()) if coord is not None else set()
        cur_addr = int(cur.get(CONF_UNICAST_ADDRESS, 1))
        suggested = _pick_rotated_controller_addr(cur, extra_used=extra_used)
        errors: dict[str, str] = {}

        if user_input is not None:
            try:
                chosen = _parse_unicast(user_input.get(CONF_UNICAST_ADDRESS, f"0x{suggested:04X}"))
                eff_nk = str(cur.get(CONF_NET_KEY) or "").strip()
                if find_device_routing_conflicts(cur.get(CONF_DEVICES, []), controller_addr=chosen):
                    errors["base"] = "address_conflict"
                elif (
                    eff_nk
                    and _find_conflicting_entry(
                        self.hass,
                        eff_nk,
                        chosen,
                        exclude_entry_id=self.config_entry.entry_id,
                    )
                    is not None
                ):
                    errors["base"] = "address_conflict"
                else:
                    updated = {**cur, CONF_UNICAST_ADDRESS: chosen}
                    if eff_nk:
                        new_uid = _compute_controller_unique_id(eff_nk, chosen)
                        self.hass.config_entries.async_update_entry(
                            self.config_entry,
                            options=updated,
                            unique_id=new_uid,
                        )
                    return self.async_create_entry(title="", data=updated)
            except Exception:
                errors["base"] = "invalid_keys"

        schema = vol.Schema({vol.Required(CONF_UNICAST_ADDRESS, default=f"0x{suggested:04X}"): str})
        return self.async_show_form(
            step_id="rotate_controller_address",
            data_schema=schema,
            errors=errors,
            description_placeholders={
                "current_addr": f"0x{cur_addr:04X}",
                "suggested_addr": f"0x{suggested:04X}",
            },
        )

    async def async_step_update_keys(self, user_input: dict[str, Any] | None = None) -> ConfigFlowResult:
        errors: dict[str, str] = {}
        cur = self._current()
        if user_input is not None:
            try:
                raw_json = str(user_input.get(CONF_IMPORT_JSON) or "").strip()
                nk = str(user_input.get(CONF_NET_KEY) or "").strip()
                ak = str(user_input.get(CONF_APP_KEY) or "").strip()
                iv = max(0, int(user_input.get(CONF_IV_INDEX, cur.get(CONF_IV_INDEX, 0))))
                uni = _parse_unicast(
                    user_input.get(CONF_UNICAST_ADDRESS, _fmt_unicast(int(cur.get(CONF_UNICAST_ADDRESS, 1))))
                )
                updated = dict(cur)

                if raw_json:
                    parsed = _parse_json_bundle(raw_json)
                    updated = _merge_parsed_bundle(updated, parsed)
                else:
                    if nk:
                        updated[CONF_NET_KEY] = _parse_hex32(nk)
                    if ak:
                        updated[CONF_APP_KEY] = _parse_hex32(ak)
                    updated[CONF_IV_INDEX] = iv
                    updated[CONF_UNICAST_ADDRESS] = uni

                eff_uni = int(updated.get(CONF_UNICAST_ADDRESS, 1) or 1)
                eff_nk = str(updated.get(CONF_NET_KEY) or "").strip()
                if find_device_routing_conflicts(updated.get(CONF_DEVICES, []), controller_addr=eff_uni):
                    errors["base"] = "address_conflict"
                elif (
                    eff_nk
                    and _find_conflicting_entry(
                        self.hass,
                        eff_nk,
                        eff_uni,
                        exclude_entry_id=self.config_entry.entry_id,
                    )
                    is not None
                ):
                    errors["base"] = "address_conflict"
                else:
                    if eff_nk:
                        new_uid = _compute_controller_unique_id(eff_nk, eff_uni)
                        self.hass.config_entries.async_update_entry(
                            self.config_entry,
                            options=updated,
                            unique_id=new_uid,
                        )
                    return self.async_create_entry(title="", data=updated)
            except Exception:
                errors["base"] = "invalid_keys"

        schema = vol.Schema(
            {
                vol.Optional(CONF_NET_KEY, default=""): _password_field(),
                vol.Optional(CONF_APP_KEY, default=""): _password_field(),
                vol.Optional(CONF_IV_INDEX, default=int(cur.get(CONF_IV_INDEX, 0))): int,
                vol.Optional(CONF_UNICAST_ADDRESS, default=_fmt_unicast(int(cur.get(CONF_UNICAST_ADDRESS, 1)))): str,
                vol.Optional(CONF_IMPORT_JSON, default=""): _multiline_field(),
            }
        )
        return self.async_show_form(step_id="update_keys", data_schema=schema, errors=errors)

    @callback
    def async_remove(self) -> None:
        _prune_and_drop_qr_session(self._qr_flow_id)
        self._qr_flow_id = ""
