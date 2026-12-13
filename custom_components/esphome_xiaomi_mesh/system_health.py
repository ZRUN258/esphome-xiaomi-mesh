"""Home Assistant System Health summary for ESPHome Xiaomi BLE Mesh."""
from __future__ import annotations

from typing import Any

from homeassistant.components import system_health
from homeassistant.core import HomeAssistant, callback
from homeassistant.loader import async_get_integration

from .const import DOMAIN


@callback
def async_register(
    hass: HomeAssistant,
    register: system_health.SystemHealthRegistration,
) -> None:
    """Register system health callback."""
    register.async_register_info(system_health_info)


async def system_health_info(hass: HomeAssistant) -> dict[str, Any]:
    """Return lightweight hub, proxy, device, and MIoT-Spec catalog status."""
    integration = await async_get_integration(hass, DOMAIN)
    entries = hass.config_entries.async_entries(DOMAIN)
    coordinators = [
        rt
        for entry in entries
        if (rt := getattr(entry, "runtime_data", None)) is not None
    ]
    proxies_online = sum(len(c.direct_proxies_online) for c in coordinators)
    mesh_devices = sum(len(c.mesh.devices_by_did) for c in coordinators)
    mibeacon_devices = sum(len(c.mibeacon_keys) for c in coordinators)
    active_links = [
        f"{c.active_proxy_source or 'gatt'}"
        if c.active_proxy_mac
        else "adv_0x2a_ready"
        for c in coordinators
        if c.active_proxy_mac or getattr(c, "has_adv_tx_ready", False)
    ]
    catalog_status = "unloaded"
    for coord in coordinators:
        reg = coord.spec_registry
        if reg._catalog_loaded:
            catalog_status = f"{reg.catalog_model_count} models / {reg.bundled_spec_count} specs"
            break

    return {
        "version": str(integration.version),
        "proxies_online": proxies_online,
        "gatt_link": ", ".join(active_links) if active_links else "disconnected",
        "mesh_devices": mesh_devices,
        "mibeacon_devices": mibeacon_devices,
        "catalog_loaded": catalog_status,
    }
