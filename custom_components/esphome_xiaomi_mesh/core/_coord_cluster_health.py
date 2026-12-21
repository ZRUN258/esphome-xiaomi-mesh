"""ESPHome 0x2A proxy cluster election and BLE Mesh device health probe mixin."""
from __future__ import annotations

import asyncio
import contextlib
import logging
import re
import time
from typing import Any

from homeassistant.core import callback
from homeassistant.helpers import device_registry as dr

from ..esphome._esphome_pool import put_lru
from ..mesh import (
    MeshDevice,
    PowerSource,
    ProbeCommand,
    ProbeOutcome,
    classify_power_source,
    is_sleepy_mesh_device,
)
from ..mesh._mesh_crypto import is_group_address, normalize_mac
from ..mesh._miot_spec import query_props_for_device

_LOGGER = logging.getLogger(__name__)


class CoordinatorClusterHealthMixin:
    """Domain mixin for deterministic HA 0x2A proxy election and authoritative device health."""

    @staticmethod
    def _norm_slug_token(token: str) -> str:
        return re.sub(r"[^a-z0-9]+", "_", str(token or "").strip().lower()).strip("_")

    def _ha_source_slugs(self, ha_src: str) -> set[str]:
        slugs: set[str] = set()
        raw_slug = self._norm_slug_token(ha_src)
        if raw_slug:
            slugs.add(raw_slug)
        nmac = normalize_mac(ha_src)
        if not nmac:
            return slugs
        dev_reg = None
        with contextlib.suppress(Exception):
            dev_reg = dr.async_get(self.hass)
        if dev_reg is not None:
            matched_entries: list[Any] = []
            with contextlib.suppress(Exception, TypeError):
                dentry = dev_reg.async_get_device(
                    connections={
                        ("mac", nmac.lower()),
                        ("bluetooth", nmac.lower()),
                        ("mac", nmac),
                        ("bluetooth", nmac),
                    }
                )
                if dentry is not None:
                    matched_entries.append(dentry)
            if not matched_entries:
                for dentry in self._iter_dev_registry_entries(self.hass, dev_reg):
                    for c_pair in getattr(dentry, "connections", ()) or ():
                        if isinstance(c_pair, (tuple, list)) and len(c_pair) >= 2:
                            if (
                                str(c_pair[0] or "").strip().lower() in ("mac", "bluetooth")
                                and normalize_mac(str(c_pair[1] or "")) == nmac
                            ):
                                matched_entries.append(dentry)
                                break
            for dentry in matched_entries:
                for cand_name in (
                    getattr(dentry, "name_by_user", None),
                    getattr(dentry, "name", None),
                ):
                    ns = self._norm_slug_token(str(cand_name or ""))
                    if ns:
                        slugs.add(ns)
                for ident in getattr(dentry, "identifiers", ()) or ():
                    if isinstance(ident, (tuple, list)) and len(ident) >= 2:
                        ns = self._norm_slug_token(str(ident[1] or ""))
                        if ns:
                            slugs.add(ns)
        for ps in self.pool.proxy_status():
            bt_mac = normalize_mac(str(ps.get("bluetooth_mac_address") or ""))
            wifi_mac = normalize_mac(str(ps.get("mac_address") or ""))
            if nmac in (bt_mac, wifi_mac):
                ns = self._norm_slug_token(str(ps.get("name") or ""))
                if ns:
                    slugs.add(ns)
        for cl in self.pool._clients.values():
            dinfo = getattr(cl, "device_info", None)
            if dinfo is None:
                continue
            bt_mac = normalize_mac(str(getattr(dinfo, "bluetooth_mac_address", "") or ""))
            wifi_mac = normalize_mac(str(getattr(dinfo, "mac_address", "") or ""))
            if nmac in (bt_mac, wifi_mac):
                ns = self._norm_slug_token(str(getattr(cl, "name", "") or ""))
                if ns:
                    slugs.add(ns)
        return slugs

    def _ha_adv_rssi_for_services(self, adv_svcs: list[str], target_mac: str) -> dict[str, float]:
        nmac = normalize_mac(target_mac) or target_mac.strip().upper()
        src_map = self._ha_source_rssi.get(nmac) if nmac else None
        if not src_map:
            return {}
        svc_bases = {svc: self._norm_slug_token(svc.removesuffix("_send_mesh_pdu")) for svc in adv_svcs}
        out: dict[str, float] = {}
        for ha_src, rssi in src_map.items():
            src_slugs = self._ha_source_slugs(ha_src)
            for svc, base in svc_bases.items():
                if not base:
                    continue
                if any(
                    s == base
                    or base.endswith(f"_{s}")
                    or s.endswith(f"_{base}")
                    for s in src_slugs
                ):
                    prev = out.get(svc)
                    if prev is None or float(rssi) > prev:
                        out[svc] = float(rssi)
        return out

    def _elect_ha_adv_roles(
        self,
        adv_svcs: list[str],
        now: float | None = None,
    ) -> tuple[str, str]:
        """Elect deterministic `(primary, secondary)` HA `esphome.*_send_mesh_pdu` services."""
        if self._ha_adv_health and len(self._ha_adv_health) > len(adv_svcs):
            active_svcs = set(adv_svcs)
            for stale_svc in [k for k in self._ha_adv_health if k not in active_svcs]:
                self._ha_adv_health.pop(stale_svc, None)
        if not adv_svcs:
            self._ha_adv_primary = ""
            self._ha_adv_secondary = ""
            return ("", "")
        if len(adv_svcs) == 1:
            svc = adv_svcs[0]
            if self._ha_adv_primary != svc:
                self._ha_adv_epoch += 1
                self._ha_adv_elected_at = time.monotonic() if now is None else now
            self._ha_adv_primary = svc
            self._ha_adv_secondary = ""
            return (svc, "")

        t = time.monotonic() if now is None else now
        svc_bases = {svc: self._norm_slug_token(svc.removesuffix("_send_mesh_pdu")) for svc in adv_svcs}
        cov_counts: dict[str, int] = {}
        dev_rssi_by_svc: dict[str, dict[str, float]] = {}
        slugs_by_src: dict[str, set[str]] = {}
        for mac_key, src_map in self._ha_source_rssi.items():
            for ha_src, rssi in src_map.items():
                src_slugs = slugs_by_src.get(ha_src)
                if src_slugs is None:
                    src_slugs = self._ha_source_slugs(ha_src)
                    slugs_by_src[ha_src] = src_slugs
                for svc, base in svc_bases.items():
                    if not base:
                        continue
                    if any(s == base or base.endswith(f"_{s}") or s.endswith(f"_{base}") for s in src_slugs):
                        by_d = dev_rssi_by_svc.setdefault(svc, {})
                        prev_v = by_d.get(mac_key)
                        if prev_v is None or float(rssi) > prev_v:
                            by_d[mac_key] = float(rssi)
        for svc, by_d in dev_rssi_by_svc.items():
            cov_counts[svc] = len(by_d)

        scores: dict[str, float] = {}
        for svc in adv_svcs:
            st = self._ha_adv_health.get(svc, {})
            ok = float(st.get("ok", 0.0))
            err = float(st.get("err", 0.0))
            sr = (ok + 3.0) / (ok + err + 4.0)
            ack_ms = float(st.get("ema_ack_ms", 250.0))
            ack_score = max(-10.0, 8.0 - min(ack_ms, 2000.0) * 0.008)
            cov_bonus = min(10.0, cov_counts.get(svc, 0) * 1.2)
            scores[svc] = 50.0 + (sr - 0.5) * 24.0 + ack_score + cov_bonus

        ranked = sorted(adv_svcs, key=lambda s: (scores[s], s), reverse=True)
        top_svc = ranked[0]
        prev_pri = self._ha_adv_primary
        new_pri = top_svc
        if prev_pri and prev_pri in scores:
            if (
                prev_pri == top_svc
                or (t - self._ha_adv_elected_at) < 60.0
                or scores[top_svc] < (scores[prev_pri] + 12.0)
            ):
                new_pri = prev_pri
        elif prev_pri and prev_pri not in scores and self._ha_adv_secondary in scores:
            if scores[self._ha_adv_secondary] >= (scores[top_svc] - 2.0):
                new_pri = self._ha_adv_secondary

        if new_pri != prev_pri:
            self._ha_adv_epoch += 1
            self._ha_adv_elected_at = t

        pri_devs = dev_rssi_by_svc.get(new_pri, {})
        new_sec = ""
        best_sec_score = -1e9
        for svc in ranked:
            if svc == new_pri:
                continue
            disjoint = sum(1 for dkey in dev_rssi_by_svc.get(svc, {}) if dkey not in pri_devs or pri_devs[dkey] < -75.0)
            zscore = scores[svc] + min(8.0, disjoint * 2.0)
            if zscore > best_sec_score:
                best_sec_score = zscore
                new_sec = svc

        self._ha_adv_primary = new_pri
        self._ha_adv_secondary = new_sec
        self._ha_adv_summary_svcs = tuple(adv_svcs)
        self._ha_adv_summary_ts = t
        return (new_pri, new_sec)

    @property
    def cluster_summary(self) -> dict[str, Any]:
        """Return active cluster coordinator election summary (direct pool or HA proxies)."""
        if self.pool.running and self.pool.connected_proxy_keys:
            snap = self.pool.cluster_snapshot()
            snap["source"] = "esphome_pool"
            return snap
        adv_svcs = self._ha_esphome_adv_services()
        if adv_svcs:
            svcs_key = tuple(adv_svcs)
            now = time.monotonic()
            if (
                self._ha_adv_primary
                and svcs_key == self._ha_adv_summary_svcs
                and (now - self._ha_adv_summary_ts) < 10.0
            ):
                pri, sec = self._ha_adv_primary, self._ha_adv_secondary
            else:
                pri, sec = self._elect_ha_adv_roles(adv_svcs, now=now)
            return {
                "source": "ha_esphome_adv",
                "primary": pri,
                "secondary": sec,
                "epoch": self._ha_adv_epoch,
            }
        return {
            "source": "none",
            "primary": self.active_proxy_mac,
            "secondary": "",
            "epoch": self.pool.cluster_epoch or self._ha_adv_epoch,
        }

    def _select_ha_adv_services(
        self,
        adv_svcs: list[str],
        *,
        target_did: str = "",
        target_mac: str = "",
        exclude_svc: str = "",
    ) -> list[str]:
        if len(adv_svcs) <= 1:
            return list(adv_svcs)
        now = time.monotonic()
        svcs_key = tuple(adv_svcs)
        if (
            self._ha_adv_primary
            and svcs_key == self._ha_adv_summary_svcs
            and (now - self._ha_adv_summary_ts) < 10.0
        ):
            cluster_pri, cluster_sec = self._ha_adv_primary, self._ha_adv_secondary
        else:
            cluster_pri, cluster_sec = self._elect_ha_adv_roles(adv_svcs, now=now)
        rssi_by_svc = self._ha_adv_rssi_for_services(adv_svcs, target_mac)
        akey = target_did.strip() or normalize_mac(target_mac) or target_mac.strip().upper()
        assign_counts: dict[str, int] = {}
        for dk, (osvc, _orssi, _ts) in self._ha_adv_affinity.items():
            if dk != akey and osvc:
                assign_counts[osvc] = assign_counts.get(osvc, 0) + 1

        def _score(svc: str) -> tuple[float, float]:
            rssi = rssi_by_svc.get(svc, -85.0)
            st = self._ha_adv_health.get(svc, {})
            err = float(st.get("err", 0.0))
            ok = float(st.get("ok", 0.0))
            err_penalty = 20.0 * (err / max(1.0, ok + err)) if err > 0.0 else 0.0
            ack_ms = float(st.get("ema_ack_ms", 250.0))
            ack_penalty = min(8.0, max(0.0, (ack_ms - 250.0) / 150.0))
            extra = max(0, assign_counts.get(svc, 0) - 4)
            load_penalty = min(4.0, extra * 0.6)
            return (rssi - err_penalty - ack_penalty - load_penalty, rssi)

        ranked = sorted(adv_svcs, key=_score, reverse=True)
        selected: list[str]
        if akey and rssi_by_svc:
            prev = self._ha_adv_affinity.get(akey)
            best = ranked[0]
            best_rssi = rssi_by_svc.get(best, -90.0)
            second_rssi = rssi_by_svc.get(ranked[1], -90.0)
            if prev is not None:
                prev_svc, prev_rssi, assigned_at = prev
                if prev_svc in adv_svcs and (now - assigned_at) <= 180.0:
                    cur_prev_rssi = rssi_by_svc.get(prev_svc, prev_rssi)
                    if prev_svc == best or (now - assigned_at) < 30.0 or best_rssi < (cur_prev_rssi + 6.0):
                        selected = [prev_svc]
                        self._ha_adv_affinity[akey] = (prev_svc, cur_prev_rssi, assigned_at)
                        self._ha_adv_affinity.move_to_end(akey)
                    elif (best_rssi - second_rssi) >= 6.0:
                        selected = [best]
                        put_lru(self._ha_adv_affinity, akey, (best, best_rssi, now), 256)
                    else:
                        selected = ranked[:2]
                        put_lru(self._ha_adv_affinity, akey, (best, best_rssi, now), 256)
                elif (best_rssi - second_rssi) >= 6.0:
                    selected = [best]
                    put_lru(self._ha_adv_affinity, akey, (best, best_rssi, now), 256)
                else:
                    selected = ranked[:2]
                    put_lru(self._ha_adv_affinity, akey, (best, best_rssi, now), 256)
            elif (best_rssi - second_rssi) >= 6.0:
                selected = [best]
                put_lru(self._ha_adv_affinity, akey, (best, best_rssi, now), 256)
            else:
                selected = ranked[:2]
                put_lru(self._ha_adv_affinity, akey, (best, best_rssi, now), 256)
        elif cluster_pri:
            selected = [cluster_pri] + ([cluster_sec] if cluster_sec and cluster_sec != cluster_pri else ranked[:1])
            dedup_sel: list[str] = []
            for s in selected:
                if s in adv_svcs and s not in dedup_sel:
                    dedup_sel.append(s)
            for s in ranked:
                if len(dedup_sel) >= 2:
                    break
                if s not in dedup_sel:
                    dedup_sel.append(s)
            selected = dedup_sel[:2]
        else:
            selected = ranked[:2]

        if exclude_svc and exclude_svc in adv_svcs:
            alts = [s for s in ranked if s != exclude_svc]
            if alts:
                ordered = [alts[0]] + [s for s in selected if s != alts[0] and s != exclude_svc] + [exclude_svc]
                return ordered[:2]
        return selected

    async def _send_via_ha_esphome_adv_service_detailed(
        self,
        pdus: list[bytes],
        *,
        target_did: str = "",
        target_mac: str = "",
        exclude_svc: str = "",
    ) -> tuple[bool, str]:
        if not pdus:
            return False, ""
        adv_svcs = self._ha_esphome_adv_services()
        if not adv_svcs:
            return False, ""
        selected = self._select_ha_adv_services(
            adv_svcs, target_did=target_did, target_mac=target_mac, exclude_svc=exclude_svc
        )
        payload_hex = " ".join(net_pdu.hex() for net_pdu in pdus)

        async def _call_one(svc_name: str, delay_s: float = 0.0) -> str:
            st = self._ha_adv_health.setdefault(svc_name, {"ok": 0.0, "err": 0.0})
            try:
                if delay_s > 0.0:
                    await asyncio.sleep(delay_s)
                await asyncio.wait_for(
                    self.hass.services.async_call(
                        "esphome",
                        svc_name,
                        {"pdu_hex": payload_hex},
                        blocking=True,
                    ),
                    timeout=5.0,
                )
                st["ok"] = st.get("ok", 0.0) + 1.0
                return svc_name
            except Exception as exc:
                st["err"] = st.get("err", 0.0) + 1.0
                _LOGGER.debug("HA esphome.%s call failed: %s", svc_name, exc)
                return ""

        winner = ""
        if len(selected) == 1:
            winner = await _call_one(selected[0])
        else:
            pending: set[asyncio.Task[str]] = {
                asyncio.create_task(_call_one(name, idx * 0.025)) for idx, name in enumerate(selected)
            }
            winners: list[str] = []
            try:
                while pending:
                    tmo = 0.06 if winners else None
                    done, pending = await asyncio.wait(pending, timeout=tmo, return_when=asyncio.FIRST_COMPLETED)
                    if not done:
                        break
                    for t in done:
                        with contextlib.suppress(BaseException):
                            res = t.result()
                            if res:
                                winners.append(res)
            except asyncio.CancelledError:
                for t in pending:
                    t.cancel()
                if pending:
                    with contextlib.suppress(BaseException):
                        await asyncio.gather(*pending, return_exceptions=True)
                raise
            if pending:
                async def _drain(rem: set[asyncio.Task[str]]) -> None:
                    await asyncio.gather(*rem, return_exceptions=True)

                self._spawn_bg_task(_drain(pending), name="esphome_xiaomi_mesh_ha_adv_straggler")
            if winners:
                winner = winners[0]

        if winner:
            akey = target_did.strip() or normalize_mac(target_mac) or target_mac.strip().upper()
            if akey:
                rssi_map = self._ha_adv_rssi_for_services([winner], target_mac)
                cur_prev = self._ha_adv_affinity.get(akey)
                win_rssi = rssi_map.get(winner, cur_prev[1] if cur_prev else -75.0)
                put_lru(self._ha_adv_affinity, akey, (winner, win_rssi, time.monotonic()), 256)
            self._schedule_runtime_save()
            return True, winner
        return False, ""

    async def _send_any_mesh_pdus(
        self,
        pdus: list[bytes],
        *,
        prefer_mac: str = "",
        allow_on_demand: bool = True,
        prefer_bearer: str = "",
        retry_attempt: int = 0,
    ) -> tuple[bool, str]:
        target_did = ""
        if prefer_mac:
            dev = self.mesh.devices_by_mac.get(prefer_mac.strip().upper())
            if dev is not None:
                target_did = dev.did
        return await self._send_any_mesh_pdus_impl(
            pdus,
            prefer_mac=prefer_mac,
            target_did=target_did,
            allow_on_demand=allow_on_demand,
            prefer_bearer=prefer_bearer,
            retry_attempt=retry_attempt,
        )

    def _register_health_device(self, dev: MeshDevice | None) -> None:
        if dev is None or dev.pri_address <= 0 or dev.is_group:
            return
        if self._health_tracker.get(dev.did) is None:
            ps = classify_power_source(getattr(dev, "model", None), getattr(dev, "category", None))
            self._health_tracker.register(
                dev.did,
                ps,
                initial_online=dev.did not in self._unreachable_dids,
            )
        ps_cur = self._health_tracker.get(dev.did)
        if ps_cur is not None and ps_cur.power_source not in (
            PowerSource.BATTERY,
            PowerSource.SLEEPY,
            PowerSource.EVENT_ONLY,
        ):
            for (si, pi) in sorted(getattr(dev, "learned_rules", None) or {}):
                self._health_tracker.register_probe_candidate(dev.did, si, pi, verified=True)
            if dev.category in ("light", "switch", "plug", "outlet", "relay", "curtain", "cover"):
                self._health_tracker.register_probe_candidate(dev.did, 2, 1, verified=False)

    def _register_health_devices(self) -> None:
        active: set[str] = set()
        for dev in self.mesh.devices_by_did.values():
            if dev.pri_address <= 0 or dev.is_group:
                continue
            active.add(dev.did)
            self._register_health_device(dev)
        for existing in [k for k in list(self._health_tracker._records) if k not in active]:
            self._health_tracker.unregister(existing)

    def is_device_offline_authoritative(self, did: str) -> bool:
        """Return True only when an active proxy/TX path confirmed a mains node unreachable."""
        if not getattr(self, "_running", False):
            return False
        dev = self.mesh.devices_by_did.get(did)
        if dev is None or dev.pri_address <= 0 or dev.is_group:
            return False
        if is_sleepy_mesh_device(dev.model, dev.category, dev.urn):
            return False
        pool = getattr(self, "pool", None)
        has_path = bool(
            (pool is not None and getattr(pool, "connected_proxy_keys", None))
            or getattr(self, "has_adv_tx_ready", False)
        )
        if not has_path:
            return False
        return did in getattr(self, "_unreachable_dids", ())

    def _on_health_offline(self, did: str) -> None:
        dev = self.mesh.devices_by_did.get(did)
        if (
            not self._running
            or dev is None
            or dev.pri_address <= 0
            or dev.is_group
            or is_sleepy_mesh_device(dev.model, dev.category, dev.urn)
            or did in self._unreachable_dids
        ):
            return
        self._unreachable_dids.add(did)
        self._notify_listeners(did=did, discover=False)
        self._notify_hub_listeners()

    def _on_health_online(self, did: str) -> None:
        if self._running and did in self._unreachable_dids:
            self._unreachable_dids.discard(did)
            self._notify_listeners(did=did, discover=False)
            self._notify_hub_listeners()

    def health_diagnostics(self) -> dict[str, Any]:
        """Return bounded diagnostics for the BLE Mesh health monitor and Lifeguard observer."""
        connected = bool(self.pool.connected_proxy_keys or self.has_adv_tx_ready)
        all_conflict = bool(
            self.pool.connected_proxy_keys
            and len(self.pool.subscription_conflicts) >= len(self.pool.connected_proxy_keys)
        )
        self._lifeguard.set_proxy_state(connected, conflict=all_conflict)
        return self._health_tracker.diagnostics(observer=self._lifeguard)

    async def _probe_health_device(
        self,
        did: str,
        timeout_s: float,
        *,
        attempt: int = 0,
        last_proxy: str = "",
        last_bearer: str = "",
        cmd: ProbeCommand | None = None,
    ) -> tuple[ProbeOutcome, str, str, float | None]:
        if not self._running or not self.mesh.keys_ready:
            return ProbeOutcome.PROXY_DISCONNECTED, "", "", None
        dev = self.mesh.devices_by_did.get(did)
        if dev is None or dev.pri_address <= 0 or dev.is_group:
            return ProbeOutcome.UNVERIFIED_COMMAND, "", "", None
        ps = classify_power_source(getattr(dev, "model", None), getattr(dev, "category", None))
        if ps in (PowerSource.BATTERY, PowerSource.SLEEPY, PowerSource.EVENT_ONLY):
            return ProbeOutcome.UNVERIFIED_COMMAND, "", "", None
        has_gatt = bool(self.pool.has_active_gatt or self._has_ha_bleak_gatt())
        has_adv_tx = bool(self.has_adv_tx_ready)
        if not (has_gatt or has_adv_tx):
            return ProbeOutcome.PROXY_DISCONNECTED, "", "", None
        all_conflict = bool(
            self.pool.connected_proxy_keys
            and len(self.pool.subscription_conflicts) >= len(self.pool.connected_proxy_keys)
            and not has_gatt
        )
        if all_conflict:
            return ProbeOutcome.SCANNER_UNHEALTHY, "", "", None
        eff_cmd = cmd or self._health_tracker.select_probe_command(did)
        if eff_cmd is None:
            return ProbeOutcome.UNVERIFIED_COMMAND, "", "", None
        prefer_bearer = ""
        if attempt >= 1:
            if last_bearer == "gatt_proxy" and has_adv_tx:
                prefer_bearer = "adv_0x2a"
            elif last_bearer == "adv_0x2a" and has_gatt:
                prefer_bearer = "gatt"
        pdus = self.mesh.build_get_property_pdus(did, eff_cmd.siid, eff_cmd.piid, dual_fallback=False)
        if not pdus:
            return ProbeOutcome.TX_FAILED, "", "", None
        t0 = time.monotonic()
        ok, bearer = await self._send_any_mesh_pdus_targeted(
            pdus[:1],
            prefer_mac=dev.mac,
            target_did=dev.did,
            allow_on_demand=False,
            prefer_bearer=prefer_bearer,
            retry_attempt=attempt,
        )
        if not ok:
            return ProbeOutcome.TX_FAILED, "", str(bearer or ""), None
        # Wait bounded timeout for a trusted RX to bump last_trusted_ts.
        deadline = t0 + max(0.05, float(timeout_s))
        while time.monotonic() < deadline and self._running:
            rec = self._health_tracker.get(did)
            if rec is not None and rec.last_trusted_ts > t0:
                return ProbeOutcome.RESPONDED, rec.best_proxy or last_proxy, str(bearer or ""), (time.monotonic() - t0) * 1000.0
            await asyncio.sleep(0.05)
        if not self._lifeguard.is_rx_healthy(
            time.monotonic(),
            stale_timeout_s=self._health_tracker.config.scanner_stale_timeout_s,
            has_active_devices=self._health_tracker.has_active_devices(),
        ):
            return ProbeOutcome.SCANNER_UNHEALTHY, "", str(bearer or ""), None
        if not eff_cmd.verified:
            return ProbeOutcome.UNVERIFIED_COMMAND, "", str(bearer or ""), None
        return ProbeOutcome.NO_RESPONSE, "", str(bearer or ""), None
