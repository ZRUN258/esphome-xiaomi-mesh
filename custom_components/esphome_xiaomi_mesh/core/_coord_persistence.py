"""Runtime state persistence, SEQ block-reserve journal, and learned-rule serialization mixin."""
from __future__ import annotations

import asyncio
import contextlib
import hashlib
import json
import logging
import sys
import time
from typing import Any

from homeassistant.core import callback

from ..const import CONF_APP_KEY, CONF_NET_KEY, DOMAIN
from ..esphome._esphome_pool import proxy_seeds_within_epsilon
from ..mesh import MeshDevice, MeshSpecRule
from ..mesh._mesh_crypto import normalize_mac, normalize_single_light_sig_rules
from ._seq_store import MeshSeqJournal

_LOGGER = logging.getLogger(__name__)
_DEFAULT_SEQ_STARTUP_STRIDE = 64
_DEFAULT_SEQ_BLOCK_RESERVE = 4096
_DEFAULT_MAX_AUTO_MIBEACON = 64


def runtime_store_key(entry_id: str) -> str:
    return f"{DOMAIN}_{entry_id}_runtime"


def _serialize_learned_rules(dev: MeshDevice) -> dict[str, dict[str, Any]]:
    rules_out: dict[str, dict[str, Any]] = {}
    for (siid, piid), rule in dev.learned_rules.items():
        rules_out[f"{siid}:{piid}"] = {
            "siid": rule.siid,
            "piid": rule.piid,
            "fmt": rule.fmt,
            "index": rule.index,
            "notify": rule.notify,
            "name": rule.name,
        }
    return rules_out


def _restore_learned_rules(dev: MeshDevice, raw_rules: Any) -> None:
    if not isinstance(raw_rules, dict):
        return
    for k_str, rdict in raw_rules.items():
        if not isinstance(rdict, dict) or ":" not in str(k_str):
            continue
        try:
            s_str, p_str = str(k_str).split(":", 1)
            siid = int(rdict.get("siid", s_str))
            piid = int(rdict.get("piid", p_str))
            fmt = str(rdict.get("fmt") or "bool")
            idx = max(0, min(15, int(rdict.get("index") or 0)))
            notify = str(rdict.get("notify") or "C5").upper()
            rname = str(rdict.get("name") or "")
            dev.learned_rules[(siid, piid)] = MeshSpecRule(
                siid=siid,
                piid=piid,
                fmt=fmt,
                index=idx,
                notify=notify,
                name=rname,
            )
        except (ValueError, TypeError):
            continue
    normalize_single_light_sig_rules(dev)



class CoordinatorPersistenceMixin:
    """Domain mixin managing HA `.storage` state snapshots and low-wear `.seq.json` journaling."""

    def _get_seq_block_reserve(self) -> int:
        mod = sys.modules.get(self.__class__.__module__)
        return int(getattr(mod, "_SEQ_BLOCK_RESERVE", _DEFAULT_SEQ_BLOCK_RESERVE))

    def _get_max_auto_mibeacon(self) -> int:
        mod = sys.modules.get(self.__class__.__module__)
        return int(getattr(mod, "_MAX_AUTO_MIBEACON", _DEFAULT_MAX_AUTO_MIBEACON))

    def _get_seq_startup_stride(self) -> int:
        mod = sys.modules.get(self.__class__.__module__)
        return int(getattr(mod, "_SEQ_STARTUP_STRIDE", _DEFAULT_SEQ_STARTUP_STRIDE))

    @staticmethod
    def _runtime_state_digest(payload: dict[str, Any]) -> bytes:
        raw = json.dumps(
            payload,
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=False,
        ).encode("utf-8")
        return hashlib.blake2b(raw, digest_size=16).digest()

    def _ensure_runtime_save_primitives(self) -> asyncio.Lock:
        if getattr(self, "_seq_journal", None) is None:
            store_key = getattr(self._store, "key", None) or runtime_store_key(self.entry.entry_id)
            self._seq_journal = MeshSeqJournal(self.hass, str(store_key))
        if not hasattr(self, "_persisted_iv"):
            self._persisted_iv = int(getattr(self.mesh, "iv_index", 0) or 0)
        if not hasattr(self, "_runtime_save_timer"):
            self._runtime_save_timer = None
        if not hasattr(self, "_runtime_save_task"):
            self._runtime_save_task = None
        if not hasattr(self, "_runtime_save_fsync"):
            self._runtime_save_fsync = False
        lock = getattr(self, "_runtime_save_lock", None)
        if lock is None:
            lock = asyncio.Lock()
            self._runtime_save_lock = lock
        return lock

    def _desired_runtime_seq_targets(self) -> tuple[int, int, int]:
        cur_seq = max(1, int(self.mesh.seq))
        cur_iv = max(0, int(self.mesh.iv_index))
        cur_reserved = int(getattr(self, "_reserved_seq", 0) or 0)
        if self.mesh.keys_ready and self._running:
            if cur_reserved <= 0 or cur_seq > cur_reserved:
                target_reserved = min(0xFFFFFF, cur_seq + self._get_seq_block_reserve())
            else:
                target_reserved = cur_reserved
            target_seq = max(cur_seq, target_reserved)
            return target_seq, cur_iv, target_reserved
        return cur_seq, cur_iv, cur_reserved

    def _serialize_runtime_state(
        self,
        *,
        update_digest: bool = False,
        seq_override: int | None = None,
        iv_override: int | None = None,
    ) -> dict[str, Any]:
        if seq_override is None or iv_override is None:
            calc_seq, calc_iv, _ = self._desired_runtime_seq_targets()
        else:
            calc_seq, calc_iv = seq_override, iv_override
        persisted_seq = int(calc_seq) if seq_override is None else int(seq_override)
        persisted_iv = int(calc_iv) if iv_override is None else int(iv_override)
        dev_meta: dict[str, dict[str, Any]] = {}
        auto_devs: list[dict[str, Any]] = []
        for dev in self.mesh.devices_by_did.values():
            rules_out = _serialize_learned_rules(dev)
            if dev.saved:
                if (
                    dev.pri_address > 0
                    or dev.learned_proto
                    or dev.sig_lightness_scale
                    or rules_out
                    or dev.last_bearer
                    or dev.last_proxy
                    or dev.last_rssi != -75
                    or dev.room
                    or dev.restore_prefs
                    or dev.factory_reset_pending
                ):
                    dev_meta[dev.did] = {
                        "pri_address": dev.pri_address,
                        "rebound_pri": bool(
                            dev.did in self._entry_pri_map
                            and dev.pri_address > 0
                            and dev.pri_address != self._entry_pri_map[dev.did]
                        ),
                        "ele_num": dev.ele_num,
                        "mac": dev.mac,
                        "learned_proto": dev.learned_proto,
                        "sig_lightness_scale": dev.sig_lightness_scale,
                        "learned_rules": rules_out,
                        "last_rssi": dev.last_rssi,
                        "last_bearer": dev.last_bearer,
                        "last_proxy": dev.last_proxy,
                        "room": dev.room,
                        "restore_prefs": dict(dev.restore_prefs),
                        "factory_reset_pending": bool(dev.factory_reset_pending),
                    }
            elif dev.did not in self.suppressed_dids and dev.pri_address > 0:
                auto_devs.append(
                    {
                        "did": dev.did,
                        "name": dev.name,
                        "mac": dev.mac,
                        "pri_address": dev.pri_address,
                        "ele_num": dev.ele_num,
                        "category": dev.category,
                        "proto": dev.proto,
                        "learned_proto": dev.learned_proto,
                        "sig_lightness_scale": dev.sig_lightness_scale,
                        "learned_rules": rules_out,
                        "last_rssi": dev.last_rssi,
                        "last_bearer": dev.last_bearer,
                        "last_proxy": dev.last_proxy,
                        "room": dev.room,
                    }
                )
        export_seeds = getattr(self.pool, "export_health_seeds", None)
        seeds_out = export_seeds() if callable(export_seeds) else {}
        if isinstance(seeds_out, dict):
            if self._last_saved_proxy_seeds is not None and proxy_seeds_within_epsilon(
                seeds_out, self._last_saved_proxy_seeds
            ):
                seeds_out = {k: dict(v) for k, v in self._last_saved_proxy_seeds.items()}
            elif seeds_out:
                self._last_saved_proxy_seeds = {
                    str(k): dict(v) for k, v in seeds_out.items() if isinstance(v, dict)
                }
        payload = {
            "scope": self._scope_fingerprint,
            "seq": persisted_seq,
            "iv_index": persisted_iv,
            "devices": dev_meta,
            "auto_devices": auto_devs,
            "suppressed_dids": sorted(self.suppressed_dids),
            "suppressed_mibeacon_macs": sorted(self.suppressed_mibeacon_macs),
            "auto_mibeacon": [
                dict(self._mibeacon_keys[m])
                for m in sorted(self._auto_mibeacon_macs)
                if m in self._mibeacon_keys and m not in self.suppressed_mibeacon_macs
            ],
            "miot_spec_cache": self.spec_registry.export_cache_dict(),
            "proxy_seeds": seeds_out,
            "self_heal": self.self_healer.export_state(),
            "mibeacon_seen_keys": {
                mac: sorted(keys)
                for mac, keys in self.mibeacon_seen_keys.items()
                if keys and mac in self._mibeacon_keys
            },
            "mibeacon_dynamic_v1": bool(self._mibeacon_dynamic_migrated),
        }
        if update_digest:
            self._last_saved_runtime_digest = self._runtime_state_digest(payload)
            self._last_saved_meta_digest = self._runtime_state_digest({**payload, "seq": 0})
        return payload

    def _cancel_pending_store_save(self) -> None:
        timer = getattr(self, "_runtime_save_timer", None)
        if timer is not None:
            self._runtime_save_timer = None
            with contextlib.suppress(Exception):
                timer.cancel()
        self._runtime_save_fsync = False

    @callback
    def _on_runtime_save_timer(self) -> None:
        self._runtime_save_timer = None
        fsync = bool(getattr(self, "_runtime_save_fsync", False))
        self._runtime_save_fsync = False
        existing = getattr(self, "_runtime_save_task", None)
        if existing is not None and not existing.done():
            self._pending_store_flush = True
            return
        task = self.hass.async_create_background_task(
            self._async_flush_scheduled_save(fsync=fsync),
            name=f"esphome_xiaomi_mesh_save_{self.entry.entry_id}",
        )
        self._runtime_save_task = task

    async def _async_flush_scheduled_save(self, *, fsync: bool = False) -> None:
        try:
            await self.async_save_runtime_state(fsync=fsync)
        except OSError as exc:
            _LOGGER.warning("Failed to persist Xiaomi Mesh runtime SEQ state: %s", exc)
        except asyncio.CancelledError:
            raise
        except Exception as exc:
            _LOGGER.debug("Scheduled runtime state save failed: %s", exc)

    async def async_save_runtime_state(self, *, fsync: bool = True) -> None:
        """Persist critical SEQ/IV via confirmed executor journal and runtime caches to HA Store."""
        lock = self._ensure_runtime_save_primitives()
        async with lock:
            target_seq, target_iv, target_reserved = self._desired_runtime_seq_targets()
            payload = self._serialize_runtime_state(
                update_digest=False,
                seq_override=target_seq,
                iv_override=target_iv,
            )
            if self.mesh.keys_ready:
                try:
                    journal_written = await self._seq_journal.async_save(
                        seq=target_seq,
                        iv_index=target_iv,
                        scope=self._scope_fingerprint,
                        fsync=fsync,
                    )
                except OSError:
                    self._runtime_dirty = True
                    self._pending_store_flush = False
                    raise
                if journal_written:
                    self._persisted_seq = target_seq
                    self._persisted_iv = target_iv
                    if self._running and target_reserved > self._reserved_seq:
                        self._reserved_seq = target_reserved

            digest = self._runtime_state_digest(payload)
            meta_digest = self._runtime_state_digest({**payload, "seq": 0})
            if self._last_saved_runtime_digest is not None and digest == self._last_saved_runtime_digest:
                self._cancel_pending_store_save()
                self._runtime_dirty = False
                self._pending_store_flush = False
                return
            if (
                not fsync
                and self.mesh.keys_ready
                and self._seq_journal.path is not None
                and locals().get("journal_written")
                and getattr(self, "_last_saved_meta_digest", None) == meta_digest
            ):
                self._last_saved_runtime_digest = digest
                self._cancel_pending_store_save()
                self._runtime_dirty = False
                self._pending_store_flush = False
                return

            try:
                await self._store.async_save(payload)
            except BaseException:
                self._runtime_dirty = True
                self._pending_store_flush = False
                raise

            if self.mesh.keys_ready and self._seq_journal.path is None:
                self._persisted_seq = target_seq
                self._persisted_iv = target_iv
                if self._running and target_reserved > self._reserved_seq:
                    self._reserved_seq = target_reserved
            self._last_saved_runtime_digest = digest
            self._last_saved_meta_digest = meta_digest
            self._runtime_dirty = False
            self._pending_store_flush = False
            self._cancel_pending_store_save()

    def _apply_saved_dev_meta(self, dev: MeshDevice, meta: dict[str, Any]) -> None:
        changed_dev = False
        s_pri = int(meta.get("pri_address") or 0)
        s_ele = max(1, min(16, int(meta.get("ele_num") or 1)))
        if dev.pri_address == 0 and 1 <= s_pri <= 0x7FFF:
            dev.pri_address = s_pri
            changed_dev = True
        elif bool(meta.get("rebound_pri")) and 1 <= s_pri <= 0x7FFF and s_pri != dev.pri_address:
            ok_r, _ = self.mesh.rebind_device_unicast_in_place(dev, s_pri)
            if ok_r:
                changed_dev = True
        if s_ele > dev.ele_num:
            dev.ele_num = s_ele
            changed_dev = True
        s_mac = str(meta.get("mac") or "").strip().upper()
        if not dev.mac and s_mac:
            dev.mac = s_mac
            changed_dev = True
        raw_rp = meta.get("restore_prefs")
        if isinstance(raw_rp, dict) and raw_rp:
            dev.restore_prefs = {**raw_rp, **dev.restore_prefs}
        if bool(meta.get("factory_reset_pending")) and not dev.factory_reset_pending:
            dev.factory_reset_pending = True
            if dev.factory_reset_at <= 0.0:
                dev.factory_reset_at = time.monotonic()
        lp = str(meta.get("learned_proto") or "").strip().lower()
        if lp in ("sig", "miot"):
            dev.learned_proto = lp
        sls = str(meta.get("sig_lightness_scale") or "").strip().lower()
        if sls == "pct":
            dev.sig_lightness_scale = "pct"
        raw_rssi = meta.get("last_rssi")
        if (
            isinstance(raw_rssi, int)
            and not isinstance(raw_rssi, bool)
            and -127 <= raw_rssi <= 0
            and dev.last_rssi == -75
        ):
            dev.last_rssi = raw_rssi
        raw_bearer = str(meta.get("last_bearer") or "").strip()
        if raw_bearer and not dev.last_bearer:
            dev.last_bearer = raw_bearer
        raw_proxy = str(meta.get("last_proxy") or "").strip()
        if raw_proxy and not dev.last_proxy:
            dev.last_proxy = raw_proxy
        raw_room = str(meta.get("room") or "").strip()[:64]
        if raw_room and not dev.room:
            dev.room = raw_room
        _restore_learned_rules(dev, meta.get("learned_rules"))
        if changed_dev:
            self.mesh.register_device(dev)

    async def _async_load_runtime_state(self) -> None:
        self._ensure_runtime_save_primitives()
        seq_journal_data = await self._seq_journal.async_load()
        stored = await self._store.async_load()
        if isinstance(stored, dict):
            raw_seeds = stored.get("proxy_seeds")
            if isinstance(raw_seeds, dict):
                import_seeds = getattr(self.pool, "import_health_seeds", None)
                if callable(import_seeds):
                    import_seeds(raw_seeds)
                self._last_saved_proxy_seeds = {
                    str(k): dict(v) for k, v in raw_seeds.items() if isinstance(v, dict)
                }
            raw_mb_supp = stored.get("suppressed_mibeacon_macs")
            if isinstance(raw_mb_supp, list):
                cfg_mb_macs = set(self._mibeacon_keys.keys())
                self.suppressed_mibeacon_macs = {
                    norm
                    for x in raw_mb_supp
                    if (norm := normalize_mac(str(x or ""))) and norm not in cfg_mb_macs
                }
            if self.auto_discover_ble:
                raw_auto_mb = stored.get("auto_mibeacon")
                if isinstance(raw_auto_mb, list):
                    for item in raw_auto_mb:
                        if len(self._auto_mibeacon_macs) >= self._get_max_auto_mibeacon():
                            break
                        if not isinstance(item, dict) or not item.get("mac"):
                            continue
                        norm = normalize_mac(str(item["mac"]))
                        if not norm or norm in self._mibeacon_keys or norm in self.suppressed_mibeacon_macs:
                            continue
                        mb_rec: dict[str, Any] = {
                            "mac": norm,
                            "did": f"ble_{norm.replace(':', '').lower()}",
                            "name": str(item.get("name") or f"MiBeacon {norm[-5:]}")[:64],
                            "beaconkey": "",
                            "model": str(item.get("model") or "")[:64],
                        }
                        if item.get("room"):
                            mb_rec["room"] = str(item["room"]).strip()[:64]
                        self._mibeacon_keys[norm] = mb_rec
                        self._auto_mibeacon_macs.add(norm)
            raw_mb_seen = stored.get("mibeacon_seen_keys")
            if isinstance(raw_mb_seen, dict):
                self.mibeacon_seen_keys = {
                    str(mac).strip().upper(): {str(k) for k in keys if str(k)}
                    for mac, keys in raw_mb_seen.items()
                    if isinstance(keys, list) and str(mac).strip().upper() in self._mibeacon_keys
                }
            if stored.get("mibeacon_dynamic_v1"):
                self._mibeacon_dynamic_migrated = True
        data = self._merged_entry_config()
        nk = str(data.get(CONF_NET_KEY) or "").strip()
        ak = str(data.get(CONF_APP_KEY) or "").strip()
        if not (nk and ak and self.mesh.keys_ready):
            self._sync_rust_runtime()
            return

        base_seq = max(1, int(self.mesh.seq))
        base_iv = int(self.mesh.iv_index)
        if isinstance(stored, dict) and stored.get("scope") == self._scope_fingerprint:
            self.self_healer.import_state(stored.get("self_heal"))
            if isinstance(stored.get("miot_spec_cache"), dict):
                self.spec_registry.load_cache_dict(stored["miot_spec_cache"])
                for dev in self.mesh.devices_by_did.values():
                    self._attach_cached_spec(dev)
            raw_supp = stored.get("suppressed_dids")
            if isinstance(raw_supp, list):
                # Saved devices explicitly present in config override suppression
                saved_dids = {d.did for d in self.mesh.devices_by_did.values() if d.saved}
                self.suppressed_dids = {str(x) for x in raw_supp if x} - saved_dids

            saved_devs = stored.get("devices")
            if isinstance(saved_devs, dict):
                for did, meta in saved_devs.items():
                    if not isinstance(meta, dict):
                        continue
                    dev = self.mesh.devices_by_did.get(str(did))
                    if dev is not None and dev.saved:
                        self._apply_saved_dev_meta(dev, meta)

            auto_devs = stored.get("auto_devices")
            if isinstance(auto_devs, list):
                for meta in auto_devs:
                    if not isinstance(meta, dict):
                        continue
                    did = str(meta.get("did") or "").strip()
                    pri = int(meta.get("pri_address") or 0)
                    mac_s = str(meta.get("mac") or "").strip().upper()
                    if (
                        not did
                        or did in self.suppressed_dids
                        or not (1 <= pri <= 0x7FFF)
                        or self.mesh.is_provisioner_address(pri)
                    ):
                        continue
                    existing = self.mesh.devices_by_did.get(did)
                    if existing is None and mac_s:
                        mac_owner = self.mesh.devices_by_mac.get(mac_s)
                        if mac_owner is not None and mac_owner.saved:
                            mac_s = ""
                        else:
                            existing = mac_owner
                    if existing is None:
                        entry = self.mesh.addr_to_dev.get(pri)
                        if entry is not None:
                            existing = entry[0]
                    if existing is not None:
                        self._apply_saved_dev_meta(existing, meta)
                        continue
                    cat = str(meta.get("category") or "switch").strip().lower()
                    dev = MeshDevice(
                        did=did,
                        name=str(meta.get("name") or (f"Mesh {mac_s[-5:]}" if mac_s else f"Xiaomi Mesh 0x{pri:04X}")),
                        mac=mac_s,
                        pri_address=pri,
                        ele_num=max(1, min(16, int(meta.get("ele_num") or 1))),
                        category=cat,
                        proto=str(meta.get("proto") or "auto"),
                        room=str(meta.get("room") or "").strip()[:64],
                        saved=False,
                    )
                    lp = str(meta.get("learned_proto") or "").strip().lower()
                    if lp in ("sig", "miot"):
                        dev.learned_proto = lp
                    sls = str(meta.get("sig_lightness_scale") or "").strip().lower()
                    if sls == "pct":
                        dev.sig_lightness_scale = "pct"
                    raw_rssi = meta.get("last_rssi")
                    if isinstance(raw_rssi, int) and not isinstance(raw_rssi, bool) and -127 <= raw_rssi <= 0:
                        dev.last_rssi = raw_rssi
                    dev.last_bearer = str(meta.get("last_bearer") or "").strip()
                    dev.last_proxy = str(meta.get("last_proxy") or "").strip()
                    _restore_learned_rules(dev, meta.get("learned_rules"))
                    self.mesh.register_device(dev)

        # Merge highest confirmed (iv_index, seq) across independent SEQ journal and HA Store
        for candidate in (stored, seq_journal_data):
            if not isinstance(candidate, dict):
                continue
            cand_scope = candidate.get("scope")
            if cand_scope and cand_scope != self._scope_fingerprint:
                continue
            if candidate is stored and cand_scope != self._scope_fingerprint:
                continue
            cand_iv = max(0, int(candidate.get("iv_index") or 0))
            cand_seq = max(1, int(candidate.get("seq") or 1))
            if cand_iv > base_iv:
                base_iv = cand_iv
                base_seq = cand_seq
            elif cand_iv == base_iv:
                base_seq = max(base_seq, cand_seq)

        # Startup SEQ stride + block pre-reservation confirmed before returning from load
        bumped = base_seq + self._get_seq_startup_stride()
        if bumped > 0xFFFFFF:
            bumped = 0xFFFFFF
        self.mesh.iv_index = base_iv
        self.mesh.seq = max(1, bumped)
        self._reserved_seq = 0
        await self.async_save_runtime_state(fsync=True)
        self._sync_rust_runtime()

    @callback
    def _schedule_runtime_save(self, *, force: bool = False) -> None:
        if not self._running:
            return
        self._ensure_runtime_save_primitives()
        if not self.mesh.keys_ready and not self._runtime_dirty and not force:
            return
        seq_exhausted = self.mesh.keys_ready and self.mesh.seq > self._reserved_seq
        iv_changed = self.mesh.iv_index != self._persisted_iv
        if not force and not iv_changed and not self._runtime_dirty and not seq_exhausted:
            return
        urgent = bool(seq_exhausted or iv_changed or force)
        if urgent:
            self._runtime_save_fsync = True
        if self._pending_store_flush and not urgent:
            return
        self._pending_store_flush = True
        if urgent and self._runtime_save_timer is not None:
            with contextlib.suppress(Exception):
                self._runtime_save_timer.cancel()
            self._runtime_save_timer = None
        if self._runtime_save_timer is None:
            loop = getattr(self.hass, "loop", None)
            if loop is not None and hasattr(loop, "call_later"):
                self._runtime_save_timer = loop.call_later(
                    0.5 if urgent else 10.0,
                    self._on_runtime_save_timer,
                )
