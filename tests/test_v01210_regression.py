"""Red-first regression suite for v0.12.10 (E1 HA SEQ confirm, E2 KeyStore/BridgeApp, P1-A pool tokens)."""

from __future__ import annotations

import asyncio
import contextlib
import dataclasses
import importlib
import importlib.util
import json
import os
from pathlib import Path
import sys
import tempfile
import time
from types import SimpleNamespace
from typing import Any
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import xiaomi_mesh.app as app_mod
import xiaomi_mesh.esphome_pool as standalone_pool_mod
import xiaomi_mesh.key_store as ks_mod
from xiaomi_mesh.app import BridgeApp
from xiaomi_mesh.key_store import KeyStore


_HA_MODULE_PREFIXES = ("homeassistant", "custom_components", "voluptuous", "bleak_retry_connector", "bleak")


@contextlib.contextmanager
def _isolated_ha_sys_modules():
    """Snapshot and restore `homeassistant`/`custom_components` sys.modules entries around a test."""
    snapshot = {
        name: mod
        for name, mod in list(sys.modules.items())
        if any(name == p or name.startswith(p + ".") for p in _HA_MODULE_PREFIXES)
    }
    try:
        yield
    finally:
        for name in list(sys.modules.keys()):
            if any(name == p or name.startswith(p + ".") for p in _HA_MODULE_PREFIXES):
                if name in snapshot:
                    sys.modules[name] = snapshot[name]
                else:
                    sys.modules.pop(name, None)


def _has_real_ha_storage() -> bool:
    try:
        return (
            importlib.util.find_spec("homeassistant") is not None
            and importlib.util.find_spec("homeassistant.helpers.storage") is not None
        )
    except ModuleNotFoundError:
        return False


def _ensure_real_ha_storage() -> tuple[Any, Any, bool]:
    """Return (CoreState, storage_module, is_real_ha) cleanly."""
    if _has_real_ha_storage():
        from homeassistant.core import CoreState
        from homeassistant.helpers import storage

        return CoreState, storage, True
    import tests.test_hacs_integration as th

    th._install_ha_stubs()
    storage = sys.modules["homeassistant.helpers.storage"]
    core_state = SimpleNamespace(running="RUNNING", stopping="STOPPING")
    return core_state, storage, False


class _MemoryFileStoreIO:
    """In-memory FileStoreIO stub matching HA Storage async_write contract."""

    def __init__(self, *, fail_first_n: int = 0) -> None:
        self.writes = 0
        self.fail_first_n = fail_first_n
        self.stored: dict | None = None

    def async_invalidate_cache(self) -> None:
        return None

    async def async_load(self) -> dict | None:
        return self.stored

    async def async_write(self, _mode: int, data: str | bytes) -> None:
        from homeassistant.helpers import storage

        self.writes += 1
        if self.writes <= self.fail_first_n:
            raise storage.WriteError("Simulated HA Store write error")
        self.stored = json.loads(data)


def _make_min_hass(storage_dir: Path, loop: asyncio.AbstractEventLoop, core_state: Any) -> SimpleNamespace:
    bus_listeners: list = []

    def _listen_once(_ev: str, cb: object) -> object:
        bus_listeners.append(cb)
        return lambda: bus_listeners.remove(cb) if cb in bus_listeners else None

    async def _exec(func, *args):
        return func(*args)

    def _bg_task(coro, name: str = "") -> asyncio.Task:
        return loop.create_task(coro, name=name or None)

    return SimpleNamespace(
        state=core_state.running,
        is_stopping=False,
        loop=loop,
        data={},
        config=SimpleNamespace(config_dir=str(storage_dir), path=lambda *parts: str(storage_dir.joinpath(*parts))),
        bus=SimpleNamespace(async_listen_once=_listen_once, async_fire=lambda *_a, **_kw: None),
        async_add_executor_job=_exec,
        async_create_background_task=_bg_task,
        async_create_task=lambda coro: loop.create_task(coro),
    )


def _make_minimal_coordinator(hass: SimpleNamespace, store: object, *, seq: int = 120, iv: int = 2) -> object:
    from custom_components.esphome_xiaomi_mesh.core.coordinator import XiaomiMeshCoordinator

    coord = XiaomiMeshCoordinator.__new__(XiaomiMeshCoordinator)
    coord.hass = hass
    coord.entry = SimpleNamespace(
        entry_id="mesh_fixture",
        data={"net_key": "01" * 16, "app_key": "02" * 16},
        options={},
    )
    coord.mesh = SimpleNamespace(
        seq=seq,
        iv_index=iv,
        keys_ready=True,
        devices_by_did={},
        devices_by_mac={},
        addr_to_dev={},
        is_provisioner_address=lambda _addr: False,
        register_device=lambda _dev: None,
    )
    coord._store = store
    coord._reserved_seq = seq + 256
    coord._persisted_seq = 100
    coord._persisted_iv = iv
    coord._running = True
    coord._runtime_dirty = True
    coord._pending_store_flush = True
    coord.pool = SimpleNamespace()
    coord._scope_fingerprint = "fixture_scope"
    coord._entry_pri_map = {}
    coord._last_saved_proxy_seeds = None
    coord._last_saved_runtime_digest = None
    coord.suppressed_dids = set()
    coord.suppressed_mibeacon_macs = set()
    coord._auto_mibeacon_macs = set()
    coord._mibeacon_keys = {}
    coord.auto_discover_ble = False
    coord._mibeacon_dynamic_migrated = False
    coord.mibeacon_seen_keys = {}
    coord.spec_registry = SimpleNamespace(export_cache_dict=dict, load_cache_dict=lambda _d: None)
    coord.self_healer = SimpleNamespace(export_state=dict, import_state=lambda _d: None)
    coord._active_repair_issues = set()
    coord._merged_entry_config = lambda: dict(coord.entry.data)
    return coord


class TestE1HaCoordinatorSeqPersistence(unittest.IsolatedAsyncioTestCase):
    """E1: HA Coordinator critical SEQ/IV must not report false success when Store swallows WriteError."""

    async def test_e1_ha_seq_write_failure_retries_identical_payload_and_recovers_on_restart(self) -> None:
        loop = asyncio.get_running_loop()
        with _isolated_ha_sys_modules():
            core_state, storage, is_real_ha = _ensure_real_ha_storage()
            with tempfile.TemporaryDirectory() as td:
                cfg_dir = Path(td)
                io_backend = _MemoryFileStoreIO(fail_first_n=1)
                if is_real_ha and hasattr(storage, "_FileStoreIO"):
                    with patch.object(storage, "_FileStoreIO", return_value=io_backend):
                        store = storage.Store(_make_min_hass(cfg_dir, loop, core_state), 1, "esphome_xiaomi_mesh_fixture")
                else:
                    store = storage.Store(_make_min_hass(cfg_dir, loop, core_state), 1, "esphome_xiaomi_mesh_fixture")
                    store.async_save = lambda _d: asyncio.sleep(0)  # Simulates HA Store swallowing WriteError

                hass = _make_min_hass(cfg_dir, loop, core_state)
                coord = _make_minimal_coordinator(hass, store, seq=120, iv=2)

                # Fail the very first SEQ persistence attempt regardless of whether it hits FileStoreIO or independent seq journal
                orig_replace = os.replace
                fail_calls = {"n": 0}

                def _fail_first_replace(src: str | os.PathLike[str], dst: str | os.PathLike[str]) -> None:
                    if ".seq.json" in str(dst):
                        fail_calls["n"] += 1
                        if fail_calls["n"] == 1:
                            raise OSError("Simulated disk full during seq journal replace")
                    orig_replace(src, dst)

                with patch("os.replace", side_effect=_fail_first_replace):
                    try:
                        await coord.async_save_runtime_state()
                        first_raised = False
                    except OSError:
                        first_raised = True

                self.assertTrue(first_raised, "Critical SEQ persistence failure must raise instead of swallowing errors")
                self.assertEqual(coord._persisted_seq, 100, "Failed write must NOT advance _persisted_seq")
                self.assertTrue(coord._runtime_dirty, "Failed write must leave _runtime_dirty True")
                self.assertIsNone(coord._last_saved_runtime_digest, "Failed write must NOT update _last_saved_runtime_digest")

                # Second save with the EXACT SAME SEQ/payload must produce a real 2nd write and succeed
                with patch("os.replace", side_effect=_fail_first_replace):
                    await coord.async_save_runtime_state()

                self.assertGreaterEqual(
                    fail_calls["n"],
                    2,
                    "Retrying identical payload after failure must perform a second physical SEQ journal write",
                )
                self.assertEqual(coord._persisted_seq, 376)
                self.assertFalse(coord._runtime_dirty)

                # Restart recovery even when HA Store lost/swallowed the write and holds stale/empty SEQ
                fresh_store = storage.Store(hass, 1, "esphome_xiaomi_mesh_fixture")
                restarted = _make_minimal_coordinator(hass, fresh_store, seq=1, iv=0)
                restarted._persisted_seq = 1
                restarted._reserved_seq = 0
                await restarted._async_load_runtime_state()
                self.assertGreaterEqual(
                    restarted.mesh.seq,
                    376 + 64,
                    "Restart must recover confirmed SEQ from independent journal even if Store is empty",
                )
                self.assertEqual(restarted.mesh.iv_index, 2)

    async def test_e1_ha_no_private_store_access_and_ordinary_cache_coalesces(self) -> None:
        loop = asyncio.get_running_loop()
        coord_src = (ROOT / "custom_components/esphome_xiaomi_mesh/core/coordinator.py").read_text(encoding="utf-8")
        self.assertNotIn("_async_cleanup_delay_listener", coord_src)
        self.assertNotIn("_async_cleanup_final_write_listener", coord_src)
        self.assertNotIn("._data", coord_src)

        with _isolated_ha_sys_modules():
            core_state, storage, is_real_ha = _ensure_real_ha_storage()
            with tempfile.TemporaryDirectory() as td:
                cfg_dir = Path(td)
                io_backend = _MemoryFileStoreIO()
                if is_real_ha and hasattr(storage, "_FileStoreIO"):
                    with patch.object(storage, "_FileStoreIO", return_value=io_backend):
                        store = storage.Store(_make_min_hass(cfg_dir, loop, core_state), 1, "esphome_xiaomi_mesh_fixture")
                else:
                    store = storage.Store(_make_min_hass(cfg_dir, loop, core_state), 1, "esphome_xiaomi_mesh_fixture")
                    orig_store_save = store.async_save

                    async def _counting_save(data: Any) -> None:
                        io_backend.writes += 1
                        await orig_store_save(data)

                    store.async_save = _counting_save  # type: ignore[method-assign]

                hass = _make_min_hass(cfg_dir, loop, core_state)
                coord = _make_minimal_coordinator(hass, store, seq=200, iv=3)
                await coord.async_save_runtime_state()
                first_store_writes = io_backend.writes
                self.assertEqual(first_store_writes, 1)
                await coord.async_save_runtime_state()
                self.assertEqual(io_backend.writes, first_store_writes, "Unchanged ordinary cache must coalesce via digest")

                # Scheduled background flush failure must leave _runtime_dirty True and not advance _reserved_seq
                coord._runtime_dirty = True
                coord._reserved_seq = 200
                coord.mesh.seq = 250
                with patch("os.replace", side_effect=OSError("Scheduled disk full")):
                    await coord._async_flush_scheduled_save(fsync=True)
                self.assertTrue(coord._runtime_dirty)
                self.assertEqual(coord._reserved_seq, 200)
                self.assertEqual(coord._persisted_seq, 200 + 256)

                # async_stop cancels any pending runtime save timer cleanly
                coord._schedule_runtime_save()
                self.assertIsNotNone(coord._runtime_save_timer)

                async def _noop_async() -> None:
                    return None

                coord.pool = SimpleNamespace(running=False, stop=_noop_async)
                coord._bg_tasks = set()
                coord._restore_tasks = set()
                coord._unsub_bt = None
                coord._adv_mac_unsubs = {}
                coord._client = None
                coord._cmd_verifier = SimpleNamespace(tasks=(), clear=lambda: None)
                coord._write_locks = {}
                coord._coalesced_writes = {}
                coord._last_watched_info = {}
                coord._gatt_wake = None
                await coord.async_stop()
                self.assertIsNone(coord._runtime_save_timer)


class TestE2StandaloneKeyStoreAndBridgeApp(unittest.TestCase):
    """E2: Corrupt seq_path must fail closed and reload/startup/persist must share confirmation."""

    def test_e2_corrupt_seq_journal_fails_closed_and_preserves_file(self) -> None:
        corrupt_exc = getattr(ks_mod, "SeqJournalCorruptError", None)
        self.assertIsNotNone(corrupt_exc, "KeyStore must expose SeqJournalCorruptError for fail-closed handling")

        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "fixture.json"
            s = KeyStore(p)
            s.config["mesh"].update(net_key="01" * 16, app_key="02" * 16, seq=100, unicast_address=420, iv_index=2)
            s.save()
            s.persist_seq_iv(800, 2, fsync=True)
            self.assertEqual(KeyStore(p).config["mesh"]["seq"], 800)

            s.seq_path.write_bytes(b"{")
            with self.assertRaises(corrupt_exc):  # type: ignore[arg-type]
                KeyStore(p)
            with self.assertRaises(corrupt_exc):  # type: ignore[arg-type]
                BridgeApp(p)
            # Corrupt file MUST remain untouched on disk (never silently overwritten with stale 164/420!)
            self.assertEqual(s.seq_path.read_bytes(), b"{")

            # Trusted recovery path restores operation explicitly
            ks_rec = KeyStore(p, allow_corrupt_seq=True)
            self.assertTrue(ks_rec.seq_journal_corrupt)
            with self.assertRaises(corrupt_exc):  # type: ignore[arg-type]
                ks_rec.persist_seq_iv(805, 2, fsync=True)
            ks_rec.recover_seq_journal(seq=900, iv_index=2)
            app_ok = BridgeApp(p)
            self.assertGreaterEqual(app_ok.mesh.seq, 900 + app_mod._SEQ_STARTUP_STRIDE)

    def test_e2_missing_seq_journal_migrates_cleanly_from_main_config(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "fixture.json"
            s = KeyStore(p)
            s.config["mesh"].update(net_key="01" * 16, app_key="02" * 16, seq=100, unicast_address=420, iv_index=2)
            s.save()
            self.assertFalse(s.seq_path.exists())
            app = BridgeApp(p)
            self.assertTrue(app.store.seq_path.exists())
            self.assertEqual(app.mesh.seq, 100 + app_mod._SEQ_STARTUP_STRIDE)
            self.assertEqual(app._persisted_seq, app.mesh.seq + app_mod._SEQ_BLOCK_RESERVE)

    def test_e2_startup_reload_and_regular_persist_share_confirmation_logic(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "fixture.json"
            s = KeyStore(p)
            s.config["mesh"].update(net_key="01" * 16, app_key="02" * 16, seq=100, unicast_address=420, iv_index=2)
            s.save()

            # Startup persistence failure still propagates OSError and must not advance config["mesh"]["seq"]
            with patch.object(KeyStore, "persist_seq_iv", side_effect=OSError("temporarily unavailable")):
                with self.assertRaises(OSError):
                    BridgeApp(p)

            app = BridgeApp(p)
            confirmed_before = app._persisted_seq
            disk_before = json.loads(app.store.seq_path.read_text(encoding="utf-8"))["seq"]
            self.assertEqual(confirmed_before, disk_before)

            # Force reload_mesh_config to attempt a new SEQ reservation and simulate disk failure
            app._reserved_seq = 0
            with patch.object(app.store, "persist_seq_iv", side_effect=OSError("simulated reload write failure")) as io_spy:
                app.reload_mesh_config()
                self.assertEqual(io_spy.call_count, 1)

            self.assertEqual(
                app._persisted_seq,
                confirmed_before,
                "Failed reload_mesh_config SEQ write must NOT advance _persisted_seq",
            )
            self.assertEqual(
                app._reserved_seq,
                0,
                "Failed reload_mesh_config SEQ write must NOT advance _reserved_seq",
            )
            self.assertEqual(
                json.loads(app.store.seq_path.read_text(encoding="utf-8"))["seq"],
                disk_before,
            )

            # Recover disk: regular persist must retry immediately and persist the reserved block
            app._maybe_persist_mesh_state()
            expected_after = app.mesh.seq + app_mod._SEQ_BLOCK_RESERVE
            self.assertEqual(app._persisted_seq, expected_after)
            self.assertEqual(app._reserved_seq, expected_after)
            self.assertEqual(
                json.loads(app.store.seq_path.read_text(encoding="utf-8"))["seq"],
                expected_after,
            )

            # Forced identical-payload persist failing once must perform real 2nd write on retry & survive restart
            app.mesh.seq = expected_after + 5
            retry_target = app.mesh.seq + app_mod._SEQ_BLOCK_RESERVE
            write_calls = {"n": 0}
            orig_atomic = ks_mod._atomic_write_bytes

            def _fail_first_atomic(path, raw, *, mode=0o600, fsync=True):
                if path == app.store.seq_path:
                    write_calls["n"] += 1
                    if write_calls["n"] == 1:
                        raise OSError("Simulated transient disk failure")
                return orig_atomic(path, raw, mode=mode, fsync=fsync)

            with patch.object(ks_mod, "_atomic_write_bytes", side_effect=_fail_first_atomic):
                app._maybe_persist_mesh_state(force=True)
                self.assertEqual(write_calls["n"], 1)
                self.assertEqual(app._persisted_seq, expected_after)
                app._maybe_persist_mesh_state(force=True)
                self.assertEqual(write_calls["n"], 2)
                self.assertEqual(app._persisted_seq, retry_target)

            restarted_app = BridgeApp(p)
            self.assertGreaterEqual(restarted_app.mesh.seq, retry_target + app_mod._SEQ_STARTUP_STRIDE)


class TestP1AEspHomePoolGenerationTokens(unittest.IsolatedAsyncioTestCase):
    """P1-A: Both standalone and HA _esphome_pool retain equivalent configs and gate cleanup by generation token."""

    @classmethod
    def _pool_modules(cls) -> list:
        if not _has_real_ha_storage():
            import tests.test_hacs_integration as th

            th._install_ha_stubs()
        ha_pool = importlib.import_module("custom_components.esphome_xiaomi_mesh.esphome._esphome_pool")
        return [standalone_pool_mod, ha_pool]

    async def test_p1a_equivalent_proxy_config_retains_task_and_reconnects_after_disconnect(self) -> None:
        with _isolated_ha_sys_modules():
            for mod in self._pool_modules():
                with self.subTest(module=mod.__name__):
                    connect_count = 0
                    conn_events = [asyncio.Event(), asyncio.Event()]
                    clients: list = []

                    class _FakeClient:
                        def __init__(self, *_a, **_kw) -> None:
                            self.connected = False
                            self.name = "fixture"
                            self.rtt_ms = 1.0
                            clients.append(self)

                        async def connect(self, timeout: float = 10.0) -> None:
                            nonlocal connect_count
                            self.connected = True
                            idx = connect_count
                            connect_count += 1
                            if idx < len(conn_events):
                                conn_events[idx].set()

                        async def subscribe_bluetooth(self) -> None:
                            return None

                        async def close(self) -> None:
                            self.connected = False

                    pool = mod.EspHomeProxyPool(mod.MeshEngine())
                    cfg = mod.ProxyConfig(host="sample.invalid")
                    key = cfg.key
                    with (
                        patch.object(mod, "EspHomeProxyClient", _FakeClient),
                        patch.object(mod.ConnectionBackoff, "after_session", return_value=0.0),
                        patch.object(mod.ConnectionBackoff, "next", return_value=0.0),
                    ):
                        pool.set_proxies([cfg])
                        await pool.start()
                        try:
                            await asyncio.wait_for(conn_events[0].wait(), timeout=2.0)
                            first_client = pool._clients[key]
                            first_task = pool._tasks[key]
                            self.assertTrue(first_client.connected)

                            # Equivalent new ProxyConfig instance must retain existing object & running task
                            pool.set_proxies([dataclasses.replace(cfg)])
                            self.assertIs(pool._configs[key], cfg)
                            self.assertIs(pool._tasks[key], first_task)

                            # Trigger disconnect -> same task must reconnect cleanly instead of exiting loop
                            first_client.connected = False
                            first_client._on_disconnect("sample", "disconnect")
                            await asyncio.wait_for(conn_events[1].wait(), timeout=2.0)

                            self.assertFalse(first_task.done(), "Runner task must stay alive across disconnects on equivalent config")
                            self.assertIs(pool._tasks[key], first_task)
                            self.assertTrue(pool._clients[key].connected)
                        finally:
                            await pool.stop()

    async def test_p1a_stale_task_delayed_exit_cannot_evict_replacement_client_or_session(self) -> None:
        with _isolated_ha_sys_modules():
            for mod in self._pool_modules():
                with self.subTest(module=mod.__name__):
                    first_connecting = asyncio.Event()
                    release_first_cancel = asyncio.Event()
                    second_connected = asyncio.Event()
                    first_closed = asyncio.Event()
                    attempt = 0

                    class _DelayedStaleClient:
                        def __init__(self, *_a, **_kw) -> None:
                            nonlocal attempt
                            self.idx = attempt
                            attempt += 1
                            self.connected = False
                            self.name = f"fixture-{self.idx}"
                            self.rtt_ms = 1.0

                        async def connect(self, timeout: float = 10.0) -> None:
                            if self.idx == 0:
                                first_connecting.set()
                                try:
                                    await asyncio.Event().wait()
                                except asyncio.CancelledError:
                                    await release_first_cancel.wait()
                                    raise
                            self.connected = True
                            second_connected.set()

                        async def subscribe_bluetooth(self) -> None:
                            return None

                        async def close(self) -> None:
                            self.connected = False
                            if self.idx == 0:
                                first_closed.set()

                    pool = mod.EspHomeProxyPool(mod.MeshEngine())
                    cfg = mod.ProxyConfig(host="sample.invalid")
                    key = cfg.key
                    with patch.object(mod, "EspHomeProxyClient", _DelayedStaleClient):
                        pool.set_proxies([cfg])
                        await pool.start()
                        try:
                            await asyncio.wait_for(first_connecting.wait(), timeout=2.0)
                            old_task = pool._tasks[key]

                            pool.set_proxies([dataclasses.replace(cfg, noise_psk="changed-fixture")])
                            await asyncio.wait_for(second_connected.wait(), timeout=2.0)
                            new_task = pool._tasks[key]
                            new_client = pool._clients[key]
                            self.assertIsNot(new_task, old_task)
                            self.assertTrue(new_client.connected)

                            sess = mod.ActiveGattSession(key, "01:02:03:04:05:06", 1, 23, 1, 2, time.monotonic())
                            pool._sessions[key] = sess
                            pool._session = sess
                            pool._primary_key = key

                            release_first_cancel.set()
                            await asyncio.wait_for(old_task, timeout=2.0)
                            await asyncio.wait_for(first_closed.wait(), timeout=2.0)

                            self.assertIs(pool._clients.get(key), new_client)
                            self.assertTrue(new_client.connected)
                            self.assertIs(pool._sessions.get(key), sess)
                            self.assertIs(pool._session, sess)
                        finally:
                            release_first_cancel.set()
                            await pool.stop()

    async def test_p1a_rapid_refreshes_and_stop_cleanup(self) -> None:
        with _isolated_ha_sys_modules():
            for mod in self._pool_modules():
                with self.subTest(module=mod.__name__):
                    releases: list[asyncio.Event] = []
                    started_events: list[asyncio.Event] = []
                    final_connected = asyncio.Event()
                    created: list = []

                    class _RapidClient:
                        def __init__(self, *_a, **_kw) -> None:
                            self.idx = len(created)
                            self.connected = False
                            self.name = f"rapid-{self.idx}"
                            self.rtt_ms = 1.0
                            created.append(self)

                        async def connect(self, timeout: float = 10.0) -> None:
                            if self.idx < 2:
                                started_events[self.idx].set()
                                try:
                                    await asyncio.Event().wait()
                                except asyncio.CancelledError:
                                    await releases[self.idx].wait()
                                    raise
                            self.connected = True
                            final_connected.set()

                        async def subscribe_bluetooth(self) -> None:
                            return None

                        async def close(self) -> None:
                            self.connected = False

                    releases.extend([asyncio.Event(), asyncio.Event()])
                    started_events.extend([asyncio.Event(), asyncio.Event()])
                    pool = mod.EspHomeProxyPool(mod.MeshEngine())
                    cfg = mod.ProxyConfig(host="sample.invalid", noise_psk="psk-0")
                    key = cfg.key
                    with patch.object(mod, "EspHomeProxyClient", _RapidClient):
                        pool.set_proxies([cfg])
                        await pool.start()
                        try:
                            await asyncio.wait_for(started_events[0].wait(), timeout=2.0)
                            t0 = pool._tasks[key]
                            pool.set_proxies([dataclasses.replace(cfg, noise_psk="psk-1")])
                            await asyncio.wait_for(started_events[1].wait(), timeout=2.0)
                            t1 = pool._tasks[key]
                            pool.set_proxies([dataclasses.replace(cfg, noise_psk="psk-2")])
                            t2 = pool._tasks[key]
                            await asyncio.wait_for(final_connected.wait(), timeout=2.0)

                            # Release stale tasks out of order
                            releases[1].set()
                            releases[0].set()
                            await asyncio.wait_for(asyncio.gather(t0, t1), timeout=2.0)

                            self.assertIs(pool._tasks[key], t2)
                            self.assertTrue(pool._clients[key].connected)
                        finally:
                            for ev in releases:
                                ev.set()
                            await pool.stop()
                    self.assertFalse(pool.running)
                    self.assertEqual(len(pool._tasks), 0)
                    self.assertEqual(len(pool._clients), 0)
                    self.assertEqual(len(pool._sessions), 0)
                    self.assertIsNone(pool._session)
                    self.assertTrue(all(not c.connected for c in created))


if __name__ == "__main__":
    unittest.main()
