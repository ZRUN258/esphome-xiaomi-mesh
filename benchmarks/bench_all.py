#!/usr/bin/env python3
"""Unified benchmark comparing Baseline Python vs All-in Rust Core.

Measures:
  1. Python source line counts across `custom_components/esphome_xiaomi_mesh/` & `xiaomi_mesh/`.
  2. Mounting 50 diverse Mesh & MiBeacon devices: Python heap (`tracemalloc`) & disk I/O read calls.
  3. 20,000-frame multi-proxy BLE advertisement storm throughput/latency (ms).
  4. 10,000 full Mesh Network + Transport + Access encrypt/decrypt cycles (ms).
"""
from __future__ import annotations

import argparse
import builtins
import gzip
import json
import struct
import sys
import time
import tracemalloc
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from cryptography.hazmat.primitives.ciphers.aead import AESCCM  # noqa: E402

from xiaomi_mesh import mibeacon, miot_spec  # noqa: E402
from xiaomi_mesh.mesh_crypto import (  # noqa: E402
    MeshDevice,
    MeshEngine,
    decrypt_access_payload,
    decrypt_network_pdu,
    encrypt_access_payload,
    encrypt_network_pdu,
    k2,
    k4,
)


def measure_loc() -> dict[str, int]:
    cc_root = ROOT / "custom_components" / "esphome_xiaomi_mesh"
    xm_root = ROOT / "xiaomi_mesh"
    cc_loc = sum(len(p.read_text(encoding="utf-8").splitlines()) for p in cc_root.rglob("*.py") if "__pycache__" not in p.parts)
    xm_loc = sum(len(p.read_text(encoding="utf-8").splitlines()) for p in xm_root.rglob("*.py") if "__pycache__" not in p.parts)
    rust_root = ROOT / "rust" / "crates"
    rust_loc = (
        sum(len(p.read_text(encoding="utf-8").splitlines()) for p in rust_root.rglob("*.rs"))
        if rust_root.exists()
        else 0
    )
    return {
        "custom_components_python_loc": cc_loc,
        "xiaomi_mesh_python_loc": xm_loc,
        "total_python_loc": cc_loc + xm_loc,
        "rust_loc": rust_loc,
    }


def bench_50_devices_mount_and_io() -> dict[str, Any]:
    models = [
        "linp.curtain.c2",
        "linp.wopener.wd1lb",
        "linp.light.d1pcw",
        "linp.light.ld5bcw",
        "linp.light.lp1bc",
        "yeelink.light.mbulb5",
        "linp.light.ls1rgb",
        "090615.sensor_occupy.mw",
        "090615.switch.09dh1",
        "090615.switch.09dh2",
    ]
    io_reads = 0
    orig_open = builtins.open
    orig_gz_open = gzip.open
    orig_read_bytes = Path.read_bytes

    def _cnt_open(*args: Any, **kwargs: Any):
        nonlocal io_reads
        io_reads += 1
        return orig_open(*args, **kwargs)

    def _cnt_gz(*args: Any, **kwargs: Any):
        nonlocal io_reads
        io_reads += 1
        return orig_gz_open(*args, **kwargs)

    def _cnt_rb(self: Path, *args: Any, **kwargs: Any) -> bytes:
        nonlocal io_reads
        io_reads += 1
        return orig_read_bytes(self, *args, **kwargs)

    net_key = bytes.fromhex("7dd7364cd842ad18c17c2b820c84c3d6")
    app_key = bytes.fromhex("63964771734fbd76e3b40519d1d94a48")

    # Pass 1: pure wall-clock timing & I/O count (no tracemalloc hook overhead)
    builtins.open = _cnt_open  # type: ignore[assignment]
    gzip.open = _cnt_gz  # type: ignore[assignment]
    Path.read_bytes = _cnt_rb  # type: ignore[method-assign]
    t0 = time.perf_counter()
    try:
        reg = miot_spec.MiotSpecRegistry()
        eng = MeshEngine()
        eng.configure(net_key_hex=net_key.hex(), app_key_hex=app_key.hex(), iv_index=5, unicast_address=0x7E88, seq=100)
        specs = []
        for i in range(50):
            m = models[i % len(models)]
            spec = reg.get_cached_spec(model=m)
            specs.append(spec)
            eng.register_device(
                MeshDevice(
                    did=f"dev_{i}",
                    name=f"Device {i}",
                    mac=f"AA:BB:CC:11:22:{i:02X}",
                    pri_address=0x0010 + i * 4,
                    ele_num=2,
                    model=m,
                    category=spec.category if spec else "switch",
                )
            )
    finally:
        builtins.open = orig_open
        gzip.open = orig_gz_open
        Path.read_bytes = orig_read_bytes
    elapsed_ms = (time.perf_counter() - t0) * 1000.0

    # Pass 2: isolated tracemalloc heap measurement
    with miot_spec._CATALOG_LOCK:
        miot_spec._POOLED_TEMPLATES.clear()
        miot_spec._VL_POOL.clear()
        miot_spec._VR_POOL.clear()
    tracemalloc.start()
    snap_before = tracemalloc.take_snapshot()
    reg_mem = miot_spec.MiotSpecRegistry()
    eng_mem = MeshEngine()
    eng_mem.configure(net_key_hex=net_key.hex(), app_key_hex=app_key.hex(), iv_index=5, unicast_address=0x7E88, seq=100)
    for i in range(50):
        m = models[i % len(models)]
        spec = reg_mem.get_cached_spec(model=m)
        eng_mem.register_device(
            MeshDevice(
                did=f"dev_{i}",
                name=f"Device {i}",
                mac=f"AA:BB:CC:11:22:{i:02X}",
                pri_address=0x0010 + i * 4,
                ele_num=2,
                model=m,
                category=spec.category if spec else "switch",
            )
        )
    snap_after = tracemalloc.take_snapshot()
    diffs = snap_after.compare_to(snap_before, "lineno")
    net_kb = sum(d.size_diff for d in diffs) / 1024.0
    _cur, peak_kb = [x / 1024.0 for x in tracemalloc.get_traced_memory()]
    tracemalloc.stop()
    return {
        "mount_time_ms": round(elapsed_ms, 2),
        "heap_net_kb": round(max(0.0, net_kb), 2),
        "heap_peak_kb": round(peak_kb, 2),
        "catalog_io_reads": io_reads,
        "resolved_specs": sum(1 for s in specs if s is not None),
    }


def _run_py_20k(frames: list[bytes], mac: str, bkey16: bytes) -> tuple[float, dict[str, int]]:
    t_py0 = time.perf_counter()
    tracker = mibeacon.MiBeaconCounterTracker()
    py_last_vals: dict[str, object] = {}
    py_auth_ok = 0
    py_unique_events = 0
    py_mutations = 0
    for idx, raw in enumerate(frames):
        fr = mibeacon.parse_mibeacon(raw, rssi=-60)
        if fr is not None:
            fc = mibeacon.extract_mibeacon_frame_counter(fr)
            now_s = (idx + 1) * 0.5
            if fc is not None and tracker.should_decrypt(mac, fc, now_s, strict_v4=True, payload=fr.payload):
                dec = mibeacon.decrypt_mibeacon(fr, bkey16)
                if dec is not None and tracker.commit(mac, dec[1], now_s, strict_v4=True, payload=fr.payload):
                    py_auth_ok += 1
                    py_unique_events += 1
                    for key, val, _comp, _meta in mibeacon.decode_mibeacon_payload(dec[0]):
                        if py_last_vals.get(key) != val:
                            py_last_vals[key] = val
                            py_mutations += 1
    py_ms = (time.perf_counter() - t_py0) * 1000.0
    return py_ms, {
        "ingested": 20_000,
        "auth_ok": py_auth_ok,
        "unique_events": py_unique_events,
        "state_mutations": py_mutations,
        "emitted_notifications": py_mutations,
    }


def _run_rust_single_20k(native: Any, frames: list[bytes], mac: str, bkey16: bytes) -> tuple[float, dict[str, int]]:
    t_rs0 = time.perf_counter()
    rt = native.MeshRuntime(2048)
    rt.register_mibeacon_key(mac, bkey16, model="miaomiaoce.sensor_ht.t2")
    rs_notifications = 0
    for idx, raw in enumerate(frames):
        muts = rt.ingest_ble_adv("p0", mac, -60, 0xFE95, raw, (idx + 1) * 500)
        rs_notifications += len(muts)
    rs_ms = (time.perf_counter() - t_rs0) * 1000.0
    snap = rt.diagnostics_snapshot()
    return rs_ms, {
        "ingested": int(snap["total_adv_ingested"]),
        "auth_ok": int(snap["mibeacon_decoded"]),
        "unique_events": int(snap["unique_events"]),
        "state_mutations": int(snap["emitted_mutations"]),
        "emitted_notifications": rs_notifications,
    }


def bench_20k_adv_storm() -> dict[str, Any]:
    """20,000 non-repeating 32-bit MiBeacon storm + 6-proxy duplicate burst with Python==Rust 5-metric parity."""
    mac = "AA:BB:CC:DD:EE:FF"
    mac_le = bytes.fromhex(mac.replace(":", ""))[::-1]
    bkey16 = bytes.fromhex("00112233445566778899aabbccddeeff")
    frames: list[bytes] = []
    for cnt in range(1, 20_001):
        ext = (cnt >> 8).to_bytes(3, "little")
        obj = struct.pack("<HBhH", 0x100D, 4, 230 + (cnt % 10), 550)
        nonce = mac_le + struct.pack("<HB", 0x055B, cnt & 0xFF) + ext
        ct = AESCCM(bkey16, tag_length=4).encrypt(nonce, obj, b"\x11")
        frames.append(struct.pack("<HHB", 0x5058, 0x055B, cnt & 0xFF) + mac_le + ct[:-4] + ext + ct[-4:])

    from xiaomi_mesh import _native_loader

    native = _native_loader.load_native()

    # 1. Python reference pass (pure wall-clock timing, separate from tracemalloc)
    py_ms, py_metrics = _run_py_20k(frames, mac, bkey16)
    tracemalloc.start()
    _py_m_ms, py_metrics_mem = _run_py_20k(frames, mac, bkey16)
    _cur, py_peak_kb = [x / 1024.0 for x in tracemalloc.get_traced_memory()]
    tracemalloc.stop()
    assert py_metrics == py_metrics_mem

    # 2a. Rust MeshRuntime single-frame pass (pure wall-clock timing, separate from tracemalloc)
    rs_ms, rs_metrics = _run_rust_single_20k(native, frames, mac, bkey16)
    assert py_metrics == rs_metrics, f"Python/Rust parity mismatch: {py_metrics} != {rs_metrics}"
    tracemalloc.start()
    _rs_m_ms, rs_metrics_mem = _run_rust_single_20k(native, frames, mac, bkey16)
    _cur2, rs_peak_kb = [x / 1024.0 for x in tracemalloc.get_traced_memory()]
    tracemalloc.stop()
    assert rs_metrics == rs_metrics_mem

    # 2b. Rust MeshRuntime batched pass (single GIL release for 20,000 frames)
    batch_items = [("p0", mac, -60, 0xFE95, raw, (idx + 1) * 500) for idx, raw in enumerate(frames)]
    t_rb0 = time.perf_counter()
    rt_batch = native.MeshRuntime(2048)
    rt_batch.register_mibeacon_key(mac, bkey16, model="miaomiaoce.sensor_ht.t2")
    rs_batch_notifs = len(rt_batch.ingest_ble_adv_batch(batch_items))
    rs_batch_ms = (time.perf_counter() - t_rb0) * 1000.0
    snap_b = rt_batch.diagnostics_snapshot()
    rs_batch_metrics = {
        "ingested": int(snap_b["total_adv_ingested"]),
        "auth_ok": int(snap_b["mibeacon_decoded"]),
        "unique_events": int(snap_b["unique_events"]),
        "state_mutations": int(snap_b["emitted_mutations"]),
        "emitted_notifications": rs_batch_notifs,
    }
    assert rs_batch_metrics == rs_metrics, f"Rust batch parity mismatch: {rs_batch_metrics} != {rs_metrics}"

    # 3. Multi-proxy 6-room duplicate burst: 2,000 unique frames x 6 proxies = 12,000 advs
    rt_mp = native.MeshRuntime(2048)
    rt_mp.register_mibeacon_key(mac, bkey16, model="miaomiaoce.sensor_ht.t2")
    proxies = ("p0", "p1", "p2", "p3", "p4", "p5")
    t_mp0 = time.perf_counter()
    mp_notifs = 0
    for u_idx in range(2_000):
        raw = frames[u_idx]
        base_ms = (u_idx + 1) * 1000
        for p_idx, pname in enumerate(proxies):
            mp_notifs += len(rt_mp.ingest_ble_adv(pname, mac, -55 - p_idx, 0xFE95, raw, base_ms + p_idx * 15))
    mp_ms = (time.perf_counter() - t_mp0) * 1000.0
    mp_snap = rt_mp.diagnostics_snapshot()
    mp_metrics = {
        "ingested": int(mp_snap["total_adv_ingested"]),
        "auth_ok": int(mp_snap["mibeacon_decoded"]),
        "duplicates_dropped": int(mp_snap["ble_engine_duplicates"]),
        "unique_events": int(mp_snap["unique_events"]),
        "state_mutations": int(mp_snap["emitted_mutations"]),
        "emitted_notifications": mp_notifs,
    }
    assert mp_metrics["auth_ok"] == 2_000 and mp_metrics["duplicates_dropped"] == 10_000

    mp_batch_items = [
        (pname, mac, -55 - p_idx, 0xFE95, frames[u_idx], (u_idx + 1) * 1000 + p_idx * 15)
        for u_idx in range(2_000)
        for p_idx, pname in enumerate(proxies)
    ]
    t_mpb0 = time.perf_counter()
    rt_mp_b = native.MeshRuntime(2048)
    rt_mp_b.register_mibeacon_key(mac, bkey16, model="miaomiaoce.sensor_ht.t2")
    mp_b_notifs = len(rt_mp_b.ingest_ble_adv_batch(mp_batch_items))
    mp_batch_ms = (time.perf_counter() - t_mpb0) * 1000.0
    mp_b_snap = rt_mp_b.diagnostics_snapshot()
    mp_b_metrics = {
        "ingested": int(mp_b_snap["total_adv_ingested"]),
        "auth_ok": int(mp_b_snap["mibeacon_decoded"]),
        "duplicates_dropped": int(mp_b_snap["ble_engine_duplicates"]),
        "unique_events": int(mp_b_snap["unique_events"]),
        "state_mutations": int(mp_b_snap["emitted_mutations"]),
        "emitted_notifications": mp_b_notifs,
    }
    assert mp_b_metrics == mp_metrics

    return {
        "frames": 20_000,
        "elapsed_ms": round(rs_ms, 2),
        "batch_elapsed_ms": round(rs_batch_ms, 2),
        "python_adapter_ms": round(py_ms, 2),
        "heap_peak_kb": round(rs_peak_kb, 2),
        "python_heap_peak_kb": round(py_peak_kb, 2),
        "emitted_mutations": rs_metrics["state_mutations"],
        "backend": "rust",
        "semantic_parity": True,
        "metrics": rs_metrics,
        "batch_metrics": rs_batch_metrics,
        "multi_proxy_12k": {
            "elapsed_ms": round(mp_ms, 2),
            "batch_elapsed_ms": round(mp_batch_ms, 2),
            "semantic_parity": True,
            **mp_metrics,
        },
    }


def bench_10k_mesh_crypto() -> dict[str, Any]:
    net_key = bytes.fromhex("7dd7364cd842ad18c17c2b820c84c3d6")
    app_key = bytes.fromhex("63964771734fbd76e3b40519d1d94a48")
    iv_index = 0x12345678
    nid, enc_key, priv_key = k2(net_key, b"\x00")
    aid = k4(app_key)
    acc = b"\xc3\x8f\x03\x02\x01\x01\x01"
    src, dst = 0x7E88, 0x0020

    t0 = time.perf_counter()
    ok = 0
    for i in range(10_000):
        seq = 100 + i
        enc_app = encrypt_access_payload(
            app_key=app_key, iv_index=iv_index, seq=seq, src=src, dst=dst, access_payload=acc
        )
        utran = bytes([0x40 | (aid & 0x3F)]) + enc_app
        pdu = encrypt_network_pdu(
            nid=nid, enc_key=enc_key, priv_key=priv_key, iv_index=iv_index,
            ctl=False, ttl=7, seq=seq, src=src, dst=dst, transport_pdu=utran,
        )
        dec_net = decrypt_network_pdu(pdu, nid=nid, enc_key=enc_key, priv_key=priv_key, iv_index=iv_index)
        if dec_net is not None:
            dec_acc = decrypt_access_payload(
                app_key=app_key, iv_index=iv_index, seq=dec_net.seq, src=dec_net.src, dst=dec_net.dst,
                enc_access=dec_net.transport_pdu[1:],
            )
            if dec_acc == acc:
                ok += 1
    dt_ms = (time.perf_counter() - t0) * 1000.0
    assert ok == 10_000
    return {"cycles": 10_000, "elapsed_ms": round(dt_ms, 2)}


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--output", default=str(ROOT / "benchmarks" / "baseline.json"))
    args = parser.parse_args()
    out = {
        "loc": measure_loc(),
        "mount_50_devices": bench_50_devices_mount_and_io(),
        "storm_20k_adv": bench_20k_adv_storm(),
        "mesh_crypto_10k": bench_10k_mesh_crypto(),
    }
    p = Path(args.output)
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(json.dumps(out, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(out, indent=2))


if __name__ == "__main__":
    main()
