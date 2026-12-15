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

    tracemalloc.start()
    snap_before = tracemalloc.take_snapshot()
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


def bench_20k_adv_storm() -> dict[str, Any]:
    mac = "AA:BB:CC:DD:EE:FF"
    mac_le = bytes.fromhex(mac.replace(":", ""))[::-1]
    bkey16 = bytes.fromhex("00112233445566778899aabbccddeeff")
    obj = struct.pack("<HBhH", 0x100D, 4, 235, 550)
    fctrl = 0x5058
    pid = 0x055B
    frames = []
    for i in range(256):
        ext = i.to_bytes(3, "little")
        nonce = mac_le + struct.pack("<HB", pid, i & 0xFF) + ext
        ct = AESCCM(bkey16, tag_length=4).encrypt(nonce, obj, b"\x11")
        frames.append(struct.pack("<HHB", fctrl, pid, i & 0xFF) + mac_le + ct[:-4] + ext + ct[-4:])

    # Test with 6 proxies pushing duplicate bursts when native_runtime is available, else Python MiBeacon path
    try:
        from xiaomi_mesh import _native_loader

        native = _native_loader.load_native()
    except Exception:
        native = None

    tracemalloc.start()
    t0 = time.perf_counter()
    if native is not None and hasattr(native, "MeshRuntime"):
        rt = native.MeshRuntime()
        rt.register_mibeacon_key(mac, bkey16, model="miaomiaoce.sensor_ht.t2")
        proxies = ("p0", "p1", "p2", "p3", "p4", "p5")
        muts = 0
        # Pre-convert Python loops cheaply to measure pure storm ingestion
        for idx in range(20_000):
            res = rt.ingest_ble_adv(proxies[idx % 6], mac, -55 - (idx % 15), 0xFE95, frames[idx >> 3 & 0xFF], idx * 5)
            muts += len(res)
    else:
        tracker = mibeacon.MiBeaconCounterTracker()
        muts = 0
        for idx in range(20_000):
            raw = frames[(idx >> 3) & 0xFF]
            fr = mibeacon.parse_mibeacon(raw, rssi=-60)
            if fr is not None:
                fc = mibeacon.extract_mibeacon_frame_counter(fr)
                now_s = idx * 0.005
                if fc is not None and tracker.should_decrypt(mac, fc, now_s, strict_v4=True, payload=fr.payload):
                    dec = mibeacon.decrypt_mibeacon(fr, bkey16)
                    if dec is not None and tracker.commit(mac, dec[1], now_s, strict_v4=True, payload=fr.payload):
                        muts += len(mibeacon.decode_mibeacon_payload(dec[0]))
    dt_ms = (time.perf_counter() - t0) * 1000.0
    _cur, peak_kb = [x / 1024.0 for x in tracemalloc.get_traced_memory()]
    tracemalloc.stop()
    return {
        "frames": 20_000,
        "elapsed_ms": round(dt_ms, 2),
        "heap_peak_kb": round(peak_kb, 2),
        "emitted_mutations": muts,
        "backend": "rust" if native is not None and hasattr(native, "MeshRuntime") else "python",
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
