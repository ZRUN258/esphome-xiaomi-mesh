#!/usr/bin/env python3
"""Synchronize or verify the 13 shared standalone/HACS runtime modules.

`xiaomi_mesh/` is the single source of truth; `custom_components/esphome_xiaomi_mesh/`
receives byte-identical copies so HACS ZIP distributions stay self-contained without
manual dual-tree drift.

Usage:
  python3 scripts/sync_shared_modules.py --sync
  python3 scripts/sync_shared_modules.py --check
"""
from __future__ import annotations

import argparse
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
XM_DIR = ROOT / "xiaomi_mesh"
CC_DIR = ROOT / "custom_components" / "esphome_xiaomi_mesh"

SHARED_MODULE_PAIRS: tuple[tuple[str, str], ...] = (
    ("_native_loader.py", "core/_native_loader.py"),
    ("remote_catalog.py", "core/_remote_catalog.py"),
    ("protocol_core.py", "mesh/protocol_core.py"),
    ("mesh_crypto.py", "mesh/_mesh_crypto.py"),
    ("mesh_provisioner.py", "mesh/_mesh_provisioner.py"),
    ("mesh_self_heal.py", "mesh/_mesh_self_heal.py"),
    ("mibeacon.py", "mesh/_mibeacon.py"),
    ("miot_spec.py", "mesh/_miot_spec.py"),
    ("proximity_room.py", "mesh/_proximity_room.py"),
    ("esphome_api.py", "esphome/_esphome_api.py"),
    ("esphome_pool.py", "esphome/_esphome_pool.py"),
    ("deploy_gen.py", "esphome/_deploy_gen.py"),
    ("mi_cloud.py", "cloud/_mi_cloud.py"),
)


def sync_shared_modules(*, check_only: bool = False) -> list[str]:
    """Return drifted relative target paths (or sync them in place when `check_only=False`)."""
    drifted: list[str] = []
    for src_name, dst_rel in SHARED_MODULE_PAIRS:
        src = XM_DIR / src_name
        dst = CC_DIR / dst_rel
        src_bytes = src.read_bytes()
        dst_bytes = dst.read_bytes() if dst.is_file() else None
        if dst_bytes != src_bytes:
            drifted.append(dst_rel)
            if not check_only:
                dst.parent.mkdir(parents=True, exist_ok=True)
                dst.write_bytes(src_bytes)
    return drifted


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    group = parser.add_mutually_exclusive_group()
    group.add_argument("--sync", action="store_true", help="Copy xiaomi_mesh/ sources into custom_components/")
    group.add_argument("--check", action="store_true", help="Fail with exit code 1 if any shared module drifted")
    args = parser.parse_args(argv)
    check_only = bool(args.check) and not bool(args.sync)
    drifted = sync_shared_modules(check_only=check_only)
    if check_only:
        if drifted:
            print("Drifted shared modules:", ", ".join(drifted), file=sys.stderr)
            return 1
        print(f"OK: all {len(SHARED_MODULE_PAIRS)} shared modules are byte-identical.")
        return 0
    print(f"Synced {len(drifted)} updated module(s) across {len(SHARED_MODULE_PAIRS)} shared pairs.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
