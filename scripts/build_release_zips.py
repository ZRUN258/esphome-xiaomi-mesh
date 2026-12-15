#!/usr/bin/env python3
"""Build universal + per-architecture HACS release zips for ``esphome_xiaomi_mesh``.

Produces:
  - ``esphome_xiaomi_mesh.zip``: universal HACS bundle containing all 6 ``_native/*.abi3.so``
  - 6 single-architecture slim bundles (``esphome_xiaomi_mesh-<arch>.zip``)
  - ``SHA256SUMS.txt`` and ``package_table.md``
"""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import zipfile

ROOT = Path(__file__).resolve().parent.parent
DEFAULT_COMPONENT_DIR = ROOT / "custom_components" / "esphome_xiaomi_mesh"

ARCH_SPECS: tuple[tuple[str, str, str], ...] = (
    (
        "linux_x86_64_musl",
        "esphome_xiaomi_mesh-linux-x86_64-musl.zip",
        "Linux x86_64 (HAOS / Alpine Docker)",
    ),
    (
        "linux_aarch64_musl",
        "esphome_xiaomi_mesh-linux-aarch64-musl.zip",
        "Linux ARM64 (HAOS RPi4/5 / Alpine Docker)",
    ),
    (
        "linux_armv7l_musl",
        "esphome_xiaomi_mesh-linux-armv7l-musl.zip",
        "Linux ARMv7 (HAOS / Alpine ARMv7)",
    ),
    (
        "linux_x86_64_gnu",
        "esphome_xiaomi_mesh-linux-x86_64-gnu.zip",
        "Linux x86_64 (Debian / Ubuntu / venv)",
    ),
    (
        "linux_aarch64_gnu",
        "esphome_xiaomi_mesh-linux-aarch64-gnu.zip",
        "Linux ARM64 (Debian / Ubuntu / venv)",
    ),
    (
        "darwin_arm64",
        "esphome_xiaomi_mesh-darwin-arm64.zip",
        "macOS Apple Silicon (arm64)",
    ),
)

EXPECTED_BRAND_PNGS: frozenset[str] = frozenset(
    {
        "brand/icon.png",
        "brand/icon@2x.png",
        "brand/dark_icon.png",
        "brand/dark_icon@2x.png",
        "brand/logo.png",
        "brand/logo@2x.png",
        "brand/dark_logo.png",
        "brand/dark_logo@2x.png",
    }
)

_SKIP_DIRS = frozenset({"__pycache__", ".pytest_cache", "_native"})
_SKIP_SUFFIXES = frozenset({".pyc", ".pyo"})
_SKIP_NAMES = frozenset({".DS_Store"})
_FIXED_TIME = (2020, 1, 1, 0, 0, 0)


def _iter_component_files(component_dir: Path) -> list[tuple[str, Path]]:
    items: list[tuple[str, Path]] = []
    for path in sorted(component_dir.rglob("*")):
        if not path.is_file():
            continue
        rel = path.relative_to(component_dir)
        parts = rel.parts
        if any(part in _SKIP_DIRS for part in parts):
            continue
        if path.name in _SKIP_NAMES or path.suffix in _SKIP_SUFFIXES:
            continue
        items.append((rel.as_posix(), path))
    return items


def _write_deterministic_zip(
    out_zip: Path,
    base_files: list[tuple[str, Path]],
    native_bins: list[tuple[str, Path]],
    *,
    overrides: dict[str, bytes] | None = None,
) -> None:
    out_zip.parent.mkdir(parents=True, exist_ok=True)
    ovr = overrides or {}
    with zipfile.ZipFile(out_zip, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=9) as zf:
        for arc_name, src in [*base_files, *native_bins]:
            zi = zipfile.ZipInfo(arc_name, date_time=_FIXED_TIME)
            zi.compress_type = zipfile.ZIP_DEFLATED
            mode = 0o755 if arc_name.endswith((".abi3.so", ".sh")) else 0o644
            zi.external_attr = mode << 16
            zf.writestr(zi, ovr[arc_name] if arc_name in ovr else src.read_bytes())


def _manifest_with_requirement(component_dir: Path, wheel_requirement: str | None) -> bytes:
    raw = (component_dir / "manifest.json").read_text(encoding="utf-8")
    if not wheel_requirement:
        return raw.encode()
    manifest = json.loads(raw)
    reqs = list(manifest.get("requirements", []))
    if wheel_requirement not in reqs:
        reqs.append(wheel_requirement)
    manifest["requirements"] = reqs
    ordered: dict[str, object] = {}
    for k in ("domain", "name"):
        if k in manifest:
            ordered[k] = manifest[k]
    for k in sorted(manifest):
        if k not in ordered:
            ordered[k] = manifest[k]
    return (json.dumps(ordered, ensure_ascii=False, indent=2) + "\n").encode()


def _sha256(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def build_release_zips(
    *,
    component_dir: Path,
    native_dir: Path,
    out_dir: Path,
    slim_universal: bool = False,
    wheel_requirement: str | None = None,
) -> dict[str, Path]:
    if not component_dir.is_dir():
        raise FileNotFoundError(f"Missing component directory: {component_dir}")
    if not native_dir.is_dir():
        raise FileNotFoundError(f"Missing native directory: {native_dir}")

    native_map: dict[str, tuple[str, Path]] = {}
    for tag, _zip_name, _desc in ARCH_SPECS:
        fname = f"xiaomi_mesh_native.{tag}.abi3.so"
        bin_path = native_dir / fname
        if not bin_path.is_file():
            raise FileNotFoundError(f"Missing required native binary for {tag}: {bin_path}")
        native_map[tag] = (f"_native/{fname}", bin_path)

    base_files = _iter_component_files(component_dir)
    base_arcs = {arc for arc, _ in base_files}
    missing_brand = sorted(EXPECTED_BRAND_PNGS - base_arcs)
    if missing_brand:
        raise RuntimeError(f"Missing required brand PNG assets in {component_dir}: {missing_brand}")

    out_dir.mkdir(parents=True, exist_ok=True)
    outputs: dict[str, Path] = {}

    universal_zip = out_dir / "esphome_xiaomi_mesh.zip"
    all_natives = [native_map[tag] for tag, _, _ in ARCH_SPECS]
    if slim_universal:
        overrides = (
            {"manifest.json": _manifest_with_requirement(component_dir, wheel_requirement)}
            if wheel_requirement
            else None
        )
        _write_deterministic_zip(universal_zip, base_files, [], overrides=overrides)
        expected_univ_natives: set[str] = set()
    else:
        _write_deterministic_zip(universal_zip, base_files, all_natives)
        expected_univ_natives = {arc for arc, _ in all_natives}
    outputs["universal"] = universal_zip

    with zipfile.ZipFile(universal_zip) as zf:
        z_names = set(zf.namelist())
    missing_in_univ = sorted((expected_univ_natives | EXPECTED_BRAND_PNGS) - z_names)
    if missing_in_univ:
        raise RuntimeError(f"Universal zip missing entries: {missing_in_univ}")
    if slim_universal and any(n.startswith("_native/") for n in z_names):
        raise RuntimeError("Slim universal zip must not bundle _native binaries")

    for tag, zip_name, _desc in ARCH_SPECS:
        split_zip = out_dir / zip_name
        expected_native_arc, bin_path = native_map[tag]
        _write_deterministic_zip(split_zip, base_files, [(expected_native_arc, bin_path)])
        with zipfile.ZipFile(split_zip) as zf:
            z_names = set(zf.namelist())
        z_natives = sorted(n for n in z_names if n.startswith("_native/"))
        if z_natives != [expected_native_arc]:
            raise RuntimeError(f"{zip_name} native mismatch: {z_natives} != {[expected_native_arc]}")
        missing_b = sorted(EXPECTED_BRAND_PNGS - z_names)
        if missing_b:
            raise RuntimeError(f"{zip_name} missing brand PNGs: {missing_b}")
        outputs[tag] = split_zip

    checksum_lines: list[str] = []
    for tag, _, _ in ARCH_SPECS:
        arc, bin_path = native_map[tag]
        checksum_lines.append(f"{_sha256(bin_path)}  {Path(arc).name}")
    for zip_path in [universal_zip, *(outputs[tag] for tag, _, _ in ARCH_SPECS)]:
        checksum_lines.append(f"{_sha256(zip_path)}  {zip_path.name}")
    checksums_path = out_dir / "SHA256SUMS.txt"
    checksums_path.write_text("\n".join(checksum_lines) + "\n", encoding="utf-8")
    outputs["checksums"] = checksums_path

    univ_note = (
        f"Slim pure-Python bundle; HA installs matching single-arch `{wheel_requirement}` PyPI wheel automatically"
        if slim_universal and wheel_requirement
        else "All 6 `_native/*.abi3.so` binaries"
    )
    table_lines = [
        "### Package Downloads / 架构分包下载说明",
        "",
        "| Package | Size | Target Platform | Notes |",
        "| --- | --- | --- | --- |",
        (
            f"| `esphome_xiaomi_mesh.zip` | {universal_zip.stat().st_size / (1024 * 1024):.2f} MB | "
            f"HACS / Marketplace | {univ_note} |"
        ),
    ]
    for tag, zip_name, desc in ARCH_SPECS:
        sz_mb = outputs[tag].stat().st_size / (1024 * 1024)
        table_lines.append(f"| `{zip_name}` | {sz_mb:.2f} MB | {desc} | Single-arch slim package |")
    table_path = out_dir / "package_table.md"
    table_path.write_text("\n".join(table_lines) + "\n", encoding="utf-8")
    outputs["table"] = table_path
    return outputs


def main() -> int:
    ap = argparse.ArgumentParser(description="Build universal + per-arch HACS release zips.")
    ap.add_argument("--component-dir", type=Path, default=DEFAULT_COMPONENT_DIR)
    ap.add_argument("--native-dir", type=Path, default=None)
    ap.add_argument("--out-dir", type=Path, default=ROOT / "release-dist")
    ap.add_argument(
        "--slim-universal",
        action="store_true",
        help="Omit _native/*.abi3.so from esphome_xiaomi_mesh.zip (pairs with --wheel-req)",
    )
    ap.add_argument(
        "--wheel-req",
        default="",
        help="PEP 508 requirement added to esphome_xiaomi_mesh.zip manifest.json when --slim-universal is set",
    )
    args = ap.parse_args()
    native_dir = args.native_dir or (args.component_dir / "_native")
    outputs = build_release_zips(
        component_dir=args.component_dir.resolve(),
        native_dir=native_dir.resolve(),
        out_dir=args.out_dir.resolve(),
        slim_universal=args.slim_universal,
        wheel_requirement=args.wheel_req.strip() or None,
    )
    for key, p in outputs.items():
        print(f"{key}: {p} ({p.stat().st_size} bytes)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
