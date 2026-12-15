#!/usr/bin/env python3
"""Build PEP 427 cp312-abi3 binary wheels from compiled ``xiaomi_mesh_native`` ``.abi3.so`` artifacts."""
from __future__ import annotations

import argparse
import base64
import hashlib
import re
import sys
import zipfile
from pathlib import Path

DIST_NAME = "xiaomi-mesh-native"
PKG_NAME = "xiaomi_mesh_native"
MOD_FILENAME = "xiaomi_mesh_native.abi3.so"
HOME_PAGE = "https://github.com/elvin-li/esphome-xiaomi-mesh"
_FIXED_TIME = (2020, 1, 1, 0, 0, 0)
_BINARY_MAGICS = (
    b"\x7fELF",
    b"\xcf\xfa\xed\xfe",
    b"\xce\xfa\xed\xfe",
    b"\xfe\xed\xfa\xcf",
    b"\xfe\xed\xfa\xce",
    b"\xca\xfe\xba\xbe",
)

ARCH_TO_WHEEL_TAG: dict[str, str] = {
    "linux_x86_64_musl": "cp312-abi3-musllinux_1_2_x86_64",
    "linux_aarch64_musl": "cp312-abi3-musllinux_1_2_aarch64",
    "linux_armv7l_musl": "cp312-abi3-musllinux_1_2_armv7l",
    "linux_x86_64_gnu": "cp312-abi3-manylinux_2_28_x86_64",
    "linux_aarch64_gnu": "cp312-abi3-manylinux_2_28_aarch64",
    "darwin_arm64": "cp312-abi3-macosx_11_0_arm64",
}


def _arch_tag_from_filename(filename: str) -> str:
    prefix = f"{PKG_NAME}."
    stem = filename[len(prefix):] if filename.startswith(prefix) else filename
    for suffix in (".abi3.so", ".abi3.pyd", ".so", ".pyd"):
        if stem.endswith(suffix):
            return stem[: -len(suffix)]
    return Path(stem).stem


def _normalize_version(raw: str) -> str:
    ver = raw.strip().lstrip("vV")
    if not re.fullmatch(r"\d+(?:\.\d+)*(?:(?:a|b|rc|\.?dev|\.post)\d+)?", ver):
        raise ValueError(f"invalid PEP 440 wheel version: {raw!r}")
    return ver


def _record_digest(data: bytes) -> str:
    digest = base64.urlsafe_b64encode(hashlib.sha256(data).digest()).rstrip(b"=").decode("ascii")
    return f"sha256={digest},{len(data)}"


def build_wheel(
    so_path: Path,
    arch_tag: str,
    version: str,
    out_dir: Path,
    *,
    allow_synthetic: bool = False,
) -> Path:
    """Package one compiled ``xiaomi_mesh_native.<arch>.abi3.so`` into a PEP 427 ``cp312-abi3`` wheel."""
    if arch_tag not in ARCH_TO_WHEEL_TAG:
        raise ValueError(f"unsupported arch tag {arch_tag!r}; expected one of {sorted(ARCH_TO_WHEEL_TAG)}")
    if not so_path.is_file():
        raise FileNotFoundError(f"native binary not found: {so_path}")
    so_bytes = so_path.read_bytes()
    if not allow_synthetic and not so_bytes.startswith(_BINARY_MAGICS):
        raise ValueError(f"unexpected native binary header in {so_path} (expected ELF or Mach-O)")

    norm_ver = _normalize_version(version)
    wheel_tag = ARCH_TO_WHEEL_TAG[arch_tag]
    dist_info = f"{PKG_NAME}-{norm_ver}.dist-info"
    whl_name = f"{PKG_NAME}-{norm_ver}-{wheel_tag}.whl"
    out_dir.mkdir(parents=True, exist_ok=True)
    out_path = out_dir / whl_name
    tmp_path = out_dir / f".{whl_name}.tmp"

    metadata = (
        "Metadata-Version: 2.1\n"
        f"Name: {DIST_NAME}\n"
        f"Version: {norm_ver}\n"
        "Summary: Compiled Rust abi3 native kernel for ESPHome Xiaomi BLE Mesh integration\n"
        f"Home-page: {HOME_PAGE}\n"
        "License: MIT\n"
        "Requires-Python: >=3.12\n"
    ).encode()

    wheel_meta = (
        "Wheel-Version: 1.0\n"
        "Generator: esphome-xiaomi-mesh-build-native-wheel\n"
        "Root-Is-Purelib: false\n"
        f"Tag: {wheel_tag}\n"
    ).encode()

    files: list[tuple[str, bytes, int]] = [
        (MOD_FILENAME, so_bytes, 0o755),
        (f"{dist_info}/METADATA", metadata, 0o644),
        (f"{dist_info}/WHEEL", wheel_meta, 0o644),
    ]
    record_lines = [f"{name},{_record_digest(blob)}" for name, blob, _ in files]
    record_path = f"{dist_info}/RECORD"
    record_lines.append(f"{record_path},,")
    record_bytes = ("\n".join(record_lines) + "\n").encode()
    files.append((record_path, record_bytes, 0o644))

    try:
        with zipfile.ZipFile(tmp_path, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=9) as zf:
            for arcname, blob, mode in files:
                zi = zipfile.ZipInfo(arcname, date_time=_FIXED_TIME)
                zi.compress_type = zipfile.ZIP_DEFLATED
                zi.external_attr = mode << 16
                zf.writestr(zi, blob, compresslevel=9)
        tmp_path.replace(out_path)
    except BaseException:
        if tmp_path.exists():
            tmp_path.unlink()
        raise
    return out_path


def build_all_wheels(
    native_dir: Path,
    version: str,
    out_dir: Path,
    *,
    allow_synthetic: bool = False,
) -> list[Path]:
    """Build wheels for all recognized ``xiaomi_mesh_native.*.abi3.so`` files under *native_dir*."""
    if not native_dir.is_dir():
        raise FileNotFoundError(f"native directory not found: {native_dir}")
    built: list[Path] = []
    for p in sorted(native_dir.iterdir()):
        if not p.is_file() or not p.name.endswith(".abi3.so"):
            continue
        tag = _arch_tag_from_filename(p.name)
        if tag in ARCH_TO_WHEEL_TAG:
            built.append(build_wheel(p, tag, version, out_dir, allow_synthetic=allow_synthetic))
    if not built:
        raise FileNotFoundError(f"no recognized xiaomi_mesh_native.*.abi3.so files found in {native_dir}")
    return built


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--so", type=Path, default=None, help="Path to single xiaomi_mesh_native.<arch>.abi3.so")
    ap.add_argument("--arch-tag", default="", help="Arch tag (e.g. linux_aarch64_musl, darwin_arm64)")
    ap.add_argument("--all-dir", type=Path, default=None, help="Directory of xiaomi_mesh_native.*.abi3.so files")
    ap.add_argument("--version", required=True, help="Package/release version (with or without leading v)")
    ap.add_argument("--out-dir", type=Path, required=True, help="Output directory for .whl files")
    ap.add_argument("--allow-synthetic", action="store_true", help="Skip ELF/Mach-O magic check (tests)")
    args = ap.parse_args(argv)

    if args.all_dir is not None:
        outs = build_all_wheels(args.all_dir, args.version, args.out_dir, allow_synthetic=args.allow_synthetic)
    elif args.so is not None:
        tag = args.arch_tag.strip() or _arch_tag_from_filename(args.so.name)
        outs = [build_wheel(args.so, tag, args.version, args.out_dir, allow_synthetic=args.allow_synthetic)]
    else:
        ap.error("provide either --so or --all-dir")
    for p in outs:
        print(f"{p} ({p.stat().st_size} bytes)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
