"""Platform-aware fail-fast loader for the compiled Rust extension `xiaomi_mesh_native` (`abi3-py312`)."""
from __future__ import annotations

import functools
import glob
import importlib
import importlib.machinery
import importlib.util
import os
import platform
import sys
from pathlib import Path
from typing import Any

_LINUX_LIBC: str | None = None


def _detect_linux_libc() -> str:
    global _LINUX_LIBC
    if _LINUX_LIBC is not None:
        return _LINUX_LIBC
    try:
        conf_fn = getattr(os, "confstr", None)
        if callable(conf_fn):
            ver = conf_fn("CS_GNU_LIBC_VERSION")
            if ver and "glibc" in ver.lower():
                _LINUX_LIBC = "gnu"
                return _LINUX_LIBC
    except (OSError, ValueError):
        pass
    try:
        libc_ver = platform.libc_ver()
        libc_name = (libc_ver[0] or "").lower() if libc_ver else ""
        if "glibc" in libc_name:
            _LINUX_LIBC = "gnu"
            return _LINUX_LIBC
        if "musl" in libc_name:
            _LINUX_LIBC = "musl"
            return _LINUX_LIBC
    except Exception:
        pass
    if glob.glob("/lib/ld-musl-*.so*"):
        _LINUX_LIBC = "musl"
        return _LINUX_LIBC
    _LINUX_LIBC = "gnu"
    return _LINUX_LIBC


def native_platform_tag() -> str:
    """Return canonical `_native` binary tag: e.g. `linux_x86_64_musl`, `darwin_arm64`."""
    sys_name = sys.platform
    raw_arch = platform.machine().lower()
    if raw_arch in ("amd64", "x86_64"):
        arch = "x86_64"
    elif raw_arch in ("arm64", "aarch64"):
        arch = "arm64" if sys_name == "darwin" else "aarch64"
    elif raw_arch.startswith("armv7"):
        arch = "armv7l"
    else:
        arch = raw_arch

    if sys_name == "darwin":
        return f"darwin_{arch}"
    if sys_name.startswith("linux"):
        return f"linux_{arch}_{_detect_linux_libc()}"
    return f"{sys_name}_{arch}"


def _candidate_binary_paths(tag: str) -> list[Path]:
    filename = f"xiaomi_mesh_native.{tag}.abi3.so"
    here = Path(__file__).resolve()
    candidates: list[Path] = []
    for parent in here.parents:
        native_dir = parent / "_native"
        if native_dir.is_dir():
            candidates.append(native_dir / filename)
        cc_native = parent / "custom_components" / "esphome_xiaomi_mesh" / "_native"
        if cc_native.is_dir():
            candidates.append(cc_native / filename)
    # Deduplicate preserving order
    seen: set[Path] = set()
    unique: list[Path] = []
    for p in candidates:
        if p not in seen:
            seen.add(p)
            unique.append(p)
    return unique


@functools.lru_cache(maxsize=1)
def load_native() -> Any:
    """Load the Rust `xiaomi_mesh_native` extension module (fail-fast if unavailable)."""
    existing = sys.modules.get("xiaomi_mesh_native")
    if existing is not None:
        return existing
    tag = native_platform_tag()
    for cand in _candidate_binary_paths(tag):
        if cand.is_file():
            loader = importlib.machinery.ExtensionFileLoader("xiaomi_mesh_native", str(cand))
            spec = importlib.util.spec_from_loader("xiaomi_mesh_native", loader)
            if spec is not None:
                mod = importlib.util.module_from_spec(spec)
                sys.modules["xiaomi_mesh_native"] = mod
                try:
                    loader.exec_module(mod)
                except BaseException:
                    sys.modules.pop("xiaomi_mesh_native", None)
                    raise
                return mod
    try:
        import xiaomi_mesh_native as mod  # type: ignore[import-not-found]
        sys.modules.setdefault("xiaomi_mesh_native", mod)
        return mod
    except Exception as exc:
        searched = ", ".join(str(p) for p in _candidate_binary_paths(tag)) or "<none>"
        raise RuntimeError(
            f"Missing compiled Rust core 'xiaomi_mesh_native.{tag}.abi3.so' "
            f"(searched: {searched}). Run scripts/build_local_native.sh to build it."
        ) from exc
