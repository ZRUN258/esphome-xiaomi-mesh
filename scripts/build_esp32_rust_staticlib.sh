#!/usr/bin/env bash
set -euo pipefail

# Optional staticlib build for advanced closed-source / prelinked ESP32 ESP-IDF firmware.
# Standard ESPHome users do NOT need Rust installed; C++ StaticRingQueue works out of the box.

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
TARGET="${1:-riscv32imc-unknown-none-elf}"
OUT_DIR="${ROOT_DIR}/esphome/components/xiaomi_mesh_adv/prebuilt/${TARGET}"

echo "[esp32-ffi] Checking no_std staticlib target=${TARGET}"
mkdir -p "${OUT_DIR}"

EXTRA_CARGO_ARGS=(--locked)
if [[ "${TARGET}" == *-none-elf ]]; then
  EXTRA_CARGO_ARGS+=(--no-default-features)
fi

if ! rustup target list --installed 2>/dev/null | grep -qx "${TARGET}"; then
  echo "[esp32-ffi] Note: toolchain target '${TARGET}' not installed via rustup; running host no_std check & build."
  RUSTFLAGS="-C panic=abort ${RUSTFLAGS:-}" cargo check --manifest-path "${ROOT_DIR}/rust/Cargo.toml" -p esp32-ffi --no-default-features --locked
  RUSTFLAGS="-C panic=abort ${RUSTFLAGS:-}" cargo build --manifest-path "${ROOT_DIR}/rust/Cargo.toml" --release -p esp32-ffi --locked
  echo "[esp32-ffi] Built host staticlib for verification; install '${TARGET}' (or espup for xtensa-esp32-none-elf) to emit MCU archive."
  exit 0
fi

RUSTFLAGS="-C panic=abort ${RUSTFLAGS:-}" cargo build \
  --manifest-path "${ROOT_DIR}/rust/Cargo.toml" \
  --release \
  --target "${TARGET}" \
  -p esp32-ffi \
  "${EXTRA_CARGO_ARGS[@]}"

cp "${ROOT_DIR}/rust/target/${TARGET}/release/libxiaomi_mesh_esp.a" "${OUT_DIR}/libxiaomi_mesh_esp.a"
cp "${ROOT_DIR}/esphome/components/xiaomi_mesh_adv/xiaomi_mesh_adv_rust_ffi.h" "${OUT_DIR}/xiaomi_mesh_adv_rust_ffi.h"
ls -lh "${OUT_DIR}/libxiaomi_mesh_esp.a"
