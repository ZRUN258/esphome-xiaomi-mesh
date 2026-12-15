#!/usr/bin/env bash
set -euo pipefail

# Build host `xiaomi_mesh_native.<platform>.abi3.so` with panic-unwind host profile
# and install it under `custom_components/esphome_xiaomi_mesh/_native/`.

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
RUST_DIR="${ROOT_DIR}/rust"
NATIVE_DIR="${ROOT_DIR}/custom_components/esphome_xiaomi_mesh/_native"

if [[ -z "${PYO3_PYTHON:-}" ]]; then
  for cand in \
    "/Volumes/PhotoVault/ai-offload/unihome/.venv/bin/python" \
    "/Users/a0000/venvs/shared/bin/python" \
    "$(command -v python3.12 2>/dev/null || true)" \
    "$(command -v python3 2>/dev/null || true)"
  do
    if [[ -n "${cand}" && -x "${cand}" ]]; then
      if "${cand}" -c "import sys; raise SystemExit(0 if sys.version_info >= (3, 12) else 1)" 2>/dev/null; then
        export PYO3_PYTHON="${cand}"
        break
      fi
    fi
  done
fi

if [[ -z "${PYO3_PYTHON:-}" ]]; then
  echo "ERROR: Python >= 3.12 interpreter not found; set PYO3_PYTHON." >&2
  exit 1
fi

TAG="$("${PYO3_PYTHON}" -c "import sys; sys.path.insert(0, '${ROOT_DIR}'); from xiaomi_mesh._native_loader import native_platform_tag; print(native_platform_tag())")"
OUT_FILE="${NATIVE_DIR}/xiaomi_mesh_native.${TAG}.abi3.so"

echo "[native] Building release py-bridge using PYO3_PYTHON=${PYO3_PYTHON} (tag=${TAG})"
mkdir -p "${NATIVE_DIR}"
(
  cd "${RUST_DIR}"
  cargo build --locked --release -p py-bridge
)

SYS_NAME="$(uname -s)"
if [[ "${SYS_NAME}" == "Darwin" ]]; then
  SRC_LIB="${RUST_DIR}/target/release/libxiaomi_mesh_native.dylib"
  cp "${SRC_LIB}" "${OUT_FILE}"
  strip -x "${OUT_FILE}"
else
  SRC_LIB="${RUST_DIR}/target/release/libxiaomi_mesh_native.so"
  cp "${SRC_LIB}" "${OUT_FILE}"
  strip --strip-unneeded "${OUT_FILE}" 2>/dev/null || strip "${OUT_FILE}" 2>/dev/null || true
fi

ls -lh "${OUT_FILE}"
"${PYO3_PYTHON}" -c "import sys; sys.path.insert(0, '${ROOT_DIR}'); from xiaomi_mesh._native_loader import load_native; m = load_native(); print('Loaded:', m.native_version(), m.native_build_info())"
