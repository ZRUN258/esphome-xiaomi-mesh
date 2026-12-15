ARG BUILD_FROM=ghcr.io/home-assistant/amd64-base:3.20
FROM ${BUILD_FROM}

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PYTHONOPTIMIZE=2 \
    MALLOC_ARENA_MAX=2 \
    EXM_CONFIG=/data/config.json \
    S6_CMD_RECEIVE_SIGNALS=1 \
    S6_KILL_GRACETIME=10000

WORKDIR /app

ARG TARGETARCH

# Install Alpine's matched python3 + prebuilt native py3-cryptography + pure-Python bleak (amd64/aarch64/armv7)
RUN apk add --no-cache python3 py3-cryptography libgcc \
 && apk add --no-cache --virtual .build-deps py3-pip \
 && SKIP_CYTHON=1 PIP_BREAK_SYSTEM_PACKAGES=1 pip3 install --no-cache-dir --no-binary dbus-fast "bleak>=0.21.0" \
 && apk del .build-deps \
 && rm -rf /root/.cache \
    /usr/lib/python3.*/test /usr/lib/python3.*/unittest /usr/lib/python3.*/idlelib /usr/lib/python3.*/tkinter /usr/lib/python3.*/pydoc_data /usr/lib/python3.*/ensurepip /usr/lib/python3.*/lib2to3 \
    /usr/lib/python3.*/site-packages/bleak/backends/winrt /usr/lib/python3.*/site-packages/bleak/backends/corebluetooth /usr/lib/python3.*/site-packages/bleak/backends/p4a \
 && find /usr/lib/python3.* -type d -name '__pycache__' -exec rm -rf {} + \
 && python3 -OO -c "from cryptography.hazmat.primitives.ciphers.aead import AESCCM, ChaCha20Poly1305; import bleak, dbus_fast"

COPY xiaomi_mesh /app/xiaomi_mesh
COPY addon/run.sh /run.sh
RUN chmod a+x /run.sh \
 && case "${TARGETARCH:-}" in \
      amd64) KEEP="xiaomi_mesh_native.linux_x86_64_musl.abi3.so" ;; \
      arm64) KEEP="xiaomi_mesh_native.linux_aarch64_musl.abi3.so" ;; \
      arm)   KEEP="xiaomi_mesh_native.linux_armv7l_musl.abi3.so" ;; \
      *)     KEEP="" ;; \
    esac \
 && if [ -n "${KEEP}" ] && [ -d /app/xiaomi_mesh/_native ]; then \
      for f in /app/xiaomi_mesh/_native/*.abi3.so; do \
        [ "$(basename "$f")" = "${KEEP}" ] || rm -f "$f"; \
      done; \
    fi \
 && PYTHONDONTWRITEBYTECODE= python3 -OO -m compileall -q -f /app/xiaomi_mesh \
 && python3 -OO -c "from xiaomi_mesh._native_loader import load_native; m = load_native(); print('Loaded:', m.native_version(), m.native_build_info())"

CMD ["/run.sh"]
