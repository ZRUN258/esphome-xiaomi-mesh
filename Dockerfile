FROM alpine:3.20

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PYTHONOPTIMIZE=2 \
    MALLOC_ARENA_MAX=2 \
    EXM_CONFIG=/data/config.json \
    EXM_WEB_HOST=0.0.0.0 \
    EXM_WEB_PORT=18090

WORKDIR /app

ARG TARGETARCH

# Use Alpine's prebuilt native py3-cryptography package across amd64, arm64, and armv7
RUN apk add --no-cache python3 py3-cryptography libgcc \
 && rm -rf /usr/lib/python3.*/test /usr/lib/python3.*/unittest /usr/lib/python3.*/idlelib /usr/lib/python3.*/tkinter /usr/lib/python3.*/pydoc_data /usr/lib/python3.*/ensurepip /usr/lib/python3.*/lib2to3 \
 && find /usr/lib/python3.* -type d -name '__pycache__' -exec rm -rf {} + \
 && python3 -OO -c "from cryptography.hazmat.primitives.ciphers.aead import AESCCM, ChaCha20Poly1305"

COPY xiaomi_mesh /app/xiaomi_mesh

RUN case "${TARGETARCH:-}" in \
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
 && mkdir -p /data \
 && PYTHONDONTWRITEBYTECODE= python3 -OO -m compileall -q -f /app/xiaomi_mesh \
 && python3 -OO -c "from xiaomi_mesh._native_loader import load_native; m = load_native(); print('Loaded:', m.native_version(), m.native_build_info())"

EXPOSE 18090

ENTRYPOINT ["python3", "-OO", "-m", "xiaomi_mesh"]
