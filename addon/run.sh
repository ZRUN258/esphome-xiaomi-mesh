#!/bin/sh
set -eu

WEB_PORT=18090
LOG_LEVEL="info"
LOCAL_BLE=1
BLE_ADAPTER=""
ALLOW_LAN=0
WEB_TOKEN=""
TRUSTED_PROXIES="172.30.32.2"
WEB_TOKEN_FILE="/data/.web_auth_token"

if [ -f /data/options.json ]; then
  if opts=$(python3 -c 'import json
with open("/data/options.json", encoding="utf-8") as fh:
    d = json.load(fh)
p = int(d.get("web_port", 18090))
p = p if 1 <= p <= 65535 else 18090
v = str(d.get("log_level", "info")).lower()
v = v if v in ("debug", "info", "warning", "error") else "info"
lb = "1" if d.get("local_ble", True) else "0"
ad = "".join(c for c in str(d.get("ble_adapter") or "").strip() if c.isalnum() or c in "-_:.")[:32] or "-"
lan = "1" if d.get("allow_lan_access", False) else "0"
tok = "".join(c for c in str(d.get("web_auth_token") or "").strip() if c.isalnum() or c in "-_.")[:128] or "-"
raw_tp = d.get("trusted_proxies")
if isinstance(raw_tp, list):
    tp_items = ["".join(c for c in str(x or "").strip() if c.isalnum() or c in ".:/")[:64] for x in raw_tp]
    tp = ",".join(x for x in tp_items if x) or "172.30.32.2"
else:
    tp = "172.30.32.2"
print(f"{p} {v} {lb} {ad} {lan} {tok} {tp}")' 2>/dev/null); then
    set -- $opts
    WEB_PORT="${1:-18090}"
    LOG_LEVEL="${2:-info}"
    LOCAL_BLE="${3:-1}"
    BLE_ADAPTER="${4:-}"
    ALLOW_LAN="${5:-0}"
    WEB_TOKEN="${6:-}"
    TRUSTED_PROXIES="${7:-172.30.32.2}"
    [ "${BLE_ADAPTER}" = "-" ] && BLE_ADAPTER=""
    [ "${WEB_TOKEN}" = "-" ] && WEB_TOKEN=""
  fi
fi

# Under host_network: true, hassio_supervisor (172.30.32.2) reaches the add-on
# via the hassio Docker bridge IP (172.30.32.1), so binding 127.0.0.1 breaks HA Ingress.
# When allow_lan_access is false, EXM_WEB_ALLOW_LAN=0 enforces loopback + trusted_proxies ACL.
WEB_HOST="0.0.0.0"

if [ -z "${WEB_TOKEN}" ]; then
  WEB_TOKEN="$(python3 -c 'import os, secrets, stat, tempfile
p = "/data/.web_auth_token"
tok = ""
try:
    st = os.lstat(p)
    if stat.S_ISREG(st.st_mode) and 0 < st.st_size <= 4096:
        os.chmod(p, 0o600)
        with open(p, encoding="utf-8") as fh:
            tok = fh.read().strip()
except OSError:
    pass
if not tok:
    tok = secrets.token_urlsafe(32)
    fd, tmp = tempfile.mkstemp(prefix=".exm_tok_", dir="/data")
    os.chmod(tmp, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        fh.write(tok + "\n")
        fh.flush()
        os.fsync(fh.fileno())
    os.replace(tmp, p)
    os.chmod(p, 0o600)
print(tok)')"
  echo "[esphome-xiaomi-mesh] Web UI auth token persisted at ${WEB_TOKEN_FILE} (mode 0600). Verified HA Ingress requests bypass token login." >&2
  export EXM_WEB_TOKEN_FILE="${WEB_TOKEN_FILE}"
fi

export EXM_CONFIG=/data/config.json
export EXM_WEB_HOST="${WEB_HOST}"
export EXM_WEB_PORT="${WEB_PORT}"
export EXM_WEB_TOKEN="${WEB_TOKEN}"
export EXM_WEB_ALLOW_LAN="${ALLOW_LAN}"
export EXM_TRUSTED_PROXIES="${TRUSTED_PROXIES}"
export EXM_LOG_LEVEL="${LOG_LEVEL}"
export EXM_LOCAL_BLE="${LOCAL_BLE}"
export EXM_BLE_ADAPTER="${BLE_ADAPTER}"

if [ "${LOCAL_BLE}" = "1" ]; then
  BLE_FLAG="--local-ble"
else
  BLE_FLAG="--no-local-ble"
fi

if [ -n "${BLE_ADAPTER}" ]; then
  exec python3 -OO -m xiaomi_mesh --config /data/config.json --web-port "${WEB_PORT}" --log-level "${LOG_LEVEL}" "${BLE_FLAG}" --ble-adapter "${BLE_ADAPTER}"
fi

exec python3 -OO -m xiaomi_mesh --config /data/config.json --web-port "${WEB_PORT}" --log-level "${LOG_LEVEL}" "${BLE_FLAG}"
