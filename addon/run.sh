#!/bin/sh
set -eu

WEB_PORT=18090
LOG_LEVEL="info"
LOCAL_BLE=1
BLE_ADAPTER=""
ALLOW_LAN=0
WEB_TOKEN=""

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
print(f"{p} {v} {lb} {ad} {lan} {tok}")' 2>/dev/null); then
    set -- $opts
    WEB_PORT="${1:-18090}"
    LOG_LEVEL="${2:-info}"
    LOCAL_BLE="${3:-1}"
    BLE_ADAPTER="${4:-}"
    ALLOW_LAN="${5:-0}"
    WEB_TOKEN="${6:-}"
    [ "${BLE_ADAPTER}" = "-" ] && BLE_ADAPTER=""
    [ "${WEB_TOKEN}" = "-" ] && WEB_TOKEN=""
  fi
fi

if [ "${ALLOW_LAN}" = "1" ]; then
  WEB_HOST="0.0.0.0"
else
  WEB_HOST="127.0.0.1"
fi

if [ -z "${WEB_TOKEN}" ]; then
  WEB_TOKEN="$(python3 -c 'import secrets; print(secrets.token_urlsafe(32))')"
fi

export EXM_CONFIG=/data/config.json
export EXM_WEB_HOST="${WEB_HOST}"
export EXM_WEB_PORT="${WEB_PORT}"
export EXM_WEB_TOKEN="${WEB_TOKEN}"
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
