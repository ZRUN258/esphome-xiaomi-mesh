"""CLI entrypoint (`python -m xiaomi_mesh`)."""
from __future__ import annotations

import argparse
import asyncio
import contextlib
import logging
import os
import signal
import sys

from . import __version__
from .app import BridgeApp
from .ble_proxy_server import run_ble_proxy_server


def _env_opt_bool(name: str) -> bool | None:
    raw = os.environ.get(name, "").strip().lower()
    if raw in ("1", "true", "yes", "on"):
        return True
    if raw in ("0", "false", "no", "off"):
        return False
    return None


def _env_bool(name: str, default: bool) -> bool:
    val = _env_opt_bool(name)
    return default if val is None else val


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    p = argparse.ArgumentParser(
        prog="esphome-xiaomi-mesh",
        description="Bridge Xiaomi BLE Mesh 1.0/2.0 & MiBeacon via ESPHome Bluetooth Proxies",
    )
    p.add_argument(
        "-c",
        "--config",
        default=os.environ.get("EXM_CONFIG", "/data/config.json"),
        help="Path to 0600 JSON config file (default: $EXM_CONFIG or /data/config.json)",
    )
    p.add_argument("--web-host", default=os.environ.get("EXM_WEB_HOST", ""), help="Override Web UI host")
    p.add_argument("--web-port", type=int, default=int(os.environ.get("EXM_WEB_PORT") or "0"), help="Override Web UI port")
    p.add_argument("--no-web", action="store_true", help="Disable built-in Web UI")
    p.add_argument(
        "--local-ble",
        action=argparse.BooleanOptionalAction,
        default=None,
        help="Enable or disable local host Bluetooth adapter via bleak (default: from config / $EXM_LOCAL_BLE)",
    )
    p.add_argument(
        "--ble-adapter",
        default=os.environ.get("EXM_BLE_ADAPTER", ""),
        help="Local Bluetooth adapter name, e.g. hci0 (default: $EXM_BLE_ADAPTER or auto)",
    )
    p.add_argument(
        "--proxy-only",
        action="store_true",
        default=os.environ.get("EXM_MODE", "").strip().lower() in ("proxy", "proxy-only", "ble-proxy"),
        help="Run as a stateless ESPHome-compatible Bluetooth Proxy (:6053) instead of a Mesh controller (env: EXM_MODE=proxy)",
    )
    p.add_argument(
        "--proxy-host",
        default=os.environ.get("EXM_PROXY_HOST", "0.0.0.0"),
        help="Bind host for --proxy-only ESPHome API server (default: $EXM_PROXY_HOST or 0.0.0.0)",
    )
    p.add_argument(
        "--proxy-port",
        type=int,
        default=int(os.environ.get("EXM_PROXY_PORT") or "6053"),
        help="Bind port for --proxy-only ESPHome API server (default: $EXM_PROXY_PORT or 6053)",
    )
    p.add_argument(
        "--proxy-name",
        default=os.environ.get("EXM_PROXY_NAME", ""),
        help="Advertised ESPHome node name in --proxy-only mode (default: $EXM_PROXY_NAME or hostname)",
    )
    p.add_argument(
        "--proxy-psk",
        default=os.environ.get("EXM_PROXY_PSK", ""),
        help="32-byte Base64 Noise NNpsk0 key for --proxy-only mode (required on non-loopback bind; env: $EXM_PROXY_PSK)",
    )
    p.add_argument(
        "--proxy-auto-psk",
        action="store_true",
        default=_env_bool("EXM_PROXY_AUTO_PSK", False),
        help="Auto-generate an ephemeral Noise PSK when --proxy-psk is omitted on a non-loopback bind (env: $EXM_PROXY_AUTO_PSK)",
    )
    p.add_argument(
        "--proxy-raw-hci",
        default=(os.environ.get("EXM_PROXY_RAW_HCI") or "auto").strip().lower(),
        choices=["auto", "true", "false"],
        help="Linux raw HCI 0x2A Mesh ADV RX/TX mode in --proxy-only (default: $EXM_PROXY_RAW_HCI or auto)",
    )
    p.add_argument(
        "--proxy-tx-ms",
        type=int,
        default=int(os.environ.get("EXM_PROXY_TX_MS") or "120"),
        help="Raw HCI 0x2A transmit dwell in milliseconds (20..500, default: $EXM_PROXY_TX_MS or 120)",
    )
    p.add_argument(
        "--no-mdns",
        action="store_true",
        default=not _env_bool("EXM_PROXY_MDNS", True),
        help="Disable _esphomelib._tcp.local. mDNS announcement in --proxy-only mode",
    )
    p.add_argument(
        "--log-level",
        default=(os.environ.get("EXM_LOG_LEVEL") or "info").lower(),
        choices=["debug", "info", "warning", "error"],
        help="Logging level (default: $EXM_LOG_LEVEL or info)",
    )
    p.add_argument("-v", "--verbose", action="store_true", help="Enable debug logging (alias for --log-level debug)")
    p.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    return p.parse_args(argv)


async def _run(args: argparse.Namespace) -> None:
    stop_evt = asyncio.Event()
    loop = asyncio.get_running_loop()
    for sig in (signal.SIGINT, signal.SIGTERM):
        with contextlib.suppress(NotImplementedError):
            loop.add_signal_handler(sig, stop_evt.set)

    try:
        if args.proxy_only:
            await run_ble_proxy_server(
                host=args.proxy_host,
                port=args.proxy_port,
                name=args.proxy_name,
                noise_psk=args.proxy_psk,
                adapter=args.ble_adapter,
                raw_hci_mode=args.proxy_raw_hci,
                tx_duration_ms=args.proxy_tx_ms,
                advertise_mdns=not args.no_mdns,
                auto_generate_psk=args.proxy_auto_psk,
                stop_event=stop_evt,
            )
            return

        app = BridgeApp(args.config)
        if args.web_host:
            app.store.config.setdefault("web", {})["host"] = args.web_host
        if args.web_port > 0:
            app.store.config.setdefault("web", {})["port"] = args.web_port
        enable_local_ble = args.local_ble
        if enable_local_ble is None:
            enable_local_ble = _env_opt_bool("EXM_LOCAL_BLE")
        if args.ble_adapter:
            app.store.config.setdefault("local_ble", {})["adapter"] = str(args.ble_adapter).strip()

        try:
            await app.start(enable_web=not args.no_web, enable_local_ble=enable_local_ble)
            await stop_evt.wait()
        finally:
            await app.stop()
    finally:
        for sig in (signal.SIGINT, signal.SIGTERM):
            with contextlib.suppress(NotImplementedError):
                loop.remove_signal_handler(sig)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    lvl_name = "DEBUG" if args.verbose else str(args.log_level or "info").upper()
    level = getattr(logging, lvl_name, logging.INFO)
    logging.basicConfig(
        level=level,
        format="%(asctime)s %(levelname)s [%(name)s] %(message)s",
    )
    with contextlib.suppress(KeyboardInterrupt):
        asyncio.run(_run(args))
    return 0


if __name__ == "__main__":
    sys.exit(main())
