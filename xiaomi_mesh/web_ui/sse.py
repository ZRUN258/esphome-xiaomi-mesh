"""Server-Sent Events (SSE) stream handler for real-time Web UI updates."""
from __future__ import annotations

import asyncio
import concurrent.futures
import contextlib
import inspect
import json
import logging
import queue
import socket
import time
from collections.abc import Callable
from http.server import BaseHTTPRequestHandler
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from ..app import BridgeApp

_LOGGER = logging.getLogger(__name__)
_HEARTBEAT_INTERVAL_S = 15.0
_SLICE_TIMEOUT_S = 1.0


def _format_sse_frame(item: Any) -> bytes | None:
    if item is None:
        return None
    if isinstance(item, bytes):
        return item if item.endswith(b"\n\n") else (item + b"\n\n")
    if isinstance(item, dict):
        if "event" in item and "data" in item:
            ev_name = str(item.get("event") or "message")
            payload: Any = item.get("data")
        else:
            ev_name = str(item.get("type") or item.get("event") or "update")
            payload = item
    elif isinstance(item, (tuple, list)) and len(item) == 2:
        ev_name = str(item[0] or "message")
        payload = item[1]
    else:
        ev_name = "message"
        payload = item

    safe_event = ev_name.replace("\r", " ").replace("\n", " ").strip() or "message"
    if isinstance(payload, bytes):
        data_str = payload.decode("utf-8", errors="replace")
    elif isinstance(payload, str):
        data_str = payload
    else:
        data_str = json.dumps(payload, ensure_ascii=False, separators=(",", ":"))

    if "\n" not in data_str and "\r" not in data_str:
        return f"event: {safe_event}\ndata: {data_str}\n\n".encode()
    lines = data_str.splitlines() or [""]
    data_block = "".join(f"data: {line}\n" for line in lines)
    return f"event: {safe_event}\n{data_block}\n".encode()


def _pop_queue_item(
    q: Any,
    loop: asyncio.AbstractEventLoop,
    run_coro_sync: Callable[..., Any],
) -> tuple[bool, Any]:
    """Wait up to `_SLICE_TIMEOUT_S` for the next item from a sync or async queue."""
    if isinstance(q, asyncio.Queue) or inspect.iscoroutinefunction(getattr(q, "get", None)):
        try:
            item = run_coro_sync(loop, asyncio.wait_for(q.get(), timeout=_SLICE_TIMEOUT_S), timeout=_SLICE_TIMEOUT_S + 1.0)
            return True, item
        except (TimeoutError, concurrent.futures.TimeoutError):
            return False, None
    try:
        item = q.get(timeout=_SLICE_TIMEOUT_S)
        return True, item
    except queue.Empty:
        return False, None


def handle_sse_stream(
    handler: BaseHTTPRequestHandler,
    app: BridgeApp,
    loop: asyncio.AbstractEventLoop,
    *,
    call_in_loop: Callable[..., Any],
    run_coro_sync: Callable[..., Any],
    send_json_error: Callable[[int, dict[str, Any]], None],
) -> None:
    """Serve `GET /api/events` as an HTTP/1.1 Server-Sent Events stream."""
    subscribe_fn = getattr(app, "subscribe_sse", None)
    if not callable(subscribe_fn):
        send_json_error(501, {"error": "SSE stream is not available"})
        return

    if inspect.iscoroutinefunction(subscribe_fn):
        sub = run_coro_sync(loop, subscribe_fn(), timeout=5.0)
    else:
        sub = call_in_loop(loop, subscribe_fn, timeout=5.0)
        if inspect.isawaitable(sub):
            sub = run_coro_sync(loop, sub, timeout=5.0)

    if sub is None:
        send_json_error(503, {"error": "too many SSE subscribers or server stopping"})
        return

    if isinstance(sub, tuple) and len(sub) == 2:
        sub_token, q = sub[0], sub[1]
    else:
        sub_token, q = sub, sub

    try:
        handler.send_response(200)
        handler.send_header("Content-Type", "text/event-stream; charset=utf-8")
        handler.send_header("Cache-Control", "no-cache")
        handler.send_header("X-Accel-Buffering", "no")
        handler.send_header("X-Content-Type-Options", "nosniff")
        handler.send_header("Referrer-Policy", "no-referrer")
        handler.send_header("Connection", "close")
        handler.end_headers()
        handler.close_connection = True

        with contextlib.suppress(OSError):
            handler.connection.settimeout(10.0)
        with contextlib.suppress(OSError, AttributeError):
            handler.connection.setsockopt(socket.SOL_SOCKET, socket.SO_KEEPALIVE, 1)

        handler.wfile.write(b"retry: 2000\n\n")
        handler.wfile.flush()
        last_emit = time.monotonic()

        shutdown_evt = getattr(handler.server, "_sse_shutdown_evt", None)
        while not (
            (shutdown_evt is not None and shutdown_evt.is_set())
            or getattr(handler.server, "_BaseServer__shutdown_request", False)
        ):
            got, item = _pop_queue_item(q, loop, run_coro_sync)
            if got:
                if item is None:
                    break
                frame = _format_sse_frame(item)
                if frame is not None:
                    handler.wfile.write(frame)
                    handler.wfile.flush()
                    last_emit = time.monotonic()
            elif time.monotonic() - last_emit >= _HEARTBEAT_INTERVAL_S:
                handler.wfile.write(b": ping\n\n")
                handler.wfile.flush()
                last_emit = time.monotonic()
    except (BrokenPipeError, ConnectionResetError, ConnectionAbortedError, OSError, RuntimeError) as exc:
        _LOGGER.debug("SSE client disconnected: %s", exc)
    finally:
        unsubscribe_fn = getattr(app, "unsubscribe_sse", None)
        if callable(unsubscribe_fn):
            with contextlib.suppress(Exception):
                if inspect.iscoroutinefunction(unsubscribe_fn):
                    if loop.is_running():
                        run_coro_sync(loop, unsubscribe_fn(sub_token), timeout=2.0)
                elif loop.is_running():
                    call_in_loop(loop, lambda: unsubscribe_fn(sub_token), timeout=2.0)
                else:
                    unsubscribe_fn(sub_token)
