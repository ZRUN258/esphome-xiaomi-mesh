"""HTTP/1.1 keep-alive request handlers & REST API routing for the Web UI."""
from __future__ import annotations

import asyncio
import concurrent.futures
import contextlib
import gzip
import hmac
import inspect
import ipaddress
import json
import logging
import os
import secrets
import socket
import stat
import tempfile
import threading
import time
from collections.abc import Callable, Iterable
from http.cookies import SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import TYPE_CHECKING, Any
from urllib.parse import parse_qs, urlparse

from .. import deploy_gen
from ..key_store import normalize_mac, parse_address
from ..mesh_crypto import is_group_address
from .sse import handle_sse_stream
from .template import _INDEX_HTML, _get_index_gzip_and_etag

if TYPE_CHECKING:
    from ..app import BridgeApp

_LOGGER = logging.getLogger(__name__)
_MAX_BODY_BYTES = 256 * 1024
_HEADER_TIMEOUT_S = 10.0
_REQUEST_DEADLINE_S = 15.0
_CHUNK_READ_SIZE = 16384
_DEFAULT_MAX_WORKERS = 24
_DEFAULT_MAX_PER_PEER = 10
_SESSION_COOKIE_NAME = "exm_session"
_MAX_ACTIVE_SESSIONS = 64
_SESSION_TTL_S = 24 * 3600.0
_DEFAULT_TRUSTED_PROXIES: frozenset[str] = frozenset({"172.30.32.2"})
_STATUS_GZIP_LOCK = threading.Lock()
_STATUS_GZIP_CACHE: tuple[str, bytes] | None = None

_IPNet = ipaddress.IPv4Network | ipaddress.IPv6Network
_IPAddr = ipaddress.IPv4Address | ipaddress.IPv6Address


def _normalize_ip(raw: str) -> _IPAddr | None:
    s = str(raw or "").strip()
    if not s:
        return None
    if "%" in s:
        s = s.split("%", 1)[0]
    try:
        addr = ipaddress.ip_address(s)
    except ValueError:
        return None
    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
        return addr.ipv4_mapped
    return addr


def _parse_trusted_proxies(raw: Iterable[str] | str | None) -> tuple[_IPNet, ...]:
    items: list[str] = []
    if isinstance(raw, str):
        items = [part.strip() for part in raw.split(",") if part.strip()]
    elif raw is not None:
        for entry in raw:
            s = str(entry or "").strip()
            if s:
                items.append(s)
    if not items:
        items = sorted(_DEFAULT_TRUSTED_PROXIES)
    nets: list[_IPNet] = []
    for item in items:
        try:
            net = ipaddress.ip_network(item, strict=False)
            if isinstance(net, ipaddress.IPv6Network) and net.network_address.ipv4_mapped is not None:
                prefix_v4 = max(0, net.prefixlen - 96)
                net = ipaddress.IPv4Network(
                    f"{net.network_address.ipv4_mapped}/{prefix_v4}", strict=False
                )
            nets.append(net)
        except ValueError:
            _LOGGER.warning("Ignoring invalid trusted proxy entry: %r", item)
    return tuple(nets)


def _write_token_file_0600(path: Path, token: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=".exm_tok_", dir=str(path.parent))
    try:
        os.chmod(tmp_name, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(token.strip() + "\n")
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp_name, path)
        os.chmod(path, 0o600)
    except BaseException:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise


def _read_token_file(path: Path) -> str:
    try:
        st = os.lstat(path)
    except OSError:
        return ""
    if not stat.S_ISREG(st.st_mode) or st.st_size <= 0 or st.st_size > 4096:
        return ""
    try:
        if stat.S_IMODE(st.st_mode) & 0o077:
            os.chmod(path, 0o600)
    except OSError:
        pass
    try:
        return path.read_text(encoding="utf-8").strip()
    except OSError:
        return ""


class _BoundedThreadingHTTPServer(ThreadingHTTPServer):
    """ThreadingHTTPServer backed by a bounded worker pool and per-peer concurrency cap."""

    def __init__(
        self,
        server_address: tuple[str, int],
        RequestHandlerClass: type[BaseHTTPRequestHandler],
        *,
        max_workers: int = _DEFAULT_MAX_WORKERS,
        max_per_peer: int = _DEFAULT_MAX_PER_PEER,
        request_timeout: float = _HEADER_TIMEOUT_S,
        auth_token: str = "",
        auth_token_path: Path | None = None,
        trusted_proxies: tuple[_IPNet, ...] = (),
        allow_lan: bool = True,
    ) -> None:
        self.max_workers = max(1, int(max_workers))
        self.max_per_peer = max(1, int(max_per_peer))
        self.request_timeout = max(0.2, float(request_timeout))
        self.auth_token = auth_token or secrets.token_urlsafe(32)
        self.auth_token_path: Path | None = auth_token_path
        self.trusted_proxies: tuple[_IPNet, ...] = trusted_proxies
        self.allow_lan: bool = bool(allow_lan)
        self._sessions_lock = threading.Lock()
        self._sessions: dict[str, float] = {}
        self._conn_lock = threading.Lock()
        self._inflight = 0
        self._per_peer: dict[str, int] = {}
        self.rejected_connections = 0
        self._executor = concurrent.futures.ThreadPoolExecutor(
            max_workers=self.max_workers,
            thread_name_prefix="web-worker",
        )
        super().__init__(server_address, RequestHandlerClass)

    def is_trusted_ingress_request(self, peer_ip: str, ingress_path: str) -> bool:
        if not ingress_path or not ingress_path.startswith("/"):
            return False
        if not self.trusted_proxies:
            return False
        addr = _normalize_ip(peer_ip)
        if addr is None:
            return False
        return any(
            addr.version == net.version and addr in net
            for net in self.trusted_proxies
        )

    def create_session(self) -> str:
        now = time.monotonic()
        token = secrets.token_urlsafe(32)
        with self._sessions_lock:
            expired = [k for k, exp in self._sessions.items() if exp <= now]
            for k in expired:
                self._sessions.pop(k, None)
            while len(self._sessions) >= _MAX_ACTIVE_SESSIONS:
                oldest = min(self._sessions, key=self._sessions.__getitem__)
                self._sessions.pop(oldest, None)
            self._sessions[token] = now + _SESSION_TTL_S
        return token

    def validate_session(self, token: str) -> bool:
        if not token:
            return False
        now = time.monotonic()
        with self._sessions_lock:
            for sess_tok, exp in list(self._sessions.items()):
                if exp <= now:
                    self._sessions.pop(sess_tok, None)
                    continue
                if hmac.compare_digest(sess_tok, token):
                    return True
        return False

    def is_allowed_peer(self, peer_ip: str) -> bool:
        if self.allow_lan:
            return True
        addr = _normalize_ip(peer_ip)
        if addr is None:
            return False
        if addr.is_loopback:
            return True
        return any(
            addr.version == net.version and addr in net
            for net in self.trusted_proxies
        )

    def _reject_forbidden(self, request: socket.socket) -> None:
        body = b'{"error":"LAN access disabled; open via Home Assistant Ingress or enable allow_lan_access"}'
        try:
            # Drain any already-buffered request bytes so Linux TCP / socketpair
            # does not emit RST (ECONNRESET) when closing the socket after sending 403.
            request.settimeout(0.05)
            with contextlib.suppress(OSError):
                request.recv(4096)
            request.settimeout(0.5)
            request.sendall(
                b"HTTP/1.1 403 Forbidden\r\n"
                b"Content-Type: application/json; charset=utf-8\r\n"
                + f"Content-Length: {len(body)}\r\n".encode("ascii")
                + b"Connection: close\r\n\r\n"
                + body
            )
            with contextlib.suppress(OSError):
                request.shutdown(socket.SHUT_WR)
        except OSError:
            pass
        self.shutdown_request(request)

    def _reject_overloaded(self, request: socket.socket) -> None:
        try:
            request.settimeout(0.5)
            request.sendall(
                b"HTTP/1.1 503 Service Unavailable\r\n"
                b"Content-Type: application/json; charset=utf-8\r\n"
                b"Content-Length: 31\r\n"
                b"Connection: close\r\n\r\n"
                b'{"error":"server busy, retry"}'
            )
        except OSError:
            pass
        self.shutdown_request(request)

    def _run_bounded(self, request: Any, client_address: Any, peer_ip: str) -> None:
        try:
            self.process_request_thread(request, client_address)
        finally:
            with self._conn_lock:
                self._inflight = max(0, self._inflight - 1)
                rem = self._per_peer.get(peer_ip, 0) - 1
                if rem <= 0:
                    self._per_peer.pop(peer_ip, None)
                else:
                    self._per_peer[peer_ip] = rem

    def process_request(self, request: Any, client_address: Any) -> None:
        peer_ip = str(client_address[0]) if client_address else ""
        if not self.is_allowed_peer(peer_ip):
            self._reject_forbidden(request)
            return
        try:
            request.settimeout(self.request_timeout)
        except OSError:
            pass
        with self._conn_lock:
            peer_count = self._per_peer.get(peer_ip, 0)
            if self._inflight >= self.max_workers or peer_count >= self.max_per_peer:
                self.rejected_connections += 1
                overloaded = True
            else:
                self._inflight += 1
                self._per_peer[peer_ip] = peer_count + 1
                overloaded = False
        if overloaded:
            self._reject_overloaded(request)
            return
        try:
            self._executor.submit(self._run_bounded, request, client_address, peer_ip)
        except RuntimeError:
            with self._conn_lock:
                self._inflight = max(0, self._inflight - 1)
                rem = self._per_peer.get(peer_ip, 0) - 1
                if rem <= 0:
                    self._per_peer.pop(peer_ip, None)
                else:
                    self._per_peer[peer_ip] = rem
            self.shutdown_request(request)

    def server_close(self) -> None:
        self._executor.shutdown(wait=False, cancel_futures=True)
        super().server_close()


def _etag_matches(header_val: str, etag: str) -> bool:
    if not header_val or not etag:
        return False
    norm = etag.removeprefix("W/").strip()
    for part in header_val.split(","):
        tok = part.strip()
        if tok == "*" or tok == etag or tok.removeprefix("W/").strip() == norm:
            return True
    return False


def _accepts_gzip(accept_encoding: str) -> bool:
    for part in accept_encoding.lower().split(","):
        tokens = [t.strip() for t in part.split(";")]
        if not tokens or tokens[0] != "gzip":
            continue
        for param in tokens[1:]:
            if param.startswith("q="):
                try:
                    return float(param[2:].strip()) > 0.0
                except ValueError:
                    return False
        return True
    return False


def _run_coro_sync(loop: asyncio.AbstractEventLoop, coro: Any, timeout: float = 10.0) -> Any:
    try:
        fut = asyncio.run_coroutine_threadsafe(coro, loop)
    except BaseException:
        if asyncio.iscoroutine(coro):
            coro.close()
        raise
    try:
        return fut.result(timeout=timeout)
    except BaseException:
        fut.cancel()
        raise


def _parse_int_field(raw: object, default: int) -> int:
    if raw is None or isinstance(raw, bool):
        return default
    if isinstance(raw, int):
        return raw
    s = str(raw).strip()
    if not s:
        return default
    try:
        return int(s)
    except ValueError as exc:
        raise ValueError(f"invalid integer value: {raw!r}") from exc


def _call_in_loop(loop: asyncio.AbstractEventLoop, fn: Callable[[], Any], timeout: float = 10.0) -> Any:
    """Run a synchronous callable on the asyncio event loop thread when running (else inline)."""
    if not loop.is_running():
        return fn()
    fut: concurrent.futures.Future[Any] = concurrent.futures.Future()

    def _runner() -> None:
        if fut.cancelled():
            return
        try:
            fut.set_result(fn())
        except BaseException as exc:
            fut.set_exception(exc)

    loop.call_soon_threadsafe(_runner)
    try:
        return fut.result(timeout=timeout)
    except BaseException:
        fut.cancel()
        raise


def _invoke_app_method(
    loop: asyncio.AbstractEventLoop,
    fn: Callable[..., Any],
    *args: Any,
    timeout: float = 15.0,
    **kwargs: Any,
) -> Any:
    """Invoke a sync or async BridgeApp method safely from a worker HTTP thread."""
    if inspect.iscoroutinefunction(fn):
        return _run_coro_sync(loop, fn(*args, **kwargs), timeout=timeout)
    res = _call_in_loop(loop, lambda: fn(*args, **kwargs), timeout=timeout)
    if inspect.isawaitable(res):
        return _run_coro_sync(loop, res, timeout=timeout)
    return res


def _normalize_req_path(raw_path: str) -> str:
    path = raw_path.split("?", 1)[0]
    while "//" in path:
        path = path.replace("//", "/")
    if path.startswith("/api/hassio_ingress/"):
        parts = path.split("/", 4)
        path = "/" + parts[4] if len(parts) > 4 else "/"
    elif "/api/" in path:
        # Handle reverse-proxy prefixes that do not strip the mount path
        path = path[path.rfind("/api/") :]
    return path or "/"


def _origin_matches_host(origin: str, host_header: str) -> bool:
    if not origin or not host_header:
        return True
    parsed = urlparse(origin)
    if parsed.scheme not in ("http", "https") or not parsed.netloc:
        return False
    orig_host = parsed.netloc.lower()
    req_host = host_header.split(",", 1)[0].strip().lower()
    if orig_host == req_host:
        return True
    # Also tolerate default port elision (e.g. :80 / :443)
    return (parsed.scheme == "http" and f"{orig_host}:80" == req_host) or (
        parsed.scheme == "https" and f"{orig_host}:443" == req_host
    )


def _parse_bool(raw: Any, *, default: bool = False) -> bool:
    if raw is None:
        return default
    if isinstance(raw, bool):
        return raw
    if isinstance(raw, str):
        return raw.strip().lower() in ("1", "true", "yes", "on")
    return bool(raw)


def _resolve_web_auth_token(
    app: BridgeApp,
    explicit: str | None,
    *,
    token_file: str | Path | None = None,
) -> tuple[str, Path | None]:
    if explicit and explicit.strip():
        return explicit.strip(), None
    env_tok = os.environ.get("EXM_WEB_TOKEN", "").strip()
    env_tok_file = os.environ.get("EXM_WEB_TOKEN_FILE", "").strip()
    if env_tok:
        return env_tok, (Path(env_tok_file) if env_tok_file else None)
    store = getattr(app, "store", None)
    cfg = getattr(store, "config", None) if store is not None else None
    if isinstance(cfg, dict):
        web_cfg = cfg.get("web")
        if isinstance(web_cfg, dict):
            existing = str(web_cfg.get("auth_token") or "").strip()
            if existing:
                return existing, None
    tok_path: Path | None = None
    if token_file:
        tok_path = Path(token_file)
    elif env_tok_file:
        tok_path = Path(env_tok_file)
    else:
        store_path = getattr(store, "path", None) if store is not None else None
        if store_path is not None:
            tok_path = Path(store_path).with_name("web_auth_token")
    if tok_path is not None:
        saved = _read_token_file(tok_path)
        if saved:
            return saved, tok_path
        generated = secrets.token_urlsafe(32)
        try:
            _write_token_file_0600(tok_path, generated)
            _LOGGER.warning(
                "Generated Web UI auth token at %s (mode 0600). "
                "Read this file to sign in directly; verified HA Ingress requests bypass token login.",
                tok_path,
            )
            return generated, tok_path
        except OSError as exc:
            _LOGGER.warning("Failed to persist Web UI auth token to %s: %s", tok_path, exc)
    return secrets.token_urlsafe(32), None


def _resolve_trusted_proxies(
    app: BridgeApp,
    explicit: Iterable[str] | str | None,
) -> tuple[_IPNet, ...]:
    if explicit is not None:
        return _parse_trusted_proxies(explicit)
    env_raw = os.environ.get("EXM_TRUSTED_PROXIES", "").strip()
    if env_raw:
        return _parse_trusted_proxies(env_raw)
    store = getattr(app, "store", None)
    cfg = getattr(store, "config", None) if store is not None else None
    if isinstance(cfg, dict):
        web_cfg = cfg.get("web")
        if isinstance(web_cfg, dict) and web_cfg.get("trusted_proxies"):
            return _parse_trusted_proxies(web_cfg.get("trusted_proxies"))
    return _parse_trusted_proxies(None)


def _resolve_allow_lan(
    app: BridgeApp,
    explicit: bool | None,
) -> bool:
    if explicit is not None:
        return bool(explicit)
    env_raw = os.environ.get("EXM_WEB_ALLOW_LAN", "").strip()
    if env_raw:
        return _parse_bool(env_raw, default=True)
    store = getattr(app, "store", None)
    cfg = getattr(store, "config", None) if store is not None else None
    if isinstance(cfg, dict):
        web_cfg = cfg.get("web")
        if isinstance(web_cfg, dict) and "allow_lan" in web_cfg:
            return _parse_bool(web_cfg.get("allow_lan"), default=True)
    return True


def create_web_server(
    app: BridgeApp,
    loop: asyncio.AbstractEventLoop,
    host: str,
    port: int,
    *,
    auth_token: str | None = None,
    token_file: str | Path | None = None,
    trusted_proxies: Iterable[str] | str | None = None,
    allow_lan: bool | None = None,
    max_workers: int = _DEFAULT_MAX_WORKERS,
    max_per_peer: int = _DEFAULT_MAX_PER_PEER,
    request_timeout: float = _HEADER_TIMEOUT_S,
    request_deadline: float = _REQUEST_DEADLINE_S,
) -> ThreadingHTTPServer:
    """Create a bounded, authenticated `ThreadingHTTPServer` wired to `BridgeApp`."""
    eff_token, eff_token_path = _resolve_web_auth_token(app, auth_token, token_file=token_file)
    eff_trusted_proxies = _resolve_trusted_proxies(app, trusted_proxies)
    eff_allow_lan = _resolve_allow_lan(app, allow_lan)
    eff_req_timeout = max(0.2, float(request_timeout))
    eff_req_deadline = max(0.2, float(request_deadline))

    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"
        timeout = eff_req_timeout
        _req_deadline: float = 0.0

        def setup(self) -> None:
            self.timeout = eff_req_timeout
            try:
                self.request.settimeout(eff_req_timeout)
            except OSError:
                pass
            super().setup()

        def handle_one_request(self) -> None:
            self._req_deadline = time.monotonic() + eff_req_deadline
            try:
                self.connection.settimeout(min(eff_req_timeout, eff_req_deadline))
            except OSError:
                pass
            try:
                super().handle_one_request()
            except (TimeoutError, socket.timeout):
                self.close_connection = True
                try:
                    self._send_json(408, {"error": "request timeout"})
                except OSError:
                    pass

        def _apply_deadline_timeout(self) -> float:
            rem = self._req_deadline - time.monotonic()
            if rem <= 0.0:
                raise TimeoutError("request deadline exceeded")
            sock_tmo = min(eff_req_timeout, max(0.05, rem))
            try:
                self.connection.settimeout(sock_tmo)
            except OSError:
                pass
            return rem

        def _extract_presented_token(self) -> str:
            auth_hdr = str(self.headers.get("Authorization") or "").strip()
            if auth_hdr.lower().startswith("bearer "):
                return auth_hdr[7:].strip()
            hdr_tok = str(self.headers.get("X-EXM-Token") or "").strip()
            if hdr_tok:
                return hdr_tok
            return ""

        def _extract_session_cookie(self) -> str:
            raw_cookie = str(self.headers.get("Cookie") or "").strip()
            if not raw_cookie:
                return ""
            jar = SimpleCookie()
            try:
                jar.load(raw_cookie)
            except Exception:
                return ""
            morsel = jar.get(_SESSION_COOKIE_NAME)
            return str(morsel.value).strip() if morsel is not None else ""

        def _is_authenticated(self) -> bool:
            presented = self._extract_presented_token()
            if presented and hmac.compare_digest(presented, self.server.auth_token):  # type: ignore[attr-defined]
                return True
            sess_tok = self._extract_session_cookie()
            if sess_tok and self.server.validate_session(sess_tok):  # type: ignore[attr-defined]
                return True
            peer_ip = str(self.client_address[0]) if self.client_address else ""
            ingress_path = str(self.headers.get("X-Ingress-Path") or "").strip()
            return bool(self.server.is_trusted_ingress_request(peer_ip, ingress_path))  # type: ignore[attr-defined]

        def _require_auth(self) -> bool:
            if self._is_authenticated():
                return True
            self._send_json(401, {"error": "authentication required"})
            return False

        def log_message(self, fmt: str, *args: object) -> None:
            _LOGGER.debug("web: " + fmt, *args)

        def _send_bytes(
            self,
            code: int,
            content_type: str,
            raw: bytes,
            *,
            gzip_bytes: bytes | None = None,
            compress_threshold: int = 1024,
            compress: bool = True,
            etag: str = "",
            cache_control: str = "no-store",
            extra_headers: dict[str, str] | None = None,
        ) -> None:
            body = raw
            encoded_gzip = False
            if compress and _accepts_gzip(str(self.headers.get("Accept-Encoding") or "")):
                if gzip_bytes is not None:
                    body = gzip_bytes
                    encoded_gzip = True
                elif len(raw) >= compress_threshold:
                    compressed = gzip.compress(raw, compresslevel=5)
                    if len(compressed) < len(raw):
                        body = compressed
                        encoded_gzip = True
            self.send_response(code)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(body)))
            if compress:
                self.send_header("Vary", "Accept-Encoding")
            if encoded_gzip:
                self.send_header("Content-Encoding", "gzip")
            if etag:
                self.send_header("ETag", etag)
            self.send_header("Cache-Control", cache_control)
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Referrer-Policy", "no-referrer")
            if extra_headers:
                for hk, hv in extra_headers.items():
                    self.send_header(hk, hv)
            if code >= 400:
                self.send_header("Connection", "close")
                self.close_connection = True
            self.end_headers()
            self.wfile.write(body)

        def _send_not_modified(self, etag: str) -> None:
            self.send_response(304)
            self.send_header("ETag", etag)
            self.send_header("Vary", "Accept-Encoding")
            self.send_header("Cache-Control", "no-cache")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Referrer-Policy", "no-referrer")
            self.end_headers()

        def _send_json(
            self,
            code: int,
            obj: dict,
            *,
            etag: str = "",
            cache_control: str = "no-store",
            extra_headers: dict[str, str] | None = None,
        ) -> None:
            raw = json.dumps(obj, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
            self._send_bytes(
                code,
                "application/json; charset=utf-8",
                raw,
                etag=etag,
                cache_control=cache_control,
                extra_headers=extra_headers,
            )

        def _send_index_html(self) -> None:
            gz, etag = _get_index_gzip_and_etag()
            if _etag_matches(str(self.headers.get("If-None-Match") or ""), etag):
                self._send_not_modified(etag)
                return
            if _accepts_gzip(str(self.headers.get("Accept-Encoding") or "")):
                self._send_bytes(
                    200,
                    "text/html; charset=utf-8",
                    b"",
                    gzip_bytes=gz,
                    etag=etag,
                    cache_control="no-cache",
                )
            else:
                self._send_bytes(
                    200,
                    "text/html; charset=utf-8",
                    _INDEX_HTML.encode("utf-8"),
                    etag=etag,
                    cache_control="no-cache",
                )

        def _check_mutation_security(self) -> bool:
            """Guard state-changing POST/DELETE endpoints against browser CSRF attacks."""
            ctype = str(self.headers.get("Content-Type") or "").split(";", 1)[0].strip().lower()
            if ctype != "application/json":
                self._send_json(415, {"error": "Content-Type must be application/json"})
                return False
            sec_site = str(self.headers.get("Sec-Fetch-Site") or "").strip().lower()
            if sec_site and sec_site not in ("same-origin", "same-site", "none"):
                self._send_json(403, {"error": "cross-site request blocked"})
                return False
            origin = str(self.headers.get("Origin") or "").strip()
            if origin:
                allowed_hosts = [
                    str(self.headers.get("Host") or "").strip(),
                    str(self.headers.get("X-Forwarded-Host") or "").strip(),
                ]
                if not any(h and _origin_matches_host(origin, h) for h in allowed_hosts):
                    self._send_json(403, {"error": "cross-origin request blocked"})
                    return False
            return True

        def _read_chunked_body(self) -> bytes:
            out = bytearray()
            while True:
                self._apply_deadline_timeout()
                line = self.rfile.readline(128)
                if not line:
                    raise ValueError("unexpected EOF in chunked body")
                size_str = line.split(b";", 1)[0].strip()
                try:
                    chunk_len = int(size_str, 16)
                except ValueError as exc:
                    raise ValueError("invalid chunked transfer size") from exc
                if chunk_len < 0 or len(out) + chunk_len > _MAX_BODY_BYTES:
                    raise ValueError("request body too large")
                if chunk_len == 0:
                    # Consume trailing CRLF / trailer headers up to empty line (capped at 16 lines)
                    for _ in range(16):
                        self._apply_deadline_timeout()
                        trailer = self.rfile.readline(1024)
                        if not trailer or trailer in (b"\r\n", b"\n"):
                            break
                    else:
                        raise ValueError("too many chunked trailers")
                    break
                remaining = chunk_len
                while remaining > 0:
                    self._apply_deadline_timeout()
                    part = self.rfile.read(min(remaining, _CHUNK_READ_SIZE))
                    if not part:
                        raise ValueError("truncated chunked body")
                    out.extend(part)
                    remaining -= len(part)
                self._apply_deadline_timeout()
                crlf = self.rfile.readline(4)
                if crlf not in (b"\r\n", b"\n"):
                    raise ValueError("malformed chunked terminator")
            return bytes(out)

        def _read_json(self) -> dict:
            te = str(self.headers.get("Transfer-Encoding") or "").lower()
            if "chunked" in te:
                raw = self._read_chunked_body() or b"{}"
            else:
                clen_raw = self.headers.get("Content-Length")
                if clen_raw is None or not clen_raw.strip():
                    raw = b"{}"
                else:
                    clen = int(clen_raw)
                    if clen < 0 or clen > _MAX_BODY_BYTES:
                        raise ValueError("request body too large")
                    if clen == 0:
                        raw = b"{}"
                    else:
                        buf = bytearray()
                        remaining = clen
                        while remaining > 0:
                            self._apply_deadline_timeout()
                            part = self.rfile.read(min(remaining, _CHUNK_READ_SIZE))
                            if not part:
                                raise ValueError("truncated request body")
                            buf.extend(part)
                            remaining -= len(part)
                        raw = bytes(buf)
            obj = json.loads(raw.decode("utf-8"))
            if not isinstance(obj, dict):
                raise ValueError("expected JSON object")
            return obj

        def do_GET(self) -> None:
            path = _normalize_req_path(self.path)
            try:
                if path in ("/", "/index.html"):
                    self._send_index_html()
                    return
                if path.startswith("/api/"):
                    if not self._require_auth():
                        return
                if path == "/api/export":
                    self._send_json(405, {"error": "GET export is disabled; use authenticated POST /api/export"})
                    return
                if path == "/api/status":
                    inm = str(self.headers.get("If-None-Match") or "")
                    etag, raw = _call_in_loop(loop, lambda: app.status_payload(inm))
                    if raw is None:
                        self._send_not_modified(etag)
                    else:
                        gz_status: bytes | None = None
                        if _accepts_gzip(str(self.headers.get("Accept-Encoding") or "")) and len(raw) >= 1024:
                            global _STATUS_GZIP_CACHE
                            with _STATUS_GZIP_LOCK:
                                cached_st = _STATUS_GZIP_CACHE
                                if cached_st is not None and cached_st[0] == etag:
                                    gz_status = cached_st[1]
                            if gz_status is None:
                                comp = gzip.compress(raw, compresslevel=5)
                                if len(comp) < len(raw):
                                    gz_status = comp
                                    with _STATUS_GZIP_LOCK:
                                        _STATUS_GZIP_CACHE = (etag, comp)
                        self._send_bytes(
                            200,
                            "application/json; charset=utf-8",
                            raw,
                            gzip_bytes=gz_status,
                            etag=etag,
                            cache_control="no-cache",
                        )
                    return
                if path == "/api/events":
                    handle_sse_stream(
                        self,
                        app,
                        loop,
                        call_in_loop=_call_in_loop,
                        run_coro_sync=_run_coro_sync,
                        send_json_error=self._send_json,
                    )
                    return
                if path == "/api/discover/esphome":
                    devices = app.discover_esphome(timeout=1.8)
                    self._send_json(200, {"devices": devices})
                    return
                if path == "/api/deploy/xiaomi_mesh_adv.zip":
                    qs = parse_qs(urlparse(self.path).query)
                    params = {k: vals[0] for k, vals in qs.items() if vals}
                    zip_bytes = self._build_adv_zip(params, allow_secrets=False)
                    self._send_bytes(
                        200,
                        "application/zip",
                        zip_bytes,
                        compress=False,
                        extra_headers={"Content-Disposition": 'attachment; filename="xiaomi_mesh_adv.zip"'},
                    )
                    return
                self._send_json(404, {"error": "not found"})
            except (BrokenPipeError, ConnectionResetError, ConnectionAbortedError):
                self.close_connection = True
            except Exception as exc:
                _LOGGER.debug("GET %s error: %s", path, exc)
                self._send_json(500, {"error": str(exc)})

        @staticmethod
        def _build_adv_zip(params: dict[str, Any], *, allow_secrets: bool) -> bytes:
            node_name = str(params.get("node_name") or "xiaomi-mesh-adv-proxy") or "xiaomi-mesh-adv-proxy"
            yaml_content = ""
            if _parse_bool(params.get("include_yaml"), default=allow_secrets):
                yaml_res = deploy_gen.generate_esphome_adv_yaml(
                    board_profile=str(params.get("board_profile") or "esp32dev"),
                    node_name=node_name,
                    friendly_name=str(params.get("friendly_name") or "Xiaomi Mesh ADV Proxy"),
                    mode=str(params.get("mode") or "full"),
                    source_mode=str(params.get("source_mode") or "local"),
                    api_syntax=str(params.get("api_syntax") or "actions"),
                    wifi_ssid=str(params.get("wifi_ssid") or ""),
                    wifi_password=str(params.get("wifi_password") or "") if allow_secrets else "",
                    api_key=str(params.get("api_key") or "") if allow_secrets else "",
                    ota_password=str(params.get("ota_password") or "") if allow_secrets else "",
                    tx_duration_ms=_parse_int_field(params.get("tx_duration_ms"), 120),
                    repeat_count=_parse_int_field(params.get("repeat_count"), 1),
                    active_scan=_parse_bool(params.get("active_scan", True), default=True),
                )
                yaml_content = str(yaml_res.get("yaml") or "")
            return deploy_gen.build_offline_component_zip(
                yaml_content=yaml_content,
                node_name=node_name,
            )

        def do_POST(self) -> None:
            if not self._check_mutation_security():
                return
            path = _normalize_req_path(self.path)
            if path == "/api/auth/session":
                try:
                    body = self._read_json()
                    tok = str(body.get("token") or "").strip() or self._extract_presented_token()
                    if not tok or not hmac.compare_digest(tok, self.server.auth_token):  # type: ignore[attr-defined]
                        self._send_json(401, {"error": "invalid credentials"})
                        return
                    sess_id = self.server.create_session()  # type: ignore[attr-defined]
                    self._send_json(
                        200,
                        {"ok": True},
                        extra_headers={
                            "Set-Cookie": f"{_SESSION_COOKIE_NAME}={sess_id}; Path=/; HttpOnly; SameSite=Strict"
                        },
                    )
                except (TimeoutError, socket.timeout):
                    self.close_connection = True
                    self._send_json(408, {"error": "request timeout"})
                except (BrokenPipeError, ConnectionResetError, ConnectionAbortedError):
                    self.close_connection = True
                except Exception as exc:
                    self._send_json(400, {"error": str(exc)})
                return
            if path.startswith("/api/") and not self._require_auth():
                return
            try:
                body = self._read_json()
                if path == "/api/proxies":
                    def _upsert_proxy() -> dict:
                        return app.store.upsert_proxy(
                            str(body.get("host") or ""),
                            _parse_int_field(body.get("port"), 6053) or 6053,
                            noise_psk=str(body.get("noise_psk") or ""),
                            name=str(body.get("name") or ""),
                            enabled=bool(body.get("enabled", True)),
                            room=str(body["room"]) if "room" in body else None,
                        )

                    entry = _call_in_loop(loop, _upsert_proxy)
                    _run_coro_sync(loop, app.reload_proxies())
                    self._send_json(
                        200,
                        {"ok": True, "host": entry["host"], "port": entry["port"], "room": entry.get("room", "")},
                    )
                    return
                if path == "/api/discovery/options":
                    def _update_disc_opts() -> dict:
                        opts = app.store.set_discovery_options(
                            auto_assign_room=(
                                _parse_bool(body["auto_assign_room"])
                                if "auto_assign_room" in body
                                else None
                            ),
                            auto_discover_ble=(
                                _parse_bool(body["auto_discover_ble"])
                                if "auto_discover_ble" in body
                                else None
                            ),
                            auto_self_heal=(
                                _parse_bool(body["auto_self_heal"])
                                if "auto_self_heal" in body
                                else None
                            ),
                        )
                        if opts.get("auto_self_heal"):
                            app._ensure_self_heal_watchdog()
                        assigned = 0
                        if _parse_bool(body.get("run_assign", False), default=False):
                            assigned = app.auto_assign_rooms()
                        app.bump_rev()
                        return {"ok": True, **opts, "assigned_rooms": assigned}

                    self._send_json(200, _call_in_loop(loop, _update_disc_opts))
                    return
                if path == "/api/mesh/self-heal":
                    heal_res = _invoke_app_method(
                        loop,
                        app.async_run_self_heal,
                        target_mac=str(body.get("mac") or ""),
                        pb_gatt=_parse_bool(body.get("pb_gatt", False), default=False),
                        force=True,
                        timeout=25.0,
                    )
                    self._send_json(200, dict(heal_res))
                    return
                if path == "/api/mesh/gateways":
                    gw_entry = _call_in_loop(
                        loop,
                        lambda: app.upsert_mesh_gateway(
                            str(body.get("ip") or body.get("host") or ""),
                            str(body.get("token") or ""),
                            name=str(body.get("name") or ""),
                            did=str(body.get("did") or ""),
                            model=str(body.get("model") or ""),
                            enabled=_parse_bool(body.get("enabled", True), default=True),
                        ),
                    )
                    self._send_json(200, {"ok": True, "gateway": gw_entry})
                    return
                if path == "/api/proxies/test-tx":
                    proxy_key = str(body.get("proxy_key") or "").strip()
                    target_did = str(body.get("target_did") or "").strip()
                    test_fn = getattr(app, "run_proxy_tx_test", None)
                    if callable(test_fn):
                        res = _invoke_app_method(loop, test_fn, proxy_key=proxy_key, target_did=target_did, timeout=20.0)
                    else:
                        res = _run_coro_sync(
                            loop,
                            app.pool.run_tx_self_test(proxy_key=proxy_key, target_did=target_did),
                            timeout=20.0,
                        )
                    self._send_json(200, dict(res))
                    return
                if path == "/api/deploy/esphome-yaml":
                    res = deploy_gen.generate_esphome_adv_yaml(
                        board_profile=str(body.get("board_profile") or "esp32dev"),
                        node_name=str(body.get("node_name") or "xiaomi-mesh-adv-proxy"),
                        friendly_name=str(body.get("friendly_name") or "Xiaomi Mesh ADV Proxy"),
                        mode=str(body.get("mode") or "full"),
                        source_mode=str(body.get("source_mode") or "github"),
                        api_syntax=str(body.get("api_syntax") or "actions"),
                        wifi_ssid=str(body.get("wifi_ssid") or ""),
                        wifi_password=str(body.get("wifi_password") or ""),
                        api_key=str(body.get("api_key") or ""),
                        ota_password=str(body.get("ota_password") or ""),
                        tx_duration_ms=_parse_int_field(body.get("tx_duration_ms"), 120),
                        repeat_count=_parse_int_field(body.get("repeat_count"), 1),
                        active_scan=_parse_bool(body.get("active_scan", True), default=True),
                    )
                    self._send_json(200, res)
                    return
                if path == "/api/deploy/docker-proxy":
                    res = deploy_gen.generate_docker_proxy_compose(
                        proxy_name=str(body.get("proxy_name") or "N1-BLE-Proxy"),
                        adapter=str(body.get("adapter") or "hci0"),
                        port=_parse_int_field(body.get("port"), 6053),
                        psk=str(body.get("psk") or ""),
                        tx_duration_ms=_parse_int_field(body.get("tx_duration_ms"), 120),
                        image=str(body.get("image") or "ghcr.io/elvin-li/esphome-xiaomi-mesh:ble"),
                    )
                    self._send_json(200, res)
                    return
                if path == "/api/deploy/xiaomi_mesh_adv.zip":
                    zip_bytes = self._build_adv_zip(body, allow_secrets=True)
                    self._send_bytes(
                        200,
                        "application/zip",
                        zip_bytes,
                        compress=False,
                        extra_headers={"Content-Disposition": 'attachment; filename="xiaomi_mesh_adv.zip"'},
                    )
                    return
                if path == "/api/devices/batch-save":
                    raw_mesh = body.get("mesh_dids")
                    raw_mb = body.get("mibeacon_macs")
                    mesh_dids = [str(x).strip() for x in raw_mesh if str(x).strip()] if isinstance(raw_mesh, list) else []
                    mibeacon_macs = [str(x).strip() for x in raw_mb if str(x).strip()] if isinstance(raw_mb, list) else []
                    batch_fn = getattr(app, "batch_save_discovered", None)
                    if not callable(batch_fn):
                        raise ValueError("batch_save_discovered is not available")
                    res = _invoke_app_method(
                        loop,
                        batch_fn,
                        mesh_dids=mesh_dids,
                        mibeacon_macs=mibeacon_macs,
                        timeout=20.0,
                    )
                    self._send_json(200, {"ok": True, **dict(res)})
                    return
                if path == "/api/local_ble":
                    enabled = _parse_bool(body.get("enabled", True), default=True)
                    adapter = str(body.get("adapter") or "").strip()
                    lb_state = _run_coro_sync(
                        loop,
                        app.apply_local_ble_config(enabled=enabled, adapter=adapter, persist=True),
                        timeout=12.0,
                    )
                    self._send_json(200, {"ok": True, "local_ble": lb_state})
                    return
                if path == "/api/cloud/qr/start":
                    region = str(body.get("region") or "cn").strip().lower()
                    home_id = str(body.get("home_id") or "").strip()
                    res = _run_coro_sync(
                        loop,
                        app.start_cloud_qr(region, home_id=home_id or None),
                        timeout=20.0,
                    )
                    self._send_json(200, {"ok": True, **res})
                    return
                if path == "/api/cloud/qr/poll":
                    fid = str(body.get("flow_id") or "").strip()
                    res = _run_coro_sync(loop, app.poll_cloud_qr(fid, poll_timeout=2.5), timeout=30.0)
                    self._send_json(200, {"ok": True, **res})
                    return
                if path == "/api/cloud/qr/cancel":
                    fid = str(body.get("flow_id") or "").strip()
                    if fid:
                        app.cloud_qr.cancel_session(fid)
                    self._send_json(200, {"ok": True})
                    return
                if path == "/api/mesh/keys":
                    def _update_keys() -> dict:
                        cur = dict(app.store.config["mesh"])
                        nk = str(body.get("net_key") or "").strip() or str(cur.get("net_key") or "")
                        ak = str(body.get("app_key") or "").strip() or str(cur.get("app_key") or "")
                        if not nk or not ak:
                            raise ValueError("net_key 和 app_key 均不能为空")
                        iv = _parse_int_field(body.get("iv_index"), _parse_int_field(cur.get("iv_index"), 0))
                        uni_raw = body.get("unicast_address", cur.get("unicast_address", 1))
                        uni = parse_address(uni_raw)
                        app.store.import_bundle({"net_key": nk, "app_key": ak, "iv_index": iv, "unicast_address": uni})
                        ok = app.reload_mesh_config(force_mqtt=True)
                        if not ok:
                            raise ValueError(app.mesh.last_error or "invalid mesh keys")
                        return {"ok": True, "network_id": app.mesh.network_id.hex()}

                    self._send_json(200, _call_in_loop(loop, _update_keys))
                    return
                if path == "/api/mesh/rotate-addr":
                    def _rotate() -> dict:
                        new_addr = app.store.rotate_controller_address(
                            body.get("unicast_address"),
                            extra_used=set(app.mesh.addr_to_dev.keys()),
                        )
                        app.reload_mesh_config()
                        return {
                            "ok": True,
                            "unicast_address": new_addr,
                            "unicast_address_hex": f"0x{new_addr:04X}",
                            "seq": app.mesh.seq,
                        }

                    self._send_json(200, _call_in_loop(loop, _rotate))
                    return
                if path == "/api/mesh/generate":
                    force = bool(body.get("force", False))

                    def _gen() -> dict:
                        keys = app.store.generate_offline_mesh(force=force)
                        app.reload_mesh_config(force_mqtt=True)
                        return {
                            "ok": True,
                            "backed_up": True,
                            "network_id": app.mesh.network_id.hex(),
                            "net_key": keys["net_key"],
                            "app_key": keys["app_key"],
                            "iv_index": keys["iv_index"],
                            "unicast_address": keys["unicast_address"],
                        }

                    self._send_json(200, _call_in_loop(loop, _gen))
                    return
                if path == "/api/export":
                    inc = bool(body.get("include_secrets", False))
                    bundle = _call_in_loop(loop, lambda: app.store.export_bundle(include_secrets=inc))
                    self._send_json(200, {"ok": True, "bundle": bundle})
                    return
                if path == "/api/import":
                    def _do_import() -> list[str]:
                        parsed = app.store.import_bundle(body)
                        app.reload_mesh_config(force_mqtt=True)
                        return list(parsed.keys())

                    imported = _call_in_loop(loop, _do_import)
                    self._send_json(200, {"ok": True, "imported": imported})
                    return
                if path == "/api/mesh/devices":
                    def _upsert_dev() -> dict:
                        rec = app.store.upsert_mesh_device(body)
                        app.reload_mesh_config(force_mqtt=True)
                        safe_rec = {k: v for k, v in rec.items() if k != "dev_key"}
                        safe_rec["has_dev_key"] = bool(rec.get("dev_key"))
                        safe_rec["is_group"] = is_group_address(int(rec.get("pri_address") or 0))
                        return safe_rec

                    self._send_json(200, {"ok": True, "device": _call_in_loop(loop, _upsert_dev)})
                    return
                if path == "/api/mesh/control":
                    did = str(body.get("did") or "").strip()
                    siid = _parse_int_field(body.get("siid"), 2)
                    piid = _parse_int_field(body.get("piid"), 1)
                    raw_val = body.get("value")

                    def _resolve_ctrl_val() -> object:
                        val_out = raw_val
                        dev_ctrl = app.mesh.devices_by_did.get(did)
                        if (
                            dev_ctrl is not None
                            and dev_ctrl.spec is not None
                            and isinstance(val_out, (int, float))
                            and not isinstance(val_out, bool)
                        ):
                            sprop = dev_ctrl.spec.get_property(siid, piid)
                            if sprop is not None and sprop.entity_kind == "number" and sprop.scale != 1.0:
                                val_out = sprop.to_wire_value(float(val_out))
                        return val_out

                    val = _call_in_loop(loop, _resolve_ctrl_val)
                    res = _run_coro_sync(loop, app.send_mesh_property_detailed(did, siid, piid, val))
                    self._send_json(200, {"ok": True, **res})
                    return
                if path == "/api/mesh/group":
                    raw_gaddr = body.get("group_address")
                    if raw_gaddr is None:
                        raw_gaddr = body.get("group_addr")
                    if raw_gaddr is None:
                        raw_gaddr = body.get("address")
                    if raw_gaddr is None or (isinstance(raw_gaddr, str) and not raw_gaddr.strip()):
                        raise ValueError("group_address is required (0xC000..0xFEFF)")
                    group_addr = parse_address(raw_gaddr)
                    siid = _parse_int_field(body.get("siid"), 2)
                    piid = _parse_int_field(body.get("piid"), 1)
                    val = body.get("value", True)
                    raw_props = body.get("props")
                    props: list[tuple[int, int, object]] | None = None
                    if isinstance(raw_props, list):
                        props = [
                            (_parse_int_field(item[0], 0), _parse_int_field(item[1], 0), item[2])
                            for item in raw_props
                            if isinstance(item, (list, tuple)) and len(item) >= 3
                        ]
                    onoff_raw = body.get("onoff") if "onoff" in body else body.get("on")
                    onoff: bool | None = None
                    if onoff_raw is not None:
                        if isinstance(onoff_raw, bool):
                            onoff = onoff_raw
                        elif isinstance(onoff_raw, str):
                            s_on = onoff_raw.strip().lower()
                            if s_on in ("true", "1", "on", "yes"):
                                onoff = True
                            elif s_on in ("false", "0", "off", "no"):
                                onoff = False
                            else:
                                raise ValueError(f"invalid boolean value for on/onoff: {onoff_raw!r}")
                        else:
                            onoff = bool(onoff_raw)
                    raw_bri = body.get("brightness_pct")
                    bri_pct = None if raw_bri is None or isinstance(raw_bri, bool) else _parse_int_field(raw_bri, 0)
                    raw_ct = body.get("color_temp_k")
                    ct_k = None if raw_ct is None or isinstance(raw_ct, bool) else _parse_int_field(raw_ct, 0)
                    raw_rgb = body.get("rgb_color")
                    rgb_color: tuple[int, int, int] | None = None
                    if raw_rgb is not None:
                        if isinstance(raw_rgb, str):
                            hex_s = raw_rgb.strip().lstrip("#")
                            if len(hex_s) != 6:
                                raise ValueError("rgb_color hex string must be #RRGGBB")
                            rgb_color = (int(hex_s[0:2], 16), int(hex_s[2:4], 16), int(hex_s[4:6], 16))
                        elif isinstance(raw_rgb, (list, tuple)) and len(raw_rgb) == 3:
                            vals = []
                            for ch in raw_rgb:
                                if isinstance(ch, bool):
                                    raise ValueError("rgb_color channels must be integers 0..255")
                                iv = int(ch)
                                if not (0 <= iv <= 255):
                                    raise ValueError("rgb_color channels must be in 0..255")
                                vals.append(iv)
                            rgb_color = (vals[0], vals[1], vals[2])
                        else:
                            raise ValueError("rgb_color must be [r, g, b] or #RRGGBB")
                    res = _run_coro_sync(
                        loop,
                        app.async_send_group_command(
                            group_addr,
                            siid=siid,
                            piid=piid,
                            value=val,
                            props=props,
                            onoff=onoff,
                            brightness_pct=bri_pct,
                            color_temp_k=ct_k,
                            rgb_color=rgb_color,
                        ),
                    )
                    self._send_json(200, {"ok": True, **res})
                    return
                if path == "/api/mesh/learn/start":
                    dur = float(body.get("duration_s", 45.0))
                    tdid = str(body.get("target_did") or "")
                    learn = _call_in_loop(loop, lambda: app.start_learn_mode(duration_s=dur, target_did=tdid))
                    self._send_json(200, {"ok": True, "learn": learn})
                    return
                if path == "/api/mesh/learn/stop":
                    learn = _call_in_loop(loop, app.stop_learn_mode)
                    self._send_json(200, {"ok": True, "learn": learn})
                    return
                if path == "/api/mesh/spec/sync":
                    cnt = _run_coro_sync(loop, app.sync_missing_specs(), timeout=30.0)
                    self._send_json(200, {"ok": True, "resolved": int(cnt)})
                    return
                if path == "/api/mesh/query":
                    did = str(body.get("did") or "").strip()
                    if did:
                        ok = _run_coro_sync(loop, app.query_device_state(did))
                        self._send_json(200, {"ok": True, "queried": 1 if ok else 0})
                    else:
                        cnt = _run_coro_sync(loop, app.query_all_devices(), timeout=20.0)
                        self._send_json(200, {"ok": True, "queried": int(cnt)})
                    return
                if path == "/api/mesh/provision":
                    res = _run_coro_sync(
                        loop,
                        app.provision_sig_device(
                            str(body.get("mac") or ""),
                            name=str(body.get("name") or ""),
                            pri_address=body.get("pri_address"),
                            category=str(body.get("category") or "switch"),
                            proxy_key=str(body.get("proxy_key") or ""),
                            auto_configure=bool(body.get("auto_configure", True)),
                        ),
                        timeout=45.0,
                    )
                    self._send_json(200, res)
                    return
                if path == "/api/mesh/configure":
                    did = str(body.get("did") or "").strip()
                    res = _run_coro_sync(loop, app.configure_device_models(did), timeout=30.0)
                    self._send_json(200, res)
                    return
                if path == "/api/mibeacon/devices":
                    def _upsert_mb() -> dict:
                        res = app.store.upsert_mibeacon_device(
                            str(body.get("mac") or ""),
                            name=str(body.get("name") or ""),
                            beaconkey=str(body.get("beaconkey") or ""),
                            model=str(body.get("model") or ""),
                            room=str(body["room"]) if "room" in body else None,
                        )
                        if "room" in body:
                            app._republish_all_mqtt()
                        app.bump_rev()
                        return res

                    rec = _call_in_loop(loop, _upsert_mb)
                    self._send_json(200, {"ok": True, "mac": rec["mac"], "room": rec.get("room", "")})
                    return
                if path == "/api/mqtt":
                    _call_in_loop(loop, lambda: app.update_mqtt_config(body))
                    self._send_json(200, {"ok": True})
                    return
                self._send_json(404, {"error": "not found"})
            except (TimeoutError, socket.timeout):
                self.close_connection = True
                self._send_json(408, {"error": "request timeout"})
            except (BrokenPipeError, ConnectionResetError, ConnectionAbortedError):
                self.close_connection = True
            except Exception as exc:
                self._send_json(400, {"error": str(exc)})

        def do_DELETE(self) -> None:
            if not self._check_mutation_security():
                return
            path = _normalize_req_path(self.path)
            if path.startswith("/api/") and not self._require_auth():
                return
            try:
                body = self._read_json()
                if path == "/api/proxies":
                    _call_in_loop(
                        loop,
                        lambda: app.store.remove_proxy(
                            str(body.get("host") or ""),
                            _parse_int_field(body.get("port"), 6053) or 6053,
                        ),
                    )
                    _run_coro_sync(loop, app.reload_proxies())
                    self._send_json(200, {"ok": True})
                    return
                if path == "/api/mesh/devices":
                    did = str(body.get("did") or "").strip()

                    def _del_mesh() -> None:
                        dev_obj = app.mesh.devices_by_did.get(did)
                        dev_mac = dev_obj.mac if dev_obj is not None else ""
                        app.mqtt.unregister_mesh_device(did)
                        app.self_healer.forget_device(did=did, mac=dev_mac)
                        app._unreachable_dids.discard(did)
                        app._cmd_verifier.cancel(did)
                        app._last_tx_meta.pop(did, None)
                        app.store.remove_mesh_device(did)
                        app.mesh.remove_device(did)
                        app._save_mesh_state(fsync=False)
                        app.reload_mesh_config()

                    _call_in_loop(loop, _del_mesh)
                    self._send_json(200, {"ok": True})
                    return
                if path == "/api/mibeacon/devices":
                    raw_mac = str(body.get("mac") or "")

                    def _del_mb() -> None:
                        norm = normalize_mac(raw_mac)
                        if norm:
                            existing = app.store.mibeacon_keys_by_mac().get(norm)
                            did = str(existing.get("did")) if existing and existing.get("did") else f"ble_{norm.replace(':', '').lower()}"
                            app.mqtt.unregister_mibeacon_device(did)
                            app.discard_mibeacon_state(norm)
                        app.store.remove_mibeacon_device(raw_mac)
                        if norm:
                            app.store.suppress_mibeacon_mac(norm)
                        app.bump_rev()

                    _call_in_loop(loop, _del_mb)
                    self._send_json(200, {"ok": True})
                    return
                if path == "/api/mesh/gateways":
                    key = str(body.get("ip") or body.get("did") or "").strip()
                    removed = _call_in_loop(loop, lambda: app.remove_mesh_gateway(key))
                    self._send_json(200, {"ok": True, "removed": bool(removed)})
                    return
                self._send_json(404, {"error": "not found"})
            except (TimeoutError, socket.timeout):
                self.close_connection = True
                self._send_json(408, {"error": "request timeout"})
            except (BrokenPipeError, ConnectionResetError, ConnectionAbortedError):
                self.close_connection = True
            except Exception as exc:
                self._send_json(400, {"error": str(exc)})

    server = _BoundedThreadingHTTPServer(
        (host, port),
        Handler,
        max_workers=max_workers,
        max_per_peer=max_per_peer,
        request_timeout=eff_req_timeout,
        auth_token=eff_token,
        auth_token_path=eff_token_path,
        trusted_proxies=eff_trusted_proxies,
        allow_lan=eff_allow_lan,
    )
    server.daemon_threads = True
    server._sse_shutdown_evt = threading.Event()  # type: ignore[attr-defined]
    return server


def start_web_thread(server: ThreadingHTTPServer) -> threading.Thread:
    t = threading.Thread(target=server.serve_forever, name="web-ui", daemon=True)
    t.start()
    return t
