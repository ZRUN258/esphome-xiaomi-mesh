"""Proximity-based room normalization and nearest-room inference (backed by Rust)."""
from __future__ import annotations

import math
from collections.abc import Iterable, Mapping
from dataclasses import dataclass

try:
    from ._native_loader import load_native
except ImportError:
    from ..core._native_loader import load_native

_NATIVE = load_native()
_NORMALIZE_PROXY_KEY = _NATIVE.normalize_proxy_key
_NORMALIZE_ROOM_KEY = _NATIVE.normalize_room_key
_CANONICALIZE_ROOM_NAME = _NATIVE.canonicalize_room_name
_INFER_PROXY_ROOM_FROM_PEERS = _NATIVE.infer_proxy_room_from_peers
_INFER_NEAREST_ROOM = _NATIVE.infer_nearest_room

__all__ = [
    "PeerRoomSample",
    "canonicalize_room_name",
    "infer_nearest_room",
    "infer_proxy_room_from_peers",
    "normalize_proxy_key",
    "normalize_room_key",
]


@dataclass(frozen=True, slots=True)
class PeerRoomSample:
    """Room and per-proxy EWMA RSSI vector for an already-placed peer device."""

    key: str
    room: str
    proxy_rssi: Mapping[str, float]


def _serialize_scores(scores: Mapping[str, float] | None) -> list[tuple[str, float]]:
    out: list[tuple[str, float]] = []
    if not scores:
        return out
    for k, raw_v in scores.items():
        if isinstance(raw_v, bool):
            continue
        ks = str(k or "").strip()
        if not ks:
            continue
        try:
            v = float(raw_v)
        except (TypeError, ValueError):
            continue
        if math.isfinite(v):
            out.append((ks, v))
    return out


def _serialize_peers(peers: Iterable[PeerRoomSample]) -> list[tuple[str, str, list[tuple[str, float]]]]:
    out: list[tuple[str, str, list[tuple[str, float]]]] = []
    for p in peers:
        sc = _serialize_scores(p.proxy_rssi)
        if p.room and sc:
            out.append((str(p.key or ""), str(p.room), sc))
    return out


def normalize_proxy_key(raw: str) -> str:
    return _NORMALIZE_PROXY_KEY(str(raw or ""))


def normalize_room_key(name: str) -> str:
    return _NORMALIZE_ROOM_KEY(str(name or ""))


def canonicalize_room_name(candidate: str, known_rooms: Iterable[str] = ()) -> str:
    return _CANONICALIZE_ROOM_NAME(
        str(candidate or ""), [str(r or "") for r in known_rooms]
    )


def infer_proxy_room_from_peers(
    proxy_aliases: Iterable[str] | str,
    peers: Iterable[PeerRoomSample],
    *,
    forward_hits: Iterable[tuple[str, float]] = (),
    known_rooms: Iterable[str] = (),
) -> tuple[str, str] | None:
    if not proxy_aliases or isinstance(proxy_aliases, (bytes, bytearray)):
        return None
    raw_aliases = [proxy_aliases] if isinstance(proxy_aliases, str) else [str(a or "") for a in proxy_aliases]
    fwd: list[tuple[str, float]] = []
    for room, raw_r in forward_hits:
        if isinstance(raw_r, bool):
            continue
        try:
            fr = float(raw_r)
        except (TypeError, ValueError):
            continue
        if math.isfinite(fr):
            fwd.append((str(room or ""), fr))
    return _INFER_PROXY_ROOM_FROM_PEERS(
        raw_aliases,
        _serialize_peers(peers),
        fwd,
        [str(r or "") for r in known_rooms],
    )


def infer_nearest_room(
    *,
    target_key: str = "",
    proxy_scores: Mapping[str, float],
    proxy_rooms: Mapping[str, str] | None = None,
    peers: Iterable[PeerRoomSample] = (),
    known_rooms: Iterable[str] = (),
) -> tuple[str, str] | None:
    sc = _serialize_scores(proxy_scores)
    if not sc:
        return None
    p_rooms = [(str(k), str(v)) for k, v in (proxy_rooms or {}).items()]
    return _INFER_NEAREST_ROOM(
        str(target_key or ""),
        sc,
        p_rooms,
        _serialize_peers(peers),
        [str(r or "") for r in known_rooms],
    )
