"""Proximity-based room normalization and nearest-room inference for BLE & BLE Mesh devices."""
from __future__ import annotations

import math
import re
from collections.abc import Iterable, Mapping
from dataclasses import dataclass

_NORM_ROOM_RE = re.compile(r"[\s_\-·・/\\()（）]+")
_MAC_PLAIN_RE = re.compile(r"^(?:[0-9a-fA-F]{2}[:-]?){5}[0-9a-fA-F]{2}$")
_PRESERVE_SHI_SUFFIXES: tuple[str, ...] = ("浴室", "画室", "琴室", "茶室", "暗室")
_PROXY_MIN_VOTE_RSSI = -88.0

__all__ = [
    "PeerRoomSample",
    "canonicalize_room_name",
    "infer_nearest_room",
    "infer_proxy_room_from_peers",
    "normalize_proxy_key",
    "normalize_room_key",
]


def normalize_proxy_key(raw: str) -> str:
    """Normalize proxy/source IDs (`AA-BB-CC-DD-EE-FF` -> `AA:BB:CC:DD:EE:FF`, host:port lowercase)."""
    s = str(raw or "").strip()
    if not s:
        return ""
    if _MAC_PLAIN_RE.fullmatch(s):
        hex12 = s.replace(":", "").replace("-", "").upper()
        return ":".join(hex12[i : i + 2] for i in range(0, 12, 2))
    return s.lower()


def normalize_room_key(name: str) -> str:
    """Return a normalized comparison key for matching equivalent room names."""
    s = _NORM_ROOM_RE.sub("", str(name or "").strip().casefold())
    for suffix in ("房间", "room"):
        if len(s) > len(suffix) and s.endswith(suffix):
            s = s[: -len(suffix)]
            break
    if len(s) >= 3 and s.endswith("室") and not s.endswith(_PRESERVE_SHI_SUFFIXES):
        s = s[:-1]
    return s


def canonicalize_room_name(candidate: str, known_rooms: Iterable[str] = ()) -> str:
    """Match *candidate* to an existing room in *known_rooms* when equivalent."""
    cand = str(candidate or "").strip()[:64]
    if not cand:
        return ""
    rooms = [str(r or "").strip()[:64] for r in known_rooms if str(r or "").strip()]
    cand_cf = cand.casefold()
    for rname in rooms:
        if rname.casefold() == cand_cf:
            return rname
    cand_key = normalize_room_key(cand)
    if cand_key:
        for rname in rooms:
            if normalize_room_key(rname) == cand_key:
                return rname
    return cand


@dataclass(frozen=True, slots=True)
class PeerRoomSample:
    """Room and per-proxy EWMA RSSI vector for an already-placed peer device."""

    key: str
    room: str
    proxy_rssi: Mapping[str, float]


def _best_proxy_hit(scores: Mapping[str, float]) -> tuple[str, float] | None:
    best_k = ""
    best_v = -999.0
    found = False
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
        if not math.isfinite(v):
            continue
        if not found or v > best_v:
            best_k = ks
            best_v = v
            found = True
    return (best_k, best_v) if found else None


def _vote_room_from_peers(
    *,
    target_key: str,
    receiver_key: str,
    target_rssi: float,
    peers: Iterable[PeerRoomSample],
) -> str:
    if target_rssi < _PROXY_MIN_VOTE_RSSI:
        return ""
    norm_recv = normalize_proxy_key(receiver_key)
    votes: dict[str, float] = {}
    for peer in peers:
        if not peer.room or (target_key and peer.key == target_key) or not peer.proxy_rssi:
            continue
        best = _best_proxy_hit(peer.proxy_rssi)
        if best is None or best[1] < _PROXY_MIN_VOTE_RSSI:
            continue
        if best[0] != receiver_key and normalize_proxy_key(best[0]) != norm_recv:
            continue
        weight = 1.0 / (1.0 + abs(best[1] - target_rssi) / 8.0)
        votes[peer.room] = votes.get(peer.room, 0.0) + weight
    if not votes:
        return ""
    return max(votes.items(), key=lambda kv: kv[1])[0]


def infer_proxy_room_from_peers(
    proxy_aliases: Iterable[str] | str,
    peers: Iterable[PeerRoomSample],
    *,
    forward_hits: Iterable[tuple[str, float]] = (),
    known_rooms: Iterable[str] = (),
) -> tuple[str, str] | None:
    """Triangulate an unplaced proxy's room from placed BLE/Mesh peers + optional forward sightings."""
    if not proxy_aliases or isinstance(proxy_aliases, (bytes, bytearray)):
        return None
    raw_aliases = (proxy_aliases,) if isinstance(proxy_aliases, str) else proxy_aliases
    aliases = {a for raw in raw_aliases if (a := normalize_proxy_key(raw))}
    if not aliases:
        return None

    known_list = list(known_rooms)
    canon_display: dict[str, str] = {}

    def _room_key_and_label(raw_room: str) -> tuple[str, str]:
        cleaned = str(raw_room or "").strip()
        if not cleaned:
            return ("", "")
        canon = canonicalize_room_name(cleaned, known_list) or cleaned
        rkey = normalize_room_key(canon)
        if rkey and rkey not in canon_display:
            canon_display[rkey] = canon
        return (rkey, canon_display.get(rkey, canon))

    best_fwd_rkey = ""
    best_fwd_rssi = -999.0
    for f_room, raw_f_rssi in forward_hits:
        rkey, _ = _room_key_and_label(f_room)
        if not rkey or isinstance(raw_f_rssi, bool):
            continue
        try:
            fr = float(raw_f_rssi)
        except (TypeError, ValueError):
            continue
        if math.isfinite(fr) and fr >= _PROXY_MIN_VOTE_RSSI and fr > best_fwd_rssi:
            best_fwd_rkey = rkey
            best_fwd_rssi = fr

    room_scores: dict[str, float] = {}
    room_best_rssi: dict[str, float] = {}
    for peer in peers:
        peer_rkey, _ = _room_key_and_label(peer.room)
        if not peer_rkey or not peer.proxy_rssi:
            continue
        my_rssi: float | None = None
        other_rssi: list[float] = []
        for pk, raw_v in peer.proxy_rssi.items():
            if isinstance(raw_v, bool):
                continue
            try:
                v = float(raw_v)
            except (TypeError, ValueError):
                continue
            if not math.isfinite(v):
                continue
            npk = normalize_proxy_key(pk)
            if npk in aliases:
                if my_rssi is None or v > my_rssi:
                    my_rssi = v
            elif npk not in ("local", "ha_bluetooth") and not npk.startswith("router_ble:"):
                other_rssi.append(v)
        if my_rssi is None or my_rssi < _PROXY_MIN_VOTE_RSSI:
            continue
        w = 10.0 ** ((my_rssi + 90.0) / 15.0)
        if other_rssi:
            max_other = max(other_rssi)
            if my_rssi >= max_other - 1.5:
                w *= 2.5
            elif (max_other - my_rssi) >= 8.0:
                w *= 0.2
        room_scores[peer_rkey] = room_scores.get(peer_rkey, 0.0) + w
        prev_r = room_best_rssi.get(peer_rkey)
        if prev_r is None or my_rssi > prev_r:
            room_best_rssi[peer_rkey] = my_rssi

    chosen_rkey = ""
    chosen_why = ""
    if room_scores:
        ranked = sorted(
            room_scores.items(),
            key=lambda kv: (kv[1], room_best_rssi.get(kv[0], -999.0), kv[0]),
            reverse=True,
        )
        top_rkey, top_score = ranked[0]
        top_best = room_best_rssi.get(top_rkey, -999.0)
        second_score = ranked[1][1] if len(ranked) > 1 else 0.0
        tied = len(ranked) > 1 and math.isclose(top_score, second_score, rel_tol=1e-9, abs_tol=1e-12)
        confident = (not tied) and (
            top_best >= -72.0
            or (len(ranked) == 1 and top_best >= -84.0)
            or (second_score > 0.0 and top_score >= second_score * 1.2 and top_best >= -82.0)
        )
        if confident:
            chosen_rkey = top_rkey
            chosen_why = f"reverse_triangulation ({top_best:.0f} dBm)"

    if best_fwd_rkey:
        if not chosen_rkey or best_fwd_rssi >= room_best_rssi.get(chosen_rkey, -999.0) + 6.0:
            chosen_rkey = best_fwd_rkey
            chosen_why = f"forward_proxy ({best_fwd_rssi:.0f} dBm)"

    if not chosen_rkey:
        return None
    disp = canon_display.get(chosen_rkey, chosen_rkey)
    canon = canonicalize_room_name(disp, known_list)
    return (canon or disp), chosen_why


def infer_nearest_room(
    *,
    target_key: str = "",
    proxy_scores: Mapping[str, float],
    proxy_rooms: Mapping[str, str] | None = None,
    peers: Iterable[PeerRoomSample] = (),
    known_rooms: Iterable[str] = (),
) -> tuple[str, str] | None:
    """Infer ``(room_name, reason)`` from strongest remote proxy/scanner or RSSI peer vote."""
    if not proxy_scores:
        return None
    remote: dict[str, float] = {}
    local: dict[str, float] = {}
    for raw_k, raw_v in proxy_scores.items():
        if isinstance(raw_v, bool):
            continue
        k = str(raw_k or "").strip()
        if not k:
            continue
        try:
            v = float(raw_v)
        except (TypeError, ValueError):
            continue
        if not math.isfinite(v):
            continue
        if k in ("local", "ha_bluetooth"):
            local[k] = v
        else:
            remote[k] = v

    peer_list = tuple(peers)
    p_rooms = proxy_rooms or {}
    norm_p_rooms: dict[str, str] = {}
    for pk, rname in p_rooms.items():
        rn = str(rname or "").strip()
        if rn:
            norm_p_rooms.setdefault(normalize_proxy_key(pk), rn)
    chosen_room = ""
    chosen_why = ""

    if remote:
        best_p, best_rssi = max(remote.items(), key=lambda kv: kv[1])
        direct_room = str(p_rooms.get(best_p) or norm_p_rooms.get(normalize_proxy_key(best_p)) or "").strip()
        if direct_room:
            chosen_room = direct_room
            chosen_why = f"proxy:{best_p} ({best_rssi:.0f} dBm)"
        else:
            voted = _vote_room_from_peers(
                target_key=target_key,
                receiver_key=best_p,
                target_rssi=best_rssi,
                peers=peer_list,
            )
            if voted:
                chosen_room = voted
                chosen_why = f"nearby@{best_p} ({best_rssi:.0f} dBm)"
    elif local:
        loc_k, loc_rssi = max(local.items(), key=lambda kv: kv[1])
        voted = _vote_room_from_peers(
            target_key=target_key,
            receiver_key=loc_k,
            target_rssi=loc_rssi,
            peers=peer_list,
        )
        if voted:
            chosen_room = voted
            chosen_why = f"nearby@{loc_k} ({loc_rssi:.0f} dBm)"

    if not chosen_room:
        return None
    canon = canonicalize_room_name(chosen_room, known_rooms)
    return (canon or chosen_room), chosen_why
