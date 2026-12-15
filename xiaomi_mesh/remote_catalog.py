"""O(1) on-demand fallback lookup against public ``elvin-li/miot-catalog`` shards."""

from __future__ import annotations

import gzip
import hashlib
import json
import threading
import time
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any

try:
    import orjson as _orjson

    _json_loads = _orjson.loads
except ImportError:  # pragma: no cover
    _json_loads = json.loads

CATALOG_REPO = "elvin-li/miot-catalog"
SHARD_URLS = (
    f"https://raw.githubusercontent.com/{CATALOG_REPO}/main/dist/v1/shards/{{bucket}}.json",
    f"https://cdn.jsdelivr.net/gh/{CATALOG_REPO}@main/dist/v1/shards/{{bucket}}.json",
)
_DEFAULT_PROFILES_REL = "dist/v1/profiles.json"
_MAX_SHARD_BYTES = 512 * 1024
_MAX_PROFILES_BYTES = 1024 * 1024
_DEFAULT_TTL_S = 86_400.0
_DEVICE_URN_PREFIX = "urn:miot-spec-v2:device:"

_PROFILES_LOCK = threading.Lock()
_PROFILES_MEM_CACHE: tuple[float, dict[str, Any]] | None = None


def shard_bucket(model: str) -> str:
    return hashlib.sha256(model.strip().lower().encode("utf-8")).hexdigest()[:2]


def community_catalog_pr_url(model: str = "", urn: str = "") -> str:
    params = {"template": "device_adaptation.yml"}
    if model:
        params["model"] = model
    if urn:
        params["urn"] = urn
    return f"https://github.com/{CATALOG_REPO}/issues/new?{urllib.parse.urlencode(params)}"


def _http_get_json_bytes(
    urls: tuple[str, ...],
    *,
    timeout: float,
    max_bytes: int,
) -> tuple[dict[str, Any], bytes] | None:
    for url in urls:
        try:
            req = urllib.request.Request(
                url,
                headers={
                    "User-Agent": "esphome-xiaomi-mesh/remote-catalog",
                    "Accept-Encoding": "gzip",
                },
            )
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                if resp.status != 200:
                    continue
                raw = resp.read(max_bytes + 1)
                if len(raw) > max_bytes:
                    continue
                enc = str(resp.headers.get("Content-Encoding") or "").lower()
            if "gzip" in enc or raw[:2] == b"\x1f\x8b":
                raw = gzip.decompress(raw)
                if len(raw) > max_bytes * 8:
                    continue
            parsed = _json_loads(raw)
            if isinstance(parsed, dict):
                return parsed, raw
        except Exception:
            continue
    return None


def _expand_compact_urn(raw_u: str, *, prefix: str, model: str) -> str:
    u = raw_u.strip()
    if not u:
        return ""
    if u.startswith("urn:"):
        return u
    parts = u.split(":")
    mp = model.split(".")
    if len(mp) >= 2:
        slug = f"{mp[0]}-{mp[-1]}"
        parts = [slug if p == "~" else p for p in parts]
    eff_prefix = prefix or _DEVICE_URN_PREFIX
    return f"{eff_prefix}{':'.join(parts)}"


def _load_profiles_map(
    profiles_rel: str,
    *,
    cache_dir: Path | None,
    timeout: float,
    ttl_s: float,
) -> dict[str, Any]:
    global _PROFILES_MEM_CACHE
    now = time.time()
    with _PROFILES_LOCK:
        if _PROFILES_MEM_CACHE is not None and (now - _PROFILES_MEM_CACHE[0]) < ttl_s:
            return _PROFILES_MEM_CACHE[1]

    cache_file = (cache_dir / "miot_catalog_profiles.json") if cache_dir else None
    if cache_file is not None and cache_file.exists():
        try:
            age = now - cache_file.stat().st_mtime
            if age < ttl_s:
                parsed = _json_loads(cache_file.read_bytes())
                if isinstance(parsed, dict) and isinstance(parsed.get("profiles"), dict):
                    profs = parsed["profiles"]
                    with _PROFILES_LOCK:
                        _PROFILES_MEM_CACHE = (now, profs)
                    return profs
        except Exception:
            pass

    rel = profiles_rel.strip().lstrip("/")
    if not rel or "://" in rel or ".." in rel.split("/"):
        rel = _DEFAULT_PROFILES_REL
    urls = (
        f"https://raw.githubusercontent.com/{CATALOG_REPO}/main/{rel}",
        f"https://cdn.jsdelivr.net/gh/{CATALOG_REPO}@main/{rel}",
    )
    fetched = _http_get_json_bytes(urls, timeout=timeout, max_bytes=_MAX_PROFILES_BYTES)
    if fetched is not None:
        parsed, raw = fetched
        profs = parsed.get("profiles")
        if isinstance(profs, dict):
            if cache_file is not None:
                cache_file.parent.mkdir(parents=True, exist_ok=True)
                cache_file.write_bytes(raw)
            with _PROFILES_LOCK:
                _PROFILES_MEM_CACHE = (time.time(), profs)
            return profs
    return {}


def fetch_remote_model_entry(
    model: str,
    *,
    cache_dir: Path | None = None,
    timeout: float = 6.0,
    ttl_s: float = _DEFAULT_TTL_S,
) -> dict[str, Any] | None:
    """Resolve *model* in O(1) from a 256-way ``elvin-li/miot-catalog`` static shard."""
    m_low = model.strip().lower()
    if not m_low or "." not in m_low:
        return None
    bucket = shard_bucket(m_low)
    shard_doc: dict[str, Any] | None = None

    cache_file = (cache_dir / "miot_catalog_shards" / f"{bucket}.json") if cache_dir else None
    if cache_file is not None and cache_file.exists():
        try:
            age = time.time() - cache_file.stat().st_mtime
            if age < ttl_s:
                shard_doc = _json_loads(cache_file.read_bytes())
        except Exception:
            shard_doc = None

    if shard_doc is None:
        urls = tuple(tpl.format(bucket=bucket) for tpl in SHARD_URLS)
        fetched = _http_get_json_bytes(urls, timeout=timeout, max_bytes=_MAX_SHARD_BYTES)
        if fetched is not None:
            parsed, raw = fetched
            if isinstance(parsed.get("models"), dict):
                shard_doc = parsed
                if cache_file is not None:
                    cache_file.parent.mkdir(parents=True, exist_ok=True)
                    cache_file.write_bytes(raw)

    if not isinstance(shard_doc, dict):
        return None
    models = shard_doc.get("models") or {}
    entry = models.get(m_low)
    if not isinstance(entry, dict):
        for k, v in models.items():
            if isinstance(k, str) and k.lower() == m_low and isinstance(v, dict):
                entry = v
                break
    if not isinstance(entry, dict):
        return None

    schema_ver = int(shard_doc.get("schema_version") or 1)
    urn = str(entry.get("urn") or "")
    if not urn and "u" in entry:
        prefix = str(shard_doc.get("p") or _DEVICE_URN_PREFIX)
        urn = _expand_compact_urn(str(entry.get("u") or ""), prefix=prefix, model=m_low)

    dt_name = str(entry.get("dt") or "")
    if not dt_name and "u" in entry:
        dt_name = str(entry.get("u") or "").split(":", 1)[0]
    if not dt_name and urn.startswith(_DEVICE_URN_PREFIX):
        parts = urn.split(":")
        if len(parts) > 3:
            dt_name = parts[3]

    profiles = shard_doc.get("profiles")
    if not isinstance(profiles, dict) and schema_ver >= 2 and dt_name:
        profiles = _load_profiles_map(
            str(shard_doc.get("profiles_url") or _DEFAULT_PROFILES_REL),
            cache_dir=cache_dir,
            timeout=timeout,
            ttl_s=ttl_s,
        )
    profile = profiles.get(dt_name) if (isinstance(profiles, dict) and dt_name) else None
    return {
        "model": m_low,
        **entry,
        "urn": urn,
        "dt": dt_name,
        "profile": profile,
        "pr_url": community_catalog_pr_url(m_low, urn),
    }
