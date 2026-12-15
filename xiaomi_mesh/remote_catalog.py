"""O(1) on-demand fallback lookup against public ``elvin-li/miot-catalog`` shards."""

from __future__ import annotations

import hashlib
import json
import time
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any

CATALOG_REPO = "elvin-li/miot-catalog"
SHARD_URLS = (
    f"https://raw.githubusercontent.com/{CATALOG_REPO}/main/dist/v1/shards/{{bucket}}.json",
    f"https://cdn.jsdelivr.net/gh/{CATALOG_REPO}@main/dist/v1/shards/{{bucket}}.json",
)
_MAX_SHARD_BYTES = 512 * 1024
_DEFAULT_TTL_S = 86_400.0


def shard_bucket(model: str) -> str:
    return hashlib.sha256(model.strip().lower().encode("utf-8")).hexdigest()[:2]


def community_catalog_pr_url(model: str = "", urn: str = "") -> str:
    params = {"template": "device_adaptation.yml"}
    if model:
        params["model"] = model
    if urn:
        params["urn"] = urn
    return f"https://github.com/{CATALOG_REPO}/issues/new?{urllib.parse.urlencode(params)}"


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
                shard_doc = json.loads(cache_file.read_text(encoding="utf-8"))
        except Exception:
            shard_doc = None

    if shard_doc is None:
        for tpl in SHARD_URLS:
            url = tpl.format(bucket=bucket)
            try:
                req = urllib.request.Request(
                    url, headers={"User-Agent": "esphome-xiaomi-mesh/remote-catalog"}
                )
                with urllib.request.urlopen(req, timeout=timeout) as resp:
                    if resp.status != 200:
                        continue
                    raw = resp.read(_MAX_SHARD_BYTES + 1)
                    if len(raw) > _MAX_SHARD_BYTES:
                        continue
                parsed = json.loads(raw.decode("utf-8"))
                if isinstance(parsed, dict) and isinstance(parsed.get("models"), dict):
                    shard_doc = parsed
                    if cache_file is not None:
                        cache_file.parent.mkdir(parents=True, exist_ok=True)
                        cache_file.write_bytes(raw)
                    break
            except Exception:
                continue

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

    dt_name = str(entry.get("dt") or "")
    profiles = shard_doc.get("profiles") or {}
    profile = profiles.get(dt_name) if dt_name else None
    return {
        "model": m_low,
        **entry,
        "profile": profile,
        "pr_url": community_catalog_pr_url(m_low, str(entry.get("urn") or "")),
    }
