from __future__ import annotations

import gzip
import hashlib
import json
from pathlib import Path
from unittest.mock import patch

from xiaomi_mesh import remote_catalog


def test_esphome_remote_catalog_o1_shard_and_pr_url(tmp_path: Path) -> None:
    model = "yeelink.light.ceiling22"
    bucket = remote_catalog.shard_bucket(model)
    assert bucket == hashlib.sha256(model.encode()).hexdigest()[:2]
    pr_url = remote_catalog.community_catalog_pr_url(model, "urn:miot-spec-v2:device:light:0000A001:yeelink-ceiling22:1")
    assert "elvin-li/miot-catalog" in pr_url and "yeelink.light.ceiling22" in pr_url

    cache_file = tmp_path / "miot_catalog_shards" / f"{bucket}.json"
    cache_file.parent.mkdir(parents=True, exist_ok=True)
    cache_file.write_text(
        json.dumps(
            {
                "schema_version": 1,
                "bucket": bucket,
                "profiles": {"light": {"homekit": {"primary_service": "Lightbulb"}}},
                "models": {
                    model: {"urn": "urn:miot-spec-v2:device:light:0000A001:yeelink-ceiling22:1", "dt": "light"}
                },
            }
        ),
        encoding="utf-8",
    )
    entry = remote_catalog.fetch_remote_model_entry(model, cache_dir=tmp_path)
    assert entry is not None
    assert entry["urn"] == "urn:miot-spec-v2:device:light:0000A001:yeelink-ceiling22:1"
    assert entry["profile"]["homekit"]["primary_service"] == "Lightbulb"
    assert "elvin-li/miot-catalog" in entry["pr_url"]


def test_esphome_remote_catalog_compact_v2_gzip_and_profiles_cache(tmp_path: Path) -> None:
    model = "090615.light.hylg03"
    bucket = remote_catalog.shard_bucket(model)
    shard_payload = gzip.compress(
        json.dumps(
            {
                "schema_version": 2,
                "bucket": bucket,
                "profiles_url": "dist/v1/profiles.json",
                "p": "urn:miot-spec-v2:device:",
                "models": {
                    model: {"u": "light:0000A001:~:1:0000C802", "v": 1, "flags": ["ble_mesh"]},
                },
            }
        ).encode("utf-8")
    )
    profiles_payload = gzip.compress(
        json.dumps(
            {
                "schema_version": 1,
                "profiles": {
                    "light": {"homekit": {"primary_service": "Lightbulb"}},
                },
            }
        ).encode("utf-8")
    )

    seen_headers: list[dict[str, str]] = []
    calls: list[str] = []

    class _FakeResp:
        def __init__(self, body: bytes) -> None:
            self.status = 200
            self.headers = {"Content-Encoding": "gzip"}
            self._body = body

        def read(self, _limit: int = -1) -> bytes:
            return self._body

        def __enter__(self) -> _FakeResp:
            return self

        def __exit__(self, *_a: object) -> None:
            return None

    def _fake_urlopen(req, timeout=6.0):  # type: ignore[no-untyped-def]
        seen_headers.append(dict(req.headers))
        calls.append(req.full_url)
        if req.full_url.endswith("profiles.json"):
            return _FakeResp(profiles_payload)
        return _FakeResp(shard_payload)

    remote_catalog._PROFILES_MEM_CACHE = None
    with patch("urllib.request.urlopen", side_effect=_fake_urlopen):
        entry = remote_catalog.fetch_remote_model_entry(model, cache_dir=tmp_path)
    assert entry is not None
    assert entry["urn"] == "urn:miot-spec-v2:device:light:0000A001:090615-hylg03:1:0000C802"
    assert entry["dt"] == "light"
    assert entry["profile"]["homekit"]["primary_service"] == "Lightbulb"
    assert any(h.get("Accept-encoding") == "gzip" or h.get("Accept-Encoding") == "gzip" for h in seen_headers)
    assert (tmp_path / "miot_catalog_profiles.json").is_file()
    assert (tmp_path / "miot_catalog_shards" / f"{bucket}.json").is_file()

    # Second lookup uses cached shard + cached profiles without HTTP calls
    with patch("urllib.request.urlopen", side_effect=AssertionError("unexpected HTTP call")):
        entry2 = remote_catalog.fetch_remote_model_entry(model, cache_dir=tmp_path)
    assert entry2 is not None
    assert entry2["urn"] == entry["urn"]
