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
