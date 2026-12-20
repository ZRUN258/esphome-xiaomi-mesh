"""Unit tests for KeyStore 0600 atomic persistence, JSON import, and secret redaction."""
from __future__ import annotations

import json
import os
import stat
import tempfile
import unittest
from pathlib import Path

from xiaomi_mesh.key_store import KeyStore, atomic_write_json, default_config, parse_import_bundle


class TestKeyStore(unittest.TestCase):
    def test_atomic_0600_and_redaction(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            cfg_path = Path(td) / "config.json"
            ks = KeyStore(cfg_path)
            ks.upsert_proxy("192.0.2.50", 6053, noise_psk="secret_psk_value", name="Living Room")
            ks.generate_offline_mesh()
            ks.upsert_mesh_device({"name": "Ceiling Lamp", "pri_address": "0x0012", "category": "cct_light"})
            ks.upsert_mibeacon_device("a4:c1:38:01:02:03", name="Temp Sensor", beaconkey="00112233445566778899aabbccddeeff")

            mode = stat.S_IMODE(os.stat(cfg_path).st_mode)
            self.assertEqual(mode, 0o600)

            red = ks.redacted_config()
            self.assertTrue(red["proxies"][0]["has_noise_psk"])
            self.assertNotIn("noise_psk", red["proxies"][0])
            self.assertTrue(red["mesh"]["has_net_key"])
            self.assertNotIn("net_key", red["mesh"])
            self.assertTrue(red["mibeacon"]["devices"][0]["has_beaconkey"])
            self.assertNotIn("beaconkey", red["mibeacon"]["devices"][0])

            # Reload from disk
            ks2 = KeyStore(cfg_path)
            self.assertEqual(ks2.mesh_devices()[0].pri_address, 0x0012)
            self.assertEqual(ks2.mesh_devices()[0].category, "cct_light")

    def test_unicast_allocator_conflicts_seq_stride_and_export(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            cfg_path = Path(td) / "config.json"
            ks = KeyStore(cfg_path)
            ks.generate_offline_mesh()

            # First suggested free address defaults to 0x0010
            self.assertEqual(ks.next_free_unicast_address(), 0x0010)
            ks.upsert_mesh_device(
                {
                    "name": "Double Switch",
                    "pri_address": "0x0010",
                    "ele_num": 2,
                    "category": "switch",
                    "dev_key": "aa" * 16,
                }
            )
            # 0x0010 and 0x0011 are occupied -> next free is 0x0012
            self.assertEqual(ks.next_free_unicast_address(), 0x0012)

            # Conflict with gateway (0x0001) or overlapping element (0x0011) rejected
            with self.assertRaises(ValueError):
                ks.upsert_mesh_device({"name": "Bad GW", "pri_address": 1})
            with self.assertRaises(ValueError):
                ks.upsert_mesh_device({"name": "Overlap", "pri_address": "0x0011"})

            # Editing same did preserves dev_key and does not self-conflict
            ks.upsert_mesh_device({"did": "mesh_0010", "name": "Hall Switch", "pri_address": "0x0010", "ele_num": 2})
            self.assertEqual(ks.mesh_devices()[0].name, "Hall Switch")
            self.assertEqual(ks.mesh_devices()[0].dev_key, "aa" * 16)

            # Redacted config never leaks dev_key
            red = ks.redacted_config()
            self.assertNotIn("dev_key", red["mesh"]["devices"][0])
            self.assertTrue(red["mesh"]["devices"][0]["has_dev_key"])

            # Export bundle without vs with secrets
            safe_exp = ks.export_bundle(include_secrets=False)
            self.assertNotIn("net_key", safe_exp["mesh"])
            self.assertNotIn("dev_key", safe_exp["mesh"]["devices"][0])
            full_exp = ks.export_bundle(include_secrets=True)
            self.assertEqual(len(full_exp["mesh"]["net_key"]), 32)
            self.assertEqual(full_exp["mesh"]["devices"][0]["dev_key"], "aa" * 16)

            # SEQ stride bump protects against crash replay drops
            bumped = ks.advance_seq_stride(64)
            self.assertEqual(bumped, 65)
            ks_reload = KeyStore(cfg_path)
            self.assertEqual(ks_reload.config["mesh"]["seq"], 65)

            # MiBeacon delete works
            ks.upsert_mibeacon_device("11:22:33:44:55:66", name="Door")
            self.assertTrue(ks.remove_mibeacon_device("11:22:33:44:55:66"))
            self.assertEqual(ks.mibeacon_keys_by_mac(), {})

            # Controller address rotation avoids RPL conflict with 0x0001 and resets SEQ=1
            new_ctl = ks.rotate_controller_address()
            self.assertEqual(new_ctl, 0x7E88)
            self.assertEqual(ks.config["mesh"]["unicast_address"], 0x7E88)
            self.assertEqual(ks.config["mesh"]["seq"], 1)
            new_ctl2 = ks.rotate_controller_address()
            self.assertNotEqual(new_ctl2, 0x7E88)
            self.assertTrue(0x7E00 <= new_ctl2 <= 0x7EFE)

            # Device proto persistence
            ks.upsert_mesh_device({"did": "mesh_0010", "name": "Hall Switch", "pri_address": "0x0010", "ele_num": 2, "proto": "miot"})
            self.assertEqual(ks.mesh_devices()[0].proto, "miot")

    def test_import_xiaomihub_ctl_info_format(self) -> None:
        bundle = {
            "primary_netkey": {"key": "00112233445566778899aabbccddeeff"},
            "ctl_appkey": {"key": "ffeeddccbbaa99887766554433221100"},
            "iv_index": "00000010",
            "uni_address": 1,
            "devices": [
                {"did": "12345", "name": "Hall Light", "pri_address": 16, "ele_num": 2, "category": "switch"}
            ],
            "mibeacon": [
                {"mac": "AA-BB-CC-DD-EE-FF", "beaconkey": "0123456789abcdef0123456789abcdef", "name": "Door"}
            ],
        }
        parsed = parse_import_bundle(bundle)
        self.assertEqual(parsed["mesh"]["iv_index"], 16)
        self.assertEqual(parsed["mesh"]["devices"][0]["pri_address"], 16)
        self.assertEqual(parsed["mibeacon"]["devices"][0]["mac"], "AA:BB:CC:DD:EE:FF")

    def test_atomic_write_json_0600_symlink_refusal_and_mibeacon_cache(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "atomic.json"
            atomic_write_json(p, {"ok": True, "n": 1})
            self.assertEqual(stat.S_IMODE(os.stat(p).st_mode), 0o600)
            self.assertEqual([x.name for x in Path(td).iterdir()], ["atomic.json"])

            link = Path(td) / "link.json"
            os.symlink(p, link)
            with self.assertRaises(OSError):
                atomic_write_json(link, {"bad": True})

            ks = KeyStore(Path(td) / "cfg.json")
            bkey_hex = "0123456789abcdef0123456789abcdef"
            ks.upsert_mibeacon_device("a4:c1:38:aa:bb:cc", name="Cached Sensor", beaconkey=bkey_hex)
            e1 = ks.mibeacon_entry_for_mac("A4:C1:38:AA:BB:CC")
            e2 = ks.mibeacon_entry_for_mac("A4:C1:38:AA:BB:CC")
            self.assertIsNotNone(e1)
            assert e1 is not None and e2 is not None
            self.assertIs(e1, e2)  # zero-copy cached tuple
            self.assertEqual(e1[1], bytes.fromhex(bkey_hex))

            # Mutation invalidates cache cleanly
            ks.upsert_mibeacon_device("A4:C1:38:AA:BB:CC", name="Renamed Sensor")
            e3 = ks.mibeacon_entry_for_mac("A4:C1:38:AA:BB:CC")
            assert e3 is not None
            self.assertIsNot(e3, e1)
            self.assertEqual(e3[0]["name"], "Renamed Sensor")
            self.assertEqual(e3[1], bytes.fromhex(bkey_hex))

            ks.remove_mibeacon_device("A4:C1:38:AA:BB:CC")
            self.assertIsNone(ks.mibeacon_entry_for_mac("A4:C1:38:AA:BB:CC"))

    def test_v080_group_addresses_and_unicast_isolation(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            ks = KeyStore(Path(td) / "cfg.json")
            ks.generate_offline_mesh()

            # Upsert Mesh group address 0xC001 with no MAC; ele_num is forced to 1
            rec = ks.upsert_mesh_device(
                {
                    "name": "Living Room Lights Group",
                    "pri_address": "0xC001",
                    "ele_num": 4,
                    "category": "cct_light",
                }
            )
            self.assertEqual(rec["pri_address"], 0xC001)
            self.assertEqual(rec["ele_num"], 1)
            self.assertEqual(rec["did"], "mesh_c001")

            devs = ks.mesh_devices()
            self.assertEqual(len(devs), 1)
            self.assertTrue(devs[0].is_group)

            red = ks.redacted_config()
            self.assertTrue(red["mesh"]["devices"][0]["is_group"])

            # Group addresses must not interfere with unicast allocation or controller rotation
            self.assertEqual(ks.next_free_unicast_address(), 0x0010)
            rotated = ks.rotate_controller_address(0x7E50)
            self.assertEqual(rotated, 0x7E50)
            self.assertIsNotNone(ks.find_address_conflict(0xC001, 1, allow_group=True))
            self.assertIsNone(ks.find_address_conflict(0xC001, 1, exclude_did="mesh_c001", allow_group=True))
            self.assertIsNotNone(ks.find_address_conflict(0xC002, 1, allow_group=False))

            # Out-of-range non-unicast/non-group addresses rejected
            with self.assertRaises(ValueError):
                ks.upsert_mesh_device({"name": "Bad Addr", "pri_address": "0xBFFF"})
            with self.assertRaises(ValueError):
                ks.upsert_mesh_device({"name": "Bad Addr 2", "pri_address": "0xFF00"})

            # Bundle import preserves valid groups and drops invalid addresses
            parsed = parse_import_bundle(
                {
                    "mesh": {
                        "devices": [
                            {"name": "All Curtains", "pri_address": "0xC002", "ele_num": 3, "category": "curtain"},
                            {"name": "Invalid", "pri_address": "0x8000", "category": "switch"},
                        ]
                    }
                }
            )
            self.assertEqual(len(parsed["mesh"]["devices"]), 1)
            self.assertEqual(parsed["mesh"]["devices"][0]["pri_address"], 0xC002)
            self.assertEqual(parsed["mesh"]["devices"][0]["ele_num"], 1)
            self.assertEqual(parsed["mesh"]["devices"][0]["category"], "curtain")

    def test_default_local_ble_enabled_and_set_local_ble_persistence(self) -> None:
        dflt = default_config()
        self.assertTrue(dflt["local_ble"]["enabled"])
        self.assertEqual(dflt["local_ble"]["adapter"], "")
        with tempfile.TemporaryDirectory() as td:
            cfg_path = Path(td) / "config.json"
            ks = KeyStore(cfg_path)
            self.assertTrue(ks.config["local_ble"]["enabled"])
            updated = ks.set_local_ble(enabled=False, adapter="hci0; rm -rf /")
            self.assertFalse(updated["enabled"])
            self.assertEqual(updated["adapter"], "hci0rm-rf")
            ks2 = KeyStore(cfg_path)
            self.assertFalse(ks2.config["local_ble"]["enabled"])
            self.assertEqual(ks2.config["local_ble"]["adapter"], "hci0rm-rf")

    def test_v096_placeholder_beaconkey_rejected_and_preserved(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            cfg_path = Path(td) / "config.json"
            # Legacy config holding an all-f placeholder on disk must decode b"" and flag placeholder_beaconkey
            cfg_path.write_text(
                json.dumps(
                    {
                        "mibeacon": {
                            "devices": [
                                {
                                    "mac": "F6:19:6F:8C:61:DB",
                                    "name": "门锁",
                                    "model": "lumi.lock.bacn01",
                                    "beaconkey": "f" * 32,
                                }
                            ]
                        }
                    }
                ),
                encoding="utf-8",
            )
            ks = KeyStore(cfg_path)
            entry = ks.mibeacon_entry_for_mac("F6:19:6F:8C:61:DB")
            assert entry is not None
            self.assertEqual(entry[1], b"")
            red = ks.redacted_config()["mibeacon"]["devices"][0]
            self.assertFalse(red["has_beaconkey"])
            self.assertTrue(red["placeholder_beaconkey"])

            with self.assertRaises(ValueError):
                ks.upsert_mibeacon_device("F6:19:6F:8C:61:DB", beaconkey="f" * 32)
            with self.assertRaises(ValueError):
                ks.upsert_mibeacon_device("F6:19:6F:8C:61:DB", beaconkey="0" * 24)

            real_key = "0123456789abcdef0123456789abcdef"
            ks.upsert_mibeacon_device("F6:19:6F:8C:61:DB", beaconkey=real_key)
            parsed = parse_import_bundle(
                {
                    "mibeacon": [
                        {
                            "mac": "F6:19:6F:8C:61:DB",
                            "name": "门锁",
                            "model": "lumi.lock.bacn01",
                            "beaconkey": "f" * 32,
                        }
                    ]
                }
            )
            self.assertEqual(parsed["mibeacon"]["devices"][0]["beaconkey"], "")
            ks.import_bundle(parsed)
            kept = ks.mibeacon_entry_for_mac("F6:19:6F:8C:61:DB")
            assert kept is not None
            self.assertEqual(kept[1], bytes.fromhex(real_key))

    def test_v0120_offline_mesh_guard_backup_unicast_and_dirty_elision(self) -> None:
        """Verify dev_key guard, force=True .bak creation, non-colliding unicast, and _last_saved_raw elision."""
        from unittest.mock import patch

        with tempfile.TemporaryDirectory() as td:
            cfg_path = Path(td) / "config.json"
            bak_path = cfg_path.with_name("config.json.bak")

            # 1. dev_key device without mesh keys still blocks generate_offline_mesh(force=False)
            ks_partial = KeyStore(cfg_path)
            ks_partial.upsert_mesh_device(
                {
                    "did": "xm_dev1",
                    "name": "Xiaomi Switch",
                    "pri_address": "0x0010",
                    "dev_key": "11" * 16,
                }
            )
            with self.assertRaises(ValueError):
                ks_partial.generate_offline_mesh(force=False)
            self.assertFalse(bak_path.exists())

            # 2. Existing keys + dev_key devices occupying 0x0001 and 0x7E88
            cfg2_path = Path(td) / "config2.json"
            bak2_path = cfg2_path.with_name("config2.json.bak")
            ks = KeyStore(cfg2_path)
            ks.generate_offline_mesh()
            orig_nk = ks.config["mesh"]["net_key"]
            orig_ak = ks.config["mesh"]["app_key"]
            ks.rotate_controller_address(0x7E50)
            ks.upsert_mesh_device({"did": "dev_0011", "name": "Node 11", "pri_address": 0x0011, "dev_key": "22" * 16})
            ks.upsert_mesh_device({"did": "dev_7e88", "name": "Node 7E88", "pri_address": 0x7E88})

            # force=False blocks overwrite when keys/dev_key exist
            with self.assertRaises(ValueError):
                ks.generate_offline_mesh(force=False)
            self.assertEqual(ks.config["mesh"]["net_key"], orig_nk)
            self.assertEqual(ks.config["mesh"]["app_key"], orig_ak)
            self.assertFalse(bak2_path.exists())

            # force=True writes <path>.bak with 0600 permissions and allocates non-colliding unicast
            new_keys = ks.generate_offline_mesh(force=True)
            self.assertTrue(bak2_path.exists())
            self.assertEqual(stat.S_IMODE(os.stat(bak2_path).st_mode), 0o600)
            bak_data = json.loads(bak2_path.read_text(encoding="utf-8"))
            self.assertEqual(bak_data["mesh"]["net_key"], orig_nk)
            self.assertEqual(bak_data["mesh"]["app_key"], orig_ak)
            self.assertNotEqual(new_keys["net_key"], orig_nk)
            self.assertNotIn(new_keys["unicast_address"], {0x0011, 0x7E88})
            self.assertEqual(new_keys["unicast_address"], 0x0001)
            self.assertEqual(ks.config["mesh"]["unicast_address"], 0x0001)

            # Legacy loaded config with a device already occupying 0x0001 skips 0x0001 and 0x7E88 -> 0x7E00
            ks.config["mesh"]["devices"].append(
                {"did": "legacy_0001", "name": "Legacy 1", "pri_address": 0x0001, "ele_num": 1}
            )
            legacy_keys = ks.generate_offline_mesh(force=True)
            self.assertEqual(legacy_keys["unicast_address"], 0x7E00)
            self.assertEqual(ks.config["mesh"]["unicast_address"], 0x7E00)

            # Subsequent force=False still blocks and preserves existing .bak contents unchanged
            bak_snapshot = bak2_path.read_bytes()
            with self.assertRaises(ValueError):
                ks.generate_offline_mesh(force=False)
            self.assertEqual(bak2_path.read_bytes(), bak_snapshot)

            # 3. _last_saved_raw dirty elision skips redundant disk writes
            self.assertIsNotNone(ks._last_saved_raw)
            inode_before = os.stat(cfg2_path).st_ino
            with patch("xiaomi_mesh.key_store._atomic_write_bytes", wraps=__import__("xiaomi_mesh.key_store", fromlist=["_atomic_write_bytes"])._atomic_write_bytes) as spy_write:
                ks.save()
                ks.save(fsync=False)
                self.assertEqual(spy_write.call_count, 0)
            self.assertEqual(os.stat(cfg2_path).st_ino, inode_before)

            # Mutating config triggers a real atomic write and updates _last_saved_raw
            prev_raw = ks._last_saved_raw
            ks.config["web"]["port"] = 18091
            with patch("xiaomi_mesh.key_store._atomic_write_bytes", wraps=__import__("xiaomi_mesh.key_store", fromlist=["_atomic_write_bytes"])._atomic_write_bytes) as spy_write:
                ks.save()
                self.assertEqual(spy_write.call_count, 1)
            self.assertNotEqual(ks._last_saved_raw, prev_raw)

    def test_seq_journal_separation_and_failure_retry(self) -> None:
        from unittest.mock import patch

        with tempfile.TemporaryDirectory() as td:
            cfg_path = Path(td) / "config.json"
            ks = KeyStore(cfg_path)
            ks.generate_offline_mesh()
            cfg_before = cfg_path.read_bytes()
            inode_before = os.stat(cfg_path).st_ino

            # Routine persist_seq_iv writes only seq_path and never rewrites full config.json
            ks.persist_seq_iv(150, 7, fsync=True)
            self.assertTrue(ks.seq_path.exists())
            self.assertEqual(os.stat(cfg_path).st_ino, inode_before)
            self.assertEqual(cfg_path.read_bytes(), cfg_before)

            # Simulated disk failure must not advance _persisted_seq_iv watermark
            with patch("xiaomi_mesh.key_store._atomic_write_bytes", side_effect=OSError("disk full")):
                with self.assertRaises(OSError):
                    ks.persist_seq_iv(4200, 7, fsync=True)
            self.assertEqual(ks._persisted_seq_iv, (150, 7))

            # Retry after recovery succeeds and survives KeyStore reload
            ks.persist_seq_iv(4200, 7, fsync=True)
            self.assertEqual(ks._persisted_seq_iv, (4200, 7))
            ks_reloaded = KeyStore(cfg_path)
            self.assertEqual(ks_reloaded.config["mesh"]["seq"], 4200)
            self.assertEqual(ks_reloaded.config["mesh"]["iv_index"], 7)

    def test_import_bundle_preserves_member_identity_capabilities_and_control(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            ks = KeyStore(Path(td) / "config.json")
            ks.generate_offline_mesh()
            ks.upsert_mesh_device(
                {
                    "did": "1091735761",
                    "name": "次卧灯带",
                    "mac": "AA:BB:CC:DD:EE:01",
                    "pdid": 3169,
                    "model": "lemesh.light.wy0d02",
                    "urn": "urn:miot-spec-v2:device:light:0000A001:lemesh-wy0d02:1",
                    "pri_address": 0x0012,
                    "ele_num": 2,
                    "mesh_type": 3,
                    "category": "rgb_light",
                    "proto": "miot",
                    "dev_key": "00112233445566778899aabbccddeeff",
                    "room": "次卧",
                }
            )
            ks.import_bundle(
                {
                    "devices": [
                        {
                            "did": "1091735761",
                            "name": "Mesh 3169",
                            "mac": "",
                            "pdid": 0,
                            "model": "miot.mesh.3169",
                            "urn": "",
                            "pri_address": 0,
                            "ele_num": 1,
                            "mesh_type": 0,
                            "category": "switch",
                            "proto": "auto",
                            "dev_key": "",
                            "room": "",
                        }
                    ]
                }
            )
            devs = {d["did"]: d for d in ks.config["mesh"]["devices"]}
            row = devs["1091735761"]
            self.assertEqual(row["name"], "次卧灯带")
            self.assertEqual(row["mac"], "AA:BB:CC:DD:EE:01")
            self.assertEqual(row["model"], "lemesh.light.wy0d02")
            self.assertEqual(row["room"], "次卧")
            self.assertEqual(row["category"], "rgb_light")
            self.assertEqual(row["proto"], "miot")
            self.assertEqual(row["ele_num"], 2)
            self.assertEqual(row["pri_address"], 0x0012)
            self.assertEqual(row["dev_key"], "00112233445566778899aabbccddeeff")


if __name__ == "__main__":
    unittest.main()
