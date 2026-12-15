"""Unit tests for raw BLE AD parsing (0xFE95 / 0x1828 / 0x2B / 0x2A) & MiBeacon v2-v5."""
from __future__ import annotations

import struct
import tempfile
import unittest
from pathlib import Path

from cryptography.hazmat.primitives.ciphers.aead import AESCCM

from xiaomi_mesh.app import BridgeApp
from xiaomi_mesh.mibeacon import (
    MiBeaconCounterTracker,
    ParsedBleAdv,
    decode_mibeacon_eid,
    decode_mibeacon_payload,
    decrypt_mibeacon,
    extract_mibeacon_frame_counter,
    is_placeholder_beaconkey,
    mac_int_to_str,
    mac_str_to_int,
    parse_mibeacon,
    parse_mibeacon_objects,
    parse_raw_ble_adv,
)


class TestMiBeaconAndRawAdv(unittest.TestCase):
    def test_mac_conversions(self) -> None:
        mac = "A4:C1:38:12:34:56"
        val = mac_str_to_int(mac)
        self.assertEqual(mac_int_to_str(val), mac)

    def test_parse_raw_ble_adv_multi_ad_types(self) -> None:
        mesh_pdu = bytes(range(1, 18))
        sec_beacon = b"\x01\x00" + bytes(range(8)) + b"\x00\x00\x00\x05" + bytes(range(8))
        unprov_beacon = b"\x00" + bytes(range(16)) + b"\x00\x00"
        svc_1828 = b"\x00\x01\x02\x03\x04\x05\x06\x07\x08"
        svc_fe95 = b"\x58\x58\x5b\x05\x01\x11\x22\x33\x44\x55\x66"
        ad_name = b"LYWSD03MMC"
        raw_ad = (
            bytes([1 + len(ad_name), 0x09]) + ad_name
            + bytes([1 + 2 + len(svc_1828), 0x16]) + struct.pack("<H", 0x1828) + svc_1828
            + bytes([1 + 2 + len(svc_fe95), 0x16]) + struct.pack("<H", 0xFE95) + svc_fe95
            + bytes([1 + len(mesh_pdu), 0x2A]) + mesh_pdu
            + bytes([1 + len(sec_beacon), 0x2B]) + sec_beacon
            + bytes([1 + len(unprov_beacon), 0x2B]) + unprov_beacon
        )
        parsed = parse_raw_ble_adv("AA:BB:CC:DD:EE:FF", -62, raw_ad, address_type=1)
        self.assertEqual(parsed.local_name, "LYWSD03MMC")
        self.assertEqual(parsed.mesh_proxy_data, svc_1828)
        self.assertEqual(parsed.mibeacon_raw, svc_fe95)
        self.assertEqual(parsed.mesh_pdus, [mesh_pdu])
        self.assertEqual(parsed.mesh_beacons, [sec_beacon, unprov_beacon])
        self.assertEqual(parsed.rssi, -62)

    def test_parse_raw_ble_adv_legacy_0x2b_mesh_pdu_compat(self) -> None:
        # Non-beacon 0x2B payload (not matching 0x00/0x01 beacon layout) routes to mesh_pdus
        legacy_pdu = b"\x7f" + bytes(range(2, 18))
        raw_ad = bytes([1 + len(legacy_pdu), 0x2B]) + legacy_pdu
        parsed = parse_raw_ble_adv("AA:BB:CC:DD:EE:01", -60, raw_ad)
        self.assertEqual(parsed.mesh_pdus, [legacy_pdu])
        self.assertEqual(parsed.mesh_beacons, [])

    def test_mibeacon_v5_encrypt_decrypt_temp_hum_battery(self) -> None:
        mac = "A4:C1:38:AB:CD:EF"
        mac_le = bytes(int(x, 16) for x in mac.split(":"))[::-1]
        pdid = 0x055B
        fcnt = 0x2A
        ext_cnt = b"\x01\x02\x00"
        bkey = bytes.fromhex("0123456789abcdef0123456789abcdef")

        # Build TLV objects: temp+hum (0x100D) + battery (0x100A)
        plain = (
            struct.pack("<HBhH", 0x100D, 4, 245, 562)  # 24.5°C, 56.2%
            + struct.pack("<HBB", 0x100A, 1, 93)       # 93%
        )
        nonce = mac_le + struct.pack("<HB", pdid, fcnt) + ext_cnt
        ct_mic = AESCCM(bkey, tag_length=4).encrypt(nonce, plain, b"\x11")
        ciphertext, mic = ct_mic[:-4], ct_mic[-4:]

        # Frame control: version=5 (0x5000) | encrypted(0x0008) | has_mac(0x0010) | has_obj(0x0040)
        fctrl = 0x5058
        raw_svc = struct.pack("<HHB", fctrl, pdid, fcnt) + mac_le + ciphertext + ext_cnt + mic

        frame = parse_mibeacon(raw_svc, rssi=-58)
        self.assertIsNotNone(frame)
        assert frame is not None
        self.assertEqual(frame.version, 5)
        self.assertEqual(frame.mac, mac)
        self.assertTrue(frame.is_encrypted)

        dec = decrypt_mibeacon(frame, bkey)
        self.assertIsNotNone(dec)
        assert dec is not None
        pt, full_cnt = dec
        self.assertEqual(full_cnt, 0x0002012A)
        objs = parse_mibeacon_objects(pt)
        self.assertEqual(len(objs), 2)

        readings = {
            key: val
            for obj in objs
            for key, val, _comp, _meta in decode_mibeacon_eid(obj.eid, obj.edata)
        }
        self.assertEqual(readings["temperature"], 24.5)
        self.assertEqual(readings["humidity"], 56.2)
        self.assertEqual(readings["battery"], 93)

        # Wrong key fails cleanly
        self.assertIsNone(decrypt_mibeacon(frame, b"\x00" * 16))

    def test_presence_sensor_mibeacon_eids(self) -> None:
        # 0x4A08 with float32 128.0 lx (LSB byte is 0x00!) must still report occupancy=ON + illuminance=128.0
        r_4a08 = {k: v for k, v, _, _ in decode_mibeacon_eid(0x4A08, struct.pack("<f", 128.0))}
        self.assertEqual(r_4a08["occupancy"], "ON")
        self.assertEqual(r_4a08["illuminance"], 128.0)

        # 0x4818 no-motion timer: 0 -> ON, >0 -> OFF
        r_move = {k: v for k, v, _, _ in decode_mibeacon_eid(0x4818, struct.pack("<H", 0))}
        self.assertEqual(r_move["occupancy"], "ON")
        self.assertEqual(r_move["no_motion_seconds"], 0)
        r_idle = {k: v for k, v, _, _ in decode_mibeacon_eid(0x4818, struct.pack("<H", 60))}
        self.assertEqual(r_idle["occupancy"], "OFF")
        self.assertEqual(r_idle["no_motion_seconds"], 60)

        # 0x1018 light binary, 0x4C03 battery %, 0x4E16/0x4E17 presence events
        self.assertEqual(decode_mibeacon_eid(0x1018, b"\x01")[0][:2], ("light", "ON"))
        self.assertEqual(decode_mibeacon_eid(0x4C03, bytes([88]))[0][:2], ("battery", 88))
        self.assertEqual(decode_mibeacon_eid(0x4E16, b"")[0][:2], ("occupancy", "ON"))
        self.assertEqual(decode_mibeacon_eid(0x4E17, b"")[0][:2], ("occupancy", "OFF"))

    def test_counter_tracker_spoof_rejection_v5_float_guards_and_buttons(self) -> None:
        mac = "A4:C1:38:11:22:33"
        mac_le = bytes(int(x, 16) for x in mac.split(":"))[::-1]
        bkey = bytes.fromhex("0123456789abcdef0123456789abcdef")

        # 1. Pre-decrypt counter extraction matches decrypt_mibeacon full counter
        plain = struct.pack("<HBB", 0x100A, 1, 77)
        nonce = mac_le + struct.pack("<HB", 0x055B, 0x12) + b"\x34\x56\x00"
        ct_mic = AESCCM(bkey, tag_length=4).encrypt(nonce, plain, b"\x11")
        raw_v5 = struct.pack("<HHB", 0x5058, 0x055B, 0x12) + mac_le + ct_mic[:-4] + b"\x34\x56\x00" + ct_mic[-4:]
        frame = parse_mibeacon(raw_v5)
        assert frame is not None
        self.assertEqual(extract_mibeacon_frame_counter(frame), 0x00563412)
        self.assertEqual(extract_mibeacon_frame_counter(raw_v5), 0x00563412)

        # 2. MiBeaconCounterTracker: pre-decrypt dedup + reboot-safe reset (2 ascending OR silence)
        tracker = MiBeaconCounterTracker(max_entries=32, silence_s=600.0)
        self.assertTrue(tracker.should_decrypt(mac, 100, 10.0, strict_v4=True))
        self.assertTrue(tracker.commit(mac, 100, 10.0, strict_v4=True))
        # Exact duplicate rejected before decrypt
        self.assertFalse(tracker.should_decrypt(mac, 100, 11.0, strict_v4=True))
        self.assertFalse(tracker.commit(mac, 100, 11.0, strict_v4=True))
        # Single lower counter (reboot candidate) does not commit yet; repeat of same candidate skipped pre-decrypt
        self.assertTrue(tracker.should_decrypt(mac, 1, 12.0, strict_v4=True))
        self.assertFalse(tracker.commit(mac, 1, 12.0, strict_v4=True))
        self.assertFalse(tracker.should_decrypt(mac, 1, 13.0, strict_v4=True))
        # Second ascending post-reboot frame commits reset!
        self.assertTrue(tracker.should_decrypt(mac, 2, 14.0, strict_v4=True))
        self.assertTrue(tracker.commit(mac, 2, 14.0, strict_v4=True))
        # Silence >= 600s also allows immediate reset to counter 0/1
        self.assertTrue(tracker.should_decrypt(mac, 1, 700.0, strict_v4=True))
        self.assertTrue(tracker.commit(mac, 1, 700.0, strict_v4=True))

        # 3. Plaintext spoof rejection when bindkey is configured (both v5 and downgraded v3)
        with tempfile.TemporaryDirectory() as td:
            app = BridgeApp(Path(td) / "cfg.json")
            app.store.upsert_mibeacon_device(mac, name="Sensor", beaconkey=bkey.hex())
            for ver_bits in (0x5050, 0x3050):  # unencrypted v5 and v3 spoofs
                spoof_raw = struct.pack("<HHB", ver_bits, 0x055B, 0x05) + mac_le + plain
                app._on_mibeacon_adv(
                    "192.0.2.10:6053",
                    ParsedBleAdv(mac=mac, rssi=-55, service_data_16={0xFE95: spoof_raw}),
                )
            self.assertEqual(app._mb_readings.get(mac), None)
            # Legitimate encrypted v5 frame decrypts and records battery=77
            app._on_mibeacon_adv(
                "192.0.2.10:6053",
                ParsedBleAdv(mac=mac, rssi=-55, service_data_16={0xFE95: raw_v5}),
            )
            self.assertEqual(app._mb_readings[mac]["battery"], 77)

        # 4. v5 float32 NaN / Inf / out-of-range guards
        for bad_f in (float("nan"), float("inf"), float("-inf")):
            raw_f = struct.pack("<f", bad_f)
            self.assertEqual(decode_mibeacon_eid(0x4C01, raw_f), [])
            self.assertEqual(decode_mibeacon_eid(0x4C02, raw_f), [])
            self.assertEqual(decode_mibeacon_eid(0x4807, raw_f), [])
            # 0x4A08 still reports occupancy=ON but drops non-finite illuminance
            r_bad_4a08 = {k: v for k, v, _, _ in decode_mibeacon_eid(0x4A08, raw_f)}
            self.assertEqual(r_bad_4a08, {"occupancy": "ON"})
        self.assertEqual(decode_mibeacon_eid(0x4C01, struct.pack("<f", 999.0)), [])
        self.assertEqual(decode_mibeacon_eid(0x4C02, struct.pack("<f", 150.0)), [])
        self.assertEqual(decode_mibeacon_eid(0x4807, struct.pack("<f", -5.0)), [])

        # 5. 0x4A0C-0x4A0E button EIDs
        self.assertEqual(decode_mibeacon_eid(0x4A0C, b"\x00")[0][:2], ("action", "single"))
        self.assertEqual(decode_mibeacon_eid(0x4A0D, b"\x00")[0][:2], ("action", "double"))
        self.assertEqual(decode_mibeacon_eid(0x4A0E, b"\x00")[0][:2], ("action", "long"))
        self.assertEqual(decode_mibeacon_eid(0x4A0C, b"\x02")[0][:2], ("action", "single_2"))

    def test_v080_mibeacon_eids_and_unknown_guards(self) -> None:
        # 1. 0x484E Linptech ES3 occupancy + distance bitmask (0.75m per zone)
        r_empty = {k: v for k, v, _, _ in decode_mibeacon_eid(0x484E, b"\x00")}
        self.assertEqual(r_empty, {"occupancy": "OFF", "occupancy_zones_mask": 0})
        r_z1 = {k: v for k, v, _, _ in decode_mibeacon_eid(0x484E, b"\x01")}
        self.assertEqual(r_z1, {"occupancy": "ON", "occupancy_zones_mask": 1, "occupancy_distance_m": 0.75})
        r_z3 = {k: v for k, v, _, _ in decode_mibeacon_eid(0x484E, b"\x04")}
        self.assertEqual(r_z3["occupancy_distance_m"], 2.25)
        r_multi = {k: v for k, v, _, _ in decode_mibeacon_eid(0x484E, b"\x0A")}  # bits 1 & 3 -> zone 2 = 1.5m
        self.assertEqual(r_multi["occupancy_distance_m"], 1.5)

        # 2. 0x5413 close-range occupancy
        self.assertEqual(decode_mibeacon_eid(0x5413, b"\x01")[0][:2], ("occupancy_close_range", "ON"))
        self.assertEqual(decode_mibeacon_eid(0x5413, b"\x00")[0][:2], ("occupancy_close_range", "OFF"))

        # 3. 0x4C1D CO2 ppm + range guard (200..10000)
        self.assertEqual(decode_mibeacon_eid(0x4C1D, struct.pack("<H", 850))[0][:2], ("co2", 850))
        self.assertEqual(decode_mibeacon_eid(0x4C1D, struct.pack("<H", 199)), [])
        self.assertEqual(decode_mibeacon_eid(0x4C1D, struct.pack("<H", 10001)), [])

        # 4. 0x0007 door alerts & tamper
        self.assertEqual({k: v for k, v, _, _ in decode_mibeacon_eid(0x0007, b"\x00")}, {"opening": "ON", "door_stuck": "OFF", "knock": "OFF"})
        self.assertEqual({k: v for k, v, _, _ in decode_mibeacon_eid(0x0007, b"\x01")}, {"opening": "OFF", "door_stuck": "OFF"})
        self.assertEqual({k: v for k, v, _, _ in decode_mibeacon_eid(0x0007, b"\x02")}, {"opening": "ON", "door_left_open": "ON"})
        self.assertEqual({k: v for k, v, _, _ in decode_mibeacon_eid(0x0007, b"\x03")}, {"knock": "ON"})
        self.assertEqual({k: v for k, v, _, _ in decode_mibeacon_eid(0x0007, b"\x04")}, {"tamper": "ON"})
        self.assertEqual({k: v for k, v, _, _ in decode_mibeacon_eid(0x0007, b"\x05")}, {"door_stuck": "ON"})
        self.assertEqual(decode_mibeacon_eid(0x0007, b"\x09"), [])

        # 5. 0x000B lock / locked (9-byte payload)
        unlock_raw = bytes([0x20]) + struct.pack("<II", 42, 1700000000)  # method=2, action=0 (unlock)
        r_unlock = {k: (v, meta) for k, v, _, meta in decode_mibeacon_eid(0x000B, unlock_raw)}
        self.assertEqual(r_unlock["lock_action"][0], 0)
        self.assertEqual(r_unlock["lock_method"][0], 2)
        self.assertEqual(r_unlock["lock_key_id"][0], 42)
        self.assertEqual(r_unlock["locked"][0], "OFF")
        self.assertEqual(r_unlock["locked"][1]["payload_on"], "OFF")
        self.assertEqual(r_unlock["locked"][1]["payload_off"], "ON")

        lock_raw = bytes([0x11]) + struct.pack("<II", 7, 1700000001)  # method=1, action=1 (lock)
        r_lock = {k: v for k, v, _, _ in decode_mibeacon_eid(0x000B, lock_raw)}
        self.assertEqual(r_lock["locked"], "ON")
        self.assertEqual(decode_mibeacon_eid(0x000B, b"\x00" * 8), [])

        # 6. 0x1019 door state & unknown value >2 ignored
        self.assertEqual({k: v for k, v, _, _ in decode_mibeacon_eid(0x1019, b"\x00")}, {"opening": "ON"})
        self.assertEqual({k: v for k, v, _, _ in decode_mibeacon_eid(0x1019, b"\x01")}, {"opening": "OFF", "door_left_open": "OFF"})
        self.assertEqual({k: v for k, v, _, _ in decode_mibeacon_eid(0x1019, b"\x02")}, {"opening": "ON", "door_left_open": "ON"})
        self.assertEqual(decode_mibeacon_eid(0x1019, b"\x03"), [])
        self.assertEqual(decode_mibeacon_eid(0x1019, b"\xFF"), [])

        # 7. 0x1001 button actions & unknown action / out-of-range index ignored
        self.assertEqual(decode_mibeacon_eid(0x1001, bytes([0, 0, 0]))[0][:2], ("action", "single"))
        self.assertEqual(decode_mibeacon_eid(0x1001, bytes([2, 0, 4]))[0][:2], ("action", "button_2_rotate"))
        self.assertEqual(decode_mibeacon_eid(0x1001, bytes([1, 0, 99])), [])
        self.assertEqual(decode_mibeacon_eid(0x1001, bytes([17, 0, 0])), [])

    def test_v096_placeholder_key_and_door_lock_eids(self) -> None:
        self.assertTrue(is_placeholder_beaconkey("f" * 32))
        self.assertTrue(is_placeholder_beaconkey("F" * 24))
        self.assertTrue(is_placeholder_beaconkey("0" * 32))
        self.assertTrue(is_placeholder_beaconkey(b"\xff" * 16))
        self.assertTrue(is_placeholder_beaconkey(b"\x00" * 12))
        self.assertFalse(is_placeholder_beaconkey("0123456789abcdef0123456789abcdef"))
        self.assertFalse(is_placeholder_beaconkey("f" * 31))
        self.assertFalse(is_placeholder_beaconkey(None))

        # Encrypted frame rejected cleanly if key is placeholder
        mac = "F6:19:6F:8C:61:DB"
        mac_le = bytes(int(x, 16) for x in mac.split(":"))[::-1]
        nonce = mac_le + struct.pack("<HB", 0x0762, 1) + b"\x00\x00\x00"
        ct_mic = AESCCM(b"\xff" * 16, tag_length=4).encrypt(nonce, b"\x08\x00\x01\x00", b"\x11")
        raw_svc = struct.pack("<HHB", 0x5058, 0x0762, 1) + mac_le + ct_mic[:-4] + b"\x00\x00\x00" + ct_mic[-4:]
        frame = parse_mibeacon(raw_svc, rssi=-50)
        assert frame is not None
        self.assertIsNone(decrypt_mibeacon(frame, b"\xff" * 16))
        self.assertIsNone(decrypt_mibeacon(frame, b"\x00" * 16))

        # 0x0008 armed, 0x100E locked bitmask, 0x0006 fingerprint match/fail, 0x000B inside unlock / lock away
        self.assertEqual(decode_mibeacon_eid(0x0008, b"\x00")[0][:2], ("armed", "ON"))
        self.assertEqual(decode_mibeacon_eid(0x0008, b"\x01")[0][:2], ("armed", "OFF"))
        self.assertEqual(decode_mibeacon_eid(0x100E, b"\x01")[0][:2], ("locked", "ON"))
        self.assertEqual(decode_mibeacon_eid(0x100E, b"\x00")[0][:2], ("locked", "OFF"))
        self.assertEqual(
            {k: v for k, v, _, _ in decode_mibeacon_eid(0x0006, struct.pack("<IB", 99, 0))},
            {"lock_key_id": 99, "lock_method": 1},
        )
        self.assertEqual(decode_mibeacon_eid(0x0006, struct.pack("<IB", 99, 1)), [])
        unlock_in = bytes([0x14]) + struct.pack("<II", 5, 1700000010)  # action=4 (inside unlock)
        self.assertEqual({k: v for k, v, _, _ in decode_mibeacon_eid(0x000B, unlock_in)}["locked"], "OFF")
        lock_away = bytes([0x08]) + struct.pack("<II", 0, 1700000011)  # action=8 (lock away)
        self.assertEqual({k: v for k, v, _, _ in decode_mibeacon_eid(0x000B, lock_away)}["locked"], "ON")

    def test_v0101_modern_ht_and_miot_eids(self) -> None:
        # 1. End-to-end decrypt + parse + decode of real MiBeacon v5 HT sensor packets
        real_cases = [
            # MJWSD06MMC (0x55B5, has_mac=False): 0x4801 -> temperature=25.2
            (
                b"HY\xb5U:\x86\x99\xbd\xa0SD\x8f\x12\x00\x00[\x04mj",
                "A4:C1:38:80:15:07",
                "4d8f1373fb4d3bab557d0ebd1c78f8c4",
                {"temperature": 25.2},
            ),
            # MJWSD06MMC 2025 hw batch (0x5BEA, has_mac=False): 0x4801 -> temperature=25.2
            (
                b"HY\xea[:\xe4\xda\x12\xe2\xb1\xfb\xf5\x12\x00\x00B\xb2\x9fP",
                "A4:C1:38:80:15:07",
                "4d8f1373fb4d3bab557d0ebd1c78f8c4",
                {"temperature": 25.2},
            ),
            # MJWSD06MMC (0x55B5, has_mac=True): 0x4802 -> humidity=39.0
            (
                b"XY\xb5U4\x07\x15\x808\xc1\xa4\xbc\xc72\x98\x0e\x00\x00f\x96\x0f\x10",
                "A4:C1:38:80:15:07",
                "4d8f1373fb4d3bab557d0ebd1c78f8c4",
                {"humidity": 39.0},
            ),
            # XMWSDJ04MMC (0x1203, has_mac=False): 0x4C08 -> humidity=45.0
            (
                b"HY\x03\x12\xa4\x1bwn|\x96\xad\xd7\x00\x00\x00\xf2\xbfT[",
                "2C:11:65:25:70:04",
                "b2cf9a553d53571b5657defd582d676e",
                {"humidity": 45.0},
            ),
            # LYWSD02MMC v2 (0x2542): 0x4C01 -> temperature=26.1, 0x4C02 -> humidity=38.0
            (
                b'HXB%) -\x8czv\xb7V\xa8*\x00x\xb8"N',
                "A4:C1:38:0E:FD:78",
                "19b1c678ab0a8bc3dc77765f059188d4",
                {"temperature": 26.1},
            ),
            (
                b"XXB%\x88x\xfd\x0e8\xc1\xa4\x05\xf6S\x8a\xa7*\x00b\xb1\xa9f",
                "A4:C1:38:0E:FD:78",
                "19b1c678ab0a8bc3dc77765f059188d4",
                {"humidity": 38.0},
            ),
        ]
        for raw, mac, bk_hex, expected in real_cases:
            frame = parse_mibeacon(raw, fallback_mac=mac)
            self.assertIsNotNone(frame)
            assert frame is not None
            dec = decrypt_mibeacon(frame, bytes.fromhex(bk_hex))
            self.assertIsNotNone(dec)
            assert dec is not None
            vals = {
                k: v
                for obj in parse_mibeacon_objects(dec[0])
                for k, v, _comp, _meta in decode_mibeacon_eid(obj.eid, obj.edata)
            }
            self.assertEqual(vals, expected)

        # 2. 0x4808 float32 humidity + NaN/Inf/out-of-range guards for new float32 EIDs
        self.assertEqual(decode_mibeacon_eid(0x4808, struct.pack("<f", 54.36))[0][:2], ("humidity", 54.4))
        for bad_f in (float("nan"), float("inf"), float("-inf")):
            raw_f = struct.pack("<f", bad_f)
            for eid in (0x4801, 0x4802, 0x4808, 0x4C08, 0x4805):
                self.assertEqual(decode_mibeacon_eid(eid, raw_f), [])
        self.assertEqual(decode_mibeacon_eid(0x4801, struct.pack("<f", 130.0)), [])
        self.assertEqual(decode_mibeacon_eid(0x4802, struct.pack("<f", 105.0)), [])
        self.assertEqual(decode_mibeacon_eid(0x4808, struct.pack("<f", -1.0)), [])
        self.assertEqual(decode_mibeacon_eid(0x4C08, struct.pack("<f", 101.0)), [])
        self.assertEqual(decode_mibeacon_eid(0x4805, struct.pack("<f", -2.0)), [])

        # 3. Battery (0x5003), illuminance (0x4805), door/tamper, moisture, occupancy & actions
        self.assertEqual(decode_mibeacon_eid(0x5003, bytes([91]))[0][:2], ("battery", 91))
        self.assertEqual(decode_mibeacon_eid(0x4805, struct.pack("<f", 345.67))[0][:2], ("illuminance", 345.7))
        self.assertEqual({k: v for k, v, _, _ in decode_mibeacon_eid(0x4804, b"\x01")}, {"opening": "ON"})
        self.assertEqual(
            {k: v for k, v, _, _ in decode_mibeacon_eid(0x4804, b"\x02")},
            {"opening": "OFF", "door_left_open": "OFF", "tamper": "OFF"},
        )
        self.assertEqual(decode_mibeacon_eid(0x4804, b"\x09"), [])
        self.assertEqual(decode_mibeacon_eid(0x480C, b"\x00")[0][:2], ("opening", "ON"))
        self.assertEqual(decode_mibeacon_eid(0x480C, b"\x01")[0][:2], ("opening", "OFF"))
        self.assertEqual(decode_mibeacon_eid(0x480C, b"\x03"), [])
        self.assertEqual(
            {k: v for k, v, _, _ in decode_mibeacon_eid(0x4A0F, b"\x01")},
            {"opening": "ON", "tamper": "ON"},
        )
        self.assertEqual(
            {k: v for k, v, _, _ in decode_mibeacon_eid(0x4A1A, b"\x01")},
            {"opening": "ON", "door_left_open": "ON"},
        )
        self.assertEqual(decode_mibeacon_eid(0x4806, b"\x01")[0][:2], ("moisture", "ON"))
        self.assertEqual(decode_mibeacon_eid(0x487B, b"\x00")[0][:2], ("moisture", "OFF"))
        self.assertEqual(decode_mibeacon_eid(0x483C, b"\x01")[0][:2], ("occupancy", "ON"))
        self.assertEqual(decode_mibeacon_eid(0x483C, b"\x00")[0][:2], ("occupancy", "OFF"))
        self.assertEqual(decode_mibeacon_eid(0x5412, b"\x01")[0][:2], ("occupancy_close_range", "ON"))
        self.assertEqual(decode_mibeacon_eid(0x560C, b"\x00")[0][:2], ("action", "single"))
        self.assertEqual(decode_mibeacon_eid(0x560D, b"\x00")[0][:2], ("action", "double"))
        self.assertEqual(decode_mibeacon_eid(0x560E, b"\x00")[0][:2], ("action", "long"))

    def test_multi_brand_passive_ble_decoders(self) -> None:
        from xiaomi_mesh.mibeacon import (
            decode_atc_pvvx_service_data,
            decode_bthome_v2_service_data,
            decode_multi_brand_passive_adv,
            decode_qingping_service_data,
            decode_switchbot_adv,
        )

        # 1. Qingping (0xFDCD): Temp/Hum + Pressure + PM2.5/PM10 + CO2 + Battery
        qp_mac_le = bytes.fromhex("582D34010203")[::-1]
        qp_raw = (
            bytes([0x00, 0x0E])
            + qp_mac_le
            + bytes([0x01, 4])
            + struct.pack("<hH", 235, 512)
            + bytes([0x07, 2])
            + struct.pack("<H", 10132)
            + bytes([0x12, 4])
            + struct.pack("<HH", 12, 18)
            + bytes([0x13, 2])
            + struct.pack("<H", 620)
            + bytes([0x02, 1, 88])
        )
        qp = decode_qingping_service_data(qp_raw)
        assert qp is not None
        self.assertEqual(qp.brand, "Qingping")
        self.assertEqual(qp.mac, "58:2D:34:01:02:03")
        qp_map = {k: v for k, v, _, _ in qp.items}
        self.assertEqual(qp_map["temperature"], 23.5)
        self.assertEqual(qp_map["humidity"], 51.2)
        self.assertEqual(qp_map["pressure"], 1013.2)
        self.assertEqual(qp_map["pm25"], 12)
        self.assertEqual(qp_map["pm10"], 18)
        self.assertEqual(qp_map["co2"], 620)
        self.assertEqual(qp_map["battery"], 88)

        # 2. ATC1441 & PVVX (0x181A)
        atc_raw = bytes.fromhex("A4C138112233") + struct.pack(">hBBHB", 245, 55, 92, 2985, 7)
        atc = decode_atc_pvvx_service_data(atc_raw)
        assert atc is not None
        self.assertEqual(atc.protocol, "atc1441")
        atc_map = {k: v for k, v, _, _ in atc.items}
        self.assertEqual(atc_map["temperature"], 24.5)
        self.assertEqual(atc_map["voltage"], 2.985)

        pvvx_raw = bytes.fromhex("A4C138112233")[::-1] + struct.pack("<hHHBBB", 2465, 5525, 2990, 93, 9, 0x04)
        pvvx = decode_atc_pvvx_service_data(pvvx_raw)
        assert pvvx is not None
        self.assertEqual(pvvx.protocol, "pvvx")
        pvvx_map = {k: v for k, v, _, _ in pvvx.items}
        self.assertEqual(pvvx_map["temperature"], 24.65)
        self.assertEqual(pvvx_map["humidity"], 55.25)
        self.assertEqual(pvvx_map["voltage"], 2.99)
        self.assertEqual(pvvx_map["battery"], 93)

        # 3. BTHome v2 (0xFCD2) plaintext + AES-CCM + replay protection
        bth_plain_raw = (
            bytes([0x40, 0x00, 11, 0x01, 87, 0x02])
            + struct.pack("<h", 2345)
            + bytes([0x03])
            + struct.pack("<H", 4820)
            + bytes([0x04])
            + (101235).to_bytes(3, "little")
        )
        bth_plain = decode_bthome_v2_service_data(bth_plain_raw, "A4:C1:38:55:66:77")
        assert bth_plain is not None
        self.assertEqual(bth_plain.brand, "BTHome")
        bth_pmap = {k: v for k, v, _, _ in bth_plain.items}
        self.assertEqual(bth_pmap["battery"], 87)
        self.assertEqual(bth_pmap["temperature"], 23.45)
        self.assertEqual(bth_pmap["humidity"], 48.2)
        self.assertEqual(bth_pmap["pressure"], 1012.35)

        bth_key = bytes.fromhex("00112233445566778899aabbccddeeff")
        cnt_bytes = struct.pack("<I", 42)
        nonce = bytes.fromhex("A4C138556677") + b"\xd2\xfc\x41" + cnt_bytes
        ct_mic = AESCCM(bth_key, tag_length=4).encrypt(
            nonce, bytes([0x01, 79, 0x02]) + struct.pack("<h", 2150), b""
        )
        bth_enc_raw = b"\x41" + ct_mic[:-4] + cnt_bytes + ct_mic[-4:]
        tracker = MiBeaconCounterTracker()
        bth_enc = decode_bthome_v2_service_data(
            bth_enc_raw, "A4:C1:38:55:66:77", bindkey=bth_key, counter_tracker=tracker, now=10.0
        )
        assert bth_enc is not None
        self.assertEqual({k: v for k, v, _, _ in bth_enc.items}, {"battery": 79, "temperature": 21.5})
        # Duplicate counter rejected as replay
        self.assertIsNone(
            decode_bthome_v2_service_data(
                bth_enc_raw, "A4:C1:38:55:66:77", bindkey=bth_key, counter_tracker=tracker, now=11.0
            )
        )

        # 4. SwitchBot (0xFD3D + mfr 0x0969) & unified dispatcher
        sb_svc = bytes([0x35, 0x00, 95])
        sb_mfr = b"\x00" * 8 + bytes([0x05, 0x80 | 24, 52]) + b"\x00\x00" + struct.pack(">H", 780)
        sb = decode_switchbot_adv(sb_svc, sb_mfr, mac="CC:DD:EE:01:02:03")
        assert sb is not None
        self.assertEqual(sb.brand, "SwitchBot")
        self.assertEqual(sb.model, "MeterProCO2")
        self.assertEqual(
            {k: v for k, v, _, _ in sb.items},
            {"battery": 95, "temperature": 24.5, "humidity": 52.0, "co2": 780},
        )
        adv = ParsedBleAdv(
            mac="CC:DD:EE:01:02:03",
            rssi=-55,
            service_data_16={0xFD3D: sb_svc},
            manufacturer_data={0x0969: sb_mfr},
        )
        self.assertTrue(adv.has_passive_ble)
        unified = decode_multi_brand_passive_adv(adv)
        assert unified is not None
        self.assertEqual(unified.protocol, "switchbot")

    def test_v0120_replay_window_scales_hhcc_kettle_toothbrush_door_and_bthome(self) -> None:
        """Verify 64-bit out-of-order replay window, Xiaomi scales, MiBeacon EIDs, HHCC, and BTHome v1/v2."""
        from xiaomi_mesh.mibeacon import (
            decode_bthome_v1_service_data,
            decode_bthome_v2_service_data,
            decode_hhcc_service_data,
            decode_multi_brand_passive_adv,
            decode_xiaomi_scale_service_data,
        )

        # 1. Multi-proxy out-of-order 64-bit sliding replay window
        mac = "A4:C1:38:66:77:88"
        tracker = MiBeaconCounterTracker(max_entries=32, silence_s=600.0)
        self.assertTrue(tracker.should_decrypt(mac, 101, 10.0, strict_v4=True))
        self.assertTrue(tracker.commit(mac, 101, 10.0, strict_v4=True))
        # Out-of-order cnt=100 from a second proxy is accepted once within the 64-bit window
        self.assertTrue(tracker.should_decrypt(mac, 100, 10.2, strict_v4=True))
        self.assertTrue(tracker.commit(mac, 100, 10.2, strict_v4=True))
        # Duplicates of 100 and 101 are rejected both pre-decrypt and on commit
        self.assertFalse(tracker.should_decrypt(mac, 100, 10.3, strict_v4=True))
        self.assertFalse(tracker.commit(mac, 100, 10.3, strict_v4=True))
        self.assertFalse(tracker.should_decrypt(mac, 101, 10.4, strict_v4=True))
        self.assertFalse(tracker.commit(mac, 101, 10.4, strict_v4=True))
        # Advance to 1100 and verify rollback inside vs outside the 64-bit window
        self.assertTrue(tracker.commit(mac, 1100, 11.0, strict_v4=True))
        self.assertTrue(tracker.should_decrypt(mac, 1037, 11.1, strict_v4=True))
        self.assertTrue(tracker.commit(mac, 1037, 11.1, strict_v4=True))
        self.assertFalse(tracker.should_decrypt(mac, 1037, 11.2, strict_v4=True))
        # Rollback outside 64-bit window (bwd >= 64, cnt >= 0x0400) is rejected
        self.assertFalse(tracker.should_decrypt(mac, 1036, 11.3, strict_v4=True))
        self.assertFalse(tracker.commit(mac, 1036, 11.3, strict_v4=True))

        # 2. Xiaomi Weight Scale (0x181D, 10B) & Body Composition Scale (0x181B, 13B)
        scale_mac = "5C:CA:D3:11:22:33"
        raw_181d_unstab = struct.pack("<BH", 0x02, 13100) + b"\x00" * 7  # 65.5 kg, not stabilized
        res_181d_u = decode_xiaomi_scale_service_data(raw_181d_unstab, scale_mac, uuid16=0x181D)
        assert res_181d_u is not None
        self.assertEqual(
            {k: v for k, v, _, _ in res_181d_u.items},
            {"weight_non_stabilized": 65.5, "stabilized": "OFF"},
        )

        raw_181d_stab = struct.pack("<BH", 0x22, 13100) + b"\x00" * 7  # 65.5 kg, stabilized
        res_181d_s = decode_xiaomi_scale_service_data(raw_181d_stab, scale_mac, uuid16=0x181D)
        assert res_181d_s is not None
        self.assertEqual(
            {k: v for k, v, _, _ in res_181d_s.items},
            {"weight": 65.5, "stabilized": "ON"},
        )

        raw_181d_removed = struct.pack("<BH", 0xA2, 0) + b"\x00" * 7  # load_removed=1 does not zero weight
        res_181d_r = decode_xiaomi_scale_service_data(raw_181d_removed, scale_mac, uuid16=0x181D)
        assert res_181d_r is not None
        self.assertEqual({k: v for k, v, _, _ in res_181d_r.items}, {"stabilized": "OFF"})

        raw_181b_stab = bytes([0x02, 0x22]) + b"\x00" * 7 + struct.pack("<HH", 512, 14000)  # 70.0 kg, imp=512
        res_181b_s = decode_multi_brand_passive_adv(
            ParsedBleAdv(mac=scale_mac, rssi=-52, service_data_16={0x181B: raw_181b_stab})
        )
        assert res_181b_s is not None
        self.assertEqual(
            {k: v for k, v, _, _ in res_181b_s.items},
            {"weight": 70.0, "stabilized": "ON", "impedance": 512},
        )

        raw_181b_removed = bytes([0x02, 0x80]) + b"\x00" * 7 + struct.pack("<HH", 0, 0)
        res_181b_r = decode_xiaomi_scale_service_data(raw_181b_removed, scale_mac, uuid16=0x181B)
        assert res_181b_r is not None
        self.assertEqual({k: v for k, v, _, _ in res_181b_r.items}, {"stabilized": "OFF"})

        # 3. S400 Scale (0x6E16)
        s400_packed = 655 | (22 << 11) | (5120 << 18)  # 65.5 kg, 72 bpm (22+50), 512.0 ohm
        s400_vals = {k: v for k, v, _, _ in decode_mibeacon_eid(0x6E16, b"\x00" + struct.pack("<I", s400_packed))}
        self.assertEqual(s400_vals, {"weight": 65.5, "heart_rate": 72, "impedance": 512.0})

        # 4. HHCC Flower Care (0xFD50) + MiBeacon EIDs 0x1008 / 0x1009
        hhcc_raw = bytes([45]) + struct.pack(">H", 235) + (1200).to_bytes(3, "big") + bytes([82]) + struct.pack(">H", 350)
        hhcc_res = decode_hhcc_service_data(hhcc_raw, "C4:7C:8D:11:22:33")
        assert hhcc_res is not None
        self.assertEqual(hhcc_res.protocol, "hhcc")
        self.assertEqual(
            {k: v for k, v, _, _ in hhcc_res.items},
            {"soil_moisture": 45, "temperature": 23.5, "illuminance": 1200, "battery": 82, "conductivity": 350},
        )
        self.assertEqual(decode_mibeacon_eid(0x1008, bytes([48]))[0][:2], ("soil_moisture", 48))
        self.assertEqual(decode_mibeacon_eid(0x1009, struct.pack("<H", 420))[0][:2], ("conductivity", 420))

        # 5. Kettle (0x1005), Toothbrush (0x0010 / 0x3003), and 1-byte door (0x100F)
        self.assertEqual(
            {k: v for k, v, _, _ in decode_mibeacon_eid(0x1005, bytes([1, 95]))},
            {"power_switch": "ON", "temperature": 95.0},
        )
        self.assertEqual(
            {k: v for k, v, _, _ in decode_mibeacon_eid(0x0010, bytes([0, 3]))},
            {"toothbrush": "ON", "toothbrush_counter": 3},
        )
        self.assertEqual(
            {k: v for k, v, _, _ in decode_mibeacon_eid(0x0010, bytes([1, 92]))},
            {"toothbrush": "OFF", "toothbrush_score": 92},
        )
        self.assertEqual(
            {k: v for k, v, _, _ in decode_mibeacon_eid(0x3003, bytes([0, 0, 0, 0, 0, 85]))},
            {"toothbrush": "ON", "toothbrush_score": 85},
        )
        self.assertEqual(
            {k: v for k, v, _, _ in decode_mibeacon_eid(0x3003, bytes([1, 0, 0, 0, 0, 96]))},
            {"toothbrush": "OFF", "toothbrush_score": 96},
        )
        self.assertEqual(decode_mibeacon_eid(0x100F, b"\x00")[0][:2], ("door", "ON"))
        self.assertEqual(decode_mibeacon_eid(0x100F, b"\x01")[0][:2], ("door", "OFF"))

        # 6. BTHome v1 (0x181C) and BTHome v2 embedded MAC + weight (0x06)
        bth1_raw = bytes([0x02, 0x01, 90, 0x23, 0x02]) + struct.pack("<h", 2345)
        bth1_res = decode_bthome_v1_service_data(bth1_raw, "A4:C1:38:AA:BB:CC", uuid16=0x181C)
        assert bth1_res is not None
        self.assertEqual(bth1_res.protocol, "bthome_v1")
        self.assertEqual({k: v for k, v, _, _ in bth1_res.items}, {"battery": 90, "temperature": 23.45})

        embedded_mac_le = bytes.fromhex("A4C138998877")[::-1]
        bth2_raw = bytes([0x42]) + embedded_mac_le + bytes([0x06]) + struct.pack("<H", 6845)
        bth2_res = decode_bthome_v2_service_data(bth2_raw, "00:11:22:33:44:55")
        assert bth2_res is not None
        self.assertEqual(bth2_res.mac, "A4:C1:38:99:88:77")
        self.assertEqual({k: v for k, v, _, _ in bth2_res.items}, {"weight": 68.45})

    def test_pr7_miot_lock_linptech_and_extended_battery_eids(self) -> None:
        def _kv(eid: int, edata: bytes, *, model: str = "") -> dict[str, object]:
            return {k: v for k, v, _, _ in decode_mibeacon_eid(eid, edata, model=model)}

        ts_valid = 1_750_000_000

        # 1. 0x4A14 lock events across Lumi (<HIBBB), Xiaomi V2 (<BHIBB), Loock (<BBBHI), 4cs (<BBBHI)
        lumi_unlock = struct.pack("<HIBBB", 7, ts_valid, 2, 2, 2)  # unlock outdoor by fingerprint
        res_lumi = _kv(0x4A14, lumi_unlock, model="lumi.lock.mcn008")
        self.assertEqual(res_lumi["lock_action"], "unlock_outside")
        self.assertEqual(res_lumi["lock_method"], "fingerprint")
        self.assertEqual(res_lumi["lock_key_id"], 7)
        self.assertEqual(res_lumi["lock_position"], "outdoor")
        self.assertEqual(res_lumi["action"], "unlock_outside")
        self.assertEqual(res_lumi["locked"], "OFF")

        # Lumi action=5 is release_lock_inside (NOT unlock -> must not force locked=OFF)
        lumi_rel = struct.pack("<HIBBB", 0, ts_valid, 5, 15, 1)
        res_rel = _kv(0x4A14, lumi_rel, model="lumi.lock.mcn008")
        self.assertEqual(res_rel["lock_action"], "release_lock_inside")
        self.assertNotIn("locked", res_rel)

        # Xiaomi V2 (<BHIBB): action=7 is away_mode_on (armed=ON), action=3 is lock_inside (locked=ON)
        s20_away = struct.pack("<BHIBB", 1, 12, ts_valid, 1, 7)
        res_s20_away = _kv(0x4A14, s20_away, model="xiaomi.lock.s20pro")
        self.assertEqual(res_s20_away["lock_action"], "away_mode_on")
        self.assertEqual(res_s20_away["armed"], "ON")
        s20_inside = struct.pack("<BHIBB", 9, 0, ts_valid, 1, 3)  # button_unlock_inside? action=3=lock_inside
        res_s20_in = _kv(0x4A14, s20_inside, model="xiaomi.lock.m30fc")
        self.assertEqual(res_s20_in["lock_action"], "lock_inside")
        self.assertEqual(res_s20_in["lock_method"], "button_unlock_inside")
        self.assertEqual(res_s20_in["locked"], "ON")

        # Loock (<BBBHI) + Xiaomi 4cs (method=15 remote, <BBBHI) + unsynced clock + short payload
        loock_ev = struct.pack("<BBBHI", 1, 2, 2, 19, ts_valid)
        self.assertEqual(_kv(0x4A14, loock_ev, model="loock.lock.v2203")["lock_action"], "unlock_inside")
        cs4_ev = struct.pack("<BBBHI", 2, 15, 2, 88, ts_valid)
        res_4cs = _kv(0x4A14, cs4_ev, model="xiaomi.lock.4cs")
        self.assertEqual(res_4cs["lock_method"], "remote")
        self.assertEqual(res_4cs["lock_action"], "unlock_outside")
        unsynced_v2 = struct.pack("<BHIBB", 2, 5, 1234, 2, 2)
        self.assertEqual(_kv(0x4A14, unsynced_v2, model="xiaomi.lock.s20pro")["lock_action"], "unlock_outside")
        self.assertEqual(_kv(0x4A14, b"\x01\x02\x03"), {})

        # 2. 0x4E14 service-3 lock event (OMS <HBBBI + fallback to 0x4A14)
        oms_ev = struct.pack("<HBBBI", 33, 2, 2, 2, ts_valid)
        res_oms = _kv(0x4E14, oms_ev, model="oms.lock.dl01")
        self.assertEqual(res_oms["lock_action"], "unlock_outside")
        self.assertEqual(res_oms["lock_key_id"], 33)
        self.assertEqual(_kv(0x4E14, lumi_unlock)["lock_action"], "unlock_outside")

        # 3. 0x4A07 & 0x4E07 lock exceptions (model-specific V2 / OMS vs Lumi/Loock)
        self.assertEqual(
            _kv(0x4A07, struct.pack("<BI", 9, ts_valid), model="xiaomi.lock.s20pro"),
            {"lock_error": "door_left_open", "action": "door_left_open", "opening": "ON", "door_left_open": "ON"},
        )
        self.assertEqual(
            _kv(0x4A07, struct.pack("<BI", 23, ts_valid), model="xiaomi.lock.s20pro"),
            {"lock_error": "lithium_battery_temp_normal", "action": "lithium_battery_temp_normal"},
        )
        self.assertEqual(
            _kv(0x4A07, struct.pack("<BI", 10, ts_valid), model="xiaomi.lock.s20pro"),
            {"lock_error": "door_closed_after_ajar", "action": "door_closed_after_ajar", "opening": "OFF", "door_stuck": "OFF"},
        )
        self.assertEqual(
            _kv(0x4A07, struct.pack("<IB", ts_valid, 25), model="lumi.lock.mcn008")["tamper"],
            "ON",
        )
        res_4e07 = _kv(0x4E07, struct.pack("<BI", 25, ts_valid), model="oms.lock.dl01")
        self.assertEqual(res_4e07["lock_error"], "unlock_inside_after_away")
        self.assertNotIn("tamper", res_4e07)
        self.assertEqual(_kv(0x4E07, struct.pack("<BI", 23, ts_valid))["door_stuck"], "ON")
        self.assertEqual(_kv(0x4E07, struct.pack("<BI", 24, ts_valid))["door_left_open"], "ON")

        # 4. 0x4C15 / 0x5015 door state across standard, Xiaomi V2 bitflags, and Loock bitflags
        self.assertEqual(_kv(0x4C15, b"\x01")["locked"], "ON")
        self.assertEqual(_kv(0x5015, b"\x02")["locked"], "OFF")
        self.assertEqual(_kv(0x4C15, b"\x03")["door_left_open"], "ON")
        self.assertEqual(_kv(0x4C15, b"\x03", model="xiaomi.lock.s20pro")["door_stuck"], "OFF")
        self.assertEqual(_kv(0x4C15, bytes([50]), model="xiaomi.lock.m30fc")["locked"], "OFF")
        self.assertEqual(_kv(0x4C15, bytes([21]), model="xiaomi.lock.s20pro")["door_left_open"], "ON")
        self.assertEqual(_kv(0x4C15, bytes([20]), model="loock.lock.v2203")["locked"], "ON")
        self.assertEqual(_kv(0x4C15, bytes([20]), model="xiaomi.lock.s20pro")["door_stuck"], "ON")
        self.assertEqual(_kv(0x4C15, bytes([64]), model="loock.lock.v2203")["door_stuck"], "ON")

        # 5. Doorbell + extended battery service IDs + low-battery events
        for db_eid in (0x5606, 0x5A06, 0x5E06):
            self.assertEqual(_kv(db_eid, struct.pack("<I", ts_valid)), {"action": "doorbell"})
        for bat_eid in (0x5403, 0x5803, 0x5C03, 0x6003):
            self.assertEqual(_kv(bat_eid, bytes([77])), {"battery": 77})
        for low_eid in (0x5201, 0x5601, 0x5A01, 0x5E01):
            self.assertEqual(_kv(low_eid, b""), {"battery_low": "ON"})

        # 6. Linptech HS1BB2 / ES5B durations & custom events
        self.assertEqual(
            _kv(0x4835, struct.pack("<H", 5)),
            {"no_motion_seconds": 300, "occupancy": "OFF"},
        )
        self.assertEqual(
            _kv(0x4852, b"\x00"),
            {"no_motion_seconds": 0, "occupancy": "ON"},
        )
        self.assertEqual(
            _kv(0x4851, b"\x03"),
            {"has_someone_seconds": 180, "occupancy": "ON"},
        )
        self.assertEqual(_kv(0x4851, b"\x01\x02\x03"), {})  # invalid 3-byte width rejected
        self.assertEqual(_kv(0x4A1C, b""), {"action": "device_reset"})
        self.assertEqual(_kv(0x5661, b""), {})  # empty ES5B custom event rejected
        self.assertEqual(_kv(0x5661, b"\x01"), {"action": "off_light_leave"})
        self.assertEqual(_kv(0x5661, b"\x06"), {"action": "radar_noise_critical"})
        self.assertEqual(_kv(0x5661, b"\x63"), {"action": "custom_event_99"})

        # 7. End-to-end encrypted MiBeacon v5 frame for Xiaomi V2 lock
        mac = "A4:C1:38:55:66:77"
        mac_le = bytes(int(x, 16) for x in mac.split(":"))[::-1]
        pdid = 0x1234
        fcnt = 0x11
        ext_cnt = b"\x02\x00\x00"
        bkey = bytes.fromhex("ffeeddccbbaa99887766554433221100")
        plain = (
            struct.pack("<HB", 0x4A14, 9) + struct.pack("<BHIBB", 2, 3, ts_valid, 2, 2)
            + struct.pack("<HBB", 0x5C03, 1, 82)
        )
        nonce = mac_le + struct.pack("<HB", pdid, fcnt) + ext_cnt
        ct_mic = AESCCM(bkey, tag_length=4).encrypt(nonce, plain, b"\x11")
        raw_svc = struct.pack("<HHB", 0x5058, pdid, fcnt) + mac_le + ct_mic[:-4] + ext_cnt + ct_mic[-4:]
        frame = parse_mibeacon(raw_svc, rssi=-52)
        assert frame is not None
        dec = decrypt_mibeacon(frame, bkey)
        assert dec is not None
        decoded = {k: v for k, v, _, _ in decode_mibeacon_payload(dec[0], model="xiaomi.lock.s20pro")}
        self.assertEqual(decoded["lock_action"], "unlock_outside")
        self.assertEqual(decoded["lock_method"], "fingerprint")
        self.assertEqual(decoded["locked"], "OFF")
        self.assertEqual(decoded["battery"], 82)


if __name__ == "__main__":
    unittest.main()
