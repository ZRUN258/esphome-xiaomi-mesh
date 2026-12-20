"""Regression tests for ESPHome Xiaomi Mesh audit items EM-03, EM-04, EM-05."""
from __future__ import annotations

import unittest

from xiaomi_mesh.mibeacon import decode_bthome_v2_service_data, mac_int_to_str
from xiaomi_mesh.protocol_core import encode_miot_value


class TestAuditRegressions(unittest.TestCase):
    def test_em03_bthome_v2_object_0x0f_and_truncated_0x53(self) -> None:
        res1 = decode_bthome_v2_service_data(bytes.fromhex("400f01026409"), "AA:BB:CC:DD:EE:01")
        self.assertIsNotNone(res1)
        assert res1 is not None
        self.assertTrue(any(it[0] == "temperature" for it in res1.items))

        res2 = decode_bthome_v2_service_data(bytes.fromhex("4001640f01026409"), "AA:BB:CC:DD:EE:01")
        self.assertIsNotNone(res2)
        assert res2 is not None
        keys = {it[0] for it in res2.items}
        self.assertIn("battery", keys)
        self.assertIn("temperature", keys)

        # Truncated 0x53 text object stops cleanly without raising.
        res3 = decode_bthome_v2_service_data(bytes.fromhex("4001645310aa"), "AA:BB:CC:DD:EE:01")
        self.assertIsNotNone(res3)
        assert res3 is not None
        self.assertEqual([it[0] for it in res3.items], ["battery"])

    def test_em04_encode_miot_value_strict_rejects_bool_and_oob(self) -> None:
        with self.assertRaises(ValueError):
            encode_miot_value("uint8", 300, strict=True)
        with self.assertRaises(ValueError):
            encode_miot_value("int8", -200, strict=True)
        with self.assertRaises(TypeError):
            encode_miot_value("uint8", True, strict=True)
        self.assertEqual(encode_miot_value("uint8", 42, strict=True), b"\x2a")

    def test_em05_mac_int_to_str_rejects_over_48bit(self) -> None:
        with self.assertRaises(ValueError):
            mac_int_to_str(1 << 48)
        with self.assertRaises(ValueError):
            mac_int_to_str(-1)
        self.assertEqual(mac_int_to_str(0xAABBCCDDEEFF), "AA:BB:CC:DD:EE:FF")


if __name__ == "__main__":
    unittest.main()
