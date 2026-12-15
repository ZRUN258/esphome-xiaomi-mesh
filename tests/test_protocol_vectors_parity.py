"""Cross-repo parity tests validating esphome-xiaomi-mesh against shared golden vectors."""
from __future__ import annotations

import hashlib
import json
import unittest
from pathlib import Path

from xiaomi_mesh import mesh_crypto, mibeacon, protocol_core

_REPO_ROOT = Path(__file__).resolve().parents[1]
_VEC_PATH = _REPO_ROOT / "tests" / "fixtures" / "xiaomi_protocol_vectors.json"
_VECTORS = json.loads(_VEC_PATH.read_text("utf-8"))


class TestProtocolVectorsParity(unittest.TestCase):
    def test_kdf_and_beacon_vectors(self) -> None:
        kdf = _VECTORS["kdf"]
        for row in kdf["s1"]:
            expected = bytes.fromhex(row["expected_hex"])
            self.assertEqual(protocol_core.s1(bytes.fromhex(row["m_hex"])), expected)
            self.assertEqual(mesh_crypto.s1(bytes.fromhex(row["m_hex"])), expected)

        k1 = kdf["k1"]
        k1_exp = bytes.fromhex(k1["expected_hex"])
        self.assertEqual(
            mesh_crypto.k1(bytes.fromhex(k1["n_hex"]), bytes.fromhex(k1["salt_hex"]), bytes.fromhex(k1["p_hex"])),
            k1_exp,
        )

        for row in kdf["k2"]:
            nk = bytes.fromhex(row["net_key_hex"])
            p = bytes.fromhex(row["p_hex"])
            expected = (row["nid"], bytes.fromhex(row["enc_key_hex"]), bytes.fromhex(row["priv_key_hex"]))
            self.assertEqual(mesh_crypto.k2(nk, p), expected)

        self.assertEqual(mesh_crypto.k3(bytes.fromhex(kdf["k3"]["net_key_hex"])), bytes.fromhex(kdf["k3"]["expected_hex"]))
        self.assertEqual(mesh_crypto.k4(bytes.fromhex(kdf["k4"]["app_key_hex"])), kdf["k4"]["expected"])
        self.assertEqual(
            mesh_crypto.derive_identity_key(bytes.fromhex(kdf["identity_key"]["net_key_hex"])),
            bytes.fromhex(kdf["identity_key"]["expected_hex"]),
        )
        self.assertEqual(
            mesh_crypto.derive_beacon_key(bytes.fromhex(kdf["beacon_key"]["net_key_hex"])),
            bytes.fromhex(kdf["beacon_key"]["expected_hex"]),
        )

        beacon = _VECTORS["beacon"]
        net_id = bytes.fromhex(beacon["network_id_hex"])
        bkey = bytes.fromhex(beacon["beacon_key_hex"])
        res = mesh_crypto.verify_secure_network_beacon(bytes.fromhex(beacon["valid_hex"]), net_id, bkey)
        self.assertIsNotNone(res)
        assert res is not None
        self.assertEqual({k: res[k] for k in beacon["expected"]}, beacon["expected"])
        self.assertIsNone(mesh_crypto.verify_secure_network_beacon(bytes.fromhex(beacon["invalid_auth_hex"]), net_id, bkey))
        self.assertIsNone(mesh_crypto.verify_secure_network_beacon(bytes.fromhex(beacon["wrong_netid_hex"]), net_id, bkey))

    def test_sar_address_hsl_and_miot_vectors(self) -> None:
        for row in _VECTORS["sar"]:
            expected = [bytes.fromhex(h) for h in row["expected_hex"]]
            self.assertEqual(mesh_crypto.sar_encode(row["msg_type"], bytes.fromhex(row["payload_hex"]), mtu=row["mtu"]), expected)

        for row in _VECTORS["addresses"]["group"]:
            self.assertIs(mesh_crypto.is_group_address(row["input"]), row["expected"])
        for row in _VECTORS["addresses"]["parse"]:
            self.assertEqual(mesh_crypto.parse_mesh_address(row["raw"], allow_group=row["allow_group"]), row["expected"])

        for row in _VECTORS["color_hsl"]:
            r, g, b = row["rgb"]
            hsl = tuple(row["hsl16"])
            self.assertEqual(mesh_crypto.rgb_to_hsl16(r, g, b), hsl)
            self.assertEqual(mesh_crypto.rgb24_to_hsl16(row["rgb24"]), hsl)
            self.assertEqual(list(mesh_crypto.hsl16_to_rgb(*hsl)), row["roundtrip_rgb"])
            rr, gg, bb = row["roundtrip_rgb"]
            self.assertEqual(mesh_crypto.hsl16_to_rgb24(*hsl), (rr << 16) | (gg << 8) | bb)

        for row in _VECTORS["hsl_set"]:
            self.assertEqual(
                mesh_crypto.encode_hsl_set(row["lightness"], row["hue"], row["saturation"], row["tid"], ack=row["ack"]),
                bytes.fromhex(row["expected_hex"]),
            )

        miot = _VECTORS["miot"]
        for row in miot["get_property"]:
            self.assertEqual(mesh_crypto.encode_miot_get_property(row["siid"], row["piid"]), bytes.fromhex(row["expected_hex"]))

        for row in miot["set_property_common"]:
            exp_hex = row.get("expected_hex") or row["expected_with_omit_hex"]
            got = mesh_crypto.encode_miot_set_property(
                row["siid"],
                row["piid"],
                bytes.fromhex(row["value_hex"]),
                ack=row["ack"],
                tid=row["tid"],
                miot_type=row["miot_type"],
            )
            self.assertEqual(got, bytes.fromhex(exp_hex))

        for row in miot["typed_values"]:
            res = mesh_crypto.encode_miot_typed_value(row["fmt"], row["value"])
            self.assertIsNotNone(res)
            assert res is not None
            self.assertEqual(res[0], bytes.fromhex(row["expected_hex"]))
            self.assertEqual(res[1], row["miot_type"])

        for row in miot["decode_values"]:
            self.assertEqual(mesh_crypto.decode_miot_value(row["fmt"], bytes.fromhex(row["raw_hex"])), row["expected"])

        for row in miot["values_match"]:
            self.assertIs(
                mesh_crypto.mesh_values_match(row["reported"], row["target"], category=row["category"], piid=row["piid"]),
                row["expected"],
            )

    def test_mibeacon_vectors(self) -> None:
        mb = _VECTORS["mibeacon"]
        for row in mb["placeholders"]:
            self.assertIs(mibeacon.is_placeholder_beaconkey(row["input"]), row["expected"])

        objs = mibeacon.parse_mibeacon_objects(bytes.fromhex(mb["objects_tlv"]["raw_with_zero_and_tail_hex"]))
        self.assertEqual([[o.eid, o.edata.hex()] for o in objs], mb["objects_tlv"]["expected_keep_zero"])

        for fvec in mb["frames"]:
            frame = mibeacon.parse_mibeacon(bytes.fromhex(fvec["service_data_hex"]), fallback_mac=fvec["mac"])
            self.assertIsNotNone(frame)
            assert frame is not None
            dec = mibeacon.decrypt_mibeacon(frame, bytes.fromhex(fvec["bindkey_hex"]))
            self.assertIsNotNone(dec)
            assert dec is not None
            plain, fcnt = dec
            self.assertEqual(plain, bytes.fromhex(fvec["expected_plain_hex"]))
            self.assertEqual(fcnt, fvec["expected_full_cnt"])
            self.assertEqual([[o.eid, o.edata.hex()] for o in mibeacon.parse_mibeacon_objects(plain)], fvec["expected_objects"])

    def test_protocol_core_matches_hacs_bundled_and_siblings(self) -> None:
        bundled = hashlib.sha256((_REPO_ROOT / "custom_components/esphome_xiaomi_mesh/mesh/protocol_core.py").read_bytes()).hexdigest()
        local = hashlib.sha256((_REPO_ROOT / "xiaomi_mesh/protocol_core.py").read_bytes()).hexdigest()
        self.assertEqual(bundled, local)

        unihome_root = Path("/Volumes/PhotoVault/ai-offload/unihome")
        xiaomihub_root = Path("/Users/a0000/Services/xiaomihub")
        if not (unihome_root.is_dir() and xiaomihub_root.is_dir()):
            return
        self.assertEqual(local, hashlib.sha256((unihome_root / "unihome/ble/protocol_core.py").read_bytes()).hexdigest())
        self.assertEqual(local, hashlib.sha256((xiaomihub_root / "ot/ble/protocol_core.py").read_bytes()).hexdigest())


if __name__ == "__main__":
    unittest.main()
