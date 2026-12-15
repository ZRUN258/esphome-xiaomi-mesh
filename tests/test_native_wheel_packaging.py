"""Tests for PEP 427 native abi3 wheel building and slim Marketplace zip output."""
from __future__ import annotations

import base64
import hashlib
import importlib.util
import json
import shutil
import subprocess
import sys
import unittest
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
COMPONENT_DIR = ROOT / "custom_components" / "esphome_xiaomi_mesh"


def _load_script(name: str):
    path = ROOT / "scripts" / f"{name}.py"
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


class TestNativeWheelPackaging(unittest.TestCase):
    def test_build_native_wheel_and_isolated_import(self) -> None:
        wheel_mod = _load_script("build_native_wheel")
        so_path = COMPONENT_DIR / "_native" / "xiaomi_mesh_native.darwin_arm64.abi3.so"
        if not so_path.is_file():
            self.skipTest("xiaomi_mesh_native.darwin_arm64.abi3.so not present")

        ver = json.loads((COMPONENT_DIR / "manifest.json").read_text(encoding="utf-8"))["version"]
        import tempfile

        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            whl_path = wheel_mod.build_wheel(so_path, "darwin_arm64", ver, tmp / "wheels")
            self.assertEqual(whl_path.name, f"xiaomi_mesh_native-{ver}-cp312-abi3-macosx_11_0_arm64.whl")

            site_dir = tmp / "site"
            with zipfile.ZipFile(whl_path) as zf:
                names = set(zf.namelist())
                self.assertIn("xiaomi_mesh_native.abi3.so", names)
                dist_info = f"xiaomi_mesh_native-{ver}.dist-info"
                for fname in ("METADATA", "WHEEL", "RECORD"):
                    self.assertIn(f"{dist_info}/{fname}", names)

                for line in zf.read(f"{dist_info}/RECORD").decode("utf-8").strip().splitlines():
                    member, digest, size = line.split(",")
                    if member == f"{dist_info}/RECORD":
                        self.assertEqual((digest, size), ("", ""))
                        continue
                    blob = zf.read(member)
                    expected = (
                        "sha256="
                        + base64.urlsafe_b64encode(hashlib.sha256(blob).digest()).rstrip(b"=").decode("ascii")
                    )
                    self.assertEqual(digest, expected)
                    self.assertEqual(int(size), len(blob))

                zf.extractall(site_dir)

            # Copy component tree WITHOUT _native/ into tmp to confirm load_native() resolves wheel on sys.path
            fake_pkg_parent = tmp / "ha_cfg" / "custom_components" / "esphome_xiaomi_mesh"
            shutil.copytree(
                COMPONENT_DIR,
                fake_pkg_parent,
                ignore=shutil.ignore_patterns("_native", "__pycache__", ".pytest_cache"),
            )
            code = (
                "import sys; "
                f"sys.path.insert(0, {str(site_dir)!r}); "
                f"sys.path.insert(0, {str(fake_pkg_parent / 'core')!r}); "
                "import _native_loader; "
                "m = _native_loader.load_native(); "
                "rt = m.MeshRuntime(256); "
                "assert rt.diagnostics_snapshot()['catalog_models'] >= 4000; "
                "assert m.catalog_lookup_template_for_model('090615.switch.09dh2') is not None; "
            )
            proc = subprocess.run([sys.executable, "-I", "-c", code], capture_output=True, text=True)
            self.assertEqual(proc.returncode, 0, proc.stderr + proc.stdout)

    def test_slim_universal_zip_vs_offline_split_zips(self) -> None:
        zips_mod = _load_script("build_release_zips")
        import tempfile

        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            native_dir = tmp / "natives"
            native_dir.mkdir()
            for tag, _zn, _desc in zips_mod.ARCH_SPECS:
                (native_dir / f"xiaomi_mesh_native.{tag}.abi3.so").write_bytes(b"\x7fELF" + tag.encode())

            ver = json.loads((COMPONENT_DIR / "manifest.json").read_text(encoding="utf-8"))["version"]
            wheel_req = f"xiaomi-mesh-native=={ver}"
            outs = zips_mod.build_release_zips(
                component_dir=COMPONENT_DIR,
                native_dir=native_dir,
                out_dir=tmp / "dist",
                slim_universal=True,
                wheel_requirement=wheel_req,
            )

            with zipfile.ZipFile(outs["universal"]) as zf:
                names = set(zf.namelist())
                self.assertFalse(any(n.startswith("_native/") for n in names))
                manifest = json.loads(zf.read("manifest.json"))
                self.assertIn(wheel_req, manifest["requirements"])
                keys = list(manifest)
                self.assertEqual(keys[:2], ["domain", "name"])
                self.assertEqual(keys[2:], sorted(keys[2:]))

            with zipfile.ZipFile(outs["darwin_arm64"]) as zf:
                natives = [n for n in zf.namelist() if n.startswith("_native/")]
                self.assertEqual(natives, ["_native/xiaomi_mesh_native.darwin_arm64.abi3.so"])
                split_manifest = json.loads(zf.read("manifest.json"))
                self.assertNotIn(wheel_req, split_manifest["requirements"])
