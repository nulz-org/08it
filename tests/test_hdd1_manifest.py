from __future__ import annotations

import hashlib
import json
from pathlib import Path
import tempfile
from typing import Any
import unittest

from tools.hdd1_manifest import (
    ManifestError,
    build_manifest,
    load_source_descriptor,
    write_manifest,
)

IMAGE_SHA256 = "4acaca6c8128a60f7d7fa3cab3a8854bc0f88226f30ee9c33baebf8a2e377df9"


def source_descriptor() -> dict[str, Any]:
    return {
        "schema_version": 1,
        "image": {
            "sha256": IMAGE_SHA256,
            "size_bytes": 40_007_761_920,
            "sector_size_bytes": 512,
        },
        "partitions": [
            {
                "id": "hdd1",
                "label": "ITM HDD1",
                "start_sector": 63,
                "sector_count": 1_526_112,
                "size_bytes": 781_369_344,
                "sha256": "d189bbe5066e024d48140a83cefef4466bd2aa714835fba6be5f2bfc501523e0",
                "scope": "in-scope system partition",
            }
        ],
    }


class Hdd1ManifestTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary_directory = tempfile.TemporaryDirectory()
        self.root = Path(self.temporary_directory.name)

    def tearDown(self) -> None:
        self.temporary_directory.cleanup()

    def write_file(self, relative_path: str, content: bytes) -> Path:
        path = self.root / relative_path
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(content)
        return path

    def test_builds_sorted_classified_manifest_and_excludes_service_files(self) -> None:
        self.write_file("X2J/SKIN/IMAGE/COLOR0/CLUSTER1.RCL", b"skin")
        self.write_file("X2J/APP/APP.BIN", b"application")
        self.write_file("X2J/CNFTBL/CONF08_M3H.BIN", b"configuration")
        self.write_file("X2J/DSP/DSP.BIN", b"dsp")
        self.write_file("X2J/LANG/VOICE/JP/GUIDE/VSJPX000.GID", b"voice")
        self.write_file("X2J/LANG/LANGVER.DAT", b"00000.23")
        self.write_file("X2J/APP/~ENTR~01/APP.BIN", b"historic application")
        self.write_file(".spotlight-v100/store.db", b"host metadata")

        manifest = build_manifest(self.root, source_descriptor())

        paths = [record["path"] for record in manifest["files"]]
        self.assertEqual(paths, sorted(paths, key=str.casefold))
        self.assertNotIn("X2J/APP/~ENTR~01/APP.BIN", paths)
        self.assertNotIn(".spotlight-v100/store.db", paths)

        classes = {record["path"]: record["class"] for record in manifest["files"]}
        self.assertEqual(classes["X2J/APP/APP.BIN"], "code")
        self.assertEqual(classes["X2J/DSP/DSP.BIN"], "code")
        self.assertEqual(classes["X2J/CNFTBL/CONF08_M3H.BIN"], "config")
        self.assertEqual(classes["X2J/SKIN/IMAGE/COLOR0/CLUSTER1.RCL"], "resource")
        self.assertEqual(classes["X2J/LANG/VOICE/JP/GUIDE/VSJPX000.GID"], "resource")
        self.assertEqual(classes["X2J/LANG/LANGVER.DAT"], "metadata")

        app = next(
            record
            for record in manifest["files"]
            if record["path"] == "X2J/APP/APP.BIN"
        )
        self.assertEqual(app["size_bytes"], len(b"application"))
        self.assertEqual(app["sha256"], hashlib.sha256(b"application").hexdigest())
        self.assertEqual(manifest["source"]["image"]["sha256"], IMAGE_SHA256)
        self.assertEqual(manifest["source"]["partition"]["id"], "hdd1")

    def test_rejects_unclassified_files(self) -> None:
        self.write_file("X2J/UNKNOWN.BIN", b"unknown")

        with self.assertRaisesRegex(ManifestError, "unclassified in-scope path"):
            build_manifest(self.root, source_descriptor())

    def test_rejects_partition_size_mismatch(self) -> None:
        self.write_file("X2J/APP/APP.BIN", b"application")
        descriptor = source_descriptor()
        descriptor["partitions"][0]["size_bytes"] += 512

        with self.assertRaisesRegex(ManifestError, "size does not match"):
            build_manifest(self.root, descriptor)

    def test_rejects_invalid_partition_hash(self) -> None:
        self.write_file("X2J/APP/APP.BIN", b"application")
        descriptor = source_descriptor()
        descriptor["partitions"][0]["sha256"] = "not-a-sha256"

        with self.assertRaisesRegex(ManifestError, "sha256 must contain 64 characters"):
            build_manifest(self.root, descriptor)

    def test_loads_descriptor_and_writes_stable_json(self) -> None:
        self.write_file("X2J/APP/APP.BIN", b"application")
        with tempfile.TemporaryDirectory() as output_directory:
            output_root = Path(output_directory)
            descriptor_path = output_root / "source.json"
            descriptor_path.write_text(
                json.dumps(source_descriptor()), encoding="utf-8"
            )

            descriptor = load_source_descriptor(descriptor_path)
            manifest = build_manifest(self.root, descriptor)
            output_path = output_root / "manifest.json"
            write_manifest(output_path, manifest)
            first_output = output_path.read_bytes()
            write_manifest(output_path, manifest)

            self.assertEqual(output_path.read_bytes(), first_output)
            self.assertTrue(first_output.endswith(b"\n"))


if __name__ == "__main__":
    unittest.main()
