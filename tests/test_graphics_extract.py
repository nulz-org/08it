from __future__ import annotations

import hashlib
import json
from pathlib import Path
import struct
import tempfile
import unittest
import zlib

from tools.graphics_extract import (
    GraphicsExtractionError,
    extract_graphics,
    find_png_resources,
)


def png_chunk(name: bytes, data: bytes) -> bytes:
    body = name + data
    return struct.pack(">I", len(data)) + body + struct.pack(">I", zlib.crc32(body))


def rgba_png(red: int, green: int, blue: int, alpha: int = 255) -> bytes:
    scanline = bytes((0, red, green, blue, alpha))
    return (
        b"\x89PNG\r\n\x1a\n"
        + png_chunk(b"IHDR", struct.pack(">IIBBBBB", 1, 1, 8, 6, 0, 0, 0))
        + png_chunk(b"IDAT", zlib.compress(scanline))
        + png_chunk(b"IEND", b"")
    )


class GraphicsExtractTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary_directory = tempfile.TemporaryDirectory()
        self.base = Path(self.temporary_directory.name)
        self.root = self.base / "hdd1"
        self.root.mkdir()

    def tearDown(self) -> None:
        self.temporary_directory.cleanup()

    def write_file(self, relative_path: str, data: bytes) -> dict[str, object]:
        path = self.root / relative_path
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)
        return {
            "path": relative_path,
            "class": "resource",
            "size_bytes": len(data),
            "sha256": hashlib.sha256(data).hexdigest(),
        }

    def manifest(self, records: list[dict[str, object]]) -> dict[str, object]:
        return {
            "schema_version": 1,
            "source": {
                "image": {"sha256": "a" * 64, "size_bytes": 1000},
                "partition": {"id": "hdd1", "sha256": "b" * 64},
            },
            "files": records,
        }

    def test_extracts_pngs_with_offsets_manifest_and_paginated_galleries(self) -> None:
        first = rgba_png(255, 0, 0)
        second = rgba_png(0, 255, 0)
        prefix = b"resource header"
        gap = b"table"
        source = prefix + first + gap + second + b"trailer"
        records = [
            self.write_file("X2J/APP/APP.BIN", source),
            self.write_file("X2J/LANG/LANGVER.DAT", b"00000.23"),
        ]
        output = self.base / "graphics"

        result = extract_graphics(
            self.root,
            self.manifest(records),
            output,
            gallery_page_size=1,
        )

        self.assertEqual(result["summary"]["files_scanned"], 2)
        self.assertEqual(result["summary"]["files_with_png"], 1)
        self.assertEqual(result["summary"]["image_occurrences"], 2)
        self.assertEqual(result["summary"]["unique_images"], 2)
        images = result["images"]
        self.assertEqual(images[0]["source_offset"], len(prefix))
        self.assertEqual(
            images[1]["source_offset"], len(prefix) + len(first) + len(gap)
        )
        self.assertEqual((images[0]["width"], images[0]["height"]), (1, 1))
        self.assertEqual(images[0]["color_type"], 6)
        self.assertEqual(
            (output / images[0]["output_path"]).read_bytes(),
            first,
        )
        self.assertTrue((output / "index.html").is_file())
        self.assertTrue((output / "unique/index.html").is_file())
        self.assertTrue((output / "unique/page-002.html").is_file())
        self.assertTrue((output / "sources/X2J/APP/APP.BIN/page-002.html").is_file())
        self.assertEqual(
            json.loads((output / "manifest.json").read_text(encoding="utf-8")),
            result,
        )
        self.assertIn(
            "X2J/APP/APP.BIN",
            (output / "manifest.csv").read_text(encoding="utf-8"),
        )

    def test_counts_exact_duplicate_occurrences_once_in_unique_gallery(self) -> None:
        image = rgba_png(1, 2, 3)
        records = [
            self.write_file("X2J/APP/APP.BIN", image),
            self.write_file("X2J/APP/APP.BAK", image),
        ]

        result = extract_graphics(
            self.root,
            self.manifest(records),
            self.base / "graphics",
        )

        self.assertEqual(result["summary"]["image_occurrences"], 2)
        self.assertEqual(result["summary"]["unique_images"], 1)
        self.assertEqual(result["summary"]["duplicate_occurrences"], 1)

    def test_rejects_png_with_changed_chunk_data(self) -> None:
        image = bytearray(rgba_png(10, 20, 30))
        idat = image.index(b"IDAT")
        image[idat + 4] ^= 1

        with self.assertRaisesRegex(GraphicsExtractionError, "CRC mismatch"):
            find_png_resources(bytes(image))

    def test_rejects_source_hash_mismatch_without_creating_output(self) -> None:
        record = self.write_file("X2J/APP/APP.BIN", rgba_png(1, 2, 3))
        record["sha256"] = "0" * 64
        output = self.base / "graphics"

        with self.assertRaisesRegex(GraphicsExtractionError, "sha256 mismatch"):
            extract_graphics(self.root, self.manifest([record]), output)

        self.assertFalse(output.exists())

    def test_rejects_existing_output(self) -> None:
        record = self.write_file("X2J/APP/APP.BIN", rgba_png(1, 2, 3))
        output = self.base / "graphics"
        output.mkdir()

        with self.assertRaisesRegex(GraphicsExtractionError, "already exists"):
            extract_graphics(self.root, self.manifest([record]), output)


if __name__ == "__main__":
    unittest.main()
