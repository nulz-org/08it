from __future__ import annotations

import hashlib
import json
import struct
import tempfile
import unittest
from pathlib import Path

from tools.app_image import (
    CODE_POINTER_PREFIX,
    INITIALIZER_CODE,
    AddressMap,
    AppImageError,
    analyze_app,
    load_manifest_record,
    write_report,
)


class AppImageTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary_directory = tempfile.TemporaryDirectory()
        self.root = Path(self.temporary_directory.name)

    def tearDown(self) -> None:
        self.temporary_directory.cleanup()

    def fixture(self) -> tuple[Path, dict[str, object]]:
        base = 0x1000
        entry = base + 0x500
        initializer = base + 0x800
        code_pointer = base + 0x900
        sr_source = base + 0xF00
        ready_flag_1 = base + 0xF04
        ready_flag_2 = base + 0xF08
        shared_value_address = base + 0xF0C
        input_store_address = base + 0xF10
        data = bytearray(b"\xff" * 0x1000)

        header_words = {
            0x00: 0xFFFFFFFF,
            0x04: entry,
            0x08: 0,
            0x0C: 0xFFFFFFFF,
            0x10: base,
            0x14: base + 0xA00,
            0x18: base + 0xA00,
            0x1C: base + len(data) - 4,
            0x20: base + len(data) - 4,
            0x24: 0x20000000,
            0x84: initializer,
        }
        for offset, value in header_words.items():
            struct.pack_into("<I", data, offset, value)

        strings = {
            0x90: b"si_x2j9\x00",
            0x9C: b"/SI/08/X2J9/si\x00",
            0xC4: b"2016/02/23-16:54:52\x00",
            0xDC: b"X2J92044\x00",
            0x120: b"X2JF004400\x00",
            0x160: b"X2J92044\x00",
            0x1A0: b"2016/02/23\x00",
            0x1C0: b"Clarion\n\x00",
            0x2E4: b"00000000X2J92044\x00",
            0x2FC: b"X1_F\x00",
        }
        for offset, value in strings.items():
            data[offset : offset + len(value)] = value

        data[0x500:0x510] = bytes.fromhex(
            "03d112600e4003df03d01a210b401e41"
        )
        struct.pack_into("<I", data, 0x510, sr_source)
        struct.pack_into("<I", data, 0x514, base)
        struct.pack_into("<I", data, 0x518, initializer)
        data[0x800 : 0x800 + len(INITIALIZER_CODE)] = INITIALIZER_CODE
        struct.pack_into("<H", data, 0x8A8, 0x1F40)
        struct.pack_into("<H", data, 0x8AA, 0x0009)
        initializer_literals = (
            ready_flag_1,
            0x12348765,
            ready_flag_2,
            base + 0x600,
            base + 0x620,
            base + 0x640,
            input_store_address,
            base + 0x660,
            base + 0x680,
            0x5A5AC3C3,
            0x0000A202,
            0x88000000,
            base + 0x6A0,
            base + 0x6C0,
            base + 0x6E0,
            shared_value_address,
            base + 0x700,
            code_pointer,
        )
        for index, value in enumerate(initializer_literals):
            struct.pack_into("<I", data, 0x8AC + index * 4, value)
        data[0x900 : 0x900 + len(CODE_POINTER_PREFIX)] = CODE_POINTER_PREFIX
        struct.pack_into("<I", data, 0xF00, 0x400000F0)
        struct.pack_into("<I", data, 0xF04, 0x12348765)
        struct.pack_into("<I", data, 0xF08, 0x5A5AC3C3)
        struct.pack_into("<I", data, 0xF0C, 0x20000000)

        path = self.root / "APP.BIN"
        path.write_bytes(data)
        digest = hashlib.sha256(data).hexdigest()
        return path, {
            "path": "X2J/APP/APP.BIN",
            "size_bytes": len(data),
            "sha256": digest,
        }

    def test_analyzes_mapping_entry_literals_and_initializer(self) -> None:
        path, record = self.fixture()

        report = analyze_app(path, record)

        self.assertEqual(report["mapping"]["base_address"], "0x00001000")
        self.assertEqual(report["mapping"]["end_address_exclusive"], "0x00002000")
        self.assertEqual(report["entry_sequence"]["file_offset"], "0x00000500")
        effects = report["entry_sequence"]["resolved_effects"]
        self.assertEqual(effects["sr_initial_value"], "0x400000f0")
        self.assertEqual(effects["stack_pointer"], "0x00001000")
        self.assertEqual(effects["call_target"], "0x00001800")
        self.assertEqual(report["initializer"]["file_offset"], "0x00000800")
        self.assertEqual(len(report["initializer"]["instructions"]), 16)
        self.assertEqual(report["initializer"]["code_size_bytes"], 168)
        self.assertEqual(len(report["initializer"]["wait_loops"]), 2)
        self.assertEqual(len(report["initializer"]["calls"]), 10)
        final_call = report["initializer"]["final_call"]
        self.assertEqual(final_call["callee_address"], "0x00001700")
        self.assertEqual(final_call["code_pointer_address"], "0x00001900")
        self.assertEqual(final_call["arguments"][1]["value"], "0x00001f40")
        self.assertEqual(final_call["arguments"][2]["value"], "0x20000000")

    def test_mapping_rejects_out_of_range_access(self) -> None:
        mapping = AddressMap(0x1000, 0x100)

        self.assertEqual(mapping.address_to_offset(0x1000), 0)
        self.assertEqual(mapping.address_to_offset(0x10FC, 4), 0xFC)
        self.assertEqual(mapping.offset_to_address(0xFC, 4), 0x10FC)
        with self.assertRaisesRegex(AppImageError, "outside the file-backed mapping"):
            mapping.address_to_offset(0x1100)
        with self.assertRaisesRegex(AppImageError, "outside APP.BIN"):
            mapping.offset_to_address(0x100)

    def test_rejects_hash_mismatch_before_parsing(self) -> None:
        path, record = self.fixture()
        record["sha256"] = "0" * 64

        with self.assertRaisesRegex(AppImageError, "sha256 mismatch"):
            analyze_app(path, record)

    def test_rejects_changed_entry_opcode(self) -> None:
        path, record = self.fixture()
        data = bytearray(path.read_bytes())
        data[0x500:0x502] = b"\x09\x00"
        path.write_bytes(data)
        record["sha256"] = hashlib.sha256(data).hexdigest()

        with self.assertRaisesRegex(AppImageError, "unexpected entry opcode"):
            analyze_app(path, record)

    def test_rejects_changed_initializer_body(self) -> None:
        path, record = self.fixture()
        data = bytearray(path.read_bytes())
        data[0x830:0x832] = b"\x00\x00"
        path.write_bytes(data)
        record["sha256"] = hashlib.sha256(data).hexdigest()

        with self.assertRaisesRegex(AppImageError, "initializer code mismatch"):
            analyze_app(path, record)

    def test_loads_manifest_record_and_writes_stable_report(self) -> None:
        path, record = self.fixture()
        manifest_path = self.root / "manifest.json"
        manifest_path.write_text(
            json.dumps({"schema_version": 1, "files": [record]}),
            encoding="utf-8",
        )

        loaded = load_manifest_record(manifest_path, "X2J/APP/APP.BIN")
        report = analyze_app(path, loaded)
        output_path = self.root / "report.json"
        write_report(output_path, report)
        first = output_path.read_bytes()
        write_report(output_path, report)

        self.assertEqual(output_path.read_bytes(), first)
        self.assertTrue(first.endswith(b"\n"))


if __name__ == "__main__":
    unittest.main()
