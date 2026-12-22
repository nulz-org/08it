from __future__ import annotations

import json
from pathlib import Path
import struct
import unittest
import zlib

from tools.app_update_path import end_around_word_sum
from tools.cnftbl_decoder import (
    CNFTBL_TRANSFORM_MAP,
    CONF08_CHECKSUM_OFFSET,
    CONF08_FILE_SIZE,
    CONF08_PAYLOAD_START,
    NON_FACTORY_CONFIG_MIRROR_IDS,
    SYS_CNF_BUFFER_SIZE,
    build_report,
    cnftbl_checksum,
    decode_conf08_file,
    transform_conf08_to_syscnf,
    validate_conf08,
)

ROOT = Path(__file__).resolve().parents[1]
REPORT_PATH = ROOT / "refs" / "cnftbl-transform-evidence.json"
APP_BIN = ROOT / "work" / "hdd1-root" / "X2J" / "APP" / "APP.BIN"


class CnftblDecoderSyntheticTests(unittest.TestCase):
    def test_checksum_uses_end_around_on_494_words_and_plain_mod32_on_word_495(
        self,
    ) -> None:
        buf = bytearray(CONF08_FILE_SIZE)
        # Trigger end-around carry inside the first 494 words: 0xffff0000 + 0x00020000 -> 0x00010001.
        struct.pack_into("<I", buf, CONF08_PAYLOAD_START + 0, 0xFFFF0000)
        struct.pack_into("<I", buf, CONF08_PAYLOAD_START + 4, 0x00020000)
        # Now set word 495 (offset 0x7c8) to overflow again: 0x00010001 + 0xFFFF0000 -> 0x00000001 (mod 2^32, no carry!).
        struct.pack_into("<I", buf, CONF08_CHECKSUM_OFFSET - 4, 0xFFFF0000)

        actual = cnftbl_checksum(bytes(buf))
        naive_full_ea = end_around_word_sum(
            bytes(buf[CONF08_PAYLOAD_START:CONF08_CHECKSUM_OFFSET])
        )
        self.assertEqual(actual, 0x00000001)
        self.assertEqual(naive_full_ea, 0x00000002)
        self.assertNotEqual(actual, naive_full_ea)

        struct.pack_into("<I", buf, CONF08_CHECKSUM_OFFSET, actual)
        self.assertTrue(validate_conf08(bytes(buf))["valid"])

        buf[CONF08_PAYLOAD_START + 8] ^= 0x01
        self.assertFalse(validate_conf08(bytes(buf))["valid"])

    def test_rejects_wrong_file_size(self) -> None:
        with self.assertRaises(ValueError):
            cnftbl_checksum(b"\x00" * (CONF08_FILE_SIZE - 1))
        with self.assertRaises(ValueError):
            transform_conf08_to_syscnf(b"\x00" * (CONF08_FILE_SIZE + 1))

    def test_transform_maps_38_items_skips_reserved_gap_and_keeps_alignment_pads(
        self,
    ) -> None:
        buf = bytearray(CONF08_FILE_SIZE)
        # Distinct header, reserved gap [0x2d..0x37), and checksum bytes that must not leak into SYS_CNF.
        buf[0x000:0x010] = b"CONF08_SYNTH_01\x00"
        buf[0x02D:0x037] = b"\xee" * 10
        for did, foff, _doff, sz in CNFTBL_TRANSFORM_MAP:
            buf[foff : foff + sz] = bytes([(did + 1) & 0xFF] * sz)
        # Put a real zlib blob in DataId 36 (file offset 0x5a1, 550 bytes).
        raw_hf = bytes(range(256)) * 2 + b"ABCD"
        comp = zlib.compress(raw_hf)
        hf_slot = bytearray(550)
        struct.pack_into("<H", hf_slot, 0, len(comp))
        hf_slot[2 : 2 + len(comp)] = comp
        buf[0x5A1 : 0x5A1 + 550] = hf_slot
        struct.pack_into("<I", buf, CONF08_CHECKSUM_OFFSET, cnftbl_checksum(bytes(buf)))

        syscnf = transform_conf08_to_syscnf(bytes(buf))
        self.assertEqual(len(syscnf), SYS_CNF_BUFFER_SIZE)
        # Struct alignment pads must remain zero.
        for pad_off in (0x001, 0x01B, 0x01D):
            self.assertEqual(syscnf[pad_off], 0)
        # Every field must match its packed file slice.
        for did, foff, doff, sz in CNFTBL_TRANSFORM_MAP:
            self.assertEqual(
                syscnf[doff : doff + sz], bytes(buf[foff : foff + sz]), f"DataId {did}"
            )

        names = {did: f"Item_{did}" for did, *_ in CNFTBL_TRANSFORM_MAP}
        decoded = decode_conf08_file(bytes(buf), names)
        self.assertTrue(decoded["checksum"]["valid"])
        self.assertFalse(decoded["reserved_gap_all_zero"])
        self.assertEqual(decoded["header_ascii"], "CONF08_SYNTH_01")
        zmeta = decoded["items"]["36"]["zlib_embedded"]
        self.assertEqual(zmeta["declared_compressed_bytes"], len(comp))
        self.assertEqual(zmeta["decompressed_bytes"], len(raw_hf))
        self.assertTrue(zmeta["trailing_padding_all_zero"])


class CnftblDecoderReportContractTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.report = json.loads(REPORT_PATH.read_text(encoding="utf-8"))

    def test_contract_metadata_and_regions(self) -> None:
        self.assertEqual(self.report["schema_version"], 1)
        self.assertEqual(self.report["app_input"]["id"], "x2j-app-x2j92044")
        self.assertEqual(self.report["app_input"]["release"], "X2J92044")
        self.assertEqual(
            self.report["safety"],
            {"source_images_modified": False, "configuration_written": False},
        )

        contract = self.report["contract"]
        regions = {r["id"]: r for r in contract["verified_regions"]}
        self.assertEqual(len(regions), 8)
        for region in regions.values():
            self.assertEqual(len(region["sha256"]), 64)

        vc = contract["validator_contract"]
        self.assertEqual(vc["validator_va"], "0x08d7ee04")
        self.assertEqual(vc["payload_size_bytes"], 1980)
        self.assertEqual(
            vc["call_chain"],
            ["0x08d7ee04", "0x082c5a74", "0x082bccf8", "0x082bcd14", "0x082bcdec"],
        )

        tc = contract["transform_contract"]
        self.assertEqual(tc["transformer_va"], "0x08d7ee30")
        self.assertEqual(tc["input_size_bytes"], CONF08_FILE_SIZE)
        self.assertEqual(tc["output_size_bytes"], SYS_CNF_BUFFER_SIZE)
        self.assertEqual(tc["item_count"], 38)
        self.assertTrue(tc["matches_sys_cnf_metadata_38_records"])
        self.assertEqual(
            [item["data_id"] for item in tc["non_factory_mirrored_data_ids"]],
            list(NON_FACTORY_CONFIG_MIRROR_IDS),
        )
        self.assertEqual(len(tc["field_map"]), 38)
        self.assertEqual(tc["field_map"][1]["name"], "Vehicle type")
        self.assertEqual(tc["field_map"][20]["name"], "HEV")
        self.assertEqual(len(contract["block_id_names"]), 5)

    def test_decoded_five_hdd1_conf08_files_and_cross_file_findings(self) -> None:
        files = self.report["decoded_conf08_files"]
        self.assertEqual(
            sorted(files.keys()),
            [
                "CONF08_M3H.BIN",
                "CONF08_N2DIN.BIN",
                "CONF08_PREMIUM.BIN",
                "CONF08_W2DIND.BIN",
                "CONF08_W2DINM.BIN",
            ],
        )
        for name, entry in files.items():
            self.assertEqual(entry["size_bytes"], CONF08_FILE_SIZE, name)
            self.assertTrue(entry["checksum"]["valid"], name)
            self.assertTrue(entry["reserved_gap_all_zero"], name)
            self.assertEqual(len(entry["items"]), 38, name)
            self.assertEqual(entry["items"]["1"]["value_hex"], "0xffff", name)
            self.assertEqual(entry["items"]["3"]["value_hex"], "0x00", name)
            self.assertEqual(entry["items"]["20"]["value_hex"], "0x00", name)
            self.assertEqual(
                entry["items"]["36"]["zlib_embedded"]["decompressed_bytes"], 556, name
            )
            self.assertTrue(
                entry["items"]["36"]["zlib_embedded"]["trailing_padding_all_zero"], name
            )

        cf = self.report["cross_file_findings"]
        self.assertTrue(cf["all_five_checksums_valid"])
        self.assertTrue(cf["all_five_reserved_gaps_zero"])
        self.assertTrue(cf["all_five_vehicle_type_unset_0xffff"])
        self.assertTrue(cf["all_five_destination_jp_0x00"])
        self.assertTrue(cf["all_five_hev_type_0x00"])
        self.assertTrue(cf["n2din_and_w2dind_payload_byte_identical"])
        self.assertTrue(cf["all_five_lens_param_identical"])
        self.assertTrue(cf["all_five_handsfree_zlib_decompressed_556_bytes"])
        self.assertEqual(
            cf["m3h_vs_premium_payload_diffs"],
            [{"file_offset": "0x017", "m3h": "0x00", "premium": "0x02"}],
        )
        self.assertEqual(
            cf["differing_data_ids"], [4, 5, 6, 8, 9, 22, 25, 26, 31, 32, 35, 36]
        )

    def test_live_regeneration_matches_tracked_report(self) -> None:
        if not APP_BIN.is_file():
            self.skipTest("Local extracted HDD1 APP.BIN is not present")
        live = build_report(ROOT)
        self.assertEqual(live, self.report)


if __name__ == "__main__":
    unittest.main()
