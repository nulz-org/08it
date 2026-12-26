from __future__ import annotations

import hashlib
import json
from pathlib import Path
import struct
import tempfile
from typing import Any
import unittest
import zipfile

from tools._firmware_package.bot_cold_boot_usb import (
    _verify_owned_nor_crc_map,
)
from tools.app_update_path import end_around_word_sum
from tools.firmware_package import (
    ISO_BLOCK_SIZE,
    FirmwarePackageError,
    IsoAnalysis,
    IsoImage,
    analyze_transport_zip,
    build_cold_boot_usb_loader,
    find_aligned_word_sites,
    find_pc_relative_branch_sites,
    find_pool_load_sites,
    parse_app,
    parse_app_startup_flash_commit,
    parse_bot,
    parse_bot_boot_mode,
    parse_bot_cold_boot_usb,
    parse_bot_startup_predicate,
    parse_btfw_container,
    parse_common_peripheral_container,
    parse_mmain,
    parse_owned_x2j_bot_cold_boot_usb,
    project_app_family_rebase,
    recover_staged_application,
    verify_startup_predicate_writer_reachability,
)

ROOT = Path(__file__).resolve().parents[1]
EVIDENCE_PATH = ROOT / "refs" / "firmware-package-evidence.json"


def build_predicate_writer_reference_image() -> bytearray:
    """Build the minimal image shape that reaches the predicate writer three times."""
    data = bytearray(0x32A00)
    for pool in (0x00031E20, 0x000329C4):
        struct.pack_into("<I", data, pool, 0x0001D164)
    for site, pool in (
        (0x00031D02, 0x00031E20),
        (0x00031DB6, 0x00031E20),
        (0x000329A4, 0x000329C4),
    ):
        displacement = (pool - ((site & ~3) + 4)) // 4
        struct.pack_into("<H", data, site, 0xD100 | displacement)
        struct.pack_into("<H", data, site + 2, 0x410B)
    return data


def both_endian_u16(value: int) -> bytes:
    return struct.pack("<H", value) + struct.pack(">H", value)


def both_endian_u32(value: int) -> bytes:
    return struct.pack("<I", value) + struct.pack(">I", value)


def directory_record(lba: int, size: int, flags: int, name: bytes) -> bytes:
    padding = b"\x00" if len(name) % 2 == 0 else b""
    length = 33 + len(name) + len(padding)
    record = bytearray(length)
    record[0] = length
    record[2:10] = both_endian_u32(lba)
    record[10:18] = both_endian_u32(size)
    record[25] = flags
    record[28:32] = both_endian_u16(1)
    record[32] = len(name)
    record[33 : 33 + len(name)] = name
    return bytes(record)


def minimal_iso(payload: bytes, trailing: bytes = b"") -> bytes:
    block_count = 24
    image = bytearray(block_count * ISO_BLOCK_SIZE)
    primary = memoryview(image)[16 * ISO_BLOCK_SIZE : 17 * ISO_BLOCK_SIZE]
    primary[0:7] = b"\x01CD001\x01"
    primary[8:40] = b"TEST_SYSTEM".ljust(32, b" ")
    primary[40:72] = b"TEST_VOLUME".ljust(32, b" ")
    primary[80:88] = both_endian_u32(block_count)
    primary[128:132] = both_endian_u16(ISO_BLOCK_SIZE)
    primary[574:702] = b"UNIT_TEST".ljust(128, b" ")
    root = directory_record(20, ISO_BLOCK_SIZE, 0x02, b"\x00")
    primary[156 : 156 + len(root)] = root

    terminator = memoryview(image)[17 * ISO_BLOCK_SIZE : 18 * ISO_BLOCK_SIZE]
    terminator[0:7] = b"\xffCD001\x01"

    directory = memoryview(image)[20 * ISO_BLOCK_SIZE : 21 * ISO_BLOCK_SIZE]
    parent = directory_record(20, ISO_BLOCK_SIZE, 0x02, b"\x01")
    file_record = directory_record(21, len(payload), 0, b"MMAIN001.DAT;1")
    cursor = 0
    for record in (root, parent, file_record):
        directory[cursor : cursor + len(record)] = record
        cursor += len(record)
    image[21 * ISO_BLOCK_SIZE : 21 * ISO_BLOCK_SIZE + len(payload)] = payload
    return bytes(image) + trailing


def write_mmain_field(data: bytearray, offset: int, text: str) -> None:
    encoded = b"".join(b"\x00" + bytes([value]) for value in text.encode("ascii"))
    data[offset : offset + len(encoded)] = encoded


def append_big_endian_end_around_checksum(data: bytearray) -> None:
    word_mask = 0xFFFFFFFF
    if len(data) < 4 or len(data) % 4:
        raise ValueError("checksum fixture must reserve one aligned trailing word")
    total = 0
    for offset in range(0, len(data) - 4, 4):
        word = struct.unpack_from(">I", data, offset)[0]
        added = (total + word) & word_mask
        total = (added + int(added < total)) & word_mask
    struct.pack_into(">I", data, len(data) - 4, (-total) & word_mask)


def common_peripheral_fixture() -> bytes:
    data = bytearray(0x94)
    data[:8] = b"000019\x00\x00"
    struct.pack_into("<I", data, 0x40, 1)
    struct.pack_into("<II", data, 0x50, 0x70, 0x20)
    data[0x58:0x60] = b"20260821"
    data[0x60:0x70] = b"UNIT_TEST\x00".ljust(16, b"\x00")
    data[0x70:0x90] = bytes(range(0x20))
    append_big_endian_end_around_checksum(data)
    return bytes(data)


def btfw_fixture() -> bytes:
    data = bytearray(0x110)
    data[:8] = b"E9999\x00\x00\x00"
    struct.pack_into("<II", data, 0x40, 2, 0x50)
    struct.pack_into("<II", data, 0x50, 0xF0, 8)
    data[0x58:0x60] = b"260821  "
    data[0x60:0x68] = b"BTFW.\x00\x00\x00"
    data[0x68:0x6C] = b"sub\x00"
    struct.pack_into("<II", data, 0xA0, 0x100, 12)
    data[0xA8:0xB0] = b"260821  "
    data[0xB0:0xB8] = b"E9999.\x00\x00"
    data[0xB8:0xBC] = b"mot\x00"
    struct.pack_into("<I", data, 0xBC, 1)
    data[0xF0:0xF8] = b"SUB_DATA"
    data[0x100:0x10C] = b"MOTOR_IMAGE!"
    append_big_endian_end_around_checksum(data)
    return bytes(data)


class FirmwarePackageTests(unittest.TestCase):
    def _assert_checked_iso_and_peripherals(
        self, images: dict[str, Any], report: dict[str, Any]
    ) -> None:
        expected_startup_region_hashes = {
            "early_boot_stage_dispatch": (
                "3264cffee569f2a58be168d691bd1b62a4e6c6545c57ad52d02a499c68185660"
            ),
            "boot_payload_hdd_to_flash": (
                "691c6320ce9403add0da48a91285b5ec0e982c09084a1c64229c5e7f02cd1c50"
            ),
            "boot_staging_directory_scan": (
                "7f94b1b8e07744fdc14323f6c8145ded3c23022797e2553cbd703a6d859d3c95"
            ),
            "boot_stage_splash_loader": (
                "948e001c004a3f20b95dce3f18cd34579ec020beb784d4a1d5f9282f20636f70"
            ),
            "usb_named_boot_stage": (
                "cbbd072324786dca20992aa0589870439765e07f0b5853ddcfa64903aa635467"
            ),
        }
        for image in images.values():
            for family in image["families"]:
                self._assert_family_startup_and_peripherals(
                    family, expected_startup_region_hashes
                )
        self.assertTrue(
            all(
                image["family_invariants"][
                    "peripheral_payloads_identical_across_families"
                ]
                for image in images.values()
            )
        )
        self.assertTrue(
            report["cross_iso_comparison"]["component_relations"][
                "peripheral_payloads_identical"
            ]
        )
        directory_record = images["x2ec2001"]["families"][1]["app"][
            "loader_directory_record"
        ]
        self.assertEqual(directory_record["fpass"]["value"], "ZZPROG/X2E/APP/APP0001")
        self.assertEqual(directory_record["cond1"]["value"], "X2E")
        self.assertEqual(directory_record["cond1"]["app_file_offset"], "0x00000110")
        self.assertEqual(directory_record["ver_text"]["value"], "X2EC2001")
        self.assertEqual(directory_record["ver_text"]["app_file_offset"], "0x00000160")
        self.assertEqual(directory_record["sum"]["file_read_offset"], -4)
        self.assertEqual(
            [
                item["bot"]["loading_mode_family_probe"]["value"]
                for item in images["x2ec2001"]["families"]
            ],
            ["X1E", "X2E", "X3E"],
        )
        self.assertTrue(
            all(
                item["bot"]["loading_mode_family_probe"]["file_offset"] == "0x000110dc"
                for item in images["x2ec2001"]["families"]
            )
        )

    def _assert_family_startup_and_peripherals(
        self, family: dict[str, Any], expected_startup_region_hashes: dict[str, str]
    ) -> None:
        startup = family["app"]["startup_flash_commit"]
        self.assertEqual(startup["compiled_loader_name"], "PUD_PromUSBLoader")
        self.assertEqual(startup["maximum_boot_payload_bytes"], 0x400000)
        self.assertEqual(
            [record["path"] for record in startup["source_paths"]],
            [
                f"/dev1/{family['family']}/BOT/",
                f"/dev1/{family['family']}/SKIN/SPLASH/",
            ],
        )
        self.assertEqual(
            {region["id"]: region["sha256"] for region in startup["reviewed_regions"]},
            expected_startup_region_hashes,
        )
        peripheral = family["peripheral_update"]
        self.assertEqual(peripheral["payload_file_count"], 3)
        self.assertTrue(peripheral["all_payload_checksums_valid"])
        payloads = {item["component"]: item for item in peripheral["payloads"]}
        self._assert_sub_cpu_and_dvd_payloads(payloads["SUB_CPU"], payloads["DVD_MEC"])
        self._assert_btfw_payload(payloads["BTFW"])

    def _assert_sub_cpu_and_dvd_payloads(
        self, sub_cpu: dict[str, Any], dvd_mec: dict[str, Any]
    ) -> None:
        self.assertEqual(sub_cpu["size_bytes"], 61_556)
        self.assertEqual(
            sub_cpu["sha256"],
            "c4f105c2e428750828ebd595579782102a112fe06745b58f37df87fc746edc04",
        )
        self.assertEqual(
            sub_cpu["container"]["version_field"]["ascii_before_nul"], "19"
        )
        self.assertEqual(sub_cpu["container"]["segment_count"], 1)
        self.assertEqual(
            sub_cpu["container"]["segments"][0]["source_offset"], "0x00000070"
        )
        self.assertEqual(sub_cpu["container"]["segments"][0]["size_bytes"], 0xF000)
        self.assertEqual(
            sub_cpu["container"]["segments"][0]["sha256"],
            "7133d4aa1dfcc26f4a32706f4326089caa43502e9b6d230d908b29498c804e3d",
        )
        self.assertEqual(
            sub_cpu["container"]["segments"][0]["metadata_ascii_observation"],
            {"first_8_bytes": "20120221", "remaining_16_bytes": "08IT_VCAhex"},
        )
        self.assertEqual(
            sub_cpu["container"]["checksum"]["stored_trailing_word"], "0x59ae680a"
        )
        self.assertTrue(sub_cpu["container"]["segments_exactly_cover_payload_area"])

        self.assertEqual(dvd_mec["size_bytes"], 4_196_468)
        self.assertEqual(
            dvd_mec["sha256"],
            "f3dd7b62f97963a3258857538763263e69468bb31a2cfd90e8764f83fd6f0288",
        )
        self.assertEqual(
            dvd_mec["container"]["version_field"]["ascii_before_nul"], "000243"
        )
        self.assertEqual(dvd_mec["container"]["segments"][0]["size_bytes"], 0x400800)
        self.assertEqual(
            dvd_mec["container"]["segments"][0]["sha256"],
            "7610417f30434562f7bed08af9a715a720244ba1f5adc6b60afaf58d9b2dc787",
        )
        self.assertEqual(
            dvd_mec["container"]["segments"][0]["metadata_ascii_observation"],
            {"first_8_bytes": "121126", "remaining_16_bytes": "08S_FLASROM"},
        )
        self.assertEqual(
            dvd_mec["container"]["checksum"]["stored_trailing_word"], "0xb162e2ce"
        )
        self.assertTrue(dvd_mec["container"]["segments_exactly_cover_payload_area"])

    def _assert_btfw_payload(self, btfw: dict[str, Any]) -> None:
        self.assertEqual(btfw["size_bytes"], 949_076)
        self.assertEqual(
            btfw["sha256"],
            "4d04ef4d1cade1a618a99de4de619b949c880b05f584c56b53a4f58387822096",
        )
        container = btfw["container"]
        self.assertEqual(container["version_field"]["ascii_before_nul"], "E0450")
        self.assertEqual(container["file_count"], 2)
        self.assertEqual(container["record_stride_bytes"], 0x50)
        self.assertEqual(container["motor_record_index"], 1)
        self.assertEqual(
            [record["role"] for record in container["records"]],
            ["sub_firmware", "motor_firmware"],
        )
        self.assertEqual(
            [record["source_offset"] for record in container["records"]],
            ["0x000000f0", "0x00001960"],
        )
        self.assertEqual(
            [record["size_bytes"] for record in container["records"]],
            [0x1867, 0xE61EC],
        )
        self.assertEqual(
            [record["u32_at_record_offset_0x1c"] for record in container["records"]],
            [0, 1],
        )
        self.assertEqual(
            [gap["size_bytes"] for gap in container["unclaimed_payload_ranges"]],
            [9, 4],
        )
        self.assertTrue(
            all(gap["all_zero"] for gap in container["unclaimed_payload_ranges"])
        )
        self.assertEqual(
            [record["date_field"] for record in container["records"]],
            ["080106", "120409"],
        )
        self.assertEqual(
            [record["sha256"] for record in container["records"]],
            [
                "df2055a1ece469e0638debe58f59eade5a859c77fa26069add59b60382bdd87f",
                "389d95e9a514e527bcacef05e5f7ab0f6e880fff47f8f80b01cd5cf8ae28ac80",
            ],
        )
        self.assertEqual(container["checksum"]["stored_trailing_word"], "0x1e76b24e")

    def _assert_checked_owned_and_transplant(
        self, images: dict[str, Any], report: dict[str, Any]
    ) -> None:
        owned = report["owned_comparison"]
        x2e_projections = [
            item["x2j_family_rebase_projection"]
            for item in owned["x2e_app_counterparts"]
        ]
        self.assertEqual(
            [item["family_token_replacement_count"] for item in x2e_projections],
            [243, 250],
        )
        self.assertEqual(
            [item["output_sha256"] for item in x2e_projections],
            [
                "a62c8948819b86dcbcb30cd29585190729f3e2d27fb94aec833b29b39f9cfcf1",
                "c40912b4bad6c80eaa305c74ed16ef705ef01146fd4597a778b7b2965d6d33b6",
            ],
        )
        self.assertEqual(
            [item["checksum_patch"]["modified_bytes"] for item in x2e_projections],
            ["fecbdbac", "3955d7cc"],
        )
        self.assertEqual(
            [item["excluded_token_categories"] for item in x2e_projections],
            [
                {"source_or_diagnostic_path": 459},
                {"source_or_diagnostic_path": 459},
            ],
        )
        self.assertTrue(
            all(
                item["verification"]["source_runtime_token_count_after_rebase"] == 0
                and item["verification"]["source_diagnostic_token_count_after_rebase"]
                == 459
                and item["verification"]["checksum_valid"]
                for item in x2e_projections
            )
        )
        self.assertTrue(
            all(
                item["identity_rebase_contract"]["identifier_count"] == 7
                and len(item["identity_rebase_contract"]["runtime_consumers"]) == 3
                and all(
                    consumer["code_matches_owned_x2j_consumer"]
                    for consumer in item["identity_rebase_contract"][
                        "runtime_consumers"
                    ]
                )
                for item in x2e_projections
            )
        )
        self.assertEqual(images["x2ec2001"]["mmain001"]["fields"]["user"], "XANAVI")
        self.assertEqual(owned["required_family"], "X2J")
        self.assertFalse(owned["required_family_present"])
        self.assertTrue(owned["candidate_dsp_is_byte_identical_to_owned"])
        transplant = owned["european_app_transplant_boundary"]
        self.assertEqual(transplant["owned_manifest_families"], ["X2J"])
        self.assertEqual(transplant["owned_family_bound_paths"]["occurrence_count"], 83)
        self.assertEqual(
            transplant["owned_family_bound_paths"]["unique_path_count"], 46
        )
        self.assertEqual(
            transplant["owned_family_identity_inventory"]["identifier_count"], 12
        )
        additional_semantics = transplant["owned_family_identity_inventory"][
            "additional_identifier_semantics"
        ]
        self.assertEqual(additional_semantics["classified_identifier_count"], 5)
        self.assertEqual(
            [record["id"] for record in additional_semantics["records"]],
            [
                "sram_layout_schema",
                "sram_directory_debug_label",
                "mum_system_area_release",
                "bluetooth_sram_record_schema",
                "bluetooth_gap_config_schema",
            ],
        )
        self.assertEqual(
            [
                record["consumed_size_bytes"]
                for record in additional_semantics["records"]
            ],
            [8, 8, 9, 5, 4],
        )
        self.assertTrue(
            all(
                record["consumer"]["code_sha256"]
                and record["consumer"]["pointer_literals"]
                for record in additional_semantics["records"]
            )
        )
        self.assertEqual(transplant["candidate_count"], 6)
        self.assertEqual(
            [
                candidate["family_path_occurrence_count"]
                for candidate in transplant["candidates"]
            ],
            [229, 229, 229, 236, 236, 236],
        )
        self.assertEqual(
            [
                candidate["family_path_unique_count"]
                for candidate in transplant["candidates"]
            ],
            [81, 81, 81, 88, 88, 88],
        )
        self.assertTrue(
            all(
                not candidate["family_present_on_owned_hdd"]
                and candidate["configuration_directory_empty"]
                and candidate["configuration_payload_file_count"] == 0
                and not candidate["header_only_family_relabel_sufficient"]
                for candidate in transplant["candidates"]
            )
        )
        self.assertTrue(
            all(
                {"APP", "BOT", "CNFTBL", "DSP", "LANG", "SKIN"}
                <= set(candidate["family_path_component_roots"])
                for candidate in transplant["candidates"]
            )
        )

    def _assert_checked_recovery_and_bot_families(
        self, images: dict[str, Any], report: dict[str, Any]
    ) -> None:
        recovery = report["early_application_recovery"]
        self.assertEqual(recovery["acquired_bot_count"], 6)
        self.assertTrue(recovery["identical_reviewed_regions_across_all_bots"])
        self.assertEqual(
            recovery["selection_priority"],
            ["APP.BIN", "APP.TMP", "APP.BAK"],
        )
        self.assertEqual(
            recovery["staging_evidence"]["source_app_sha256"],
            "b5c3613aa2a06a81a447097b11d0b39af3c20291c1b471f34e9c23b9732504a6",
        )
        self.assertEqual(recovery["staging_evidence"]["schema_version"], 32)
        projection = recovery["interruption_projection"]
        self.assertEqual(projection["commit_point"]["completed_steps"], 5)
        self.assertEqual(projection["commit_point"]["operation_index"], 4)
        states = projection["states"]
        self.assertEqual(states[4]["selected_file"], "APP.TMP")
        self.assertEqual(states[4]["selected_version"], "installed")
        self.assertEqual(states[5]["selected_file"], "APP.BIN")
        self.assertEqual(states[5]["selected_version"], "candidate")
        self.assertTrue(
            all(
                state["normalized_files"]
                == {
                    "active": state["selected_version"],
                    "backup": state["selected_version"],
                }
                for state in states
            )
        )

        for image in images.values():
            for family in image["families"]:
                self._assert_family_bot_recovery_and_boot_mode(family)

    def _assert_family_bot_recovery_and_boot_mode(self, family: dict[str, Any]) -> None:
        early = family["bot"]["early_application_recovery"]
        self.assertEqual(early["component_selector"]["selected_component"], "APP")
        self.assertEqual(
            [
                record["path"].rsplit("/", 1)[-1]
                for record in early["path_table"]["records"][:3]
            ],
            ["APP.BIN", "APP.TMP", "APP.BAK"],
        )
        handoff = family["bot"]["restart_handoff"]
        self.assertEqual(handoff["loading_mode_marker"]["ascii"], "BOOT")
        self.assertTrue(handoff["loading_mode_marker"]["cleared_after_read"])
        self.assertEqual(
            handoff["reset"]["restart_vector"]["runtime_address"], "0x00000030"
        )
        self.assertEqual(
            handoff["reset"]["internal_reset_path"]["terminal_vector"], "0xa0000000"
        )
        predicate = family["bot"]["startup_predicate"]
        self.assertEqual(predicate["startup_predicate"]["writer_address"], "0x0001d164")
        self.assertEqual(predicate["startup_predicate"]["field_offset"], "0x00cc")
        self.assertTrue(
            predicate["startup_predicate"]["established_by_reachable_bot_code"]
        )
        reachability = predicate["startup_predicate"]["writer_reachability"]
        self.assertEqual(
            reachability["literal_pool_sites"], ["0x00031e20", "0x000329c4"]
        )
        self.assertEqual(reachability["pc_relative_branch_site_count"], 0)
        self.assertEqual(reachability["set_value_call_sites_outside_usb_staging"], 0)
        self.assertTrue(reachability["exhaustive_reference_set"])
        self.assertEqual(
            predicate["usb_loading"]["family_root"], f"/dev1/{family['family']}"
        )
        self.assertEqual(
            [stage["directory"] for stage in predicate["usb_loading"]["stages"]],
            [
                f"/dev1/{family['family']}/{component}"
                for component in (
                    "APP",
                    "DSP",
                    "LANG",
                    "ECU_UP",
                    "SKIN",
                    "CNFTBL",
                    "XTP",
                    "BOT",
                )
            ],
        )
        self.assertEqual(predicate["sram_system_block"]["signature"], "v114")
        boot_mode = family["bot"]["boot_mode"]
        self.assertEqual(boot_mode["source_register"]["address"], "0xb80f0022")
        self.assertEqual(boot_mode["source_register"]["selector_for_mode_one"], "0x00")
        self.assertEqual(boot_mode["loader_state"]["state_address"], "0x13c2250c")
        self.assertFalse(boot_mode["references_application_boot_mode_state"])
        self.assertEqual(
            boot_mode["loader_setter_reference"]["command_description"],
            "SYS Run dummy message(for boot).",
        )
        self.assertTrue(
            boot_mode["loader_setter_reference"]["writes_loader_state_only"]
        )
        self.assertEqual(
            boot_mode["removable_source_selection"]["removable_source"],
            f"/x/{family['family']}/SKIN",
        )
        self.assertEqual(
            boot_mode["removable_source_selection"]["device_source"],
            f"/dev1/{family['family']}/SKIN",
        )
        self.assertEqual(
            [entry["mode"] for entry in boot_mode["selector_map"]],
            [1, 2, 3, 4, 5, 6, 7, 8],
        )

    def _assert_checked_handoff_and_startup_commit(
        self, report: dict[str, Any]
    ) -> None:
        handoff = report["restart_handoff"]
        self.assertEqual(handoff["acquired_bot_count"], 6)
        self.assertTrue(handoff["identical_reviewed_regions_across_all_bots"])
        self.assertTrue(handoff["shared_marker_exact"])
        self.assertTrue(handoff["direct_restart_vector_match"])
        self.assertEqual(handoff["owned_app"]["producer_address"], "0x082be0e4")
        self.assertEqual(handoff["marker_consumer"]["address"], "0xb5ffff84")
        self.assertEqual(handoff["marker_consumer"]["word_little_endian"], "0x544f4f42")
        self.assertEqual(
            handoff["owned_app"]["terminal_call"]["call_target"], "0xa0000030"
        )
        self.assertEqual(
            handoff["owned_app"]["operator_mode_1_completion"]["payload_actions"][
                "0x10"
            ],
            "request_system_reboot",
        )
        self.assertEqual(
            handoff["owned_app"]["operator_mode_1_completion"]["payload_actions"][
                "0x20"
            ],
            "request_disc_eject",
        )
        drive_info = handoff["owned_app"]["drive_info_event_contract"]
        self.assertEqual(
            drive_info["conditional_completion_handshake"],
            [
                {
                    "payload": "0x20",
                    "status": "LOADINGWAY",
                    "action": "request_disc_eject",
                },
                {
                    "payload": "0x10",
                    "status": "NODISC",
                    "action": "request_system_reboot",
                },
            ],
        )
        self.assertEqual(
            handoff["owned_app"]["loading_result_auto_eject"]["condition"][
                "attribute_value"
            ],
            "0x3030",
        )
        self.assertEqual(
            handoff["owned_app"]["loading_result_auto_eject"]["condition"][
                "attribute_source"
            ],
            "synthetic SAFE_FILE_READING route marker",
        )
        self.assertEqual(
            handoff["reset"]["restart_vector"]["file_offset"], "0x00000030"
        )
        self.assertEqual(
            handoff["reset"]["internal_reset_path"]["primitive_address"], "0x00032b98"
        )
        variants = handoff["version_local_variants"]
        self.assertEqual(len(variants), 2)
        self.assertEqual(
            [
                sorted({bot["image_id"] for bot in variant["bots"]})
                for variant in variants
            ],
            [["nissan-loading"], ["x2ec2001"]],
        )
        self.assertEqual(
            [variant["addresses"]["loading_mode_state"] for variant in variants],
            ["0x13c5c670", "0x13c5c650"],
        )

        startup_commit = report["candidate_family_startup_flash_commit"]
        self.assertEqual(startup_commit["acquired_app_count"], 6)
        self.assertTrue(
            startup_commit["identical_reviewed_code_across_owned_and_acquired_apps"]
        )
        self.assertTrue(
            startup_commit["resolved_handoff"]["candidate_splash_consumer_identified"]
        )
        self.assertTrue(
            startup_commit["resolved_handoff"][
                "conditional_on_new_family_app_execution"
            ]
        )
        self.assertEqual(
            startup_commit["candidate_family_path_alignment"][
                "startup_source_templates"
            ],
            [
                "/dev1/{running_app_family}/BOT/",
                "/dev1/{running_app_family}/SKIN/SPLASH/",
            ],
        )
        self.assertEqual(startup_commit["shared_code_identity"]["region_count"], 5)
        x2e_startup = [
            record
            for record in startup_commit["acquired_apps"]
            if record["family"] == "X2E"
        ]
        self.assertEqual(
            [record["version"] for record in x2e_startup], ["X2ED2001", "X2EC2001"]
        )
        self.assertEqual(
            [record["call_chain"]["handler_address"] for record in x2e_startup],
            ["0x081e84a4", "0x081e8148"],
        )

    def _assert_checked_startup_predicate(self, report: dict[str, Any]) -> None:
        establishment = report["startup_predicate_establishment"]
        self.assertEqual(establishment["acquired_bot_count"], 6)
        self.assertTrue(establishment["identical_reviewed_regions_across_all_bots"])
        self.assertFalse(
            establishment["owned_app"]["established_by_reachable_app_code"]
        )
        self.assertEqual(
            establishment["owned_app"]["predicate_setter_address"], "0x082bde78"
        )
        shared = establishment["shared_object_code"]
        self.assertTrue(shared["identical_bytes"])
        self.assertTrue(shared["constant_delta"])
        self.assertEqual(shared["app_to_bot_address_delta"], "0x082a0d14")
        self.assertEqual(
            [
                (pair["app_address"], pair["bot_address"])
                for pair in shared["region_pairs"]
            ],
            [
                ("0x082bde2c", "0x0001d118"),
                ("0x082bde78", "0x0001d164"),
                ("0x082bdee0", "0x0001d1cc"),
                ("0x082bdf4c", "0x0001d238"),
                ("0x082bdfb4", "0x0001d2a0"),
            ],
        )
        self.assertEqual(
            [
                (site["id"], site["address"], site["argument"])
                for site in establishment["startup_predicate"]["call_sites"]
            ],
            [
                ("skin_stage_commit", "0x00031d04", 1),
                ("boot_copy_commit", "0x00031db8", 1),
                ("reset_path_clear", "0x000329a6", 0),
            ],
        )
        self.assertEqual(
            establishment["usb_loading"]["predicate_commit_stages"], ["skin", "bot"]
        )
        reachability = establishment["writer_reachability"]
        self.assertEqual(reachability["writer_address"], "0x0001d164")
        self.assertEqual(
            reachability["literal_pool_sites"], ["0x00031e20", "0x000329c4"]
        )
        self.assertEqual(reachability["pc_relative_branch_site_count"], 0)
        self.assertEqual(
            [
                (site["id"], site["address"], site["register"], site["call_address"])
                for site in reachability["pool_load_sites"]
            ],
            [
                ("skin_stage_commit", "0x00031d02", "r1", "0x00031d04"),
                ("boot_copy_commit", "0x00031db6", "r1", "0x00031db8"),
                ("reset_path_clear", "0x000329a4", "r1", "0x000329a6"),
            ],
        )
        self.assertEqual(
            reachability["usb_staging_call_sites"],
            ["skin_stage_commit", "boot_copy_commit"],
        )
        self.assertEqual(reachability["other_call_sites"], ["reset_path_clear"])
        self.assertEqual(reachability["set_value_call_sites_outside_usb_staging"], 0)
        self.assertTrue(reachability["exhaustive_reference_set"])
        self.assertIn(
            "no acquired European loader sets the predicate outside USB component staging",
            establishment["reference_completeness"],
        )
        self.assertEqual(
            establishment["backup_region_table"]["window_base"], "0xa8001000"
        )
        self.assertEqual(
            establishment["backup_region_table"]["window_limit"], "0xa800107f"
        )
        self.assertEqual(
            establishment["sram_system_block"]["run_mode_field"]["offset"], "0x00d4"
        )
        predicate_variants = establishment["version_local_variants"]
        self.assertEqual(len(predicate_variants), 2)
        self.assertEqual(
            [
                variant["addresses"]["sram_system_block_pointer"]
                for variant in predicate_variants
            ],
            ["0x13d6bad4", "0x13d6bab4"],
        )
        self.assertEqual(
            sorted(
                f"{bot['image_id']}/{bot['family']}"
                for bot in predicate_variants[0]["bots"]
            ),
            ["nissan-loading/X1E", "nissan-loading/X2E", "nissan-loading/X3E"],
        )
        self.assertEqual(
            sorted(record["family_root"] for record in establishment["family_staging"]),
            [
                "/dev1/X1E",
                "/dev1/X1E",
                "/dev1/X2E",
                "/dev1/X2E",
                "/dev1/X3E",
                "/dev1/X3E",
            ],
        )

    def _assert_checked_boot_mode(self, report: dict[str, Any]) -> None:
        boot_mode = report["boot_mode_establishment"]
        self.assertEqual(boot_mode["acquired_bot_count"], 6)
        self.assertTrue(boot_mode["identical_reviewed_regions_across_all_bots"])
        self.assertFalse(boot_mode["owned_app"]["established_by_reachable_app_code"])
        self.assertFalse(boot_mode["owned_app"]["setter_reachable_in_image"])
        self.assertEqual(boot_mode["owned_app"]["setter_address"], "0x082c01d8")
        self.assertEqual(boot_mode["owned_app"]["required_mode"], 1)
        self.assertEqual(boot_mode["source_register"]["address"], "0xb80f0022")
        self.assertEqual(
            boot_mode["source_register"]["required_register_bits_set"], [3, 4, 5]
        )
        self.assertEqual(
            [
                (entry["selector"], entry["mode"], entry["code"])
                for entry in boot_mode["selector_map"]
            ],
            [
                ("0x00", 1, "0x10"),
                ("0x08", 2, "0x11"),
                ("0x10", 3, "0x2a"),
                ("0x18", 4, "0x28"),
                ("0x20", 5, "0x18"),
                ("0x28", 6, "0x13"),
                ("0x30", 7, "0x2c"),
                ("0x38", 8, "0x28"),
            ],
        )
        self.assertEqual(
            boot_mode["program_local_state"]["application"]["state_address"],
            "0x09f74810",
        )
        self.assertEqual(
            boot_mode["program_local_state"]["loader"]["state_address"], "0x13c2250c"
        )
        self.assertEqual(boot_mode["program_local_state"]["shared_addresses"], [])
        self.assertEqual(
            [
                (module["id"], module["app_to_bot_address_delta"])
                for module in boot_mode["shared_object_code"]
            ],
            [("boot_mode", "0x082a0e48"), ("system_initializer", "0x082a0b58")],
        )
        self.assertEqual(
            [
                (pair["app_address"], pair["bot_address"])
                for module in boot_mode["shared_object_code"]
                for pair in module["region_pairs"]
            ],
            [
                ("0x082c01c4", "0x0001f37c"),
                ("0x082c01d8", "0x0001f390"),
                ("0x082c0208", "0x0001f3c0"),
                ("0x082bce4c", "0x0001c2f4"),
            ],
        )
        self.assertEqual(boot_mode["loader_setter_reference"]["command_selector"], 20)
        self.assertEqual(
            boot_mode["loader_setter_reference"]["call_address"], "0x00029282"
        )
        self.assertEqual(boot_mode["removable_source_selection"]["test_mode"], 5)
        boot_mode_variants = boot_mode["version_local_variants"]
        self.assertEqual(len(boot_mode_variants), 2)
        self.assertEqual(
            [variant["command_table_slot"] for variant in boot_mode_variants],
            ["0x001126ec", "0x001125ec"],
        )
        self.assertEqual(
            sorted(
                record["removable_source"] for record in boot_mode["family_sources"]
            ),
            [
                "/x/X1E/SKIN",
                "/x/X1E/SKIN",
                "/x/X2E/SKIN",
                "/x/X2E/SKIN",
                "/x/X3E/SKIN",
                "/x/X3E/SKIN",
            ],
        )

    def _assert_checked_cold_boot_usb(self, report: dict[str, Any]) -> None:
        cold = report["cold_boot_usb_loader"]
        self.assertEqual(cold["acquired_eu_bot_count"], 6)
        self.assertTrue(cold["identical_code_across_all_eu_bots"])
        self.assertTrue(cold["owned_x2j_bot_verified"])
        self.assertTrue(cold["identical_code_between_eu_and_owned_x2j_bot"])
        self.assertEqual(len(cold["eu_reference_regions"]), 15)
        self.assertEqual(
            cold["eu_reference_dispatch"]["dispatch_address"], "0x00026db8"
        )
        self.assertEqual(
            cold["eu_reference_dispatch"]["normal_mode_entry_address"], "0x000329cc"
        )
        self.assertEqual(
            cold["eu_reference_dispatch"]["orchestrator_address"], "0x00031e98"
        )
        self.assertEqual(
            cold["eu_reference_app_installer"]["load_buffer_address"], "0x08002000"
        )
        self.assertEqual(
            cold["eu_reference_app_installer"]["max_file_size_bytes"], 0x03FFE000
        )
        self.assertEqual(
            cold["eu_reference_app_installer"]["eac_start_address"], "0x08002004"
        )
        self.assertEqual(
            cold["eu_reference_halt_completion"]["handler_address"], "0x00031e4c"
        )
        self.assertEqual(
            cold["eu_reference_halt_completion"]["success_led_pattern"], "0x5555"
        )
        self.assertEqual(
            cold["eu_reference_halt_completion"]["error_led_pattern"], "0xaaaa"
        )

        x2j = cold["owned_x2j_bot"]
        self.assertEqual(x2j["image_id"], "x2j-bot-x2j90012")
        self.assertEqual(x2j["version"], "X2J90012")
        self.assertEqual(x2j["size_bytes"], 1_572_864)
        self.assertEqual(
            x2j["sha256"],
            "3cdc4c6eff3fb6d47d495dbb1aa0f60ce9fd751f65f50d0a1d7008f7aee9e195",
        )
        self.assertEqual(x2j["sector0_stub_crc32"], "0xc46fdf90")
        self.assertEqual(x2j["nor_sector_verification"]["verified_sector_count"], 24)
        self.assertTrue(
            x2j["nor_sector_verification"]["all_sectors_match_hardware_crc32_map"]
        )
        x2j_loader = x2j["cold_boot_usb_loader"]
        self.assertEqual(x2j_loader["dispatch"]["dispatch_address"], "0x00026828")
        self.assertEqual(
            x2j_loader["dispatch"]["normal_mode_entry_address"], "0x00032610"
        )
        self.assertEqual(x2j_loader["dispatch"]["orchestrator_address"], "0x00031adc")
        self.assertEqual(x2j_loader["path_table"]["address"], "0x00147054")
        self.assertEqual(
            [rec["path"] for rec in x2j_loader["path_table"]["records"]],
            [
                f"/x/X2J/{comp}/"
                for comp in (
                    "APP",
                    "DSP",
                    "LANG",
                    "XTP",
                    "BOT",
                    "ECU_UP",
                    "SKIN",
                    "CNFTBL",
                )
            ],
        )
        self.assertEqual(
            x2j_loader["app_installer"]["target_paths"],
            [
                "/dev1/X2J/APP/APP.BIN",
                "/dev1/X2J/APP/APP.TMP",
                "/dev1/X2J/APP/APP.BAK",
            ],
        )
        self.assertEqual(x2j_loader["halt_completion"]["handler_address"], "0x00031a90")
        for group in (
            "early_application_recovery",
            "restart_handoff",
            "boot_mode",
            "startup_predicate",
        ):
            self.assertTrue(x2j["eu_code_parity"][group]["all_byte_identical_to_eu"])

    def test_checked_evidence_records_exact_artifacts(self) -> None:
        report = json.loads(EVIDENCE_PATH.read_text(encoding="utf-8"))

        self.assertEqual(report["schema_version"], 19)
        self.assertEqual(
            report["transport"]["archive"]["sha256"],
            "89a72218c4bd257af9cc4e82884cc22af14a14e3c9da5f6ecd169e9c65432fd7",
        )
        images = {item["id"]: item for item in report["iso_sets"]}
        self.assertEqual(
            images["nissan-loading"]["image"]["sha256"],
            "a9e9e283fcffc32d8a304744833e9d81faacc189d2f2c18e0a6839b7bee279f4",
        )
        self.assertEqual(
            images["x2ec2001"]["image"]["sha256"],
            "f3ed2fc8bf6f29c637b381547c0db432556f2175c34a37318ab57c4aef5cfca1",
        )
        self.assertEqual(
            [item["family"] for item in images["x2ec2001"]["families"]],
            ["X1E", "X2E", "X3E"],
        )
        self.assertEqual(
            [item["app"]["version"] for item in images["x2ec2001"]["families"]],
            ["X1EG2001", "X2EC2001", "X3E52005"],
        )
        self._assert_checked_iso_and_peripherals(images, report)
        self._assert_checked_owned_and_transplant(images, report)
        self._assert_checked_recovery_and_bot_families(images, report)
        self._assert_checked_handoff_and_startup_commit(report)
        self._assert_checked_startup_predicate(report)
        self._assert_checked_boot_mode(report)
        self._assert_checked_cold_boot_usb(report)

    def test_reads_minimal_iso_and_records_trailing_padding(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "sample.iso"
            path.write_bytes(minimal_iso(b"payload", b"\x00" * ISO_BLOCK_SIZE))
            with IsoImage(path) as image:
                self.assertEqual(image.volume_id, "TEST_VOLUME")
                self.assertEqual(image.descriptor_types, [1, 255])
                self.assertEqual(image.trailing_size_bytes, ISO_BLOCK_SIZE)
                self.assertTrue(image.trailing_all_zero)
                entry = next(
                    item for item in image.entries if item.path == "MMAIN001.DAT"
                )
                self.assertEqual(image.read_file(entry), b"payload")
                self.assertEqual(
                    image.hash_entry(entry)["sha256"],
                    hashlib.sha256(b"payload").hexdigest(),
                )

    def test_decodes_mmain_contract(self) -> None:
        data = bytearray(4096)
        values = {
            0x000: "XANAVI",
            0x040: "MAKER",
            0x080: "SYSTEM",
            0x0A0: "FORMAT",
            0x0E0: "DATA",
            0x120: "PARTS",
            0x162: "V01.02.03",
        }
        for offset, value in values.items():
            write_mmain_field(data, offset, value)
        struct.pack_into("<H", data, 0x160, (5 << 13) | (3 << 10))
        data[0x180:0x18A] = bytes(range(10))

        report = parse_mmain(bytes(data))
        self.assertEqual(report["user"], "XANAVI")
        self.assertEqual(report["disc_mode"], 5)
        self.assertEqual(report["address_type"], 3)
        self.assertEqual(report["raw_volume_data_address"], "00010203040506070809")
        self.assertTrue(report["compiled_user_validator_accepts"])

    def test_parses_common_peripheral_container_and_rejects_corruption(self) -> None:
        data = common_peripheral_fixture()
        report = parse_common_peripheral_container(data)
        self.assertEqual(report["format"], "pld_common_segment_container")
        self.assertEqual(report["segment_count"], 1)
        self.assertEqual(report["segments"][0]["source_offset"], "0x00000070")
        self.assertEqual(report["segments"][0]["size_bytes"], 0x20)
        self.assertEqual(
            report["segments"][0]["metadata_ascii_observation"],
            {
                "first_8_bytes": "20260821",
                "remaining_16_bytes": "UNIT_TEST",
            },
        )
        self.assertTrue(report["segments_exactly_cover_payload_area"])
        self.assertTrue(report["checksum"]["valid"])

        changed_boundary = bytearray(data)
        struct.pack_into("<I", changed_boundary, 0x54, 0x21)
        append_big_endian_end_around_checksum(changed_boundary)
        with self.assertRaisesRegex(FirmwarePackageError, "checksum boundary"):
            parse_common_peripheral_container(bytes(changed_boundary))

        changed_checksum = bytearray(data)
        changed_checksum[-1] ^= 1
        with self.assertRaisesRegex(FirmwarePackageError, "checksum is invalid"):
            parse_common_peripheral_container(bytes(changed_checksum))

    def test_parses_btfw_container_and_binds_motor_record(self) -> None:
        data = btfw_fixture()
        report = parse_btfw_container(data)
        self.assertEqual(report["format"], "btfw_two_record_container")
        self.assertEqual(report["version_field"]["ascii_before_nul"], "E9999")
        self.assertEqual(report["record_stride_bytes"], 0x50)
        self.assertEqual(report["motor_record_index"], 1)
        self.assertEqual(
            [record["role"] for record in report["records"]],
            ["sub_firmware", "motor_firmware"],
        )
        self.assertEqual(
            [gap["size_bytes"] for gap in report["unclaimed_payload_ranges"]],
            [8],
        )
        self.assertTrue(report["unclaimed_payload_ranges"][0]["all_zero"])
        self.assertTrue(report["checksum"]["valid"])

        changed_count = bytearray(data)
        struct.pack_into("<I", changed_count, 0x40, 1)
        append_big_endian_end_around_checksum(changed_count)
        with self.assertRaisesRegex(FirmwarePackageError, "file count must be 2"):
            parse_btfw_container(bytes(changed_count))

        empty_version = bytearray(data)
        empty_version[:8] = bytes(8)
        append_big_endian_end_around_checksum(empty_version)
        with self.assertRaisesRegex(FirmwarePackageError, "version is empty"):
            parse_btfw_container(bytes(empty_version))

        changed_name = bytearray(data)
        changed_name[0xB0] = ord("Q")
        append_big_endian_end_around_checksum(changed_name)
        with self.assertRaisesRegex(FirmwarePackageError, "unsupported name pair"):
            parse_btfw_container(bytes(changed_name))

        duplicate_motor = bytearray(data)
        duplicate_motor[0x60:0x68] = b"E9999.\x00\x00"
        duplicate_motor[0x68:0x6C] = b"mot\x00"
        append_big_endian_end_around_checksum(duplicate_motor)
        with self.assertRaisesRegex(
            FirmwarePackageError, "exactly one sub and one motor"
        ):
            parse_btfw_container(bytes(duplicate_motor))

    def test_parses_app_header_and_checksum(self) -> None:
        data = bytearray(0x500)
        fields = {
            0x0DC: b"X2EC2001\x00",
            0x0FC: b"0001",
            0x110: b"X2E\x00",
            0x120: b"BUILD\x00",
            0x160: b"X2EC2001\x00",
            0x1A0: b"2014/08/20\x00",
            0x340: b"00000.54",
            0x360: b"Select Language\x00",
            0x380: b"/dev1/X2E/CNFTBL\x00",
            0x3A0: b"/ZZPROG/X2E/APP\x00",
            0x3C0: b"/X2E/LANG/LANGVER.DAT\x00",
            0x400: b"X2E\x00",
            0x420: b"X2E\\DSP\\DSP.BIN\x00",
        }
        for offset, value in fields.items():
            data[offset : offset + len(value)] = value
        prefix_sum = end_around_word_sum(bytes(data[:-4]))
        struct.pack_into("<I", data, len(data) - 4, (-prefix_sum) & 0xFFFFFFFF)

        report = parse_app(bytes(data), "X2E", "APP0001")
        self.assertEqual(report["version"], "X2EC2001")
        self.assertEqual(report["language_pattern"], "00000.54")
        self.assertEqual(report["loader_directory_record"]["cond1"]["value"], "X2E")
        self.assertEqual(
            report["loader_directory_record"]["ver_text"]["value"],
            "X2EC2001",
        )
        self.assertTrue(report["markers"]["Select Language"]["present"])
        family_paths = report["family_bound_paths"]
        self.assertEqual(family_paths["occurrence_count"], 3)
        self.assertEqual(family_paths["unique_path_count"], 3)
        self.assertEqual(
            family_paths["occurrence_category_counts"],
            {
                "device_staging": 1,
                "installed_runtime": 1,
                "optical_package": 1,
            },
        )
        self.assertEqual(family_paths["component_roots"], ["APP", "CNFTBL", "LANG"])
        self.assertTrue(
            report["trailing_checksum"]["valid_as_complete_descriptor_region"]
        )

        projection = project_app_family_rebase(bytes(data), "X2E", "X2J")
        self.assertEqual(projection["family_token_replacement_count"], 8)
        self.assertIsNone(projection["identity_rebase_contract"])
        self.assertEqual(
            projection["source_token_inventory"]["category_counts"],
            {
                "bare_family": 1,
                "family_bound_backslash_path": 1,
                "family_bound_posix_path": 3,
                "header_family": 1,
                "identifier": 2,
            },
        )
        self.assertEqual(
            projection["verification"],
            {
                "source_runtime_token_count_after_rebase": 0,
                "source_diagnostic_token_count_after_rebase": 0,
                "target_family_path_occurrence_count": 3,
                "target_family_unique_path_count": 3,
                "checksum_valid": True,
            },
        )

        data[-4:] = b"\x00" * 4
        with self.assertRaisesRegex(FirmwarePackageError, "checksum is invalid"):
            parse_app(bytes(data), "X2E", "APP0001")

    def test_startup_flash_contract_rejects_incomplete_or_unknown_code(self) -> None:
        incomplete = bytearray(0x1000)
        incomplete[0x800:0x80E] = b"/dev1/X2E/BOT/"
        with self.assertRaisesRegex(
            FirmwarePackageError,
            "source paths must each occur exactly once",
        ):
            parse_app_startup_flash_commit(bytes(incomplete), "X2E")

        data = bytearray(0x2000)
        boot_offset = 0x1000
        splash_offset = 0x1020
        data[boot_offset : boot_offset + 15] = b"/dev1/X2E/BOT/\x00"
        data[splash_offset : splash_offset + 23] = b"/dev1/X2E/SKIN/SPLASH/\x00"
        handler_offset = 0x2E0
        caller_offset = 0x120
        scanner_offset = 0x800
        splash_loader_offset = 0xA00
        payload_loader_offset = 0xB00
        struct.pack_into("<I", data, 0x200, 0x08002000 + handler_offset)
        struct.pack_into("<I", data, 0x400, 0x08002000 + boot_offset)
        struct.pack_into("<I", data, 0x404, 0x08002000 + splash_offset)
        struct.pack_into(
            "<I", data, handler_offset + 0x11C, 0x08002000 + scanner_offset
        )
        struct.pack_into(
            "<I",
            data,
            handler_offset + 0x128,
            0x08002000 + splash_loader_offset,
        )
        struct.pack_into("<I", data, scanner_offset + 0xFC, 0x00400000)
        struct.pack_into(
            "<I",
            data,
            scanner_offset + 0x100,
            0x08002000 + payload_loader_offset,
        )
        data[0x1100:0x1111] = b"PUD_PromUSBLoader"
        self.assertEqual(0x200, caller_offset + 0xE0)
        with self.assertRaisesRegex(
            FirmwarePackageError,
            "unexpected APP startup flash region early_boot_stage_dispatch",
        ):
            parse_app_startup_flash_commit(bytes(data), "X2E")

    def test_predicate_writer_reference_set_is_exhaustive(self) -> None:
        data = build_predicate_writer_reference_image()

        reachability = verify_startup_predicate_writer_reachability(bytes(data))
        self.assertEqual(
            reachability["literal_pool_sites"], ["0x00031e20", "0x000329c4"]
        )
        self.assertEqual(reachability["pc_relative_branch_site_count"], 0)
        self.assertEqual(
            [site["call_address"] for site in reachability["pool_load_sites"]],
            ["0x00031d04", "0x00031db8", "0x000329a6"],
        )
        self.assertEqual(reachability["set_value_call_sites_outside_usb_staging"], 0)
        self.assertTrue(reachability["exhaustive_reference_set"])

    def test_predicate_writer_rejects_an_additional_pool_word(self) -> None:
        data = build_predicate_writer_reference_image()
        struct.pack_into("<I", data, 0x00020000, 0x0001D164)

        with self.assertRaisesRegex(
            FirmwarePackageError, "unexpected BOT predicate writer pool set"
        ):
            verify_startup_predicate_writer_reachability(bytes(data))

    def test_predicate_writer_rejects_a_direct_branch(self) -> None:
        data = build_predicate_writer_reference_image()
        site = 0x0001D100
        displacement = (0x0001D164 - site - 4) // 2
        struct.pack_into("<H", data, site, 0xB000 | displacement)

        with self.assertRaisesRegex(
            FirmwarePackageError, "reached by 1 direct branch sites"
        ):
            verify_startup_predicate_writer_reachability(bytes(data))

    def test_predicate_writer_rejects_an_additional_pool_load(self) -> None:
        data = build_predicate_writer_reference_image()
        site = 0x00031D40
        displacement = (0x00031E20 - ((site & ~3) + 4)) // 4
        struct.pack_into("<H", data, site, 0xD100 | displacement)

        with self.assertRaisesRegex(
            FirmwarePackageError, "unexpected BOT predicate writer pool load set"
        ):
            verify_startup_predicate_writer_reachability(bytes(data))

    def test_reference_scanners_reject_unaligned_and_out_of_reach_matches(self) -> None:
        data = bytearray(0x400)
        struct.pack_into("<I", data, 0x100, 0x0001D164)
        struct.pack_into("<I", data, 0x202, 0x0001D164)
        self.assertEqual(find_aligned_word_sites(bytes(data), 0x0001D164), [0x100])

        branch = bytearray(0x400)
        struct.pack_into("<H", branch, 0x10, 0xB000 | ((0x200 - 0x10 - 4) // 2))
        self.assertEqual(
            [
                site["address"]
                for site in find_pc_relative_branch_sites(bytes(branch), 0x200)
            ],
            ["0x00000010"],
        )
        self.assertEqual(find_pc_relative_branch_sites(bytes(branch), 0x204), [])

        load = bytearray(0x400)
        struct.pack_into("<H", load, 0x20, 0xD200 | ((0x100 - 0x24) // 4))
        self.assertEqual(
            [
                (site["address"], site["register"])
                for site in find_pool_load_sites(bytes(load), 0x100)
            ],
            [("0x00000020", "r2")],
        )
        self.assertEqual(find_pool_load_sites(bytes(load), 0x104), [])

    def test_parses_bot_family_at_loading_mode_probe(self) -> None:
        data = bytearray(0x11104)
        data[0x11090:0x11094] = b"BOOT"
        data[0x1109C:0x110A0] = b"PATH"
        data[0x110C4:0x110C8] = b"DATE"
        data[0x110DC:0x110E5] = b"X2EC0001\x00"
        data[0x11100:0x11104] = b"0001"

        report = parse_bot(bytes(data), "X2E", "BOT0001")
        self.assertEqual(report["version"], "X2EC0001")
        self.assertEqual(
            report["loading_mode_family_probe"],
            {
                "file_offset": "0x000110dc",
                "size_bytes": 3,
                "value": "X2E",
            },
        )

        with self.assertRaisesRegex(FirmwarePackageError, "directory family"):
            parse_bot(bytes(data), "X1E", "BOT0001")

    def test_startup_predicate_requires_exact_loader_code(self) -> None:
        with self.assertRaisesRegex(
            FirmwarePackageError, "does not contain the startup predicate code"
        ):
            parse_bot_startup_predicate(bytes(0x11104), "X2E")

        with self.assertRaisesRegex(
            FirmwarePackageError,
            "unexpected BOT startup predicate region sram_system_block_initializer",
        ):
            parse_bot_startup_predicate(bytes(0x40000), "X2E")

    def test_cold_boot_usb_contract_requires_exact_loader_code(self) -> None:
        with self.assertRaisesRegex(
            FirmwarePackageError, "truncated before cold-boot USB region"
        ):
            parse_bot_cold_boot_usb(bytes(0x11104), "X2E")

        with self.assertRaisesRegex(
            FirmwarePackageError,
            "unexpected BOT cold-boot USB region usb_boot_dispatch_outer",
        ):
            parse_bot_cold_boot_usb(bytes(0x150000), "X2E")

        with self.assertRaisesRegex(
            FirmwarePackageError, "expected 1572864-byte X2J90012 Bank 0 image"
        ):
            parse_owned_x2j_bot_cold_boot_usb(bytes(0x10000))

    def test_owned_x2j_bot_and_nor_map_fail_closed_and_report_unverified(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            dummy_bank0 = bytes(0x180000)
            with self.assertRaisesRegex(
                FirmwarePackageError, "owned NOR CRC-32 map not found"
            ):
                _verify_owned_nor_crc_map(dummy_bank0, root / "missing.json")

            empty_map = root / "empty.json"
            empty_map.write_text('{"sectors": []}', encoding="utf-8")
            with self.assertRaisesRegex(
                FirmwarePackageError, "no valid 'sectors' list"
            ):
                _verify_owned_nor_crc_map(dummy_bank0, empty_map)

            short_map = root / "short.json"
            short_map.write_text(
                '{"sectors": [{"addr": "0xa0000000", "crc32": "0xd7978eeb"}]}',
                encoding="utf-8",
            )
            with self.assertRaisesRegex(
                FirmwarePackageError, r"missing Bank 0 sector 1 \(0xa0010000\)"
            ):
                _verify_owned_nor_crc_map(dummy_bank0, short_map)

            sample_loader = {
                "reviewed_regions": [{"id": "r0", "sha256": "a" * 64}],
                "dispatch": {"usb2_mgr_entry_address": "0x000bf8e8"},
                "path_table": {
                    "address": "0x00145e40",
                    "records": [{"path": "/x/X2E/APP/"}],
                },
                "app_installer": {"installer_address": "0x000317d0"},
                "halt_completion": {"handler_address": "0x00031e4c"},
            }
            fake_isos = [
                IsoAnalysis(
                    report={
                        "id": iso_id,
                        "families": [
                            {
                                "family": fam,
                                "bot": {
                                    "path": f"/ZZPROG/{fam}/BOT/BOT0001",
                                    "version": f"{fam}0001",
                                    "sha256": "b" * 64,
                                    "cold_boot_usb_loader": sample_loader,
                                },
                            }
                            for fam in ("X1E", "X2E", "X3E")
                        ],
                    },
                    files_by_path={},
                )
                for iso_id in ("nissan-loading", "x2ec2001")
            ]
            without_x2j = build_cold_boot_usb_loader(fake_isos)
            self.assertFalse(without_x2j["owned_x2j_bot_verified"])
            self.assertIsNone(
                without_x2j["identical_code_between_eu_and_owned_x2j_bot"]
            )
            self.assertIn("not supplied", without_x2j["conclusion"])

            with self.assertRaisesRegex(
                FirmwarePackageError, "owned X2J BOT image not found"
            ):
                build_cold_boot_usb_loader(fake_isos, owned_bot_path=root / "no.bin")
            with self.assertRaisesRegex(
                FirmwarePackageError, "--owned-nor-crc-map.*requires --owned-bot"
            ):
                build_cold_boot_usb_loader(fake_isos, nor_crc_map_path=short_map)

    def test_boot_mode_contract_requires_exact_loader_code(self) -> None:
        with self.assertRaisesRegex(
            FirmwarePackageError, "does not contain the boot-mode code"
        ):
            parse_bot_boot_mode(bytes(0x11104), "X2E")

        with self.assertRaisesRegex(
            FirmwarePackageError,
            "unexpected BOT boot-mode region system_initializer",
        ):
            parse_bot_boot_mode(bytes(0x120000), "X2E")

    def test_early_loader_recovery_uses_bin_tmp_bak_priority(self) -> None:
        self.assertEqual(
            recover_staged_application(
                {
                    "active": "installed",
                    "temporary": "candidate",
                    "backup": "candidate",
                }
            ),
            {
                "selected_role": "active",
                "selected_file": "APP.BIN",
                "selected_version": "installed",
                "normalized_files": {
                    "active": "installed",
                    "backup": "installed",
                },
            },
        )
        self.assertEqual(
            recover_staged_application(
                {"temporary": "installed", "backup": "candidate"}
            )["selected_file"],
            "APP.TMP",
        )
        self.assertEqual(
            recover_staged_application({"backup": "candidate"})["selected_file"],
            "APP.BAK",
        )
        with self.assertRaisesRegex(FirmwarePackageError, "no staged application"):
            recover_staged_application({})

    def test_transport_zip_binds_member_and_embedded_md5(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            iso_path = root / "sample.iso"
            zip_path = root / "sample.zip"
            iso_data = minimal_iso(b"payload")
            iso_path.write_bytes(iso_data)
            md5 = hashlib.md5(iso_data, usedforsecurity=False).hexdigest()
            with zipfile.ZipFile(zip_path, "w") as archive:
                archive.writestr("Update/sample.iso", iso_data)
                archive.writestr("Update/booklet.pdf", b"%PDF-1.4\n")
                archive.writestr("Update/sample.md5", f"{md5}  sample.iso\n")

            report = analyze_transport_zip(zip_path, iso_path)
            self.assertTrue(report["embedded_digest"]["matches_iso_member"])
            self.assertTrue(report["nested_iso_matches_zip_member"])


if __name__ == "__main__":
    unittest.main()
