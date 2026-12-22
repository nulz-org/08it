"""Option B hardware diff, BOT dual-bank flash, and /LOADING.DAT / ECU staging audits."""

from __future__ import annotations

import re
import struct
from typing import Any

from tools._app_localization_bot_contracts.common import (
    APP_BASE,
    EUROPEAN_BOT_IDS,
    eac_sum_le,
    load_registered_image,
    read_cstr_bytes,
    read_u16,
    read_u32,
    sha256_bytes,
)


def extract_os_task_names(buf: bytes) -> list[str]:
    start = buf.find(b"OSM_memmgr\x00")
    end = buf.find(b"VFI : MAL_Connect", start)
    if start < 0 or end < 0:
        raise ValueError("Could not locate OS task table markers")
    return [s.decode("ascii") for s in buf[start:end].split(b"\x00") if s]


def extract_normalized_source_files(buf: bytes) -> set[str]:
    return {
        m.group(1).decode("ascii")
        for m in re.finditer(
            rb"/SI/08/[A-Z0-9]+/SOFT/[A-Z0-9]+/([A-Za-z0-9_/.-]+\.[ch])", buf
        )
    }


def audit_option_b_hardware_diff(x2j: bytes, x2e: bytes, x2ec: bytes) -> dict[str, Any]:
    tasks_j = extract_os_task_names(x2j)
    tasks_e = extract_os_task_names(x2e)
    tasks_ec = extract_os_task_names(x2ec)
    assert len(tasks_j) == 114
    assert len(tasks_e) == 98

    src_j = extract_normalized_source_files(x2j)
    src_e = extract_normalized_source_files(x2e)

    assert read_u16(x2j, 0x08808B02) == 521
    assert read_u16(x2j, 0x08808B04) == 1629
    assert read_u16(x2j, 0x08808B28) == 7599
    assert read_u16(x2j, 0x08808B2A) == 9000
    assert struct.unpack_from("<4H", x2j, 0x0880ABEE - APP_BASE) == (
        522,
        1629,
        7600,
        9000,
    )
    x2j_default_am = list(struct.unpack_from("<6H", x2j, 0x097CB41A - APP_BASE))
    x2j_default_fm = list(struct.unpack_from("<6H", x2j, 0x097CB426 - APP_BASE))
    assert x2j_default_am == [531, 603, 999, 1404, 1602, 1620]
    assert x2j_default_fm == [7600, 7800, 8300, 8800, 9000, 9000]

    assert read_u16(x2e, 0x085AB046) == 152
    assert read_u16(x2e, 0x085AB048) == 1602
    assert read_u16(x2e, 0x085AB078) == 152
    assert read_u16(x2e, 0x085AB07E) == 1602
    assert read_u16(x2e, 0x085AB0A2) == 8749
    assert read_u16(x2e, 0x085AB0A4) == 10800
    assert struct.unpack_from("<4H", x2e, 0x085ACE02 - APP_BASE) == (
        153,
        1602,
        8750,
        10800,
    )

    markers = [
        ("IOM_ifm_task", b"IOM_ifm\x00"),
        ("IOM_beacon_task", b"IOM_beacon\x00"),
        ("IOM_FMT_driver", b"IOM_FMT"),
        ("HDL_VICS_task", b"HDL_VICS\x00"),
        ("HDL_TMC_task", b"HDL_TMC\x00"),
        ("acl_dtv_isdb_t", b"acl_dtv_cmd.c"),
        ("acl_ddu_rear_display", b"acl_ddu_ctrl_player.c"),
        ("acl_radio_RDSplayinfo", b"acl_radio_RDSplayinfo.c"),
        ("acl_radio_hdplayinfo", b"acl_radio_hdplayinfo.c"),
        ("LPAVM_mgr_task", b"LPAVM_mgr\x00"),
        ("SYS_INF_NAVT_SCAMERA", b"SYS_INF_NAVT_SCAMERA"),
        ("mnu_etcs_common", b"mnu_etcs_common.c"),
        ("CWS_com_man_task", b"CWS_com_man_task\x00"),
        ("EMS_mgr_task", b"EMS_mgr\x00"),
        ("HDLMFD_Task", b"HDLMFD_Task\x00"),
        ("PMGR_AUDIO", b"PMGR_AUDIO"),
        ("PMGR_CAMERA_DEV", b"PMGR_CAMERA_DEV"),
    ]
    matrix = {
        name: {
            "x2j92044": len(re.findall(re.escape(pat), x2j)),
            "x2ed2001": len(re.findall(re.escape(pat), x2e)),
            "x2ec2001": len(re.findall(re.escape(pat), x2ec)),
        }
        for name, pat in markers
    }

    return {
        "os_task_tables": {
            "x2j92044_count": len(tasks_j),
            "x2ed2001_count": len(tasks_e),
            "x2ec2001_count": len(tasks_ec),
            "common_x2j_x2ed_count": len(set(tasks_j) & set(tasks_e)),
            "x2j_only_tasks": sorted(set(tasks_j) - set(tasks_e)),
            "x2ed_only_tasks": sorted(set(tasks_e) - set(tasks_j)),
        },
        "compiled_source_modules": {
            "x2j92044_files": len(src_j),
            "x2ed2001_files": len(src_e),
            "common_files": len(src_j & src_e),
            "x2j_only_audio_player": sorted(
                p for p in src_j - src_e if p.startswith("AUDIO/PLAYER/")
            ),
            "x2ed_only_audio_player": sorted(
                p for p in src_e - src_j if p.startswith("AUDIO/PLAYER/")
            ),
            "x2j_only_traffic_and_unit": sorted(
                p
                for p in src_j - src_e
                if p.startswith(("TRF/", "HMI/UNIT/", "HDL_NET/"))
            ),
            "x2ed_only_traffic_and_res": sorted(
                p for p in src_e - src_j if p.startswith(("TRF/", "HMI/RES/"))
            ),
        },
        "compiled_tuner_band_validators": {
            "sys_cnf_switchable": False,
            "x2j92044": {
                "am_validator_va": "0x08808ae0",
                "am_range_khz": [522, 1629],
                "am_step_khz": 9,
                "fm_validator_va": "0x08808b06",
                "fm_range_10khz": [7600, 9000],
                "fm_range_mhz": [76.0, 90.0],
                "default_am_presets_khz": x2j_default_am,
                "default_fm_presets_10khz": x2j_default_fm,
            },
            "x2ed2001": {
                "am_lw_mw_validator_vas": ["0x085ab024", "0x085ab050"],
                "am_lw_mw_range_khz": [153, 1602],
                "fm_validator_va": "0x085ab080",
                "fm_range_10khz": [8750, 10800],
                "fm_range_mhz": [87.5, 108.0],
            },
            "jdm_hardware_fm_overlap_mhz": [87.5, 90.0],
            "jdm_hardware_fm_lost_range_mhz": [76.0, 87.4],
        },
        "subsystem_presence_matrix": matrix,
        "option_b_risk_verdict": (
            "Option B (rebased European X2ED2001 on JDM V36 08IT hardware) preserves "
            "core PMGR_AUDIO/PMGR_CAMERA_DEV/MGR_BT/HDLMFD/SYS_CNF compatibility, "
            "but hardcodes EU FM 87.5-108.0 MHz and MW/LW 153-1602 kHz (only 2.5 MHz "
            "overlap with JDM 76-90 MHz tuner front-end) and compiles out JDM DTV, "
            "VICS/FM-Mux/Beacon, ETC, CarWings/DCM, JDM Side Camera, and HEV EMS_mgr. "
            "Option A on native X2J92044 retains 100% JDM hardware support."
        ),
    }


def _audit_single_bot_image(bot_id: str) -> tuple[str, dict[str, Any]]:
    meta, bot = load_registered_image(bot_id)
    stub_sha = sha256_bytes(bot[0x000000:0x010000])

    stub_lits = struct.unpack_from("<8I", bot, 0x00A0)
    assert stub_lits == (
        0xA0011000,
        0xA0010000,
        0xA0181000,
        0xA0180000,
        0x434D504C,
        0xE5011FF0,
        0xFF000000,
        0xA0000000,
    )

    s1 = eac_sum_le(bot[0x011004:0x180000])
    s2 = eac_sum_le(bot[0x180004:0x280000])
    s3 = eac_sum_le(bot[0x281004 : len(bot)])
    assert (s1, s2, s3) == (1, 1, 1), f"{bot_id}: 3-region sums={(s1, s2, s3)}"

    assert struct.unpack_from("<I", bot, 0x011000)[0] == 0xFFFFFFFF
    assert struct.unpack_from("<I", bot, 0x180000)[0] == 0xFFFFFFFF
    assert struct.unpack_from("<I", bot, 0x281000)[0] == 0xFFFFFFFF

    b1_len = len(bot) - 0x280000
    b0 = bot[0x010000 : 0x010000 + b1_len]
    b1 = bot[0x280000:]
    n_words = b1_len // 4
    same_words = 0
    reloc_170000 = 0
    other_diffs = []
    for i in range(n_words):
        w0 = struct.unpack_from("<I", b0, i * 4)[0]
        w1 = struct.unpack_from("<I", b1, i * 4)[0]
        if w0 == w1:
            same_words += 1
        elif (w1 - w0) & 0xFFFFFFFF == 0x00170000:
            reloc_170000 += 1
        else:
            other_diffs.append(f"+0x{i * 4:06x}")

    mid_png_count = len(re.findall(b"\x89PNG\r\n\x1a\n", bot[0x180000:0x280000]))
    ver0 = bot[0x0110DC:0x0110EC].split(b"\x00", 1)[0].decode("ascii")
    ver_mid = bot[0x1800DC:0x1800EC].split(b"\x00", 1)[0].decode("ascii")
    ver1 = bot[0x2810DC:0x2810EC].split(b"\x00", 1)[0].decode("ascii")
    assert ver0 == ver_mid == ver1

    return stub_sha, {
        "id": bot_id,
        "size_bytes": len(bot),
        "sha256": meta["sha256"],
        "version_tag": ver0,
        "checksum_3region_valid": True,
        "bank1_size_bytes": b1_len,
        "bank0_vs_bank1_identical_u32": same_words,
        "bank0_vs_bank1_exact_plus_0x170000_reloc_u32": reloc_170000,
        "bank0_vs_bank1_non_reloc_diff_offsets": other_diffs,
        "mid_opng_png_count": mid_png_count,
    }


def audit_bot_flash_architecture(x2j: bytes) -> dict[str, Any]:
    region_table = []
    for i in range(4):
        va = 0x0962D724 + i * 16
        rid, flash_off, size, file_off = struct.unpack_from("<4I", x2j, va - APP_BASE)
        region_table.append(
            {
                "id": rid,
                "table_va": f"0x{va:08x}",
                "flash_offset": f"0x{flash_off:08x}",
                "nor_flash_p2_va": f"0x{0xA0000000 + flash_off:08x}",
                "size_bytes": size,
                "size_hex": f"0x{size:08x}",
                "file_offset": f"0x{file_off:08x}",
            }
        )
    assert [
        (r["id"], r["flash_offset"], r["size_hex"], r["file_offset"])
        for r in region_table
    ] == [
        (0, "0x00000000", "0x00010000", "0x00000000"),
        (1, "0x00010000", "0x00170000", "0x00010000"),
        (2, "0x00180000", "0x00100000", "0x00180000"),
        (3, "0x00180000", "0x00170000", "0x00280000"),
    ]
    assert read_u32(x2j, 0x0962D774) == 0x434D504C
    assert read_u16(x2j, 0x082DF3C6) == 0x1004
    assert read_u16(x2j, 0x082DF4F8) == 0x1000
    assert read_u16(x2j, 0x082DF7F8) == 0x1000

    bot_states = []
    for st in range(12):
        fn, p1, p2 = struct.unpack_from("<3I", x2j, 0x0962B024 - APP_BASE + st * 12)
        bot_states.append(
            {"state": st, "handler_va": f"0x{fn:08x}", "p1": p1, "p2": p2}
        )
    assert [s["handler_va"] for s in bot_states[:9]] == [
        "0x082ded2c",
        "0x082df0ec",
        "0x082df3d8",
        "0x082df658",
        "0x082df3d8",
        "0x082df658",
        "0x082df3d8",
        "0x082df658",
        "0x082df8f4",
    ]
    assert read_u32(x2j, 0x082E71D4) == 0x082DF838
    assert read_u32(x2j, 0x082E71D8) == 0x434D504C

    bot_images = []
    reset_stub_sha = None
    for bot_id in EUROPEAN_BOT_IDS:
        stub_sha, bot_entry = _audit_single_bot_image(bot_id)
        if reset_stub_sha is None:
            reset_stub_sha = stub_sha
        else:
            assert stub_sha == reset_stub_sha, f"Reset stub mismatch in {bot_id}"
        bot_images.append(bot_entry)

    return {
        "flash_region_table_0x0962d724": region_table,
        "reset_stub_bank_selector": {
            "cold_entry_offset": "0x000000",
            "warm_reboot_entry_offset": "0x000030",
            "cmpl_check_va": "0xa0181000",
            "cmpl_magic": "0x434d504c ('CMPL')",
            "bank1_target_va": "0xa0180000",
            "bank0_target_va": "0xa0010000",
            "shared_64kb_stub_sha256_all_6_bots": reset_stub_sha,
            "overwritten_by_pld_bot_prog": False,
            "verified_readonly_by_0x082def64": True,
        },
        "three_phase_failsafe_flash_sequence": [
            {
                "phase": 1,
                "states": [2, 3],
                "region_id": 3,
                "action": "Erase 0xa0180000..0xa02effff, write BOT[0x280000..EOF] (Bank 1), commit 'CMPL' at 0xa0181000 so power loss boots Bank 1.",
            },
            {
                "phase": 2,
                "states": [4, 5],
                "region_id": 1,
                "action": "Erase 0xa0010000..0xa017ffff, write BOT[0x010000..0x180000] (Bank 0), commit 'CMPL' at 0xa0011000.",
            },
            {
                "phase": 3,
                "states": [6, 7],
                "region_id": 2,
                "action": "Erase 0xa0180000..0xa027ffff (clearing Bank 1 'CMPL' at 0xa0181000 to switch boot back to Bank 0), write BOT[0x180000..0x280000] (OPNG/Boot-UI), commit 'CMPL' at 0xa0180000.",
            },
            {
                "phase": 4,
                "states": [8],
                "region_id": None,
                "action": "Verify regions 0, 1, and 2 in NOR Flash (0x082def64) and delete staged /<candidate>/BOT directory (0x082df978).",
            },
        ],
        "splash_loader_cmpl_safety_guard": {
            "function_va": "0x082e7050",
            "rule": "Refuses to flash SPLASH (returns error state 7, code 2) if *(u32*)0xa0181000 == 'CMPL' (interrupted BOT update).",
        },
        "verified_european_bot_images": bot_images,
    }


def audit_loading_dat_and_ecu_staging(x2j: bytes) -> dict[str, Any]:
    assert read_cstr_bytes(x2j, 0x0962D1BC) == b"/LOADING.DAT"
    assert read_u16(x2j, 0x082C8D38) == 0x00A5
    assert read_u32(x2j, 0x082C8D3C) == 0x082DD74C
    assert read_u32(x2j, 0x082DE500) == 0x082DB310

    ecu_states = [f"0x{read_u32(x2j, 0x0962B15C + i * 12):08x}" for i in range(4)]
    ecu_af_states = [f"0x{read_u32(x2j, 0x0962B3B4 + i * 12):08x}" for i in range(4)]
    after_states = [f"0x{read_u32(x2j, 0x0962B624 + i * 12):08x}" for i in range(4)]
    assert ecu_states == ["0x082e26b4", "0x082e2794", "0x082e281c", "0x082e2854"]
    assert ecu_af_states == ["0x082e6324", "0x082e639c", "0x082e6408", "0x082e6468"]
    assert after_states == ["0x082e0be4", "0x082e0c64", "0x00000000", "0x082e0c70"]
    assert read_u32(x2j, 0x082E2770) == 0x082DCD78
    assert read_u32(x2j, 0x082E2810) == 0x082DCD78
    assert read_u32(x2j, 0x082E2814) == 0x082E1C3C

    return {
        "loading_dat_lifecycle": {
            "path": "/LOADING.DAT",
            "path_selector": "0x59",
            "record_size_bytes": 92,
            "status_enum": {
                "0": "INIT",
                "1": "LOAD",
                "2": "OK",
                "3": "ERROR",
                "4": "SKIP",
            },
            "all_six_consumers": [
                {
                    "va": "0x082db2e0",
                    "role": "create",
                    "sole_caller": "0x082de8d0 (PLD_Mgr start, mode 0)",
                },
                {
                    "va": "0x082db350",
                    "role": "write_old_new_cu",
                    "sole_caller": "0x082ddf5c (LOAD_MODE)",
                },
                {
                    "va": "0x082db470",
                    "role": "write_component_status",
                    "callers": ["0x082de528", "0x082de60c", "0x082de302"],
                },
                {
                    "va": "0x082db634",
                    "role": "console_dump_20_fields",
                    "sole_caller": "console diagnostic",
                },
                {
                    "va": "0x082c8cb4",
                    "role": "post_restart_startup_probe",
                    "message_sent": "0x00a5 -> SYS_Load 0x082d2534",
                },
                {
                    "va": "0x082db310",
                    "role": "unlink_cleanup",
                    "sole_caller": "0x082de458 (PLD_Mgr terminal completion)",
                },
            ],
            "post_restart_probe_matrix": [
                {
                    "has_loading_dat": True,
                    "has_dvd_mec": False,
                    "status_0x00a5": 1,
                    "sys_load_action": "Enter recovery/SAFE route (state 0x10, mode 0)",
                },
                {
                    "has_loading_dat": True,
                    "has_dvd_mec": True,
                    "status_0x00a5": 2,
                    "sys_load_action": "Resume ECU/ECU_AFTER (mode 4, path 0x1c DVD_MEC)",
                },
                {
                    "has_loading_dat": False,
                    "has_bot_bin_or_ecu_up": True,
                    "status_0x00a5": 3,
                    "sys_load_action": "Resume BOT/SPLASH/ECU (mode 3, path 0x0b)",
                },
                {
                    "has_loading_dat": False,
                    "has_bot_bin_or_ecu_up": False,
                    "status_0x00a5": 0,
                    "sys_load_action": "Normal startup",
                },
            ],
            "cleanup_rule_0x082de458": (
                "Deletes /LOADING.DAT via 0x082db310 only when result == 0 (OK) or "
                "(result == 8 and mode != 5), and mode != 4. Any non-skippable error "
                "intentionally preserves /LOADING.DAT so the next boot enters recovery."
            ),
        },
        "pld_ecu_and_after_resolution": {
            "has_special_proprietary_ecu_binary_container": False,
            "component_9_ecu_prog": {
                "dispatcher_va": "0x082da438",
                "state_handlers": ecu_states,
                "behavior": "Probes source medium (0x082e2600; missing medium -> fatal result 1) and recursively copies /<family>/ECU_UP (selector 0x11) to HDD (0x082e2794 -> 0x082e1c3c). Individual peripheral binaries inside ECU_UP use the already-verified common segment format (components 10..17, DVD_MEC) or two-record BTFW format.",
            },
            "component_18_ecu_after": {
                "dispatcher_va": "0x082da6f8",
                "state_handlers": ecu_af_states,
                "behavior": "Waits for background DVD_MEC/BTFW loading completion (0x082e6324, 0x082e639c msg 0x6e) and deletes staged /<candidate>/ECU_UP tree (0x082e6408).",
            },
            "component_20_after_proc": {
                "dispatcher_va": "0x082dae54",
                "state_handlers": after_states,
                "behavior": "Reads old_cu (selector 0x51) and deletes the superseded family directory tree under /dev1 (0x082e0be4).",
            },
        },
    }
