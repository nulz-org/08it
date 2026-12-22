"""SYS_CNF and OSM_prom NOR Flash persistence contract verification."""

from __future__ import annotations

import struct
from typing import Any

from tools._app_platform_contracts.common import (
    APP_BASE,
    OSM_PROM_ERASE_VA,
    OSM_PROM_FLASH_BASE_VA,
    OSM_PROM_MIRROR_TABLE_VA,
    OSM_PROM_RAM_BASE_VA,
    OSM_PROM_READ_ADDR_VA,
    OSM_PROM_TABLE_APP_VA,
    OSM_PROM_TABLE_BOT_OFF,
    OSM_PROM_WRITE_VA,
    find_le32,
    r16,
    r32,
    sha256_bytes,
    site_digest,
)

_BLOCK_ROLES: dict[int, tuple[str, str]] = {
    0: (
        "SYS_ctrl SRAM backup primary",
        "Mirrored by Block #1 (0x09f67724={0,1}); backs up 0xb5fe0000..0xb5fffff0 via 0x082cc8b8/0x082cc9f0 and OSM_prom task 0x0820e36e",
    ),
    1: (
        "SYS_ctrl SRAM backup mirror",
        "Mirror of Block #0; skipped by OSM_PromInit (0x0820d7bc) via isMirror (0x0820e0a4)",
    ),
    2: (
        "SYS_CNF DefaultTable",
        "Internal 2x 0x0ff0-byte mirrors ('CNF 04.03.00' header + 0x082bcda0 checksum); read by 0x082c5ec8, written via 0x082c55b4/0x082c562c",
    ),
    3: (
        "SYS_CNF ConfigTable",
        "Internal 2x 0x0ff0-byte mirrors ('CNF 04.03.00' header + 0x082bcda0 checksum); exact NOR Flash sector written by sys 2 7 / sys 2 9",
    ),
    4: (
        "Reserved / unused in APP.BIN",
        "32-byte sector; no direct APP.BIN caller (OBJ_BackUpInfo FLASH backend supports type=2 generically, none of the 14 registered objects uses type=2)",
    ),
    5: ("Reserved / unused in APP.BIN", "32-byte sector; no direct APP.BIN caller"),
    6: (
        "SETUP_INFO",
        "Read by 0x082cee20, written by 0x082ceed2 ('ERROR: OSM_PromWrite SETUP_INFO')",
    ),
    7: (
        "SETUP_INFO2",
        "Read by 0x082cee20, written by 0x082ceed2 ('ERROR: OSM_PromWrite SETUP_INFO2') and cleared by sys_init_FlashClear (0x082bf546)",
    ),
    8: (
        "DNK / ACL_SecureData",
        "688-byte device security/ICV block; read by 0x086a682c & 0x084fa65a/0x084fa6d8, written by 0x0869fd58 & DNK console command 0x084fa106",
    ),
}


def build_sys_cnf_and_prom_persistence(app: bytes, bot: bytes) -> dict[str, Any]:
    app_tbl_bytes = app[
        OSM_PROM_TABLE_APP_VA - APP_BASE : OSM_PROM_TABLE_APP_VA - APP_BASE + 9 * 16
    ]
    bot_tbl_bytes = bot[OSM_PROM_TABLE_BOT_OFF : OSM_PROM_TABLE_BOT_OFF + 9 * 16]
    if app_tbl_bytes != bot_tbl_bytes:
        raise ValueError("APP.BIN and BOT0001 9-block OSM_prom tables differ!")

    mirror_words = [r32(app, OSM_PROM_MIRROR_TABLE_VA + i * 4) for i in range(4)]
    assert mirror_words == [0, 1, 0, 0]

    cmpl_magic = app[0x096251E0 - APP_BASE : 0x096251E4 - APP_BASE].decode("ascii")
    assert cmpl_magic == "CMPL"
    assert r32(app, 0x0820DC54) == 0x434D504C  # "CMPL"
    assert r16(app, 0x0820DC38) == 0x3401
    assert r32(app, 0x0820E4D4) == 0xB5FE0000  # SRAM base copied into Block 0/1
    assert r32(app, 0x0820E4DC) == 0x0001FFF0  # SRAM backup size

    blocks = []
    for i in range(9):
        bid, ram_off, prom_off, size = struct.unpack_from("<4I", app_tbl_bytes, i * 16)
        assert bid == i
        owner, notes = _BLOCK_ROLES[i]
        blocks.append(
            {
                "block_id": bid,
                "nor_flash_va": f"0x{OSM_PROM_FLASH_BASE_VA + prom_off:08x}",
                "prom_offset": f"0x{prom_off:06x}",
                "ram_work_va": f"0x{OSM_PROM_RAM_BASE_VA + ram_off:08x}",
                "ram_offset": f"0x{ram_off:06x}",
                "size_bytes": size,
                "is_mirror_of": 0 if i == 1 else None,
                "mirrored_by": 1 if i == 0 else None,
                "owner": owner,
                "notes": notes,
            }
        )

    prom_read_refs = [f"0x{x:08x}" for x in find_le32(app, OSM_PROM_READ_ADDR_VA)]
    prom_write_refs = [f"0x{x:08x}" for x in find_le32(app, OSM_PROM_WRITE_VA)]
    prom_erase_refs = [f"0x{x:08x}" for x in find_le32(app, OSM_PROM_ERASE_VA)]

    # Verify SYS_CNF_write -> SYS_CNF task -> OSM_prom_write literal anchors.
    assert r32(app, 0x082C581C) == 0x082C5560
    assert r32(app, 0x082C6304) == 0x082C55B4
    assert r32(app, 0x082C630C) == 0x082C562C
    assert r32(app, 0x082C5620) == 0x082C4A04
    assert r32(app, 0x082C5624) == OSM_PROM_WRITE_VA
    assert r32(app, 0x082C571C) == OSM_PROM_WRITE_VA
    assert r32(app, 0x082C4BD0) == 0x082BCDA0
    assert r32(app, 0x082C70E0) == OSM_PROM_WRITE_VA

    return {
        "prom_flash_base_va": f"0x{OSM_PROM_FLASH_BASE_VA:08x}",
        "prom_ram_work_base_va": f"0x{OSM_PROM_RAM_BASE_VA:08x}",
        "prom_table_app_va": f"0x{OSM_PROM_TABLE_APP_VA:08x}",
        "prom_table_bot_offset": f"0x{OSM_PROM_TABLE_BOT_OFF:08x}",
        "prom_table_app_bot_byte_identical": True,
        "prom_table_sha256": sha256_bytes(app_tbl_bytes),
        "prom_header_format": {
            "header_size_bytes": 16,
            "offset_0x00_magic": "CMPL (0x434d504c)",
            "offset_0x04_version": "0x00003401",
            "offset_0x08_checksum_fn": "0x0820d774 (end-around-carry 32-bit sum over payload)",
            "offset_0x0c_used_size": "u32 payload byte length",
        },
        "mirror_table_va": f"0x{OSM_PROM_MIRROR_TABLE_VA:08x}",
        "mirror_table_words": mirror_words,
        "blocks": blocks,
        "prom_api_le32_refs": {
            "OSM_prom_readAddr_0x0820d980": prom_read_refs,
            "OSM_prom_write_0x0820da34": prom_write_refs,
            "OSM_prom_erase_0x0820d9dc": prom_erase_refs,
        },
        "sys_cnf_write_persistence": {
            "is_persistent_across_power_cycle": True,
            "physical_target_default_table": "NOR Flash PROM Block 2 (0xa03f4000, 0x1fe0 B = 2x 0x0ff0 mirrors)",
            "physical_target_config_table": "NOR Flash PROM Block 3 (0xa03f6000, 0x1fe0 B = 2x 0x0ff0 mirrors)",
            "ram_effect_timing": "Immediate in-RAM update of ConfigTable (0x0a680944) inside SYS_CNF_write (0x082c5754); boot-only VehicleType gates (secondary_app_entry, HDLMFD_RootInit, IOM_Sns_filterInit) apply on next reboot",
            "flash_write_pipeline": [
                "sys 2 7 / sys 2 9 (0x082c65f8 / 0x082c6eb0) -> SYS_CNF_write (0x082c5754)",
                "SYS_CNF_write validates bounds via 0x082c4fac, copies item into RAM table (0x0a680168 or 0x0a680944), posts async msg 0x7f/1 via 0x082c5560 to *0x0cbfed24",
                "SYS_CNF writer task (0x082c6240) -> 0x082c55b4 -> 0x082c4a04 serializes both 0x0ff0-byte mirrors ('CNF 04.03.00' + 0x082bcda0 checksum) into PROM RAM buffer (0x0cbade4c / 0x0cbafe4c)",
                "0x082c55b4 calls OSM_prom_write(table_id + 2, 0x1fe0) (0x0820da34) -> posts msg type=4 to OSM_prom task (*0x0cbfedd0)",
                "OSM_prom task erases and programs NOR Flash sector 0xa03f4000 (Block 2) or 0xa03f6000 (Block 3) with 16-byte CMPL/0x3401 header",
            ],
            "console_commands": {
                "sys_2_7": {
                    "label": "SYS_CNF_write (With Default Copy Function)",
                    "handler_va": "0x082c65f8 (case 7)",
                    "behavior": "If table==1 and ConfigTable lacks CMPL validity magic (0x082c5928(1)==0) while DefaultTable is valid (0x082c5928(0)==1), copies entire DefaultTable into ConfigTable via 0x082c5208 + 0x082c5824 before writing the target DataId. Safer than sys 2 9 if ConfigTable is uninitialized.",
                },
                "sys_2_9": {
                    "label": "SYS_CNF_write (Normal Function)",
                    "handler_va": "0x082c6eb0 (case 9)",
                    "behavior": "Calls SYS_CNF_write (0x082c5754) directly without DefaultTable->ConfigTable copy guard. Safe only when ConfigTable is already valid (CMPL magic present at 0x0a680944).",
                },
                "sys_2_8": {
                    "label": "SYS_CNF_allWrite",
                    "handler_va": "0x082c65f8 (case 8)",
                    "behavior": "Debug fill command: memset(buf, byte_val, 0x07b6) and writes entire table via 0x082c5824. Never use on target hardware.",
                },
                "sys_2_99": {
                    "label": "TableElase",
                    "handler_va": "0x082c65f8 (case 99)",
                    "behavior": "Zeroes 0x1fe0 bytes of PROM RAM buffer and calls OSM_prom_write(2 or 3, 0x1fe0), erasing the entire DefaultTable or ConfigTable NOR Flash sector. Never use for rollback.",
                },
            },
            "reversible_procedure": [
                "Read-only baseline before any write: sys 2 1 0 1, sys 2 1 1 1, sys 2 4 1, sys 2 3 0, sys 2 3 1, and proms.",
                "Write VehicleType=0x5245 via sys 2 7 1 1 0x5245 (or sys 2 9 1 1 0x5245 if ConfigTable is already confirmed valid).",
                "Wait for asynchronous SYS_CNF + OSM_prom flash commit to complete, verify via sys 2 1 1 1 and sys 2 4 1, then reboot.",
                "Rollback: restore the exact saved 2-byte VehicleType via sys 2 9 1 1 <saved_hex>, verify via sys 2 1 1 1 and sys 2 4 1, then reboot.",
            ],
        },
        "evidence_anchors": {
            "osm_prom_init": site_digest(app, 0x0820D7BC, 326),
            "osm_prom_read_addr": site_digest(app, OSM_PROM_READ_ADDR_VA, 80),
            "osm_prom_write": site_digest(app, OSM_PROM_WRITE_VA, 104),
            "sys_cnf_write": site_digest(app, 0x082C5754, 168),
            "sys_cnf_task": site_digest(app, 0x082C6240, 186),
            "sys_cnf_serialize": site_digest(app, 0x082C4A04, 794),
        },
    }
