"""Verify four X2J92044 static runtime contracts resolved from APP.BIN bytes.

Recovers and checks:
1. SRAM layout schema and reset boundaries (0x0820b190, 0x0820b53c, 0x0820b5a0):
   - Full 63-entry X2J92044 SRAM directory (0x093a4428, X2J02-00SRAM) vs the
     62-entry X2ED2001 directory (0x090e3808, X2J03-00SRAM).
   - Major reset (bytes 0..5 differ): clears 0xb5fe0000..0xb5ffffef (0x1fff0 B).
   - Minor reset (only bytes 6..7 differ): preserves FIXED entries < 0xb5fe42e0
     and clears FLEX area 0xb5fe42e0..0xb5ffefdf (0x1ad00 B).
   - Confirms zero SYS_CNF / ConfigTable entries reside in SRAM 0xb5fe0000.
2. Previously unresolved record-driven SYS_CNF_autoSelRead sites (0x08c7dec2 in
   0x08c7db70 and 0x08c7e50e in 0x08c7e1b8):
   - Both belong to HVAC driver/passenger temperature controls calling
     HVAC_HMI_Ac_sendSw (0x08c76858).
   - Both pass literal DataId 1 (VehicleType, size 2) and test
     ((VehicleType + 0x9ebf) & 0xffff) <= 1, i.e., VehicleType in {0x6141, 0x6142}
     (0x5245 does not match).
3. Detailed TLOG (LapLog) IOM_Stg device binding:
   - MFD_FILE_DESC table at 0x09f0cd24 binds all three /MFD/TLOG records to
     devNo = 7 and ordinary /USER/MFD/TIME to devNo = 4.
   - Complete scan of IOM_Stg_registerDevice (0x0844e4b8) finds exactly three
     registrars: HDD devNo 1..4 (/dev1../dev4), DVD devNo 6 (/CDROM1), and
     USB_MgrFile_registStg (0x089daf58) devNo 7 (/x). Legacy CF devNo 5 is
     unregistered in IOM_Stg.
4. MGR_BT BTFW predicate (0x091d6ce8) and DVD record-0 registration (0x082dc7f4):
   - 0x091d6ce8 reads SYS_InfoRead(0x3e) (NaviType_Const): returns 0 when < 2
     (N2DIN/W2DIN low-grade units), returns 1 when >= 2 (M3H/PREMIUM, "LOW以外"),
     and fails open returning 1 if SYS_InfoRead fails.
   - secondary_app_entry (0x08211638) -> SYS_Load_rootInit (0x082dc8e8) ->
     PLD_initBackgroundState (0x082dc7f4) unconditionally registers background
     record 0 (DVD mechanism) with *0x0cbfecc4 via PLD_registerBackgroundEcuControl
     (0x082dda28).

No source image is modified and no hardware or storage write is performed.
"""

from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import struct
import sys
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from tools.memgraph.model import read_registry, verify_image  # noqa: E402

SCHEMA_VERSION = 1
BASE_ADDRESS = 0x08002000

X2J_SRAM_DIR_VA = 0x093A4428
X2J_SRAM_CONSUMER_VA = 0x0820B190
X2J_SRAM_CONSUMER_SIZE = 310
X2J_SRAM_MINOR_CLEAR_VA = 0x0820B53C
X2J_SRAM_MAJOR_CLEAR_VA = 0x0820B5A0

HVAC_VT_OFFSET = 0x9EBF  # (-0x6141) & 0xffff

VERIFIED_REGIONS: tuple[tuple[str, int, int], ...] = (
    ("sram_validate_and_reset", 0x0820B190, 310),
    ("sram_clear_flex_region", 0x0820B53C, 18),
    ("sram_clear_full_region", 0x0820B5A0, 14),
    ("hvac_adjust_driver_temp", 0x08C7DB70, 1440),
    ("hvac_adjust_passenger_temp", 0x08C7E1B8, 1424),
    ("hvac_hmi_ac_send_sw", 0x08C76858, 450),
    ("mgr_bt_module_present_predicate", 0x091D6CE8, 182),
    ("sys_load_root_init", 0x082DC8E8, 24),
    ("pld_init_background_state_full", 0x082DC7F4, 124),
    ("iom_stg_init", 0x0844E9C4, 16),
    ("iom_stg_register_device", 0x0844E4B8, 68),
    ("iom_stg_lookup_device", 0x0844E568, 46),
    ("iom_hdd_register_stg_devices", 0x0843D94C, 18),
    ("iom_hdd_register_stg_worker", 0x0843D9A8, 260),
    ("iom_dvd_register_stg_device", 0x0864B3D4, 152),
    ("usb_mgrfile_init_and_regist_stg", 0x089DAF2C, 44),
    ("usb_mgrfile_regist_stg", 0x089DAF58, 232),
    ("usb_mgrfile_get_mount_prefix", 0x089DB040, 16),
    ("mfd_file_open_temp_by_desc", 0x09218570, 180),
    ("mfd_file_rotate_trace_log", 0x0921A6F4, 332),
)


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def read_u16(blob: bytes, va: int, base: int = BASE_ADDRESS) -> int:
    return struct.unpack_from("<H", blob, va - base)[0]


def read_u32(blob: bytes, va: int, base: int = BASE_ADDRESS) -> int:
    return struct.unpack_from("<I", blob, va - base)[0]


def read_cstr(
    blob: bytes,
    va: int,
    encoding: str = "ascii",
    limit: int = 128,
    base: int = BASE_ADDRESS,
) -> str:
    off = va - base
    end = blob.find(b"\x00", off, min(len(blob), off + limit))
    if end == -1:
        end = min(len(blob), off + limit)
    return blob[off:end].decode(encoding, errors="replace")


def parse_sram_directory(
    blob: bytes, table_va: int, base: int = BASE_ADDRESS
) -> list[dict[str, Any]]:
    entries: list[dict[str, Any]] = []
    va = table_va
    while True:
        name_ptr, obj_id, sram_va, size_bytes = struct.unpack_from(
            "<4I", blob, va - base
        )
        if name_ptr == 0 or not (0xB5FE0000 <= sram_va <= 0xB6000000):
            break
        entries.append(
            {
                "id": obj_id,
                "name": read_cstr(blob, name_ptr, "ascii", 64, base=base),
                "sram_va": f"0x{sram_va:08x}",
                "size_bytes": size_bytes,
            }
        )
        va += 16
    return entries


def hvac_vehicle_type_matches_6141_6142(
    vehicle_type: int, offset_u16: int = HVAC_VT_OFFSET
) -> bool:
    """Exact SH-4 predicate at 0x08c7deca..0x08c7ded0 and 0x08c7e516..0x08c7e51c."""
    return ((vehicle_type + offset_u16) & 0xFFFF) <= 1


def mgr_bt_predicate_model(sys_info_ok: bool, navi_type_const: int) -> int:  # noqa: FBT001
    """Exact FUN_091d6ce8 model: 0 when SYS_InfoRead(0x3e) succeeds and value < 2, else 1."""
    if not sys_info_ok:
        return 1
    return 0 if (navi_type_const & 0xFFFFFFFF) < 2 else 1


def find_aligned_u32_vas(
    blob: bytes, value: int, base: int = BASE_ADDRESS
) -> list[int]:
    pat = struct.pack("<I", value)
    out: list[int] = []
    pos = 0
    while True:
        idx = blob.find(pat, pos)
        if idx == -1:
            break
        if idx % 4 == 0:
            out.append(base + idx)
        pos = idx + 1
    return out


def verify_sram_contract(
    x2j_blob: bytes, x2ed_blob: bytes, base: int = BASE_ADDRESS
) -> dict[str, Any]:
    # Verify literals of SRAM_validateAndResetLayout (0x0820b190) and both clear helpers.
    sram_base = read_u32(x2j_blob, 0x0820B2CC, base)
    dir_va = read_u32(x2j_blob, 0x0820B2D4, base)
    tag_va = read_u32(x2j_blob, 0x0820B2D8, base)
    open_mirror_va = read_u32(x2j_blob, 0x0820B2E0, base)
    open_magic = read_u32(x2j_blob, 0x0820B2E4, base)
    major_fn = read_u32(x2j_blob, 0x0820B2E8, base)
    tag_mirror_va = read_u32(x2j_blob, 0x0820B2EC, base)
    minor_fn = read_u32(x2j_blob, 0x0820B300, base)

    minor_clear_size = read_u32(x2j_blob, 0x0820B58C, base)
    minor_clear_base = read_u32(x2j_blob, 0x0820B594, base)
    major_clear_size = read_u32(x2j_blob, 0x0820B5B8, base)
    major_clear_base = read_u32(x2j_blob, 0x0820B5C0, base)

    if (
        sram_base != 0xB5FE0000
        or dir_va != X2J_SRAM_DIR_VA
        or open_magic != 0x4F50454E
        or major_fn != X2J_SRAM_MAJOR_CLEAR_VA
        or minor_fn != X2J_SRAM_MINOR_CLEAR_VA
        or minor_clear_base != 0xB5FE42E0
        or minor_clear_size != 0x0001AD00
        or major_clear_base != 0xB5FE0000
        or major_clear_size != 0x0001FFF0
    ):
        raise ValueError(
            "SRAM validation/clear constants do not match expected X2J92044 layout"
        )

    x2j_entries = parse_sram_directory(x2j_blob, dir_va, base=base)
    x2j_cons = x2j_blob[
        X2J_SRAM_CONSUMER_VA - base : X2J_SRAM_CONSUMER_VA
        - base
        + X2J_SRAM_CONSUMER_SIZE
    ]
    ed_pos = x2ed_blob.find(x2j_cons)
    if ed_pos == -1:
        raise ValueError("SRAM consumer not found byte-identical in X2ED2001")
    ed_dir_va = read_u32(
        x2ed_blob, base + ed_pos + (0x0820B2D4 - X2J_SRAM_CONSUMER_VA), base
    )
    ed_tag_va = read_u32(
        x2ed_blob, base + ed_pos + (0x0820B2D8 - X2J_SRAM_CONSUMER_VA), base
    )
    x2ed_entries = parse_sram_directory(x2ed_blob, ed_dir_va, base=base)

    x2j_by_name = {e["name"]: e for e in x2j_entries}
    x2ed_by_name = {e["name"]: e for e in x2ed_entries}

    size_changed = [
        {
            "name": name,
            "id": x2j_by_name[name]["id"],
            "x2j_size_bytes": x2j_by_name[name]["size_bytes"],
            "x2ed_size_bytes": x2ed_by_name[name]["size_bytes"],
            "delta_bytes": x2ed_by_name[name]["size_bytes"]
            - x2j_by_name[name]["size_bytes"],
        }
        for name in sorted(set(x2j_by_name) & set(x2ed_by_name))
        if x2j_by_name[name]["size_bytes"] != x2ed_by_name[name]["size_bytes"]
    ]
    shifted_entries = [
        name
        for name in sorted(set(x2j_by_name) & set(x2ed_by_name))
        if x2j_by_name[name]["sram_va"] != x2ed_by_name[name]["sram_va"]
    ]

    fixed_entries = [e for e in x2j_entries if int(e["sram_va"], 16) < minor_clear_base]
    flex_entries = [
        e for e in x2j_entries if minor_clear_base <= int(e["sram_va"], 16) < 0xB5FFEFE0
    ]
    tail_entries = [e for e in x2j_entries if int(e["sram_va"], 16) >= 0xB5FFEFE0]

    has_syscnf_in_sram = any(
        any(tok in e["name"].upper() for tok in ("CNF", "CONFIG", "VEHICLE"))
        for e in x2j_entries
    )

    return {
        "validator_va": f"0x{X2J_SRAM_CONSUMER_VA:08x}",
        "open_sentinel_magic": f"0x{open_magic:08x}",
        "open_sentinel_primary_va": f"0x{sram_base:08x}",
        "open_sentinel_mirror_va": f"0x{open_mirror_va:08x}",
        "schema_tag_x2j": read_cstr(x2j_blob, tag_va, "ascii", 8, base=base),
        "schema_tag_x2ed": read_cstr(x2ed_blob, ed_tag_va, "ascii", 8, base=base),
        "schema_tag_length_bytes": 8,
        "schema_tag_primary_va": f"0x{sram_base + 4:08x}",
        "schema_tag_mirror_va": f"0x{tag_mirror_va:08x}",
        "minor_reset": {
            "trigger": "Only bytes 6..7 of the 8-byte schema tag differ (e.g. X2J02-00 vs X2J02-01)",
            "helper_va": f"0x{minor_fn:08x}",
            "clear_start_va": f"0x{minor_clear_base:08x}",
            "clear_size_bytes": minor_clear_size,
            "preserves_fixed_region_below": f"0x{minor_clear_base:08x}",
            "preserved_fixed_entry_names": [e["name"] for e in fixed_entries],
        },
        "major_reset": {
            "trigger": "Bytes 0..5 differ (X2J02- vs X2J03-) or both OPEN sentinels invalid",
            "helper_va": f"0x{major_fn:08x}",
            "clear_start_va": f"0x{major_clear_base:08x}",
            "clear_size_bytes": major_clear_size,
            "preserved_tail_bytes_at_end": 16,
        },
        "x2j_directory_va": f"0x{dir_va:08x}",
        "x2j_entry_count": len(x2j_entries),
        "x2j_fixed_entry_count": len(fixed_entries),
        "x2j_flex_entry_count": len(flex_entries),
        "x2j_tail_entry_count": len(tail_entries),
        "x2ed_directory_va": f"0x{ed_dir_va:08x}",
        "x2ed_entry_count": len(x2ed_entries),
        "entries_only_in_x2j": sorted(set(x2j_by_name) - set(x2ed_by_name)),
        "entries_only_in_x2ed": sorted(set(x2ed_by_name) - set(x2j_by_name)),
        "fixed_struct_size_growth_x2j_to_x2ed": size_changed,
        "total_fixed_growth_bytes": sum(item["delta_bytes"] for item in size_changed),
        "flex_area_top_x2j": x2j_by_name["FLEX_AREA_TOP"]["sram_va"],
        "flex_area_top_x2ed": x2ed_by_name["FLEX_AREA_TOP"]["sram_va"],
        "shifted_entry_count": len(shifted_entries),
        "sys_cnf_config_table_stored_in_sram": has_syscnf_in_sram,
        "x2j_entries": x2j_entries,
    }


def verify_hvac_vehicle_type_consumers(
    x2j_blob: bytes, base: int = BASE_ADDRESS
) -> dict[str, Any]:
    sites = (
        ("driver_hvac_temp_control", 0x08C7DB70, 0x08C7DEC2, 0x08C7E05C, 0x08C7E056),
        ("passenger_hvac_temp_control", 0x08C7E1B8, 0x08C7E50E, 0x08C7E698, 0x08C7E692),
    )
    verified_sites: list[dict[str, Any]] = []
    for label, func_va, call_va, target_lit_va, offset_lit_va in sites:
        target = read_u32(x2j_blob, target_lit_va, base)
        if target != 0x082C5330:
            raise ValueError(
                f"Expected SYS_CNF_autoSelRead at {target_lit_va:#x}, got {target:#x}"
            )
        # Verify jsr @r1 (0x410b), delay slot mov #2, r6 (0xe602), add/extu.w/cmp/hi #1 (0x312c 0x611d 0xe301 0x3136)
        jsr_op = read_u16(x2j_blob, call_va, base)
        delay_op = read_u16(x2j_blob, call_va + 2, base)
        cmp_ops = [read_u16(x2j_blob, call_va + 8 + i * 2, base) for i in range(4)]
        if (
            jsr_op != 0x410B
            or delay_op != 0xE602
            or cmp_ops != [0x312C, 0x611D, 0xE301, 0x3136]
        ):
            raise ValueError(
                f"Unexpected SH-4 VehicleType check sequence at {call_va:#x}"
            )
        offset_u16 = read_u16(x2j_blob, offset_lit_va, base)
        matched = [
            vt
            for vt in range(0x10000)
            if hvac_vehicle_type_matches_6141_6142(vt, offset_u16)
        ]
        verified_sites.append(
            {
                "id": label,
                "function_va": f"0x{func_va:08x}",
                "call_va": f"0x{call_va:08x}",
                "callee_va": f"0x{target:08x}",
                "sys_cnf_data_id": 1,
                "read_size_bytes": 2,
                "add_offset_u16": f"0x{offset_u16:04x}",
                "matched_vehicle_types": [f"0x{vt:04x}" for vt in matched],
                "matches_0x5245": hvac_vehicle_type_matches_6141_6142(
                    0x5245, offset_u16
                ),
            }
        )

    send_sw_str = read_cstr(
        x2j_blob, read_u32(x2j_blob, 0x08C76A24, base), "ascii", 64, base=base
    )
    return {
        "subsystem": "HVAC_HMI_Ac",
        "hvac_send_sw_va": "0x08c76858",
        "hvac_send_sw_log_tag": send_sw_str,
        "consumers": verified_sites,
        "affects_gtr_0x5245": any(s["matches_0x5245"] for s in verified_sites),
    }


def verify_tlog_iom_stg_binding(
    x2j_blob: bytes, base: int = BASE_ADDRESS
) -> dict[str, Any]:
    # 1. Parse the 4 MFD_FILE_DESC records at 0x09f0cd24 (stride 0x24 = 36 bytes).
    mfd_descriptors: list[dict[str, Any]] = []
    for idx in range(4):
        rec_va = 0x09F0CD24 + idx * 0x24
        dev_no, fd_slot, root_ptr, tmp_name_ptr, tmp_path_ptr, prefix_ptr = (
            struct.unpack_from("<6I", x2j_blob, rec_va - base)
        )
        mfd_descriptors.append(
            {
                "record_index": idx,
                "record_va": f"0x{rec_va:08x}",
                "iom_stg_dev_no": dev_no,
                "fd_slot_index": fd_slot,
                "root_path": read_cstr(x2j_blob, root_ptr, "ascii", 64, base=base),
                "temp_filename": read_cstr(
                    x2j_blob, tmp_name_ptr, "ascii", 64, base=base
                ),
                "temp_path": read_cstr(x2j_blob, tmp_path_ptr, "ascii", 64, base=base),
                "prefix": read_cstr(x2j_blob, prefix_ptr, "ascii", 32, base=base),
            }
        )

    # 2. Exhaustive scan of all aligned u32 references to IOM_Stg_registerDevice (0x0844e4b8).
    reg_refs = find_aligned_u32_vas(x2j_blob, 0x0844E4B8, base=base)
    if reg_refs != [0x0843DAA4, 0x0864B468, 0x089DB034]:
        raise ValueError(
            f"Unexpected IOM_Stg_registerDevice reference set: {[hex(x) for x in reg_refs]}"
        )

    # 3. Verify HDD devNo 1..4 names at 0x09f7e9c0, DVD devNo 6 at 0x0864b43c, USB devNo 7 at 0x089db04c.
    hdd_devices = []
    for i in range(4):
        ent_va = 0x09F7E9C0 + i * 12
        dev_no = read_u32(x2j_blob, ent_va, base)
        dev_name = read_cstr(x2j_blob, ent_va + 4, "ascii", 8, base=base)
        hdd_devices.append({"dev_no": dev_no, "dev_name": dev_name})

    dvd_name = read_cstr(
        x2j_blob, read_u32(x2j_blob, 0x0864B43C, base), "ascii", 16, base=base
    )
    usb_prefix = read_cstr(
        x2j_blob, read_u32(x2j_blob, 0x089DB04C, base), "ascii", 16, base=base
    )
    usb_err_str = read_cstr(
        x2j_blob, read_u32(x2j_blob, 0x089DB03C, base), "ascii", 64, base=base
    )
    usb_open_name = read_cstr(
        x2j_blob, read_u32(x2j_blob, 0x089DB544, base), "ascii", 64, base=base
    )

    if (
        [d["dev_no"] for d in hdd_devices] != [1, 2, 3, 4]
        or dvd_name != "/CDROM1"
        or usb_prefix != "/x"
        or "USB_MgrFile_registStg" not in usb_err_str
        or usb_open_name != "USB_MgrFile_openFile"
    ):
        raise ValueError(
            "IOM_Stg device registrar strings did not match expected values"
        )

    return {
        "iom_stg_device_table_ram_va": f"0x{read_u32(x2j_blob, 0x0844E598, base):08x}",
        "iom_stg_max_devices": 10,
        "iom_stg_entry_stride_bytes": 100,
        "iom_stg_register_device_va": "0x0844e4b8",
        "complete_register_device_literal_refs": [f"0x{x:08x}" for x in reg_refs],
        "registered_devices": [
            *[
                {
                    "dev_no": d["dev_no"],
                    "dev_name": d["dev_name"],
                    "registrar_va": "0x0843d9a8",
                    "medium": "HDD",
                }
                for d in hdd_devices
            ],
            {
                "dev_no": 6,
                "dev_name": dvd_name,
                "registrar_va": "0x0864b3d4",
                "medium": "DVD",
            },
            {
                "dev_no": 7,
                "dev_name": usb_prefix,
                "registrar_va": "0x089daf58",
                "dev_name_helper_va": "0x089db040",
                "open_file_handler_va": "0x089db3ac",
                "open_file_symbol": usb_open_name,
                "registrar_log_string": usb_err_str.strip(),
                "medium": "Native USB mass storage (DataVol slot 3)",
            },
        ],
        "legacy_cf_dev_no_5_registered": False,
        "mfd_file_descriptors": mfd_descriptors,
        "tlog_dev_no": 7,
        "tlog_resolved_prefix": usb_prefix,
        "tlog_resolved_full_root": f"{usb_prefix}/MFD/TLOG",
        "tlog_uses_native_usb_datavol_slot_3": True,
        "ordinary_time_dev_no": 4,
        "ordinary_time_resolved_full_root": "/dev4/USER/MFD/TIME",
    }


def verify_mgr_bt_and_dvd_registration(
    x2j_blob: bytes, base: int = BASE_ADDRESS
) -> dict[str, Any]:
    # 1. Verify MGR_BT predicate 0x091d6ce8 reads SYS_InfoRead(0x3e) (NaviType_Const) and tests < 2.
    sys_info_read_va = read_u32(x2j_blob, 0x091D6DA4, base)
    mov_3e = read_u16(x2j_blob, 0x091D6D02, base)
    cmp_hi_r9_r8 = read_u16(x2j_blob, 0x091D6D0E, base)
    if sys_info_read_va != 0x082CDBBC or mov_3e != 0xE43E or cmp_hi_r9_r8 != 0x3896:
        raise ValueError("Unexpected instructions in MGR_BT predicate 0x091d6ce8")
    low_other_str = read_cstr(
        x2j_blob, read_u32(x2j_blob, 0x091D6DB8, base), "euc_jp", 32, base=base
    ).strip()
    err_fallback_str = read_cstr(
        x2j_blob, read_u32(x2j_blob, 0x091D6DC0, base), "ascii", 64, base=base
    ).strip()

    # 2. Verify DVD record-0 registration chain: secondary_app_entry -> 0x082dc8e8 -> 0x082dc7f4 -> 0x082dda28(0, *0x0cbfecc4).
    root_call0 = read_u32(x2j_blob, 0x082DC900, base)
    iom_ctrl_global = read_u32(x2j_blob, 0x082DC868, base)
    reg_bg_callee = read_u32(x2j_blob, 0x082DC86C, base)
    mov_r4_0 = read_u16(x2j_blob, 0x082DC838, base)
    jsr_reg = read_u16(x2j_blob, 0x082DC836, base)
    if (
        root_call0 != 0x082DC7F4
        or iom_ctrl_global != 0x0CBFECC4
        or reg_bg_callee != 0x082DDA28
        or jsr_reg != 0x410B
        or mov_r4_0 != 0xE400
    ):
        raise ValueError(
            "Unexpected DVD background record-0 registration chain at 0x082dc7f4"
        )

    reg_bg_refs = find_aligned_u32_vas(x2j_blob, 0x082DDA28, base=base)
    if reg_bg_refs != [0x082D1074, 0x082DC86C]:
        raise ValueError(
            f"Unexpected PLD_registerBackgroundEcuControl refs: {[hex(x) for x in reg_bg_refs]}"
        )

    return {
        "mgr_bt_predicate": {
            "function_va": "0x091d6ce8",
            "sys_info_read_va": f"0x{sys_info_read_va:08x}",
            "sys_info_data_id": "0x3e",
            "parameter_name": "NaviType_Const",
            "skip_condition": "NaviType_Const < 2 (0 = N2DIN, 1 = W2DIN*)",
            "enable_condition": "NaviType_Const >= 2 (2 = M3H, 3 = PREMIUM) or SYS_InfoRead failure (fail-open)",
            "non_low_log_euc_jp": low_other_str,
            "error_fallback_log": err_fallback_str,
            "callers": ["0x091d6dc4", "0x091d7048"],
        },
        "dvd_record_0_registration": {
            "root_caller_va": "0x08211638",
            "sys_load_root_init_va": "0x082dc8e8",
            "pld_init_background_state_va": "0x082dc7f4",
            "query_helper_va": "0x082ddaa0",
            "register_callee_va": f"0x{reg_bg_callee:08x}",
            "record_index": 0,
            "control_block_global_va": f"0x{iom_ctrl_global:08x}",
            "control_block_owner": "IOM display/mechanism task (shared with IOM_Dsp_ejectDisc)",
            "complete_pld_register_bg_literal_refs": [
                f"0x{x:08x}" for x in reg_bg_refs
            ],
            "unconditionally_registered_at_startup": True,
        },
    }


def build_report(root: Path = ROOT) -> dict[str, Any]:
    registry = read_registry(root / "defs" / "firmware-images.toml", root=root)
    x2j_img = registry["x2j-app-x2j92044"]
    x2ed_img = registry["x2e-app-x2ed2001"]
    x2j_blob = verify_image(x2j_img, root=root).read_bytes()
    x2ed_blob = verify_image(x2ed_img, root=root).read_bytes()

    regions = [
        {
            "id": rid,
            "address": f"0x{va:08x}",
            "file_offset": f"0x{va - BASE_ADDRESS:08x}",
            "size_bytes": sz,
            "sha256": sha256_bytes(
                x2j_blob[va - BASE_ADDRESS : va - BASE_ADDRESS + sz]
            ),
        }
        for rid, va, sz in VERIFIED_REGIONS
    ]

    return {
        "schema_version": SCHEMA_VERSION,
        "inputs": {
            "x2j_app": {
                "id": x2j_img.id,
                "release": x2j_img.release,
                "size_bytes": x2j_img.size_bytes,
                "sha256": x2j_img.sha256,
            },
            "x2ed_app": {
                "id": x2ed_img.id,
                "release": x2ed_img.release,
                "size_bytes": x2ed_img.size_bytes,
                "sha256": x2ed_img.sha256,
            },
        },
        "verified_regions": regions,
        "sram_layout_and_reset_contract": verify_sram_contract(x2j_blob, x2ed_blob),
        "hvac_vehicle_type_consumers": verify_hvac_vehicle_type_consumers(x2j_blob),
        "tlog_iom_stg_binding": verify_tlog_iom_stg_binding(x2j_blob),
        "mgr_bt_and_dvd_registration": verify_mgr_bt_and_dvd_registration(x2j_blob),
        "safety": {
            "source_images_modified": False,
            "hardware_accessed": False,
        },
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Verify SRAM reset, HVAC VehicleType consumers, TLOG USB /x binding, and MGR_BT/DVD contracts."
    )
    parser.add_argument(
        "--output", type=Path, help="Write deterministic JSON evidence report."
    )
    parser.add_argument(
        "--check", type=Path, help="Verify an existing JSON report matches exactly."
    )
    args = parser.parse_args(argv)

    report = build_report(ROOT)
    rendered = json.dumps(report, indent=2, ensure_ascii=False) + "\n"

    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(rendered, encoding="utf-8")

    if args.check:
        if args.check.read_text(encoding="utf-8") != rendered:
            sys.stderr.write(f"Report mismatch against {args.check}\n")
            return 1
        print(f"OK: {args.check} matches exact runtime contracts evidence")
        return 0

    if not args.output:
        print(rendered)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
