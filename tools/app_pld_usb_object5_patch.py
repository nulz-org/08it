#!/usr/bin/env python3
"""Trace, build, and QEMU-verify the surgical 14-byte PLD object-5 -> USB slot-3
patch on exact X2J92044 APP.BIN (preserving stock DVD object-6 rollback intact).

Three verified in-place code edits (14 bytes total, 0 bytes outside declared spans):
1. 0x082d0378 inside SYS_Load_getDriveObjId (0x082d030c):
   01e5 (`_mov #1,r5`) -> 03e5 (`_mov #3,r5`, USB DataVol slot 3)
   so removable-media probe 0x082d0cc8 (object 5 -> param_2=1) queries USB slot 3.
2. 0x082d2466..0x082d2470 inside SYS_Load_classifySource (0x082d2458):
   0688 1d8d 06e1 1630 1b8d -> 0688 1d89 0588 1b89 0900
   so object 5 (USB) returns removable class 1 alongside untouched object 6 (DVD).
3. 0x082e2472 inside PLD_getOBJid (0x082e2444):
   01e9 (`_mov #1,r9`) -> 03e9 (`_mov #3,r9`, USB DataVol slot 3)
   so all PLD_Exe staging copies resolve object 5 to /x (slot 3).

Stock DVD rollback (object 6 -> DataVol slot 0) and HDD (object 1 -> slot 2) are
verified untouched in live QEMU SH7751R execution. Not approved for deployment.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import struct
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Sequence

if __package__:
    from .app_image import AddressMap, hex32
    from .app_localization_option_a_patch import (
        end_around_word_sum,
        trailing_checksum_observation,
    )
    from .app_sh4_core_bot_contracts import (
        DEFAULT_APP_PATH,
        EXPECTED_APP_SHA256,
        EXPECTED_APP_SIZE,
    )
    from .qemu_sh4_execution import (
        PROTECTED_GENERAL,
        REGISTER_PC,
        REGISTER_PR,
        REGISTER_SR,
        RETURN_SENTINEL,
        STACK_TOP,
        QemuProcess,
    )
else:
    from app_image import AddressMap, hex32
    from app_localization_option_a_patch import (
        end_around_word_sum,
        trailing_checksum_observation,
    )
    from app_sh4_core_bot_contracts import (
        DEFAULT_APP_PATH,
        EXPECTED_APP_SHA256,
        EXPECTED_APP_SIZE,
    )
    from qemu_sh4_execution import (
        PROTECTED_GENERAL,
        REGISTER_PC,
        REGISTER_PR,
        REGISTER_SR,
        RETURN_SENTINEL,
        STACK_TOP,
        QemuProcess,
    )


SCHEMA_VERSION = 1
ROOT = Path(__file__).resolve().parents[1]
APP_BASE = 0x08002000
DEFAULT_OUTPUT_PATH = Path("refs/app-pld-usb-object5-patch-evidence.json")
DEFAULT_OPTION_A_EVIDENCE = Path("refs/app-localization-option-a-patch-evidence.json")


@dataclass(frozen=True)
class PatchSite:
    site_id: str
    function_name: str
    function_va: int
    function_size: int
    patch_va: int
    expected_original: bytes
    patched_bytes: bytes
    description: str


PATCH_SITES: tuple[PatchSite, ...] = (
    PatchSite(
        site_id="sys_load_get_drive_obj_id_slot3",
        function_name="SYS_Load_getDriveObjId",
        function_va=0x082D030C,
        function_size=196,  # code + literal pool through 0x082d03cf
        patch_va=0x082D0378,
        expected_original=bytes.fromhex("01e5"),
        patched_bytes=bytes.fromhex("03e5"),
        description="Redirect param_2==1 OBJ_DriveInfo_getObjID call from CF slot 1 to USB slot 3 (keeps param_2==0 DVD slot 0 intact)",
    ),
    PatchSite(
        site_id="sys_load_classify_source_accept_obj5",
        function_name="SYS_Load_classifySource",
        function_va=0x082D2458,
        function_size=100,  # code + jump table + literal pool through 0x082d24bb
        patch_va=0x082D2466,
        expected_original=bytes.fromhex("06881d8d06e116301b8d"),
        patched_bytes=bytes.fromhex("06881d8905881b890900"),
        description="Accept object 5 (USB) as removable-source class 1 alongside object 6 (DVD); preserve object 1 (HDD) and 0 fallback",
    ),
    PatchSite(
        site_id="pld_get_obj_id_slot3",
        function_name="PLD_getOBJid",
        function_va=0x082E2444,
        function_size=140,  # code + literal pool through 0x082e24cf
        patch_va=0x082E2472,
        expected_original=bytes.fromhex("01e9"),
        patched_bytes=bytes.fromhex("03e9"),
        description="Redirect object 5 in PLD_getOBJid from CF DataVol slot 1 to USB DataVol slot 3 (keeps object 6 DVD slot 0 and object 1 HDD slot 2 intact)",
    ),
)

# Exhaustive getObj / setObj audit anchors in X2J92044 APP.BIN
GET_OBJ_VA = 0x082D1D80
SET_OBJ_VA = 0x082D1D94
EXPECTED_GET_OBJ_REF_COUNT = 24
EXPECTED_SET_OBJ_REF_COUNT = 6

# Stub addresses called by the three patched functions
STUB_OBJ_DRIVEINFO_GETOBJID = 0x083A467C
STUB_GET_OBJ = 0x082D1D80
STUB_GET_MODE = 0x082D18B0
STUB_PRINTF = 0x0820AC14
STUB_LOG_ERR = 0x0820AA44


def apply_pld_usb_patch(app_data: bytes) -> tuple[bytes, dict[str, Any]]:
    """Apply the 3 exact in-place code edits and update the trailing checksum."""

    amap = AddressMap(APP_BASE, len(app_data))
    patched = bytearray(app_data)
    spans: list[dict[str, Any]] = []

    for site in PATCH_SITES:
        off = amap.address_to_offset(site.patch_va)
        actual = bytes(patched[off : off + len(site.expected_original)])
        if actual != site.expected_original:
            raise ValueError(
                f"stock bytes mismatch at {hex32(site.patch_va)}: "
                f"got {actual.hex()}, expected {site.expected_original.hex()}"
            )
        patched[off : off + len(site.patched_bytes)] = site.patched_bytes
        spans.append(
            {
                "id": site.site_id,
                "function": site.function_name,
                "address": hex32(site.patch_va),
                "file_offset": hex32(off),
                "size_bytes": len(site.patched_bytes),
                "original_hex": site.expected_original.hex(),
                "patched_hex": site.patched_bytes.hex(),
                "description": site.description,
            }
        )

    # Recompute trailing 32-bit end-around-carry checksum word
    body_sum = end_around_word_sum(patched[:-4])
    new_word = (-body_sum) & 0xFFFFFFFF
    struct.pack_into("<I", patched, len(patched) - 4, new_word)
    checksum_obs = trailing_checksum_observation(bytes(patched))
    if not checksum_obs["valid_as_complete_descriptor_region"]:
        raise ValueError("recomputed trailing checksum failed validation")

    changed = sum(1 for a, b in zip(app_data, patched) if a != b)
    return bytes(patched), {
        "deployable": False,
        "input_sha256": hashlib.sha256(app_data).hexdigest(),
        "output_sha256": hashlib.sha256(patched).hexdigest(),
        "total_code_bytes_modified": sum(len(s.patched_bytes) for s in PATCH_SITES),
        "total_bytes_changed_including_checksum": changed,
        "spans": spans,
        "trailing_checksum": checksum_obs,
    }


def _run_fn_in_qemu(
    gdb: Any,
    entry: int,
    *,
    r4: int = 0,
    r5: int = 0,
    max_steps: int = 400,
) -> int:
    sp = STACK_TOP - 0x40
    gdb.write_register(REGISTER_SR, 0x700000F0)
    gdb.write_register(REGISTER_PC, entry)
    gdb.write_register(REGISTER_PR, RETURN_SENTINEL)
    gdb.write_register(15, sp)
    gdb.write_register(4, r4 & 0xFFFFFFFF)
    gdb.write_register(5, r5 & 0xFFFFFFFF)
    for idx, seed in PROTECTED_GENERAL.items():
        gdb.write_register(idx, seed)

    for _ in range(max_steps):
        regs = gdb.read_registers()
        if regs[REGISTER_PC] == RETURN_SENTINEL:
            for idx, seed in PROTECTED_GENERAL.items():
                if regs[idx] != seed:
                    raise RuntimeError(f"callee-saved r{idx} clobbered")
            return regs[0]
        gdb.single_step_execution()
    raise RuntimeError(f"QEMU call to {hex32(entry)} exceeded {max_steps} steps")


def verify_patched_functions_in_qemu(
    patched_app: bytes,
    *,
    qemu_executable: str = "qemu-system-sh4",
) -> dict[str, Any]:
    """Execute the 3 exact patched functions extracted from patched APP.BIN in
    QEMU SH7751R with minimal stubs recording OBJ_DriveInfo_getObjID slot calls.
    """

    amap = AddressMap(APP_BASE, len(patched_app))

    # Minimal SH-4 stubs:
    # 1. OBJ_DriveInfo_getObjID(uint32_t *out=r4, int slot=r5):
    #    writes (0x55000000 | slot) to *r4 and returns 0!
    #    mov #0x55,r0 (55e0); shll16 r0 (2840); shll8 r0 (1840); or r5,r0 (5b20);
    #    mov.l r0,@r4 (0224); rts (0b00); mov #0,r0 (00e0)
    stub_get_obj_id = bytes.fromhex("55e0284018405b2002240b0000e0")

    # 2. getObj() / getMode() stubs return value loaded from fixed scratch words:
    #    0x0c900000 = mock_obj, 0x0c900004 = mock_mode
    #    mov.l @(4,pc),r1 (01d1); mov.l @r1,r0 (1260); rts (0b00); nop (0900); .long addr
    def make_word_getter_stub(addr: int) -> bytes:
        return bytes.fromhex("01d112600b000900") + struct.pack("<I", addr)

    # 3. NOP return-0 stub for printf/log: rts; mov #0,r0
    stub_ret0 = bytes.fromhex("0b0000e0")

    mock_obj_addr = 0x0C900000
    mock_mode_addr = 0x0C900004
    out_word_addr = 0x0C900010

    results: dict[str, Any] = {}
    with QemuProcess(qemu_executable) as (gdb, _supported):
        qemu_version = QemuProcess(qemu_executable).version()
        gdb.write_memory(RETURN_SENTINEL, b"\x09\x00\x09\x00")

        # Load the 3 exact patched functions (including jump tables and literal pools)
        for site in PATCH_SITES:
            off = amap.address_to_offset(site.function_va)
            gdb.write_memory(site.function_va, patched_app[off : off + site.function_size])

        # Install stubs
        gdb.write_memory(STUB_OBJ_DRIVEINFO_GETOBJID, stub_get_obj_id)
        gdb.write_memory(STUB_GET_OBJ, make_word_getter_stub(mock_obj_addr))
        gdb.write_memory(STUB_GET_MODE, make_word_getter_stub(mock_mode_addr))
        gdb.write_memory(STUB_PRINTF, stub_ret0)
        gdb.write_memory(STUB_LOG_ERR, stub_ret0)

        # --- Test 1: SYS_Load_getDriveObjId (0x082d030c) ---
        # Reset cache status flags at 0x09f74984 (DVD) and 0x09f74988 (USB/CF) to -1
        gdb.write_memory(0x09F74984, struct.pack("<2I", 0xFFFFFFFF, 0xFFFFFFFF))
        gdb.write_memory(0x0A6823D4, struct.pack("<2I", 0, 0))

        # param_2 = 0 (DVD) -> must call OBJ_DriveInfo_getObjID(slot=0) -> 0x55000000
        ret_dvd = _run_fn_in_qemu(gdb, 0x082D030C, r4=out_word_addr, r5=0)
        dvd_handle = struct.unpack("<I", gdb.read_memory(out_word_addr, 4))[0]
        assert ret_dvd == 0 and dvd_handle == 0x55000000

        # param_2 = 1 (object 5 -> USB) -> must call OBJ_DriveInfo_getObjID(slot=3) -> 0x55000003
        ret_usb = _run_fn_in_qemu(gdb, 0x082D030C, r4=out_word_addr, r5=1)
        usb_handle = struct.unpack("<I", gdb.read_memory(out_word_addr, 4))[0]
        assert ret_usb == 0 and usb_handle == 0x55000003

        # param_2 = 2 (invalid) -> must return 0xffffffff
        ret_bad = _run_fn_in_qemu(gdb, 0x082D030C, r4=out_word_addr, r5=2)
        assert ret_bad == 0xFFFFFFFF

        results["sys_load_get_drive_obj_id"] = {
            "dvd_param0_handle": hex32(dvd_handle),
            "usb_param1_handle": hex32(usb_handle),
            "invalid_param2_return": hex32(ret_bad),
        }

        # --- Test 2: SYS_Load_classifySource (0x082d2458) ---
        classify_cases = [
            ("dvd_obj6", 6, 0, 1),
            ("usb_obj5", 5, 0, 1),
            ("hdd_obj1_mode0", 1, 0, 0),
            ("hdd_obj1_mode6", 1, 6, 2),
            ("hdd_obj1_mode11", 1, 11, 3),
            ("invalid_obj0", 0, 0, 0),
            ("invalid_obj4", 4, 0, 0),
            ("sentinel_obj7", 7, 0, 0),
            ("invalid_obj99", 99, 0, 0),
        ]
        classify_out: dict[str, int] = {}
        for label, obj, mode, expected in classify_cases:
            gdb.write_memory(mock_obj_addr, struct.pack("<2I", obj, mode))
            got = _run_fn_in_qemu(gdb, 0x082D2458)
            assert got == expected, f"{label}: got {got} != {expected}"
            classify_out[label] = got
        results["sys_load_classify_source"] = classify_out

        # --- Test 3: PLD_getOBJid (0x082e2444) ---
        # Reset cached slot at 0x09f74b34 = -1 and handle at 0x0a683d30 = 0
        gdb.write_memory(0x09F74B34, struct.pack("<I", 0xFFFFFFFF))
        gdb.write_memory(0x0A683D30, struct.pack("<I", 0))

        pld_out: dict[str, str] = {}
        for label, obj, expected_handle in [
            ("usb_obj5_slot3", 5, 0x55000003),
            ("dvd_obj6_slot0", 6, 0x55000000),
            ("hdd_obj1_slot2", 1, 0x55000002),
            ("invalid_obj7", 7, 0),
        ]:
            got = _run_fn_in_qemu(gdb, 0x082E2444, r4=obj)
            assert got == expected_handle, f"{label}: got {hex32(got)} != {hex32(expected_handle)}"
            pld_out[label] = hex32(got)
        results["pld_get_obj_id"] = pld_out

    return {
        "qemu_version": qemu_version,
        "cpu": "sh7751r",
        "all_cases_passed": True,
        "results": results,
    }


def build_pld_usb_patch_report(
    root: Path = ROOT,
    *,
    qemu_executable: str = "qemu-system-sh4",
) -> dict[str, Any]:
    app_data = (root / DEFAULT_APP_PATH).read_bytes()
    app_sha256 = hashlib.sha256(app_data).hexdigest()
    if len(app_data) != EXPECTED_APP_SIZE or app_sha256 != EXPECTED_APP_SHA256:
        raise ValueError("X2J92044 APP.BIN identity mismatch")

    # Verify exhaustive getObj / setObj reference counts
    get_refs = [
        hex32(APP_BASE + i)
        for i in range(0, len(app_data), 4)
        if app_data[i : i + 4] == struct.pack("<I", GET_OBJ_VA)
    ]
    set_refs = [
        hex32(APP_BASE + i)
        for i in range(0, len(app_data), 4)
        if app_data[i : i + 4] == struct.pack("<I", SET_OBJ_VA)
    ]
    if len(get_refs) != EXPECTED_GET_OBJ_REF_COUNT or len(set_refs) != EXPECTED_SET_OBJ_REF_COUNT:
        raise ValueError("unexpected getObj / setObj reference counts")

    patched_app, patch_meta = apply_pld_usb_patch(app_data)

    # Verify strict disjointness from Option A + stage-0 composite
    option_a = json.loads((root / DEFAULT_OPTION_A_EVIDENCE).read_text(encoding="utf-8"))
    comp_spans = [
        (s["id"], int(s["file_offset"], 16), int(s["file_offset"], 16) + int(s["size_bytes"]))
        for s in option_a["composite_option_a_plus_stage0_patch"]["all_spans_ordered"]
        if s["id"] != "trailing_checksum"
    ]
    min_gap = 1 << 60
    for ps in patch_meta["spans"]:
        p0 = int(ps["file_offset"], 16)
        p1 = p0 + int(ps["size_bytes"])
        for cid, c0, c1 in comp_spans:
            if p0 < c1 and c0 < p1:
                raise ValueError(f"PLD patch span {ps['id']} overlaps {cid}")
            gap = (c0 - p1) if p1 <= c0 else (p0 - c1)
            if gap < min_gap:
                min_gap = gap

    qemu_report = verify_patched_functions_in_qemu(
        patched_app, qemu_executable=qemu_executable
    )

    return {
        "schema_version": SCHEMA_VERSION,
        "status": (
            "verified surgical 14-byte PLD object-5 -> USB slot-3 patch on "
            "X2J92044 APP.BIN with live QEMU SH7751R verification of all three "
            "patched functions and intact DVD object-6 rollback; not approved "
            "for deployment"
        ),
        "exhaustive_sys_load_audit": {
            "get_obj_va": hex32(GET_OBJ_VA),
            "get_obj_ref_count": len(get_refs),
            "set_obj_va": hex32(SET_OBJ_VA),
            "set_obj_ref_count": len(set_refs),
            "set_obj_call_sites": set_refs,
            "dvd_only_completion_safety": {
                "safe_eject_handler": "0x082d3534 (calls IOM_Dsp_ejectDisc 0x0848b1fc only when getObj()==6)",
                "state14_media_handler": "0x082d3788 (calls eject 0x0848b1fc and reboot 0x082be0e4 only when getObj()==6)",
                "usb_update_completion_behavior": "Does not touch DVD drive or auto-reboot loop while USB stick remains inserted; operator reboots via IGN cycle or usbrb 0.",
                "controlled_trigger": "Invoke setObj(5) (0x082d1d94) explicitly; stock 14 SYS_Load auto-transitions remain untouched so ordinary USB sticks never auto-flash.",
            },
        },
        "patch": patch_meta,
        "disjoint_from_option_a_and_stage0": True,
        "min_gap_bytes_from_composite_spans": min_gap,
        "qemu_verification": qemu_report,
    }


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Verify and QEMU-test the 14-byte PLD object-5 -> USB slot-3 patch."
    )
    parser.add_argument("--qemu", default="qemu-system-sh4")
    parser.add_argument("--output", type=Path, help="Write JSON evidence here")
    parser.add_argument("--check", type=Path, help="Check JSON evidence against existing file")
    args = parser.parse_args(argv)

    report = build_pld_usb_patch_report(ROOT, qemu_executable=args.qemu)
    rendered = json.dumps(report, indent=2, sort_keys=True) + "\n"
    if args.output is not None:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(rendered, encoding="utf-8")
    if args.check is not None:
        expected = args.check.read_text(encoding="utf-8")
        if rendered != expected:
            print(f"ERROR: evidence differs from {args.check}", file=sys.stderr)
            return 1
        print(f"OK: evidence matches {args.check}")
        return 0
    if args.output is None:
        print(rendered, end="")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
