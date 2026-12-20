#!/usr/bin/env python3
"""Deterministic multi-target SH-4 firmware symbol resolver and layout detector.

Resolves runtime function VAs, global/table VAs, static code caves, and
structural MFD layout parameters for any Nissan/Infiniti 08IT APP.BIN image
(runtime base 0x08002000) using compact X2J92044 masked-opcode signatures stored
in ``defs/targets/signatures.json`` (no reference binary required on disk).

CLI modes:
  --all-local         Resolve all 7 registered local APP images in work/ and
                      write defs/targets/<RELEASE>.toml.
  --input <APP.BIN>   Resolve an arbitrary 08IT APP.BIN image.
    --output <TOML>   Output TOML path (prints to stdout when omitted).
  --build-signatures  Rebuild defs/targets/signatures.json from X2J92044.
  --check             Validate all tracked defs/targets/*.toml offline (no
                      work/ binaries required).
"""

from __future__ import annotations

import argparse
from array import array
from dataclasses import dataclass
import hashlib
import json
from pathlib import Path
import re
import struct
import sys
import tomllib
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
TARGETS_DIR = ROOT / "defs" / "targets"
SIGNATURES_PATH = TARGETS_DIR / "signatures.json"
FIRMWARE_IMAGES_PATH = ROOT / "defs" / "firmware-images.toml"

RUNTIME_BASE = 0x08002000
SCHEMA_VERSION = 1
MASK32 = 0xFFFFFFFF

X2J92044_SHA256 = (
    "b5c3613aa2a06a81a447097b11d0b39af3c20291c1b471f34e9c23b9732504a6"
)
X2J92044_LAYOUT_REF = {
    "input_value_slots": 33,
    "scene_count": 11,
    "mtrinfo_size_bytes": 124,
    "hdlmfd_curr_gps_offset": 0x90,
}

# All 7 byte-identified local 08IT APP images under work/
LOCAL_APP_IMAGES: tuple[tuple[str, str], ...] = (
    ("X2J92044", "work/hdd1-root/X2J/APP/APP.BIN"),
    (
        "X2ED2001",
        "work/firmware-candidates/nissan-loading-root/ZZPROG/X2E/APP/APP0001",
    ),
    (
        "X3E82004",
        "work/firmware-candidates/nissan-loading-root/ZZPROG/X3E/APP/APP0004",
    ),
    (
        "X1EH2001",
        "work/firmware-candidates/nissan-loading-root/ZZPROG/X1E/APP/APP0001",
    ),
    (
        "X2EC2001",
        "work/firmware-candidates/x2ec2001-root/ZZPROG/X2E/APP/APP0001",
    ),
    (
        "X3E52005",
        "work/firmware-candidates/x2ec2001-root/ZZPROG/X3E/APP/APP0005",
    ),
    (
        "X1EG2001",
        "work/firmware-candidates/x2ec2001-root/ZZPROG/X1E/APP/APP0001",
    ),
)

# Exact parity pairs: identical code/data/layout maps differing only in header
# metadata, family/version strings, and trailing checksum.
PARITY_PAIRS: tuple[tuple[str, str], ...] = (
    ("X3E82004", "X2ED2001"),
    ("X3E52005", "X2EC2001"),
)

# ---------------------------------------------------------------------------
# Canonical X2J92044 symbol catalog (source of truth for signature extraction)
# ---------------------------------------------------------------------------

SFL1_PRIMITIVES: dict[str, int] = {
    "OSM_Malloc": 0x08209608,
    "OSM_Free": 0x082096BC,
    "CONSOLE_co_lock": 0x0820B010,
    "CONSOLE_cf_unlock": 0x0820B09C,
    "APP_crc32Update": 0x0905D4E0,
    "cacheSh7750TextUpdate": 0x092E2E40,
    "open": 0x0933F560,
    "unlink": 0x0933F820,
    "close": 0x0933F940,
    "rename": 0x0933F9A0,
    "read": 0x0933FA40,
    "write": 0x0933FAA0,
    "ioctl": 0x0933FB00,
    "lseek": 0x0933FB20,
    "taskDelay": 0x0936F580,
    "SRAM_setRebootMode": 0x082BDD5C,
    "SYS_requestSystemReboot": 0x082BE0E4,
}

CORE_FUNCTIONS: dict[str, int] = {
    # OS / Libc / Cache
    "OSM_Sleep": 0x08209D50,
    "OSM_SendMsg": 0x08209D74,
    "cacheSh7750Flush": 0x092E2560,
    "cacheSh7750Invalidate": 0x092E2AC0,
    "semGive": 0x092E65E0,
    "semTake": 0x092E6800,
    "memcpy": 0x093381E0,
    "memset": 0x09338280,
    "VxWorks_intContext": 0x0933F500,
    "mkdir": 0x09354F80,
    "bzero": 0x09357CE0,
    "taskPrioritySet": 0x0936EF20,
    "taskLock": 0x0936F160,
    "taskUnlock": 0x0936F1E0,
    "tickGet": 0x09370340,
    # SYS_Load / PLD / Storage / USB
    "SYS_Load_probeRemovableMedia": 0x082D0CC8,
    "SYS_Load_readFile": 0x082D175C,
    "SYS_Load_setObj": 0x082D1D94,
    "SYS_Load_transition": 0x082D1F74,
    "PLD_read": 0x082E146C,
    "PLD_openStg": 0x082E170C,
    "PLD_getOBJid": 0x082E2444,
    "IOM_Stg_lookupDevice": 0x0844E568,
    "hddCheck_sts": 0x084E2C60,
    "USBF_startDebugConsole": 0x084EF81C,
    "USBF_cdcStartTasks": 0x084F065C,
    "USBF_cdcOpenTty": 0x084F0864,
    "USB_Mgr_onMediaInsert": 0x089D9920,
    "USB2_Mgr_warning": 0x089D9E34,
    "Vmenu_IFC_chkUSBMedia": 0x08F42CBC,
    # CAN / SCPU
    "GDIC_SCPU_write": 0x08857508,
    "GDIC_SCPU_openMailbox": 0x08857894,
    "GDIC_SCPU_sendPacket": 0x0885875C,
    "GDIC_SCPU_buildTx51Packet": 0x0885AB94,
    "MGR_Can_Init": 0x08B3E53C,
    "MGR_Can_setDefaultDCB": 0x08B3E5A0,
    "MGR_Can_Regist": 0x08B3E600,
    "MGR_Can_Start": 0x08B3EA24,
    "MGR_Can_iocontrol": 0x08B3EAA0,
    "MGR_Can_Read": 0x08B3EB90,
    "MGR_Can_write": 0x08B3EC38,
    "MGR_MCAN_Call_Back": 0x08B3ECC4,
    # HDLMFD
    "f_HDLMFD_Task": 0x09200C1C,
    "HDLMFD_RootInit": 0x09200ECC,
    "HDLMFD_WorkerDispatch": 0x09201DA0,
    "HDLMFD_Update20ms": 0x09201DB8,
    "HDLMFD_VcanCallback": 0x09207548,
    "HDLMFD_VcanClearRxState": 0x092078F4,
    "HDLMFD_VcanInit": 0x09208148,
    "HDLMFD_Getval": 0x0920ED04,
    "HDLMFD_BuildTimeRecord": 0x09210920,
    "HDLMFD_CollectTlogSample": 0x09210A1C,
    "HDLMFD_FTaskErrAnsLapLog": 0x09215B64,
    "HDLMFD_File_handleRead": 0x0921662C,
    "HDLMFD_File_readFixedRecord": 0x09218E2C,
    "HDLMFD_FileReqEnd": 0x09219E70,
    # MFD_HMI / Nismo / LapLog
    "Nismo_runtime_object_handler": 0x091E22C4,
    "HMI_initAndRequestMeterInfo": 0x091E2E5C,
    "MFD_HMI_paletteInitHandler": 0x091E3158,
    "MFD_HMI_periodicUpdateHandler": 0x091E38DC,
    "MFD_HMI_retrieveMetric": 0x091E44B8,
    "MFD_HMI_initDefaultLayouts": 0x091E5730,
    "MFD_HMI_setScene": 0x091E66E8,
    "MFD_HMI_getContentUpdatePeriod": 0x091E6F98,
    "HMI_saveMeterInfo": 0x091E6FD4,
    "HMI_restoreMeterInfo": 0x091E7040,
    "MFD_HMI_pickerInit": 0x091E72A8,
    "MFD_HMI_getCurrentScene": 0x091E76C8,
    "MFD_HMI_getCurrentSlot": 0x091E76FC,
    "MFD_HMI_refreshMeter": 0x091E7754,
    "MFD_HMI_snprintf": 0x091E8AE8,
    "MFD_HMI_setLapLogSw": 0x091E9134,
    "MFD_HMI_getLapLogSw": 0x091E9148,
    "MFD_HMI_setNismoMode": 0x091E9170,
    "MFD_FooterMenu_toggleLapLogSw": 0x091EF210,
    "Nismo_toggle_handler": 0x091EF430,
    "MFD_HMI_layer0Dispatch": 0x091EF698,
    "MFD_HMI_layer1Dispatch": 0x091EF830,
    "MFD_HMI_layer2Dispatch": 0x091EFCC0,
    "MFD_HMI_drawStdGaugeL0": 0x091F18F4,
    "MFD_HMI_drawStdGaugeL1": 0x091F1A30,
    "MFD_HMI_drawStdGauge": 0x091F28AC,
    "MFD_HMI_drawSpeed": 0x091F591C,
    "MFD_HMI_saveCtx": 0x091F9C08,
    "MFD_HMI_restoreCtx": 0x091F9C68,
    "MFD_HMI_drawImage": 0x091F9CE0,
    "MFD_HMI_setColor": 0x091F9E3C,
    "MFD_HMI_drawText": 0x091F9EC4,
    "MFD_TimeLogger_drawLapHistory": 0x091FB5E8,
    # HMI_Sw / HMS / LANG
    "HMI_Sw_dispatchWithRemap": 0x0914C684,
    "HMI_Sw_InfoRpt": 0x0914D034,
    "HMI_Sw_checkConsoleMode": 0x0914D390,
    "HMI_Sw_unitid_cmd": 0x0914E7C4,
    "HMI_Sw_consoleCmd": 0x0914E900,
    "HMS_beep": 0x08A83BA8,
    "HMS_getWidgetSize": 0x08A982CC,
    "HMS_getFocus": 0x08A99660,
    "HMS_setFocus": 0x08A99940,
    "HMS_invalidateWidget": 0x08A9A520,
    "HMS_invalidateRect": 0x08A9A59C,
    "HMS_findWidgetById": 0x08A9A618,
    "HMS_getWidgetProp": 0x08A9BA9C,
    "HMS_redrawScreen": 0x08A9C760,
    "HMS_getActiveScreen": 0x08AAAA18,
    "HMS_getNextScreenInfo": 0x08AAAB08,
    "HMS_gotoSheet": 0x08AAADA0,
    "HMS_List_setSelected": 0x08ABC3E8,
    "HMS_List_deleteAll": 0x08AC7614,
    "HMS_List_getSelectedIdx": 0x08AC7724,
    "HMS_List_setCheck": 0x08AC7CE8,
    "HMS_List_getItemUid": 0x08AC8C30,
    "HMS_Picture_getActionTag": 0x08AD3860,
    "HMS_String_new": 0x08ADC248,
    "HMS_String_delete": 0x08ADC478,
    "HMI_LANG_selectLanguage": 0x08AEA774,
    "HMI_LANG_getStringById": 0x08AEAF0C,
    "HMS_setBreadcrumb": 0x08B0E898,
    "HMS_setHeaderTitle": 0x08B11460,
    "HMS_setHintText": 0x08B154A8,
    # XGL / DU
    "XGL_isEnabled": 0x080056EC,
    "XGL_enable": 0x080075E4,
    "XGL_disable": 0x08007938,
    "XGL_setFont": 0x0800A090,
    "XGL_setFontSize": 0x0800A0EC,
    "XGL_fillRect": 0x08014BDC,
    "XGL_dispLayer": 0x08022308,
    "XGL_swapLayer": 0x080223AC,
    "DU_setDim": 0x080B66CC,
    "DU_setPlaneVisible": 0x080B6774,
    "DU_isPlaneVisible": 0x080B6808,
    "DU_setPos": 0x080B6950,
    "DU_setWin": 0x080B6A4C,
    "DU_swap": 0x080B70D4,
    "DU_getActivePlane": 0x080B7340,
}

# Custom signature extraction overrides for functions whose bodies vary
# slightly across JDM/EU builds (e.g. shorter prefix or masked bt/bf disp8).
SIGNATURE_EXTRACT_OVERRIDES: dict[str, dict[str, Any]] = {
    "USB_Mgr_onMediaInsert": {"max_insns": 24, "mask_cond": True},
    "HDLMFD_Getval": {"max_insns": 24, "mask_cond": True},
    "HMI_initAndRequestMeterInfo": {"max_insns": 16, "mask_cond": True},
    "MFD_HMI_retrieveMetric": {"max_insns": 24, "mask_cond": True},
    "HMI_saveMeterInfo": {"max_insns": 16, "mask_cond": True},
    "HDLMFD_BuildTimeRecord": {"max_insns": 20, "mask_cond": True},
    "HDLMFD_CollectTlogSample": {"max_insns": 20, "mask_cond": True},
    "HMI_Sw_unitid_cmd": {"max_insns": 24, "mask_cond": True},
    "MFD_FooterMenu_toggleLapLogSw": {"max_insns": 24, "mask_cond": True},
    "Nismo_toggle_handler": {"max_insns": 24, "mask_cond": True},
    "HDLMFD_FTaskErrAnsLapLog": {"max_insns": 24, "mask_cond": True},
    "HDLMFD_FileReqEnd": {"max_insns": 24, "mask_cond": True},
    "MFD_HMI_layer0Dispatch": {"max_insns": 24, "mask_cond": True},
    "MFD_HMI_layer2Dispatch": {"max_insns": 24, "mask_cond": True},
}

# Disambiguation & derivation rules applied iteratively after Phase 1 scans.
FUNCTION_RULES: dict[str, dict[str, Any]] = {
    # SFL1 / ioLib disambiguation via resolved callers
    "open": {"kind": "caller_lit", "callers": [("USBF_cdcOpenTty", 0x120), ("MGR_Can_Regist", 0x220)]},
    "read": {"kind": "caller_lit", "callers": [("MGR_Can_Read", 0x80)]},
    "write": {"kind": "caller_lit", "callers": [("MGR_Can_write", 0x90)]},
    "ioctl": {"kind": "caller_lit", "callers": [("USBF_cdcOpenTty", 0x120), ("MGR_Can_Regist", 0x220)]},
    # Core OS / USB / SYS_Load disambiguation
    "bzero": {"kind": "caller_lit", "callers": [("SYS_requestSystemReboot", 0xA0), ("f_HDLMFD_Task", 0x240)]},
    "tickGet": {"kind": "caller_lit", "callers": [("USB_Mgr_onMediaInsert", 0x180), ("MFD_HMI_periodicUpdateHandler", 0x300)]},
    "USB2_Mgr_warning": {"kind": "caller_lit_nth", "caller": "USB_Mgr_onMediaInsert", "scan_size": 0x300, "nth": 1},
    "SYS_Load_setObj": {"kind": "near_anchor", "anchor": "SYS_Load_transition", "min_delta": -0x400, "max_delta": -0x20},
    # HDLMFD disambiguation & derivation
    "HDLMFD_WorkerDispatch": {"kind": "caller_lit", "callers": [("f_HDLMFD_Task", 0x600)]},
    "HDLMFD_Update20ms": {"kind": "fixed_offset", "anchor": "HDLMFD_WorkerDispatch", "offset": 0x18, "verify_prologue": "862f962fa62fb62f"},
    "HDLMFD_VcanCallback": {"kind": "caller_lit_text", "caller": "HDLMFD_VcanInit", "scan_size": 0x260, "match_min_va_delta": -0x2000, "match_max_va_delta": -0x100, "prologue": "862f962fa62fb62f", "nth": 1},
    "HDLMFD_File_readFixedRecord": {"kind": "caller_lit_text", "caller": "HDLMFD_File_handleRead", "scan_size": 0x300, "match_min_va_delta": 0x1000, "match_max_va_delta": 0x5000, "prologue": "862f962fa62fb62f", "nth": 3},
    # MFD_HMI disambiguation & derivation
    "HMI_restoreMeterInfo": {"kind": "next_func_after", "anchor": "HMI_saveMeterInfo", "min_delta": 0x40, "max_delta": 0x120, "prologue": "862f962fa62fe62f"},
    "MFD_HMI_setScene": {"kind": "caller_lit_text", "caller": "HMI_restoreMeterInfo", "scan_size": 0xA0, "match_min_va_delta": -0x1000, "match_max_va_delta": -0x400},
    "MFD_HMI_initDefaultLayouts": {"kind": "from_palette_xref_init", "anchor": "HMI_restoreMeterInfo"},
    "MFD_HMI_getContentUpdatePeriod": {"kind": "caller_lit_text", "caller": "MFD_HMI_periodicUpdateHandler", "scan_size": 0x300, "match_min_va_delta": 0x2000, "match_max_va_delta": 0x5000, "near_before": ("HMI_saveMeterInfo", 0x100)},
    "MFD_HMI_getCurrentScene": {"kind": "near_anchor_nth", "anchor": "MFD_HMI_refreshMeter", "min_delta": -0x180, "max_delta": -0x10, "nth": 0},
    "MFD_HMI_getCurrentSlot": {"kind": "near_anchor_nth", "anchor": "MFD_HMI_refreshMeter", "min_delta": -0x180, "max_delta": -0x10, "nth": 1},
    "MFD_HMI_pickerInit": {"kind": "func_calling_both", "callee_a": "MFD_HMI_getCurrentScene", "callee_b": "MFD_HMI_getCurrentSlot", "min_delta_from_a": -0x800, "max_delta_from_a": -0x100},
    "MFD_HMI_setLapLogSw": {"kind": "caller_lit", "callers": [("Nismo_toggle_handler", 0xE0), ("MFD_FooterMenu_toggleLapLogSw", 0x120)]},
    "MFD_HMI_getLapLogSw": {"kind": "caller_lit", "callers": [("HMI_saveMeterInfo", 0x70), ("MFD_FooterMenu_toggleLapLogSw", 0x120)]},
    "MFD_HMI_setNismoMode": {"kind": "caller_lit", "callers": [("Nismo_toggle_handler", 0xE0), ("HMI_restoreMeterInfo", 0xA0)]},
    "MFD_HMI_layer1Dispatch": {"kind": "vtable_between", "first": "MFD_HMI_layer0Dispatch", "third": "MFD_HMI_layer2Dispatch"},
    "MFD_HMI_drawImage": {"kind": "caller_lit", "callers": [("MFD_HMI_layer2Dispatch", 0x600), ("MFD_HMI_layer1Dispatch", 0x400)]},
    # HMI_Sw / HMS disambiguation
    "HMI_Sw_InfoRpt": {"kind": "string_xref_func", "needle": "[HMI_Sw_InfoRpt] HMI_sw_unitid.csw = 0x%x\n", "min_anchor": "HMI_Sw_dispatchWithRemap", "max_anchor": "HMI_Sw_checkConsoleMode"},
    "HMS_beep": {"kind": "caller_lit", "callers": [("MFD_FooterMenu_toggleLapLogSw", 0x120), ("HMI_Sw_consoleCmd", 0x200)]},
    "HMS_getFocus": {"kind": "near_anchor", "anchor": "HMS_setFocus", "min_delta": -0x380, "max_delta": -0x240},
    "HMS_findWidgetById": {"kind": "caller_lit", "callers": [("Nismo_toggle_handler", 0xE0), ("MFD_HMI_refreshMeter", 0x300)]},
    "HMS_getActiveScreen": {"kind": "caller_lit_nth", "caller": "MFD_HMI_setScene", "scan_size": 0x40, "nth": 0},
    "HMS_getNextScreenInfo": {"kind": "near_anchor_nth", "anchor": "HMS_getActiveScreen", "min_delta": 0x40, "max_delta": 0x200, "nth": 2},
    "HMS_List_setSelected": {"kind": "caller_lit", "callers": [("MFD_FooterMenu_toggleLapLogSw", 0x120)]},
    "HMS_List_setCheck": {"kind": "caller_lit", "callers": [("MFD_FooterMenu_toggleLapLogSw", 0x120)]},
    "HMS_List_getItemUid": {"kind": "caller_lit", "callers": [("MFD_FooterMenu_toggleLapLogSw", 0x120), ("MFD_HMI_refreshMeter", 0x300)]},
}

# Global/table/string derivation rules (100% deterministic from resolved anchors)
GLOBAL_RULES: dict[str, dict[str, Any]] = {
    "INPUT_VALUE_TABLE": {"kind": "anchor_lit", "anchor": "MFD_HMI_retrieveMetric", "scan_size": 0x200, "section": "data", "nth": 0},
    "UI_STRING_TABLE": {"kind": "lang_table_first_ptr", "anchor": "HMI_LANG_selectLanguage"},
    "HDLMFD_CURR": {"kind": "anchor_lit", "anchor": "HDLMFD_BuildTimeRecord", "scan_size": 0x80, "section": "bss", "nth": 0},
    "palette_table": {"kind": "anchor_lit", "anchor": "HMI_restoreMeterInfo", "scan_size": 0x60, "section": "bss", "nth": 1},
    "MTRINFO": {"kind": "anchor_lit", "anchor": "HMI_saveMeterInfo", "scan_size": 0x60, "section": "bss", "nth": 0},
    "editable_table": {"kind": "anchor_lit", "anchor": "MFD_HMI_getCurrentScene", "scan_size": 0x20, "section": "data", "nth": 0, "offset": 0x0A},
    "Nismo": {"kind": "anchor_lit", "anchor": "MFD_HMI_setNismoMode", "scan_size": 0x30, "section": "data", "nth": 0},
    "LapLogSw": {"kind": "anchor_lit", "anchor": "MFD_HMI_getLapLogSw", "scan_size": 0x20, "section": "data", "nth": 0},
    "cur_scene": {"kind": "anchor_lit", "anchor": "MFD_HMI_setScene", "scan_size": 0x80, "section": "data", "nth": 0},
    "restore_done_flag": {"kind": "anchor_lit", "anchor": "HMI_saveMeterInfo", "scan_size": 0x40, "section": "data", "nth": 0},
    "HMI_sw_unitid": {"kind": "anchor_lit", "anchor": "HMI_Sw_unitid_cmd", "scan_size": 0xC0, "section": "data", "nth": 0},
    "IOM_Stg_table": {"kind": "anchor_lit", "anchor": "IOM_Stg_lookupDevice", "scan_size": 0x60, "section": "bss", "nth": 0},
    "SYS_ctrl_taskId": {"kind": "anchor_lit", "anchor": "SYS_requestSystemReboot", "scan_size": 0x80, "section": "bss", "nth": 1},
    "reboot_cb_ptr": {"kind": "anchor_lit", "anchor": "SYS_requestSystemReboot", "scan_size": 0x80, "section": "bss", "nth": 0},
    "SYS_Load_state": {"kind": "anchor_lit", "anchor": "SYS_Load_transition", "scan_size": 0x80, "section": "bss", "nth": 0, "offset": 0x04},
    "SYS_Load_obj": {"kind": "anchor_lit", "anchor": "SYS_Load_transition", "scan_size": 0x80, "section": "bss", "nth": 0, "offset": 0x0C},
    "USBF_cdc_started": {"kind": "anchor_lit", "anchor": "USBF_startDebugConsole", "scan_size": 0x40, "section": "data", "nth": 0},
    "HDLMFD_File_taskId": {"kind": "anchor_lit", "anchor": "HDLMFD_FTaskErrAnsLapLog", "scan_size": 0x200, "section": "bss", "nth": 1},
    "fmt_stars": {"kind": "string_exact", "needle_hex": "2a2a2a00256400", "offset": 0},
    "fmt_pct_d": {"kind": "string_exact", "needle_hex": "2a2a2a00256400", "offset": 4},
}


class ResolverError(ValueError):
    """Raised when an APP.BIN image or target map fails validation."""


@dataclass(frozen=True)
class AppHeader:
    release: str
    family: str
    firmware_id: str
    internal_name: str
    build_date: str
    build_timestamp: str
    size_bytes: int
    sha256: str
    trailing_checksum_valid: bool
    runtime_base: int
    entry_va: int
    text_start: int
    text_end: int
    data_start: int
    data_end: int
    bss_start: int
    bss_end: int


def _read_cstr(data: bytes, offset: int, limit: int = 32) -> str:
    end = data.find(b"\x00", offset, min(len(data), offset + limit))
    if end < 0:
        end = min(len(data), offset + limit)
    return data[offset:end].decode("ascii", errors="replace").strip()


def compute_trailing_checksum_valid(data: bytes) -> bool:
    """Fast end-around-carry 32-bit word sum matching native 08IT APP.BIN."""
    if len(data) < 8 or (len(data) % 4) != 0:
        return False
    words = array("I")
    words.frombytes(data[:-4])
    if sys.byteorder != "little":
        words.byteswap()
    total = sum(words)
    while total > MASK32:
        total = (total & MASK32) + (total >> 32)
    stored = struct.unpack_from("<I", data, len(data) - 4)[0]
    return ((total + stored) & MASK32) == 0


def parse_app_header(data: bytes) -> AppHeader:
    """Parse 08IT APP.BIN header fields and verify structural sanity."""
    if len(data) < 0x320:
        raise ResolverError(f"APP image too small ({len(data)} bytes)")
    words = struct.unpack_from("<10I", data, 0)
    entry_va = words[1]
    text_start, text_end = words[4], words[5]
    data_start, data_end = words[6], words[7]
    bss_start, bss_end = words[8], words[9]

    if text_start != RUNTIME_BASE:
        raise ResolverError(
            f"unexpected text_start 0x{text_start:08X} (expected 0x{RUNTIME_BASE:08X})"
        )
    if not (text_start < text_end <= data_start < data_end <= bss_start < bss_end):
        raise ResolverError(
            f"invalid section layout: text=[0x{text_start:08X}..0x{text_end:08X}), "
            f"data=[0x{data_start:08X}..0x{data_end:08X}), "
            f"bss=[0x{bss_start:08X}..0x{bss_end:08X})"
        )

    family = _read_cstr(data, 0x110, 16)
    release = _read_cstr(data, 0x160, 32) or _read_cstr(data, 0xDC, 20)
    if not family or not release:
        raise ResolverError("missing family (+0x110) or release (+0x160) string")

    return AppHeader(
        release=release,
        family=family,
        firmware_id=_read_cstr(data, 0x120, 32),
        internal_name=_read_cstr(data, 0x90, 12),
        build_date=_read_cstr(data, 0x1A0, 16),
        build_timestamp=_read_cstr(data, 0xC4, 24),
        size_bytes=len(data),
        sha256=hashlib.sha256(data).hexdigest(),
        trailing_checksum_valid=compute_trailing_checksum_valid(data),
        runtime_base=RUNTIME_BASE,
        entry_va=entry_va,
        text_start=text_start,
        text_end=text_end,
        data_start=data_start,
        data_end=data_end,
        bss_start=bss_start,
        bss_end=bss_end,
    )


# ---------------------------------------------------------------------------
# SH-4 masked-opcode signature extraction and fast search
# ---------------------------------------------------------------------------


def mask_sh4_opcode(op: int, *, mask_cond: bool = False) -> tuple[int, int]:
    """Return (masked_value, mask) for one 16-bit SH-4 opcode."""
    hi = op & 0xF000
    if hi in (0xD000, 0x9000):  # mov.l / mov.w @(disp8,pc),Rn
        return op & 0xFF00, 0xFF00
    if (op & 0xFF00) == 0xC700:  # mova @(disp8,pc),r0
        return op & 0xFF00, 0xFF00
    if hi in (0xA000, 0xB000):  # bra / bsr disp12
        return op & 0xF000, 0xF000
    if mask_cond and (op & 0xFF00) in (0x8900, 0x8B00, 0x8D00, 0x8F00):
        return op & 0xFF00, 0xFF00
    return op, 0xFFFF


def extract_sh4_signature(
    data: bytes,
    va: int,
    *,
    max_insns: int = 40,
    mask_cond: bool = False,
) -> list[list[int]]:
    """Extract a masked SH-4 opcode signature stopping before braf/pools/rts."""
    off = va - RUNTIME_BASE
    sig: list[list[int]] = []
    min_pool_va: int | None = None
    for i in range(max_insns):
        pc = va + i * 2
        if min_pool_va is not None and pc >= min_pool_va:
            break
        op = struct.unpack_from("<H", data, off + i * 2)[0]
        # Stop before braf Rn jump tables
        if (op & 0xF0FF) == 0x0023:
            break
        if (op & 0xF000) == 0xD000:
            lit = ((pc + 4) & ~3) + (op & 0xFF) * 4
            if lit > pc and (min_pool_va is None or lit < min_pool_va):
                min_pool_va = lit
        elif (op & 0xF000) == 0x9000:
            lit = pc + 4 + (op & 0xFF) * 2
            if lit > pc and (min_pool_va is None or lit < min_pool_va):
                min_pool_va = lit
        val, mask = mask_sh4_opcode(op, mask_cond=mask_cond)
        sig.append([val, mask])
        if op == 0x000B and i + 1 < max_insns:  # rts + delay slot
            op2 = struct.unpack_from("<H", data, off + (i + 1) * 2)[0]
            v2, m2 = mask_sh4_opcode(op2, mask_cond=mask_cond)
            sig.append([v2, m2])
            break
    return sig


def _sig_longest_exact_run(sig: list[list[int]]) -> tuple[int, bytes]:
    """Find the longest contiguous byte run of fully-exact (0xFFFF) opcodes."""
    best_off = -1
    best_bytes = b""
    cur_off = -1
    cur = bytearray()
    for idx, (val, mask) in enumerate(sig):
        if mask == 0xFFFF:
            if cur_off < 0:
                cur_off = idx * 2
            cur.append(val & 0xFF)
            cur.append((val >> 8) & 0xFF)
        else:
            if len(cur) > len(best_bytes):
                best_off = cur_off
                best_bytes = bytes(cur)
            cur_off = -1
            cur.clear()
    if len(cur) > len(best_bytes):
        best_off = cur_off
        best_bytes = bytes(cur)
    return best_off, best_bytes


def _compile_sig_regex(sig: list[list[int]]) -> re.Pattern[bytes]:
    parts: list[bytes] = []
    for val, mask in sig:
        lo, hi = val & 0xFF, (val >> 8) & 0xFF
        mlo, mhi = mask & 0xFF, (mask >> 8) & 0xFF
        parts.append(re.escape(bytes([lo])) if mlo == 0xFF else b".")
        if mhi == 0xFF:
            parts.append(re.escape(bytes([hi])))
        elif mhi == 0xF0:
            parts.append(
                b"["
                + re.escape(bytes([hi]))
                + b"-"
                + re.escape(bytes([hi | 0x0F]))
                + b"]"
            )
        else:
            parts.append(b".")
    return re.compile(b"".join(parts), re.DOTALL)


def _match_sig_at(buf: bytes, start: int, sig: list[list[int]]) -> bool:
    if start < 0 or start + len(sig) * 2 > len(buf):
        return False
    for idx, (val, mask) in enumerate(sig):
        op = struct.unpack_from("<H", buf, start + idx * 2)[0]
        if (op & mask) != val:
            return False
    return True


def search_signature(text: bytes, sig: list[list[int]]) -> list[int]:
    """Return sorted matching even-aligned VAs in .text for a masked signature."""
    if not sig:
        return []
    anchor_off, anchor = _sig_longest_exact_run(sig)
    # Use C-speed bytes.find pre-filter when we have >= 4 exact bytes
    if len(anchor) >= 4:
        hits: list[int] = []
        pos = 0
        end = len(text)
        while pos < end:
            idx = text.find(anchor, pos)
            if idx < 0:
                break
            start = idx - anchor_off
            if (start & 1) == 0 and _match_sig_at(text, start, sig):
                hits.append(RUNTIME_BASE + start)
            pos = idx + 1
        return hits

    rx = _compile_sig_regex(sig)
    return [
        RUNTIME_BASE + m.start()
        for m in rx.finditer(text)
        if (m.start() & 1) == 0
    ]


def collect_literal_pool_values(
    data: bytes,
    hdr: AppHeader,
    fn_va: int,
    scan_size: int,
) -> list[int]:
    """Return unique u32 values loaded via mov.l @(disp,pc) within fn_va..+scan_size."""
    out: list[int] = []
    seen: set[int] = set()
    end_va = min(fn_va + scan_size, hdr.text_end)
    max_file_va = RUNTIME_BASE + len(data) - 4
    for pc in range(fn_va, end_va, 2):
        op = struct.unpack_from("<H", data, pc - RUNTIME_BASE)[0]
        if (op & 0xF000) == 0xD000:
            lit_va = ((pc + 4) & ~3) + (op & 0xFF) * 4
            if RUNTIME_BASE <= lit_va <= max_file_va:
                val = struct.unpack_from("<I", data, lit_va - RUNTIME_BASE)[0]
                if val not in seen:
                    seen.add(val)
                    out.append(val)
    return out


def _in_section(hdr: AppHeader, va: int, section: str) -> bool:
    if section == "text":
        return hdr.text_start <= va < hdr.text_end
    if section == "data":
        return hdr.data_start <= va < hdr.data_end
    if section == "bss":
        return hdr.bss_start <= va < hdr.bss_end
    if section == "ram":
        return hdr.data_start <= va < hdr.bss_end
    raise ResolverError(f"unknown section {section!r}")


# ---------------------------------------------------------------------------
# Signature table builder / loader (defs/targets/signatures.json)
# ---------------------------------------------------------------------------


def build_signatures_from_reference(ref_path: Path) -> dict[str, Any]:
    """Extract self-contained signature database from reference X2J92044 APP.BIN."""
    data = ref_path.read_bytes()
    hdr = parse_app_header(data)
    if hdr.release != "X2J92044" or hdr.sha256 != X2J92044_SHA256:
        raise ResolverError(
            f"reference image must be X2J92044 ({X2J92044_SHA256}), "
            f"got {hdr.release} ({hdr.sha256})"
        )

    all_funcs: dict[str, tuple[str, int]] = {}
    for name, va in SFL1_PRIMITIVES.items():
        all_funcs[name] = ("sfl1_primitives", va)
    for name, va in CORE_FUNCTIONS.items():
        all_funcs[name] = ("functions", va)

    func_entries: dict[str, Any] = {}
    for name, (category, va) in all_funcs.items():
        ov = SIGNATURE_EXTRACT_OVERRIDES.get(name, {})
        max_insns = int(ov.get("max_insns", 40))
        mask_cond = bool(ov.get("mask_cond", False))
        sig = extract_sh4_signature(
            data, va, max_insns=max_insns, mask_cond=mask_cond
        )
        entry: dict[str, Any] = {
            "category": category,
            "ref_va": f"0x{va:08X}",
            "sig": sig,
        }
        if name in FUNCTION_RULES:
            entry["rule"] = FUNCTION_RULES[name]
        func_entries[name] = entry

    return {
        "schema_version": SCHEMA_VERSION,
        "reference_release": hdr.release,
        "reference_sha256": hdr.sha256,
        "functions": func_entries,
        "globals": GLOBAL_RULES,
    }


def load_signatures(path: Path = SIGNATURES_PATH) -> dict[str, Any]:
    """Load compact signature database from defs/targets/signatures.json."""
    return json.loads(path.read_text(encoding="utf-8"))


# ---------------------------------------------------------------------------
# Structural layout & cave auto-detection
# ---------------------------------------------------------------------------


def _detect_stage0_nop_cave(data: bytes, hdr: AppHeader) -> dict[str, int]:
    nop384 = b"\x09\x00" * 192
    text = data[: hdr.text_end - RUNTIME_BASE]
    hits: list[tuple[int, int]] = []
    pos = 0
    while True:
        idx = text.find(nop384, pos)
        if idx < 0:
            break
        end = idx + len(nop384)
        while end + 2 <= len(text) and text[end : end + 2] == b"\x09\x00":
            end += 2
        hits.append((RUNTIME_BASE + idx, end - idx))
        pos = end
    if len(hits) != 1:
        raise ResolverError(
            f"expected 1 stage0 384-byte NOP cave, found {len(hits)}: {hits}"
        )
    start_va, size = hits[0]
    return {"start_va": start_va, "end_va": start_va + size, "size_bytes": size}


def _parse_lang_table(
    data: bytes, hdr: AppHeader, select_lang_va: int
) -> list[tuple[int, int, int, int, int, int]]:
    """Parse 24-byte language descriptors loaded by HMI_LANG_selectLanguage."""
    lang_tbl_va: int | None = None
    for pc in range(select_lang_va, select_lang_va + 0x40, 2):
        op = struct.unpack_from("<H", data, pc - RUNTIME_BASE)[0]
        if (op & 0xF000) == 0xD000:
            lv = ((pc + 4) & ~3) + (op & 0xFF) * 4
            lang_tbl_va = struct.unpack_from("<I", data, lv - RUNTIME_BASE)[0]
            break
    if lang_tbl_va is None:
        raise ResolverError("could not locate language table in HMI_LANG_selectLanguage")
    entries: list[tuple[int, int, int, int, int, int]] = []
    va = lang_tbl_va
    while va + 24 <= hdr.data_end:
        row = struct.unpack_from("<6I", data, va - RUNTIME_BASE)
        if row[0] == 0:
            break
        entries.append((va, *row[0:5]))  # (desc_va, lid, p1, p2, p3, ptr_tbl) + meta via next
        va += 24
    # Return full tuples: (desc_va, lid, p1, p2, p3, ptr_tbl, meta)
    full: list[tuple[int, int, int, int, int, int, int]] = []
    va = lang_tbl_va
    while va + 24 <= hdr.data_end:
        lid, p1, p2, p3, ptr_tbl, meta = struct.unpack_from("<6I", data, va - RUNTIME_BASE)
        if lid == 0:
            break
        full.append((va, lid, p1, p2, p3, ptr_tbl, meta))
        va += 24
    return full  # type: ignore[return-value]


def _detect_index_caves(
    data: bytes, hdr: AppHeader, select_lang_va: int
) -> tuple[dict[str, int], dict[str, int], int]:
    """Locate reclaimed debug INDEX (lid=0x58) string pool & pointer table."""
    entries = _parse_lang_table(data, hdr, select_lang_va)
    if not entries:
        raise ResolverError("empty HMI language descriptor table")
    ui_string_table_va = entries[0][5]
    idx_entries = [e for e in entries if e[1] == 0x58]
    if len(idx_entries) != 1:
        raise ResolverError(f"expected 1 INDEX (0x58) language entry, found {len(idx_entries)}")
    desc_va, _lid, _p1, _p2, p3, ptr_tbl, meta = idx_entries[0]

    str_start = p3 + 4
    str_end = meta
    if not (hdr.text_start <= str_start < str_end < hdr.data_end):
        raise ResolverError(
            f"invalid INDEX str_pool bounds 0x{str_start:08X}..0x{str_end:08X}"
        )

    # Walk pointer table while pointers fall in [str_start, str_end) or 0
    slots = 0
    while ptr_tbl + (slots + 1) * 4 <= hdr.data_end:
        val = struct.unpack_from("<I", data, ptr_tbl - RUNTIME_BASE + slots * 4)[0]
        if (str_start <= val < str_end) or val == 0:
            slots += 1
        else:
            break
    ptr_size = slots * 4
    if ptr_size < 0x10000:
        raise ResolverError(f"unexpectedly small INDEX ptr_table ({ptr_size} bytes)")

    return (
        {
            "start_va": str_start,
            "end_va": str_end,
            "size_bytes": str_end - str_start,
            "lang_desc_va": desc_va,
        },
        {
            "start_va": ptr_tbl,
            "end_va": ptr_tbl + ptr_size,
            "size_bytes": ptr_size,
        },
        ui_string_table_va,
    )


def _detect_vmenu_tts_tail(data: bytes, hdr: AppHeader) -> dict[str, Any]:
    """Detect proven-free zero tail of VMENU TTS table (present in JDM X2J, absent in EU)."""
    beep_off = data.find(b" <Beep>\x00", hdr.data_start - RUNTIME_BASE)
    if beep_off < 0:
        return {"present": False, "size_bytes": 0}
    scan_end = min(len(data), beep_off + 0x80000)
    best_off = 0
    best_len = 0
    pos = beep_off
    while pos + 4 <= scan_end:
        if data[pos : pos + 4] == b"\x00\x00\x00\x00":
            end = pos
            while end < scan_end and data[end] == 0:
                end += 1
            if end - pos > best_len:
                best_off = pos
                best_len = end - pos
            pos = end
        else:
            pos += 4
    if best_len < 0x10000:
        return {"present": False, "size_bytes": 0}
    # Align start up to 0x100 boundary and end down to 0x20 boundary (matches mfd-abi.toml)
    raw_start = RUNTIME_BASE + best_off
    raw_end = RUNTIME_BASE + best_off + best_len
    aligned_start = (raw_start + 0xFF) & ~0xFF
    aligned_end = raw_end & ~0x1F
    return {
        "present": True,
        "start_va": aligned_start,
        "end_va": aligned_end,
        "size_bytes": aligned_end - aligned_start,
    }


def _detect_layout(
    data: bytes,
    hdr: AppHeader,
    resolved_funcs: dict[str, int],
    resolved_globals: dict[str, int],
) -> dict[str, int]:
    """Auto-detect MFD structural layout parameters directly from firmware bytes."""
    # 1. input_value_slots: from MFD_HMI_retrieveMetric `mov #N,r1` (slots = N+3)
    #    cross-checked against zero-run in INPUT_VALUE_TABLE before (0, 2, 1)
    input_slots_code: int | None = None
    rm_va = resolved_funcs.get("MFD_HMI_retrieveMetric")
    if rm_va is not None:
        for pc in range(rm_va, rm_va + 0x60, 2):
            op = struct.unpack_from("<H", data, pc - RUNTIME_BASE)[0]
            if (op & 0xFF00) == 0xE100:  # mov #imm,r1
                imm = op & 0xFF
                if 20 <= imm <= 60:
                    input_slots_code = imm + 3
                    break
    input_slots_data: int | None = None
    ivt_va = resolved_globals.get("INPUT_VALUE_TABLE")
    if ivt_va is not None:
        for s in range(1, 64):
            w0, w1, w2 = struct.unpack_from("<3I", data, ivt_va - RUNTIME_BASE + s * 12)
            if (w0, w1, w2) == (0, 2, 1):
                input_slots_data = s
                break
    if input_slots_code is not None and input_slots_data is not None:
        if input_slots_code != input_slots_data:
            raise ResolverError(
                f"input_value_slots mismatch: code={input_slots_code}, data={input_slots_data}"
            )
        input_value_slots = input_slots_code
    elif input_slots_data is not None:
        input_value_slots = input_slots_data
    elif input_slots_code is not None:
        input_value_slots = input_slots_code
    else:
        raise ResolverError("could not auto-detect input_value_slots")

    # 2. mtrinfo_size_bytes: from HMI_saveMeterInfo (mov #124,r1 or mov.w @(disp,pc),r1)
    mtrinfo_size: int | None = None
    save_va = resolved_funcs.get("HMI_saveMeterInfo")
    if save_va is not None:
        for pc in range(save_va, save_va + 0x48, 2):
            op = struct.unpack_from("<H", data, pc - RUNTIME_BASE)[0]
            if (op & 0xFF00) == 0xE100:  # mov #imm,r1
                imm = op & 0xFF
                if 100 <= imm <= 127:
                    mtrinfo_size = imm
                    break
            elif (op & 0xFF00) == 0x9100:  # mov.w @(disp,pc),r1
                lv = pc + 4 + (op & 0xFF) * 2
                val = struct.unpack_from("<H", data, lv - RUNTIME_BASE)[0]
                if 100 <= val <= 512:
                    mtrinfo_size = val
                    break
    if mtrinfo_size is None:
        raise ResolverError("could not auto-detect mtrinfo_size_bytes")

    # 3. scene_count: from HMI_restoreMeterInfo `mov #N,r5` followed by `mov #N,r1`
    scene_count: int | None = None
    rest_va = resolved_funcs.get("HMI_restoreMeterInfo")
    if rest_va is not None:
        for pc in range(rest_va, rest_va + 0x90, 2):
            op0, op1 = struct.unpack_from("<HH", data, pc - RUNTIME_BASE)
            if (op0 & 0xFF00) == 0xE500 and (op1 & 0xFF00) == 0xE100:
                n0, n1 = op0 & 0xFF, op1 & 0xFF
                if n0 == n1 and 8 <= n0 <= 24:
                    scene_count = n0
                    break
    if scene_count is None:
        raise ResolverError("could not auto-detect scene_count")

    # 4. hdlmfd_curr_gps_offset: from HDLMFD_CollectTlogSample mov.w (0x88 or 0x8C) + 8
    gps_offset: int | None = None
    tlog_va = resolved_funcs.get("HDLMFD_CollectTlogSample")
    if tlog_va is not None:
        for pc in range(tlog_va, tlog_va + 0x1A0, 2):
            op = struct.unpack_from("<H", data, pc - RUNTIME_BASE)[0]
            if (op & 0xFF00) == 0x9000:  # mov.w @(disp,pc),r0
                lv = pc + 4 + (op & 0xFF) * 2
                val = struct.unpack_from("<H", data, lv - RUNTIME_BASE)[0]
                if 0x70 <= val <= 0xC0 and (val & 3) == 0:
                    gps_offset = val + 8
                    break
    if gps_offset is None:
        raise ResolverError("could not auto-detect hdlmfd_curr_gps_offset")

    return {
        "fixed_ram_va": hdr.bss_end,
        "input_value_slots": input_value_slots,
        "scene_count": scene_count,
        "mtrinfo_size_bytes": mtrinfo_size,
        "hdlmfd_curr_gps_offset": gps_offset,
    }


# ---------------------------------------------------------------------------
# Multi-pass symbol resolver
# ---------------------------------------------------------------------------


def _apply_function_rule(
    data: bytes,
    hdr: AppHeader,
    rule: dict[str, Any],
    candidates: list[int],
    resolved: dict[str, int],
) -> int | None:
    kind = rule["kind"]

    if kind == "caller_lit":
        for caller_name, scan_size in rule["callers"]:
            cva = resolved.get(caller_name)
            if cva is None:
                continue
            lits = set(collect_literal_pool_values(data, hdr, cva, scan_size))
            narrowed = [va for va in candidates if va in lits]
            if len(narrowed) == 1:
                return narrowed[0]
        return None

    if kind == "caller_lit_nth":
        cva = resolved.get(rule["caller"])
        if cva is None:
            return None
        lits = collect_literal_pool_values(data, hdr, cva, rule["scan_size"])
        cand_set = set(candidates)
        ordered = [va for va in lits if va in cand_set]
        nth = int(rule["nth"])
        if len(ordered) > nth:
            return ordered[nth]
        return None

    if kind == "near_anchor":
        ava = resolved.get(rule["anchor"])
        if ava is None:
            return None
        lo = ava + int(rule["min_delta"])
        hi = ava + int(rule["max_delta"])
        narrowed = [va for va in candidates if lo <= va <= hi]
        return narrowed[0] if len(narrowed) == 1 else None

    if kind == "near_anchor_nth":
        ava = resolved.get(rule["anchor"])
        if ava is None:
            return None
        lo = ava + int(rule["min_delta"])
        hi = ava + int(rule["max_delta"])
        narrowed = sorted(va for va in candidates if lo <= va <= hi)
        nth = int(rule["nth"])
        return narrowed[nth] if len(narrowed) > nth else None

    if kind == "fixed_offset":
        ava = resolved.get(rule["anchor"])
        if ava is None:
            return None
        target = ava + int(rule["offset"])
        if not (hdr.text_start <= target < hdr.text_end - 8):
            return None
        prologue = rule.get("prologue") or rule.get("verify_prologue")
        if prologue:
            exp = bytes.fromhex(prologue)
            if data[target - RUNTIME_BASE : target - RUNTIME_BASE + len(exp)] != exp:
                return None
        return target

    if kind == "caller_lit_text":
        cva = resolved.get(rule["caller"])
        if cva is None:
            return None
        lits = collect_literal_pool_values(data, hdr, cva, rule["scan_size"])
        lo = cva + int(rule["match_min_va_delta"])
        hi = cva + int(rule["match_max_va_delta"])
        prologue = bytes.fromhex(rule["prologue"]) if "prologue" in rule else None
        near_before = rule.get("near_before")
        nb_va = resolved.get(near_before[0]) if near_before else None
        nb_span = int(near_before[1]) if near_before else 0
        if near_before and nb_va is None:
            return None
        matches: list[int] = []
        for val in lits:
            if not (hdr.text_start <= val < hdr.text_end):
                continue
            if not (lo <= val <= hi):
                continue
            if near_before and not (nb_va - nb_span <= val < nb_va):  # type: ignore[operator]
                continue
            if prologue is not None:
                if data[val - RUNTIME_BASE : val - RUNTIME_BASE + len(prologue)] != prologue:
                    continue
            matches.append(val)
        if "nth" in rule:
            nth = int(rule["nth"])
            return matches[nth] if len(matches) > nth else None
        return matches[0] if len(matches) == 1 else None

    if kind == "next_func_after":
        ava = resolved.get(rule["anchor"])
        if ava is None:
            return None
        prologue = bytes.fromhex(rule["prologue"])
        lo = ava + int(rule["min_delta"])
        hi = min(ava + int(rule["max_delta"]), hdr.text_end - len(prologue))
        hits = [
            va
            for va in range(lo, hi, 2)
            if data[va - RUNTIME_BASE : va - RUNTIME_BASE + len(prologue)] == prologue
        ]
        return hits[0] if len(hits) == 1 else None

    if kind == "vtable_between":
        v0 = resolved.get(rule["first"])
        v2 = resolved.get(rule["third"])
        if v0 is None or v2 is None:
            return None
        p0 = struct.pack("<I", v0)
        pos = 0
        found: list[int] = []
        end = hdr.data_end - RUNTIME_BASE - 12
        while pos < end:
            idx = data.find(p0, pos, end)
            if idx < 0:
                break
            if (idx & 3) == 0 and struct.unpack_from("<I", data, idx + 8)[0] == v2:
                v1 = struct.unpack_from("<I", data, idx + 4)[0]
                if hdr.text_start <= v1 < hdr.text_end:
                    found.append(v1)
            pos = idx + 4
        return found[0] if len(found) == 1 else None

    if kind == "string_xref_func":
        min_va = resolved.get(rule["min_anchor"])
        max_va = resolved.get(rule["max_anchor"])
        if min_va is None or max_va is None:
            return None
        needle = rule["needle"].encode("ascii") + b"\x00"
        s_off = data.find(needle)
        if s_off < 0:
            return None
        s_va = RUNTIME_BASE + s_off
        xref_off = data.find(
            struct.pack("<I", s_va),
            min_va - RUNTIME_BASE,
            max_va - RUNTIME_BASE,
        )
        if xref_off < 0:
            return None
        xref_va = RUNTIME_BASE + xref_off
        # Walk back to nearest function prologue (mov.l r8,@-r15 = 0x2F86 followed by r9/r10/pr push)
        for va in range(xref_va - 4, max(min_va, xref_va - 0x140), -2):
            w0, w1 = struct.unpack_from("<HH", data, va - RUNTIME_BASE)
            if w0 == 0x2F86 and w1 in (0x2F96, 0x2FE6, 0x4F22):
                return va
        return None

    if kind == "from_palette_xref_init":
        rest_va = resolved.get(rule["anchor"])
        if rest_va is None:
            return None
        # palette_table is 2nd BSS literal in HMI_restoreMeterInfo
        bss_lits = [
            v
            for v in collect_literal_pool_values(data, hdr, rest_va, 0x60)
            if _in_section(hdr, v, "bss")
        ]
        if len(bss_lits) < 2:
            return None
        pal_va = bss_lits[1]
        # MFD_HMI_initDefaultLayouts references palette_table ~0x1500..0x2000 before HMI_restoreMeterInfo
        scan_lo = max(hdr.text_start, rest_va - 0x2200)
        scan_hi = rest_va - 0x1000
        pat = struct.pack("<I", pal_va)
        xref_off = data.find(pat, scan_lo - RUNTIME_BASE, scan_hi - RUNTIME_BASE)
        if xref_off < 0:
            return None
        xref_va = RUNTIME_BASE + xref_off
        for va in range(xref_va - 0x20, max(scan_lo, xref_va - 0x200), -2):
            w0, w1, w2 = struct.unpack_from("<HHH", data, va - RUNTIME_BASE)
            if w0 == 0x2F86 and w1 == 0x2F96 and w2 == 0x2FA6:
                return va
        return None

    if kind == "from_restore_flag_before":
        pal_init_va = resolved.get(rule["anchor"])
        save_va = resolved.get("HMI_saveMeterInfo")
        if pal_init_va is None or save_va is None:
            return None
        data_lits = [
            v
            for v in collect_literal_pool_values(data, hdr, save_va, 0x40)
            if _in_section(hdr, v, "data")
        ]
        if not data_lits:
            return None
        rf_va = data_lits[0]
        scan_lo = max(hdr.text_start, pal_init_va - int(rule["max_back"]))
        pat = struct.pack("<I", rf_va)
        # Find the last reference before pal_init_va -> inside HMI_initAndRequestMeterInfo
        xref_off = data.rfind(pat, scan_lo - RUNTIME_BASE, pal_init_va - RUNTIME_BASE)
        if xref_off < 0:
            return None
        xref_va = RUNTIME_BASE + xref_off
        for va in range(xref_va - 8, max(scan_lo, xref_va - 0x200), -2):
            w0, w1 = struct.unpack_from("<HH", data, va - RUNTIME_BASE)
            if w0 == 0x2F86 and w1 in (0x2F96, 0x2FE6, 0x4F22):
                return va
        return None

    if kind == "func_calling_both":
        va_a = resolved.get(rule["callee_a"])
        va_b = resolved.get(rule["callee_b"])
        if va_a is None or va_b is None:
            return None
        lo = va_a + int(rule["min_delta_from_a"])
        hi = va_a + int(rule["max_delta_from_a"])
        pa, pb = struct.pack("<I", va_a), struct.pack("<I", va_b)
        off_a = data.find(pa, lo - RUNTIME_BASE, hi - RUNTIME_BASE)
        off_b = data.find(pb, lo - RUNTIME_BASE, hi - RUNTIME_BASE)
        if off_a < 0 or off_b < 0:
            return None
        first_ref = RUNTIME_BASE + min(off_a, off_b)
        # Walk back to function prologue (mov.l r8..r10,@-r15)
        for va in range(first_ref - 8, max(lo - 0x480, first_ref - 0x480), -2):
            w0, w1, w2 = struct.unpack_from("<HHH", data, va - RUNTIME_BASE)
            if w0 == 0x2F86 and w1 == 0x2F96 and w2 == 0x2FA6:
                return va
        return None

    raise ResolverError(f"unknown function rule kind {kind!r}")


def _resolve_global(
    data: bytes,
    hdr: AppHeader,
    rule: dict[str, Any],
    resolved_funcs: dict[str, int],
    ui_string_table_va: int | None,
) -> int | None:
    kind = rule["kind"]
    if kind == "lang_table_first_ptr":
        return ui_string_table_va
    if kind == "string_exact":
        needle = bytes.fromhex(rule["needle_hex"])
        idx = data.find(needle)
        if idx < 0:
            return None
        return RUNTIME_BASE + idx + int(rule.get("offset", 0))
    if kind == "anchor_lit":
        ava = resolved_funcs.get(rule["anchor"])
        if ava is None:
            return None
        section = rule["section"]
        lits = [
            v
            for v in collect_literal_pool_values(data, hdr, ava, int(rule["scan_size"]))
            if _in_section(hdr, v, section)
        ]
        nth = int(rule["nth"])
        if len(lits) <= nth:
            return None
        return lits[nth] + int(rule.get("offset", 0))
    raise ResolverError(f"unknown global rule kind {kind!r}")


def resolve_app_image(
    data: bytes,
    signatures: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Resolve all symbols, caves, and structural layout for an 08IT APP.BIN."""
    if signatures is None:
        signatures = load_signatures()

    hdr = parse_app_header(data)
    text = data[: hdr.text_end - RUNTIME_BASE]

    func_specs: dict[str, Any] = signatures["functions"]
    global_specs: dict[str, Any] = signatures["globals"]

    # Phase 1: masked-opcode signature scan over .text
    candidates: dict[str, list[int]] = {}
    resolved_all_funcs: dict[str, int] = {}
    for name, spec in func_specs.items():
        hits = search_signature(text, spec["sig"])
        candidates[name] = hits
        if len(hits) == 1:
            resolved_all_funcs[name] = hits[0]

    # Phase 2: iterative fixed-point disambiguation & derivation
    for _pass in range(8):
        progressed = False
        for name, spec in func_specs.items():
            if name in resolved_all_funcs:
                continue
            rule = spec.get("rule")
            if not rule:
                continue
            va = _apply_function_rule(
                data, hdr, rule, candidates[name], resolved_all_funcs
            )
            if va is not None:
                resolved_all_funcs[name] = va
                progressed = True
        if not progressed:
            break

    # Detect caves (stage0 NOP cave, INDEX 0x58 caves, optional VMENU TTS tail)
    stage0_cave = _detect_stage0_nop_cave(data, hdr)
    select_lang_va = resolved_all_funcs.get("HMI_LANG_selectLanguage")
    if select_lang_va is None:
        raise ResolverError("HMI_LANG_selectLanguage could not be resolved")
    index_str_pool, index_ptr_table, ui_string_table_va = _detect_index_caves(
        data, hdr, select_lang_va
    )
    vmenu_tts_tail = _detect_vmenu_tts_tail(data, hdr)

    # Phase 3: derive globals & format strings from resolved anchor functions
    resolved_globals: dict[str, int] = {}
    unresolved: dict[str, str] = {}
    for gname, grule in global_specs.items():
        va = _resolve_global(
            data, hdr, grule, resolved_all_funcs, ui_string_table_va
        )
        if va is not None:
            resolved_globals[gname] = va
        else:
            unresolved[gname] = "unresolved_global"

    # Partition functions into [sfl1_primitives], [functions], and [unresolved]
    sfl1_map: dict[str, int] = {}
    core_map: dict[str, int] = {}
    for name, spec in func_specs.items():
        cat = spec["category"]
        va = resolved_all_funcs.get(name)
        if va is None:
            cnt = len(candidates[name])
            unresolved[name] = "absent" if cnt == 0 else f"ambiguous:{cnt}"
            continue
        if cat == "sfl1_primitives":
            sfl1_map[name] = va
        else:
            core_map[name] = va

    # Phase 4: auto-detect MFD structural layout parameters
    layout = _detect_layout(data, hdr, resolved_all_funcs, resolved_globals)

    sfl1_total = sum(
        1 for s in func_specs.values() if s["category"] == "sfl1_primitives"
    )
    core_total = sum(
        1 for s in func_specs.values() if s["category"] == "functions"
    )
    sfl1_hud_required = (
        "DU_setDim",
        "DU_isPlaneVisible",
        "DU_setPos",
        "DU_setWin",
        "XGL_swapLayer",
        "DU_setPlaneVisible",
    )
    sfl1_ready = len(sfl1_map) == sfl1_total and all(
        name in core_map for name in sfl1_hud_required
    )

    layer2_struct_delta = any(
        layout[k] != v for k, v in X2J92044_LAYOUT_REF.items()
    )

    if hdr.release == "X2J92044" and hdr.sha256 == X2J92044_SHA256:
        support_tier = "hardware_verified"
    elif sfl1_ready:
        support_tier = "experimental_qemu"
    else:
        support_tier = "unverified"

    return {
        "schema_version": SCHEMA_VERSION,
        "image": {
            "release": hdr.release,
            "family": hdr.family,
            "firmware_id": hdr.firmware_id,
            "internal_name": hdr.internal_name,
            "build_date": hdr.build_date,
            "build_timestamp": hdr.build_timestamp,
            "size_bytes": hdr.size_bytes,
            "sha256": hdr.sha256,
            "trailing_checksum_valid": hdr.trailing_checksum_valid,
            "runtime_base": hdr.runtime_base,
            "entry_va": hdr.entry_va,
            "text_start": hdr.text_start,
            "text_end": hdr.text_end,
            "data_start": hdr.data_start,
            "data_end": hdr.data_end,
            "bss_start": hdr.bss_start,
            "bss_end": hdr.bss_end,
        },
        "status": {
            "support_tier": support_tier,
            "sfl1_ready": sfl1_ready,
            "sfl1_resolved": len(sfl1_map),
            "sfl1_total": sfl1_total,
            "layer2_struct_delta": layer2_struct_delta,
            "functions_resolved": len(core_map),
            "functions_total": core_total,
            "globals_resolved": len(resolved_globals),
            "globals_total": len(global_specs),
        },
        "layout": layout,
        "caves": {
            "stage0_nop_cave": stage0_cave,
            "index_str_pool": index_str_pool,
            "index_ptr_table": index_ptr_table,
            "vmenu_tts_tail": vmenu_tts_tail,
        },
        "sfl1_primitives": sfl1_map,
        "functions": core_map,
        "globals": resolved_globals,
        "unresolved": unresolved,
    }


# ---------------------------------------------------------------------------
# Deterministic TOML serializer
# ---------------------------------------------------------------------------


def _toml_val(val: Any, *, hex_int: bool = False) -> str:
    if isinstance(val, bool):
        return "true" if val else "false"
    if isinstance(val, int):
        return f"0x{val:08X}" if hex_int else str(val)
    if isinstance(val, str):
        return json.dumps(val)
    raise TypeError(f"unsupported TOML value: {val!r}")


def format_target_toml(doc: dict[str, Any]) -> str:
    """Serialize a resolved target document into deterministic, readable TOML."""
    lines: list[str] = [
        f"# Auto-generated by tools/resolve_target.py for {doc['image']['release']} ({doc['image']['family']}).",
        "# Do not hand-edit; regenerate from the exact byte-identified APP image.",
        "",
        f"schema_version = {doc['schema_version']}",
        "",
        "[image]",
    ]
    hex_image_keys = {
        "runtime_base",
        "entry_va",
        "text_start",
        "text_end",
        "data_start",
        "data_end",
        "bss_start",
        "bss_end",
    }
    for key, val in doc["image"].items():
        lines.append(f"{key} = {_toml_val(val, hex_int=key in hex_image_keys)}")

    lines.extend(["", "[status]"])
    for key, val in doc["status"].items():
        lines.append(f"{key} = {_toml_val(val)}")

    lines.extend(["", "[layout]"])
    for key, val in doc["layout"].items():
        lines.append(
            f"{key} = {_toml_val(val, hex_int=key in {'fixed_ram_va', 'hdlmfd_curr_gps_offset'})}"
        )

    for cave_name, cave in doc["caves"].items():
        lines.extend(["", f"[caves.{cave_name}]"])
        for key, val in cave.items():
            lines.append(
                f"{key} = {_toml_val(val, hex_int=key.endswith('_va'))}"
            )

    for section in ("sfl1_primitives", "functions", "globals"):
        lines.extend(["", f"[{section}]"])
        for sym, va in doc[section].items():
            lines.append(f"{sym} = 0x{va:08X}")

    lines.extend(["", "[unresolved]"])
    for sym, reason in sorted(doc["unresolved"].items()):
        lines.append(f"{sym} = {_toml_val(reason)}")

    lines.append("")
    return "\n".join(lines)


# ---------------------------------------------------------------------------
# Offline validator (`--check`)
# ---------------------------------------------------------------------------


def validate_target_doc(doc: dict[str, Any], label: str) -> list[str]:
    """Validate schema, types, bounds, and uniqueness for one parsed target TOML."""
    errors: list[str] = []
    if doc.get("schema_version") != SCHEMA_VERSION:
        errors.append(f"{label}: invalid schema_version {doc.get('schema_version')!r}")

    for section in (
        "image",
        "status",
        "layout",
        "caves",
        "sfl1_primitives",
        "functions",
        "globals",
        "unresolved",
    ):
        if not isinstance(doc.get(section), dict):
            errors.append(f"{label}: missing or non-table [{section}]")
    if errors:
        return errors

    img = doc["image"]
    for k in ("release", "family", "sha256"):
        if not isinstance(img.get(k), str) or not img[k]:
            errors.append(f"{label}: image.{k} must be a non-empty string")
    if len(str(img.get("sha256", ""))) != 64:
        errors.append(f"{label}: image.sha256 must be 64 hex chars")
    if img.get("runtime_base") != RUNTIME_BASE:
        errors.append(f"{label}: image.runtime_base must be 0x{RUNTIME_BASE:08X}")
    if img.get("trailing_checksum_valid") is not True:
        errors.append(f"{label}: image.trailing_checksum_valid must be true")

    text_start = img["text_start"]
    text_end = img["text_end"]
    data_start = img["data_start"]
    data_end = img["data_end"]
    bss_start = img["bss_start"]
    bss_end = img["bss_end"]
    if not (text_start < text_end <= data_start < data_end <= bss_start < bss_end):
        errors.append(f"{label}: invalid section ordering in [image]")

    # Check status consistency
    st = doc["status"]
    if st.get("support_tier") not in ("hardware_verified", "experimental_qemu", "unverified"):
        errors.append(f"{label}: invalid support_tier {st.get('support_tier')!r}")
    if st.get("sfl1_resolved") != len(doc["sfl1_primitives"]):
        errors.append(f"{label}: status.sfl1_resolved disagrees with [sfl1_primitives]")
    if st.get("sfl1_total") != len(SFL1_PRIMITIVES):
        errors.append(f"{label}: status.sfl1_total must be {len(SFL1_PRIMITIVES)}")
    if st.get("sfl1_ready") != (len(doc["sfl1_primitives"]) == len(SFL1_PRIMITIVES)):
        errors.append(f"{label}: status.sfl1_ready mismatch")
    if st.get("functions_resolved") != len(doc["functions"]):
        errors.append(f"{label}: status.functions_resolved disagrees with [functions]")
    if st.get("globals_resolved") != len(doc["globals"]):
        errors.append(f"{label}: status.globals_resolved disagrees with [globals]")

    # Check layout
    lay = doc["layout"]
    if lay.get("fixed_ram_va") != bss_end:
        errors.append(f"{label}: layout.fixed_ram_va must equal image.bss_end")
    for k in ("input_value_slots", "scene_count", "mtrinfo_size_bytes", "hdlmfd_curr_gps_offset"):
        if not isinstance(lay.get(k), int) or lay[k] <= 0:
            errors.append(f"{label}: layout.{k} must be a positive integer")

    # Check caves
    caves = doc["caves"]
    for cname in ("stage0_nop_cave", "index_str_pool", "index_ptr_table", "vmenu_tts_tail"):
        if not isinstance(caves.get(cname), dict):
            errors.append(f"{label}: missing [caves.{cname}]")
    if "stage0_nop_cave" in caves and caves["stage0_nop_cave"].get("size_bytes") != 384:
        errors.append(f"{label}: stage0_nop_cave must be 384 bytes")

    # No duplicate addresses within code symbols or within globals; all in valid ranges
    seen_code: dict[int, str] = {}
    for sec in ("sfl1_primitives", "functions"):
        for sym, va in doc[sec].items():
            if not isinstance(va, int):
                errors.append(f"{label}: {sec}.{sym} must be int")
                continue
            if not (text_start <= va < text_end):
                errors.append(
                    f"{label}: {sec}.{sym}=0x{va:08X} outside .text "
                    f"[0x{text_start:08X}..0x{text_end:08X})"
                )
            if va in seen_code:
                errors.append(
                    f"{label}: duplicate code address 0x{va:08X} for {seen_code[va]} and {sym}"
                )
            seen_code[va] = sym

    seen_globals: dict[int, str] = {}
    for sym, va in doc["globals"].items():
        if not isinstance(va, int):
            errors.append(f"{label}: globals.{sym} must be int")
            continue
        if not (text_start <= va < bss_end):
            errors.append(
                f"{label}: globals.{sym}=0x{va:08X} outside image/BSS range"
            )
        if va in seen_globals:
            errors.append(
                f"{label}: duplicate global address 0x{va:08X} for {seen_globals[va]} and {sym}"
            )
        seen_globals[va] = sym

    return errors


def check_all_tracked_targets(targets_dir: Path = TARGETS_DIR) -> tuple[bool, list[str]]:
    """Validate all tracked defs/targets/*.toml offline, including parity pairs."""
    errors: list[str] = []
    docs: dict[str, dict[str, Any]] = {}
    toml_files = sorted(targets_dir.glob("*.toml"))
    if not toml_files:
        return False, [f"no target TOML files found in {targets_dir}"]

    for path in toml_files:
        try:
            with path.open("rb") as stream:
                doc = tomllib.load(stream)
        except (OSError, tomllib.TOMLDecodeError) as exc:
            errors.append(f"{path.name}: TOML parse error: {exc}")
            continue
        errs = validate_target_doc(doc, path.name)
        errors.extend(errs)
        rel = doc.get("image", {}).get("release", path.stem)
        if rel != path.stem:
            errors.append(f"{path.name}: image.release {rel!r} != filename stem {path.stem!r}")
        docs[rel] = doc

    expected_releases = {rel for rel, _ in LOCAL_APP_IMAGES}
    missing = sorted(expected_releases - set(docs))
    if missing:
        errors.append(f"missing expected target maps: {missing}")

    # Verify exact parity pairs (X3E82004 == X2ED2001 and X3E52005 == X2EC2001)
    for rel_a, rel_b in PARITY_PAIRS:
        if rel_a not in docs or rel_b not in docs:
            continue
        da, db = docs[rel_a], docs[rel_b]
        for section in ("sfl1_primitives", "functions", "globals", "layout", "caves", "unresolved"):
            if da[section] != db[section]:
                errors.append(
                    f"parity mismatch between {rel_a} and {rel_b} in [{section}]"
                )

    return len(errors) == 0, errors


# ---------------------------------------------------------------------------
# CLI entry point
# ---------------------------------------------------------------------------


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--build-signatures",
        action="store_true",
        help="rebuild defs/targets/signatures.json from reference X2J92044 APP.BIN",
    )
    parser.add_argument(
        "--all-local",
        action="store_true",
        help="resolve all 7 local APP images under work/ into defs/targets/*.toml",
    )
    parser.add_argument(
        "--input",
        type=Path,
        help="path to a single 08IT APP.BIN image to resolve",
    )
    parser.add_argument(
        "--output",
        type=Path,
        help="destination TOML path for --input (stdout if omitted)",
    )
    parser.add_argument(
        "--check",
        action="store_true",
        help="validate all tracked defs/targets/*.toml offline",
    )
    args = parser.parse_args(argv)

    if not any((args.build_signatures, args.all_local, args.input, args.check)):
        parser.error("specify one of --all-local, --input, --build-signatures, or --check")

    if args.build_signatures:
        ref_path = ROOT / LOCAL_APP_IMAGES[0][1]
        sigs = build_signatures_from_reference(ref_path)
        SIGNATURES_PATH.parent.mkdir(parents=True, exist_ok=True)
        SIGNATURES_PATH.write_text(
            json.dumps(sigs, indent=2) + "\n", encoding="utf-8"
        )
        print(
            f"built {SIGNATURES_PATH.relative_to(ROOT)}: "
            f"{len(sigs['functions'])} functions, {len(sigs['globals'])} globals"
        )

    if args.all_local:
        sigs = load_signatures()
        TARGETS_DIR.mkdir(parents=True, exist_ok=True)
        for expected_rel, rel_path in LOCAL_APP_IMAGES:
            img_path = ROOT / rel_path
            if not img_path.is_file():
                print(f"ERROR: missing local image {rel_path}", file=sys.stderr)
                return 1
            doc = resolve_app_image(img_path.read_bytes(), sigs)
            if doc["image"]["release"] != expected_rel:
                print(
                    f"ERROR: {rel_path} release {doc['image']['release']!r} != {expected_rel!r}",
                    file=sys.stderr,
                )
                return 1
            out_path = TARGETS_DIR / f"{expected_rel}.toml"
            out_path.write_text(format_target_toml(doc), encoding="utf-8")
            st = doc["status"]
            lay = doc["layout"]
            print(
                f"{expected_rel:8s} ({doc['image']['family']}): "
                f"sfl1={st['sfl1_resolved']}/{st['sfl1_total']} "
                f"funcs={st['functions_resolved']}/{st['functions_total']} "
                f"globals={st['globals_resolved']}/{st['globals_total']} "
                f"unres={len(doc['unresolved'])} "
                f"layout=(slots={lay['input_value_slots']},scenes={lay['scene_count']},"
                f"mtrinfo={lay['mtrinfo_size_bytes']}B,gps=+0x{lay['hdlmfd_curr_gps_offset']:x})"
            )

    if args.input is not None:
        sigs = load_signatures()
        doc = resolve_app_image(args.input.read_bytes(), sigs)
        rendered = format_target_toml(doc)
        if args.output is not None:
            args.output.parent.mkdir(parents=True, exist_ok=True)
            args.output.write_text(rendered, encoding="utf-8")
            print(f"wrote {args.output}")
        else:
            sys.stdout.write(rendered)

    if args.check:
        ok, errors = check_all_tracked_targets()
        if not ok:
            for err in errors:
                print(f"FAIL: {err}", file=sys.stderr)
            return 1
        print(f"status=PASS checked={len(list(TARGETS_DIR.glob('*.toml')))} target_maps")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
