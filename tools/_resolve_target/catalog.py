"""Canonical X2J92044 symbol catalog, disambiguation rules, and target metadata."""

from __future__ import annotations

from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[2]
TARGETS_DIR = ROOT / "defs" / "targets"
SIGNATURES_PATH = TARGETS_DIR / "signatures.json"
FIRMWARE_IMAGES_PATH = ROOT / "defs" / "firmware-images.toml"

RUNTIME_BASE = 0x08002000
SCHEMA_VERSION = 1
MASK32 = 0xFFFFFFFF

X2J92044_SHA256 = "b5c3613aa2a06a81a447097b11d0b39af3c20291c1b471f34e9c23b9732504a6"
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
    "open": {
        "kind": "caller_lit",
        "callers": [("USBF_cdcOpenTty", 0x120), ("MGR_Can_Regist", 0x220)],
    },
    "read": {"kind": "caller_lit", "callers": [("MGR_Can_Read", 0x80)]},
    "write": {"kind": "caller_lit", "callers": [("MGR_Can_write", 0x90)]},
    "ioctl": {
        "kind": "caller_lit",
        "callers": [("USBF_cdcOpenTty", 0x120), ("MGR_Can_Regist", 0x220)],
    },
    # Core OS / USB / SYS_Load disambiguation
    "bzero": {
        "kind": "caller_lit",
        "callers": [("SYS_requestSystemReboot", 0xA0), ("f_HDLMFD_Task", 0x240)],
    },
    "tickGet": {
        "kind": "caller_lit",
        "callers": [
            ("USB_Mgr_onMediaInsert", 0x180),
            ("MFD_HMI_periodicUpdateHandler", 0x300),
        ],
    },
    "USB2_Mgr_warning": {
        "kind": "caller_lit_nth",
        "caller": "USB_Mgr_onMediaInsert",
        "scan_size": 0x300,
        "nth": 1,
    },
    "SYS_Load_setObj": {
        "kind": "near_anchor",
        "anchor": "SYS_Load_transition",
        "min_delta": -0x400,
        "max_delta": -0x20,
    },
    # HDLMFD disambiguation & derivation
    "HDLMFD_WorkerDispatch": {
        "kind": "caller_lit",
        "callers": [("f_HDLMFD_Task", 0x600)],
    },
    "HDLMFD_Update20ms": {
        "kind": "fixed_offset",
        "anchor": "HDLMFD_WorkerDispatch",
        "offset": 0x18,
        "verify_prologue": "862f962fa62fb62f",
    },
    "HDLMFD_VcanCallback": {
        "kind": "caller_lit_text",
        "caller": "HDLMFD_VcanInit",
        "scan_size": 0x260,
        "match_min_va_delta": -0x2000,
        "match_max_va_delta": -0x100,
        "prologue": "862f962fa62fb62f",
        "nth": 1,
    },
    "HDLMFD_File_readFixedRecord": {
        "kind": "caller_lit_text",
        "caller": "HDLMFD_File_handleRead",
        "scan_size": 0x300,
        "match_min_va_delta": 0x1000,
        "match_max_va_delta": 0x5000,
        "prologue": "862f962fa62fb62f",
        "nth": 3,
    },
    # MFD_HMI disambiguation & derivation
    "HMI_restoreMeterInfo": {
        "kind": "next_func_after",
        "anchor": "HMI_saveMeterInfo",
        "min_delta": 0x40,
        "max_delta": 0x120,
        "prologue": "862f962fa62fe62f",
    },
    "MFD_HMI_setScene": {
        "kind": "caller_lit_text",
        "caller": "HMI_restoreMeterInfo",
        "scan_size": 0xA0,
        "match_min_va_delta": -0x1000,
        "match_max_va_delta": -0x400,
    },
    "MFD_HMI_initDefaultLayouts": {
        "kind": "from_palette_xref_init",
        "anchor": "HMI_restoreMeterInfo",
    },
    "MFD_HMI_getContentUpdatePeriod": {
        "kind": "caller_lit_text",
        "caller": "MFD_HMI_periodicUpdateHandler",
        "scan_size": 0x300,
        "match_min_va_delta": 0x2000,
        "match_max_va_delta": 0x5000,
        "near_before": ("HMI_saveMeterInfo", 0x100),
    },
    "MFD_HMI_getCurrentScene": {
        "kind": "near_anchor_nth",
        "anchor": "MFD_HMI_refreshMeter",
        "min_delta": -0x180,
        "max_delta": -0x10,
        "nth": 0,
    },
    "MFD_HMI_getCurrentSlot": {
        "kind": "near_anchor_nth",
        "anchor": "MFD_HMI_refreshMeter",
        "min_delta": -0x180,
        "max_delta": -0x10,
        "nth": 1,
    },
    "MFD_HMI_pickerInit": {
        "kind": "func_calling_both",
        "callee_a": "MFD_HMI_getCurrentScene",
        "callee_b": "MFD_HMI_getCurrentSlot",
        "min_delta_from_a": -0x800,
        "max_delta_from_a": -0x100,
    },
    "MFD_HMI_setLapLogSw": {
        "kind": "caller_lit",
        "callers": [
            ("Nismo_toggle_handler", 0xE0),
            ("MFD_FooterMenu_toggleLapLogSw", 0x120),
        ],
    },
    "MFD_HMI_getLapLogSw": {
        "kind": "caller_lit",
        "callers": [
            ("HMI_saveMeterInfo", 0x70),
            ("MFD_FooterMenu_toggleLapLogSw", 0x120),
        ],
    },
    "MFD_HMI_setNismoMode": {
        "kind": "caller_lit",
        "callers": [("Nismo_toggle_handler", 0xE0), ("HMI_restoreMeterInfo", 0xA0)],
    },
    "MFD_HMI_layer1Dispatch": {
        "kind": "vtable_between",
        "first": "MFD_HMI_layer0Dispatch",
        "third": "MFD_HMI_layer2Dispatch",
    },
    "MFD_HMI_drawImage": {
        "kind": "caller_lit",
        "callers": [
            ("MFD_HMI_layer2Dispatch", 0x600),
            ("MFD_HMI_layer1Dispatch", 0x400),
        ],
    },
    # HMI_Sw / HMS disambiguation
    "HMI_Sw_InfoRpt": {
        "kind": "string_xref_func",
        "needle": "[HMI_Sw_InfoRpt] HMI_sw_unitid.csw = 0x%x\n",
        "min_anchor": "HMI_Sw_dispatchWithRemap",
        "max_anchor": "HMI_Sw_checkConsoleMode",
    },
    "HMS_beep": {
        "kind": "caller_lit",
        "callers": [
            ("MFD_FooterMenu_toggleLapLogSw", 0x120),
            ("HMI_Sw_consoleCmd", 0x200),
        ],
    },
    "HMS_getFocus": {
        "kind": "near_anchor",
        "anchor": "HMS_setFocus",
        "min_delta": -0x380,
        "max_delta": -0x240,
    },
    "HMS_findWidgetById": {
        "kind": "caller_lit",
        "callers": [("Nismo_toggle_handler", 0xE0), ("MFD_HMI_refreshMeter", 0x300)],
    },
    "HMS_getActiveScreen": {
        "kind": "caller_lit_nth",
        "caller": "MFD_HMI_setScene",
        "scan_size": 0x40,
        "nth": 0,
    },
    "HMS_getNextScreenInfo": {
        "kind": "near_anchor_nth",
        "anchor": "HMS_getActiveScreen",
        "min_delta": 0x40,
        "max_delta": 0x200,
        "nth": 2,
    },
    "HMS_List_setSelected": {
        "kind": "caller_lit",
        "callers": [("MFD_FooterMenu_toggleLapLogSw", 0x120)],
    },
    "HMS_List_setCheck": {
        "kind": "caller_lit",
        "callers": [("MFD_FooterMenu_toggleLapLogSw", 0x120)],
    },
    "HMS_List_getItemUid": {
        "kind": "caller_lit",
        "callers": [
            ("MFD_FooterMenu_toggleLapLogSw", 0x120),
            ("MFD_HMI_refreshMeter", 0x300),
        ],
    },
}

# Global/table/string derivation rules (100% deterministic from resolved anchors)
GLOBAL_RULES: dict[str, dict[str, Any]] = {
    "INPUT_VALUE_TABLE": {
        "kind": "anchor_lit",
        "anchor": "MFD_HMI_retrieveMetric",
        "scan_size": 0x200,
        "section": "data",
        "nth": 0,
    },
    "UI_STRING_TABLE": {
        "kind": "lang_table_first_ptr",
        "anchor": "HMI_LANG_selectLanguage",
    },
    "HDLMFD_CURR": {
        "kind": "anchor_lit",
        "anchor": "HDLMFD_BuildTimeRecord",
        "scan_size": 0x80,
        "section": "bss",
        "nth": 0,
    },
    "palette_table": {
        "kind": "anchor_lit",
        "anchor": "HMI_restoreMeterInfo",
        "scan_size": 0x60,
        "section": "bss",
        "nth": 1,
    },
    "MTRINFO": {
        "kind": "anchor_lit",
        "anchor": "HMI_saveMeterInfo",
        "scan_size": 0x60,
        "section": "bss",
        "nth": 0,
    },
    "editable_table": {
        "kind": "anchor_lit",
        "anchor": "MFD_HMI_getCurrentScene",
        "scan_size": 0x20,
        "section": "data",
        "nth": 0,
        "offset": 0x0A,
    },
    "Nismo": {
        "kind": "anchor_lit",
        "anchor": "MFD_HMI_setNismoMode",
        "scan_size": 0x30,
        "section": "data",
        "nth": 0,
    },
    "LapLogSw": {
        "kind": "anchor_lit",
        "anchor": "MFD_HMI_getLapLogSw",
        "scan_size": 0x20,
        "section": "data",
        "nth": 0,
    },
    "cur_scene": {
        "kind": "anchor_lit",
        "anchor": "MFD_HMI_setScene",
        "scan_size": 0x80,
        "section": "data",
        "nth": 0,
    },
    "restore_done_flag": {
        "kind": "anchor_lit",
        "anchor": "HMI_saveMeterInfo",
        "scan_size": 0x40,
        "section": "data",
        "nth": 0,
    },
    "HMI_sw_unitid": {
        "kind": "anchor_lit",
        "anchor": "HMI_Sw_unitid_cmd",
        "scan_size": 0xC0,
        "section": "data",
        "nth": 0,
    },
    "IOM_Stg_table": {
        "kind": "anchor_lit",
        "anchor": "IOM_Stg_lookupDevice",
        "scan_size": 0x60,
        "section": "bss",
        "nth": 0,
    },
    "SYS_ctrl_taskId": {
        "kind": "anchor_lit",
        "anchor": "SYS_requestSystemReboot",
        "scan_size": 0x80,
        "section": "bss",
        "nth": 1,
    },
    "reboot_cb_ptr": {
        "kind": "anchor_lit",
        "anchor": "SYS_requestSystemReboot",
        "scan_size": 0x80,
        "section": "bss",
        "nth": 0,
    },
    "SYS_Load_state": {
        "kind": "anchor_lit",
        "anchor": "SYS_Load_transition",
        "scan_size": 0x80,
        "section": "bss",
        "nth": 0,
        "offset": 0x04,
    },
    "SYS_Load_obj": {
        "kind": "anchor_lit",
        "anchor": "SYS_Load_transition",
        "scan_size": 0x80,
        "section": "bss",
        "nth": 0,
        "offset": 0x0C,
    },
    "USBF_cdc_started": {
        "kind": "anchor_lit",
        "anchor": "USBF_startDebugConsole",
        "scan_size": 0x40,
        "section": "data",
        "nth": 0,
    },
    "HDLMFD_File_taskId": {
        "kind": "anchor_lit",
        "anchor": "HDLMFD_FTaskErrAnsLapLog",
        "scan_size": 0x200,
        "section": "bss",
        "nth": 1,
    },
    "fmt_stars": {"kind": "string_exact", "needle_hex": "2a2a2a00256400", "offset": 0},
    "fmt_pct_d": {"kind": "string_exact", "needle_hex": "2a2a2a00256400", "offset": 4},
}
