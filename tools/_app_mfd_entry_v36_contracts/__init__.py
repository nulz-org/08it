"""Internal modules for V36 MFD entry and hardware contract verification."""

from __future__ import annotations

from tools._app_mfd_entry_v36_contracts.common import (
    BASE_ADDRESS,
    FEATURE_GATE_CASE_DESCRIPTIONS,
    MFD_CODE_RANGE,
    MFD_MODULE_RANGE,
    MFD_SHEET_GLOBAL_VA,
    ROOT,
    SCHEMA_VERSION,
    SIGNAL_NAMES,
    TARGET_EVENT_FUNCTION,
    TARGET_KEY_NO_FUNCTION,
    cstr,
    find_aligned_u32,
    i16,
    i32,
    sha256_bytes,
    u8,
    u16,
    u32,
    verify_regions,
)
from tools._app_mfd_entry_v36_contracts.entry_hdm import (
    analyze_hdlmfd_and_syscnf,
    analyze_mfd_entry_and_hdm,
)
from tools._app_mfd_entry_v36_contracts.switches import analyze_switch_tables
from tools._app_mfd_entry_v36_contracts.v36_hardware import (
    analyze_v36_hardware_subsystems,
)

__all__ = [
    "BASE_ADDRESS",
    "FEATURE_GATE_CASE_DESCRIPTIONS",
    "MFD_CODE_RANGE",
    "MFD_MODULE_RANGE",
    "MFD_SHEET_GLOBAL_VA",
    "ROOT",
    "SCHEMA_VERSION",
    "SIGNAL_NAMES",
    "TARGET_EVENT_FUNCTION",
    "TARGET_KEY_NO_FUNCTION",
    "analyze_hdlmfd_and_syscnf",
    "analyze_mfd_entry_and_hdm",
    "analyze_switch_tables",
    "analyze_v36_hardware_subsystems",
    "cstr",
    "find_aligned_u32",
    "i16",
    "i32",
    "sha256_bytes",
    "u8",
    "u16",
    "u32",
    "verify_regions",
]
