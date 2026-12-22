"""Minimal Vulture whitelist for pytest hooks, ctypes/ZipInfo attributes, TypedDict keys, and public ABI symbols."""

from __future__ import annotations

import zipfile

from tools._app_console_serial_adapter.wire import ConsoleResponseFrameBuffer
from tools._app_mfd_stage1.runtime import Stage1RuntimeModel
from tools._bench_can_trc_player.pcan import TPCANMsg
from tools._mfd_config.types import CompiledMfdConfig
from tools._qemu_sh4_execution.mfm1_models import Mfm1Case
from tools.app_mfd_ecu_control import (
    OP_AUTOSTART,
    OP_LAUNCH_RPM_ADJ,
    OP_MAP_SELECT,
    OP_ROTATIONAL_IDLE,
    OP_START,
    OP_STOP,
    OP_WATCH_CLEAR,
)
from tools.app_mfd_monitor import EXPECTED_MFD_MON_SHA256
from tools.app_mfd_phase_c import (
    INDEX_TABLE_CAVE_START_VA,
    PHASE_C_STATE_SIZE,
    PHASE_C_VERSION,
)
from tools.app_mfd_ui import EXPECTED_MFD_UI_SHA256
from tools.app_usb_console_runtime_contracts import (
    USB_CDC_CALL_MGMT_DESC_ADDR,
    USB_CDC_HEADER_DESC_ADDR,
    USB_CDC_UNION_DESC_ADDR,
)
from tools.carplay_protocol import KEY_DPAD_CODES
from tools.pytest_timeout_guard import (
    pytest_addoption,
    pytest_collection_modifyitems,
    pytest_configure,
    pytest_runtest_call,
    pytest_runtest_protocol,
    pytest_unconfigure,
)

# Reference real hooks, methods, ctypes fields, dataclass fields, and ABI constants.
_REAL_SYMBOLS: tuple[object, ...] = (
    # Pytest plugin hooks (registered via addopts -p tools.pytest_timeout_guard).
    pytest_addoption,
    pytest_collection_modifyitems,
    pytest_configure,
    pytest_runtest_call,
    pytest_runtest_protocol,
    pytest_unconfigure,
    # Public runtime/wire methods and stdlib/ctypes attributes.
    ConsoleResponseFrameBuffer.feed_memory,
    TPCANMsg.ID,
    TPCANMsg.MSGTYPE,
    TPCANMsg.LEN,
    zipfile.ZipInfo.compress_type,
    Stage1RuntimeModel.load_count,
    Stage1RuntimeModel.reject_count,
    CompiledMfdConfig.ui_sids,
    Mfm1Case.expected_candidate_state,
    # Exported hardware/protocol ABI constants.
    OP_START,
    OP_STOP,
    OP_AUTOSTART,
    OP_WATCH_CLEAR,
    OP_MAP_SELECT,
    OP_LAUNCH_RPM_ADJ,
    OP_ROTATIONAL_IDLE,
    EXPECTED_MFD_MON_SHA256,
    INDEX_TABLE_CAVE_START_VA,
    PHASE_C_VERSION,
    PHASE_C_STATE_SIZE,
    EXPECTED_MFD_UI_SHA256,
    USB_CDC_HEADER_DESC_ADDR,
    USB_CDC_UNION_DESC_ADDR,
    USB_CDC_CALL_MGMT_DESC_ADDR,
    KEY_DPAD_CODES,
)


def _firmware_typeddict_keys_a(
    *,
    code_file_offset: object = None,
    identifier_file_offset: object = None,
    identifier_value: object = None,
    consumed_size_bytes: object = None,
    code_sha256: object = None,
) -> tuple[object, ...]:
    return (
        code_file_offset,
        identifier_file_offset,
        identifier_value,
        consumed_size_bytes,
        code_sha256,
    )


def _firmware_typeddict_keys_b(
    *,
    pointer_literal_offsets: object = None,
    semantic_class: object = None,
    direct_observation: object = None,
    compatibility_boundary: object = None,
    runtime_consumers: object = None,
) -> tuple[object, ...]:
    return (
        pointer_literal_offsets,
        semantic_class,
        direct_observation,
        compatibility_boundary,
        runtime_consumers,
    )


def _summary_typeddict_keys(
    *,
    min_headroom: object = None,
    memgraph_version: object = None,
    locked_programs: object = None,
    mfd_abi: object = None,
) -> tuple[object, ...]:
    return (min_headroom, memgraph_version, locked_programs, mfd_abi)


__all__ = [
    "_REAL_SYMBOLS",
    "_firmware_typeddict_keys_a",
    "_firmware_typeddict_keys_b",
    "_summary_typeddict_keys",
]
