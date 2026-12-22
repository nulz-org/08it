"""Pure state-machine, event-routing, and policy models for SYS_Load, SYS_ctrl, and PLD."""

from __future__ import annotations

from typing import TYPE_CHECKING, Any

from tools.app_image import (
    AppImageError,
)

from .constants import (
    BOOT_MODE_MAP,
    DATA_VOLUME_SLOT_NAMES,
    DRIVE_INFO_RECOGNITION_STATUS_NAMES,
    DVD_MECHANISM_EVENT_COUNT,
    DVD_MECHANISM_TRANSITION_STATE_COUNT,
    MASK32,
    SH4_PHYSICAL_MASK,
    USB_ACCEPTED_MEDIA_TYPES,
    USB_CANONICAL_READY_STATUS,
    ZZATTRIB_SAFE_MARKER,
    ZZATTRIB_SORT_VALUES,
)
from .tables_pld_components import PLD_MISSING_SOURCE_POLICIES
from .tables_pld_sequences import (
    PLD_FLASH_MODE_SEQUENCES,
    PLD_MAIN_MODE_SEQUENCES,
    PLD_NAVI_MODE_SEQUENCES,
)
from .tables_pld_states import PLD_STATES
from .tables_reboot import (
    SYSTEM_CTRL_POWER_LOW2_HANDLERS,
    SYSTEM_CTRL_POWER_LOW3_HANDLERS,
    SYSTEM_CTRL_POWER_LOW4_HANDLERS,
)

if TYPE_CHECKING:
    from .specs import (
        PldMissingSourcePolicySpec,
        PldModeSequenceSpec,
    )


def pldck_device_to_object(device_number: int) -> int | None:
    return {1: 6, 2: 5}.get(device_number)


def pld_object_backend_index(device_number: int) -> int | None:
    return {6: 0, 5: 1, 1: 2}.get(device_number)


def data_volume_slot_name(slot: int) -> str | None:
    return DATA_VOLUME_SLOT_NAMES.get(slot)


def drive_info_recognition_status_name(status: int) -> str | None:
    return DRIVE_INFO_RECOGNITION_STATUS_NAMES.get(status)


def drive_info_change_mask_statuses(mask: int) -> list[tuple[int, str]]:
    known_mask = sum(DRIVE_INFO_RECOGNITION_STATUS_NAMES)
    if mask < 0 or mask > 0xFF or mask & ~known_mask:
        raise AppImageError(f"unsupported DriveInfo change mask: 0x{mask:x}")
    return [
        (value, name)
        for value, name in DRIVE_INFO_RECOGNITION_STATUS_NAMES.items()
        if mask & value
    ]


def stock_usb_media_eligible(recognition_status: int, media_type: int) -> bool:
    return (recognition_status & USB_CANONICAL_READY_STATUS) != 0 and (
        media_type in USB_ACCEPTED_MEDIA_TYPES
    )


def dvd_mechanism_handler_occurrences(
    matrix: bytes,
    handler_pool_index: int,
) -> list[tuple[int, int]]:
    expected_size = DVD_MECHANISM_TRANSITION_STATE_COUNT * DVD_MECHANISM_EVENT_COUNT
    if len(matrix) != expected_size:
        raise AppImageError(
            f"DVD mechanism transition matrix must be exactly {expected_size} bytes"
        )
    if not 0 <= handler_pool_index <= 0xFF:
        raise AppImageError(
            f"invalid DVD mechanism handler-pool index: {handler_pool_index}"
        )
    return [
        (state, event_index)
        for state in range(DVD_MECHANISM_TRANSITION_STATE_COUNT)
        for event_index in range(DVD_MECHANISM_EVENT_COUNT)
        if matrix[state * DVD_MECHANISM_EVENT_COUNT + event_index] == handler_pool_index
    ]


def sys_load_event_index(message_type: int, subtype: int) -> int | None:
    if message_type == 0x007D:
        return {
            0: 6,
            1: 7,
            2: 2,
            3: 3,
            4: 10,
            5: 12,
            6: 13,
            7: 14,
            8: 15,
        }.get(subtype)
    if message_type == 0x07D0:
        return 1 if subtype == 1 else None
    if message_type == 0x00A0:
        return 16 if subtype == 0x14 else None
    return {
        0x00A3: 4,
        0x00A4: 5,
        0x00A5: 11,
        0x00CD: 8,
        0x008E: 9,
    }.get(message_type)


def sys_ctrl_event_index(
    message_type: int,
    subtype: int = 0,
    payload_signature: int | None = None,
) -> int | None:
    direct_events = {
        0x7595: 1,
        0x0091: 2,
        0x0064: 6,
        0x008D: 7,
    }
    if message_type in direct_events:
        return direct_events[message_type]
    if message_type == 0x00A0:
        return {0x0D: 3, 0x0A: 5}.get(subtype)
    if message_type == 0x00A1:
        return 4 if payload_signature == 0x00010000 else None
    return None


def system_ctrl_power_handler_address(low_state: int, event_index: int) -> int | None:
    tables = {
        2: SYSTEM_CTRL_POWER_LOW2_HANDLERS.values,
        3: SYSTEM_CTRL_POWER_LOW3_HANDLERS.values,
        4: SYSTEM_CTRL_POWER_LOW4_HANDLERS.values,
    }
    handlers = tables.get(low_state)
    if handlers is None or not 0 <= event_index < len(handlers):
        return None
    return handlers[event_index]


def system_power_reboot_path(
    *,
    caller_allowed: bool,
    group1_pending: bool,
    group2_pending: bool,
    stage3_request_sent: bool,
    terminal_event: str | None,
) -> dict[str, Any]:
    if terminal_event not in (None, "ack", "timeout"):
        raise AppImageError(f"unsupported SYS power terminal event: {terminal_event}")
    if not caller_allowed:
        return {
            "result": "rejected",
            "stored_low_state": None,
            "finalizer_reached": False,
        }
    if group1_pending or group2_pending:
        return {
            "result": "precondition_pending",
            "stored_low_state": 4,
            "finalizer_reached": False,
        }
    if not stage3_request_sent:
        return {
            "result": "direct_finalizer",
            "stored_low_state": 4,
            "finalizer_reached": True,
        }
    if terminal_event is None:
        return {
            "result": "wait_for_stage3_terminal_event",
            "stored_low_state": 4,
            "finalizer_reached": False,
        }
    return {
        "result": f"{terminal_event}_to_low2_entry_finalizer",
        "stored_low_state": 2,
        "finalizer_reached": True,
    }


def sh4_physical_address(address: int) -> int:
    if not 0 <= address <= MASK32:
        raise AppImageError("SH-4 address must fit in 32 bits")
    return address & SH4_PHYSICAL_MASK


def sys_load_normal_media_action(media_event_code: int, validator_result: int) -> str:
    if media_event_code == 2 and validator_result == 1:
        return "select_dvd_and_enter_file_reading"
    return "stay"


def sys_load_recovery_class(
    *,
    loading_journal_open: bool,
    dvd_mechanism_directory_open: bool,
    boot_image_open: bool,
    ecu_directory_open: bool,
) -> int:
    if loading_journal_open:
        return 1 if dvd_mechanism_directory_open else 2
    if boot_image_open or ecu_directory_open:
        return 3
    return 0


def sys_load_safe_backup_next_state(source_object: int, load_mode: int) -> int:
    if source_object == 7 or not 0 <= load_mode <= 13:
        return 19
    if load_mode in (0, 1):
        return 20
    if load_mode in (3, 6, 7, 8, 9, 10):
        return 11
    return 19


def sys_load_zzattrib_stored_value(
    file_reading_state: int,
    payload_first_u16: int,
) -> int:
    if not 0 <= payload_first_u16 <= 0xFFFF:
        raise AppImageError("ZZATTRIB first field must fit in 16 bits")
    if file_reading_state == 3:
        return payload_first_u16
    if file_reading_state == 20:
        return ZZATTRIB_SAFE_MARKER
    raise AppImageError("ZZATTRIB callback is not bound to this SYS_Load state")


def zzattrib_candidate_order_action(first_word: int, record_count: int) -> str:
    if not 0 <= first_word <= 0xFFFF:
        raise AppImageError("ZZATTRIB first field must fit in 16 bits")
    if record_count < 0:
        raise AppImageError("APP candidate record count must not be negative")
    if record_count == 0:
        return "no_candidates"
    if first_word in ZZATTRIB_SORT_VALUES:
        return "sort_ver_text_descending"
    return "preserve_directory_scan_order"


def pld_load_mode_for_sys_load_mode(sys_load_mode: int) -> int:
    if sys_load_mode in (0, 1):
        return 0
    return {
        2: 1,
        3: 3,
        4: 4,
        11: 5,
    }.get(sys_load_mode, 6)


def pld_component_result_action(load_mode: int, result_code: int) -> str:
    if not 0 <= load_mode <= 6:
        raise AppImageError(f"unsupported PLD load mode: {load_mode}")
    if not 0 <= result_code <= MASK32:
        raise AppImageError(f"unsupported PLD component result: {result_code}")
    if result_code == 0:
        return "ok"
    if result_code == 8 and load_mode != 5:
        return "skip"
    return "error"


def pld_app_dsp_xtp_missing_result(component_id: int) -> int:
    if component_id not in (6, 7, 8):
        raise AppImageError(f"unsupported staged component id: {component_id}")
    return pld_component_missing_result(component_id)


def pld_component_missing_policy(component_id: int) -> PldMissingSourcePolicySpec:
    for policy in PLD_MISSING_SOURCE_POLICIES:
        if policy.component_id == component_id:
            return policy
    raise AppImageError(f"unclassified PLD component id: {component_id}")


def pld_component_missing_result(component_id: int) -> int:
    return pld_component_missing_policy(component_id).missing_result_code


def pld_component_selected_modes(component_id: int) -> tuple[int, ...]:
    if not any(state.component_id == component_id for state in PLD_STATES):
        raise AppImageError(f"unknown PLD component id: {component_id}")
    selected = []
    for mode in range(len(PLD_MAIN_MODE_SEQUENCES)):
        state_ids = pld_expanded_state_ids(mode)
        if any(
            PLD_STATES[state_id].component_id == component_id for state_id in state_ids
        ):
            selected.append(mode)
    return tuple(selected)


def pld_component_missing_action(component_id: int, load_mode: int) -> str:
    selected_modes = pld_component_selected_modes(component_id)
    if load_mode not in selected_modes:
        raise AppImageError(
            f"PLD component {component_id} is not selected in load mode {load_mode}"
        )
    return pld_component_result_action(
        load_mode,
        pld_component_missing_result(component_id),
    )


def pld_mode_sequence_state_ids(
    mode_sequences: tuple[PldModeSequenceSpec, ...],
    mode: int,
) -> tuple[int, ...]:
    if not 0 <= mode < len(mode_sequences) or mode_sequences[mode].mode != mode:
        raise AppImageError(f"unsupported PLD sequence mode: {mode}")
    sequence = mode_sequences[mode].sequence
    if sequence is None:
        return ()
    if len(sequence.values) % 2 != 0:
        raise AppImageError(f"odd PLD sequence table: {sequence.identifier}")
    return sequence.values[::2]


def pld_expanded_state_ids(mode: int) -> tuple[int, ...]:
    expanded = []
    for state_id in pld_mode_sequence_state_ids(PLD_MAIN_MODE_SEQUENCES, mode):
        if state_id == 4:
            expanded.extend(pld_mode_sequence_state_ids(PLD_FLASH_MODE_SEQUENCES, mode))
        elif state_id == 9:
            expanded.extend(pld_mode_sequence_state_ids(PLD_NAVI_MODE_SEQUENCES, mode))
        else:
            expanded.append(state_id)
    return tuple(expanded)


def sys_load_loading_result_action(load_mode: int) -> str:
    if 11 <= load_mode <= 13:
        return "notify_requester_and_enter_normal"
    return "enter_loading_complete"


def sys_load_loading_result_eject_action(
    load_mode: int,
    attribute_value: int,
    source_object: int,
) -> str:
    if 11 <= load_mode <= 13:
        return "no_eject"
    if attribute_value == ZZATTRIB_SAFE_MARKER and source_object == 6:
        return "request_disc_eject"
    return "no_eject"


def sys_load_completion_media_action(source_object: int, media_status: int) -> str:
    if source_object != 6:
        return "stay"
    if media_status == 0x10:
        return "request_system_reboot"
    if media_status == 0x20:
        return "request_disc_eject"
    return "stay"


def sys_load_loading_complete_action(
    load_mode: int,
    selected_component_index: int,
    event_index: int,
) -> str:
    if event_index not in (7, 16):
        return "not_handled"
    if 2 <= load_mode <= 4:
        if selected_component_index == 0:
            return "request_system_reboot"
        return "stay"
    if 6 <= load_mode <= 10:
        return "enter_upload_complete_wait"
    return "stay"


def sys_load_upload_complete_action(event_index: int) -> str:
    if event_index == 13:
        return "request_system_reboot"
    return "not_handled"


def decode_boot_mode(raw_word: int) -> dict[str, int]:
    if not 0 <= raw_word <= 0xFFFF:
        raise AppImageError("boot-mode register value must fit in 16 bits")
    masked = (~raw_word) & 0x38
    mode, code = BOOT_MODE_MAP[masked]
    return {
        "raw_word": raw_word,
        "masked_value": masked,
        "mode": mode,
        "code": code,
    }
