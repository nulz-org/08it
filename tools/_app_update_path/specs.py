"""Frozen specification dataclasses for 08IT app update-path verification."""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class RegionSpec:
    identifier: str
    address: int
    size_bytes: int
    sha256: str


@dataclass(frozen=True)
class StringSpec:
    identifier: str
    category: str
    offset: int
    text: str


@dataclass(frozen=True)
class TaskSpec:
    name: str
    record_offset: int
    name_address: int
    control_address: int
    entry_address: int


@dataclass(frozen=True)
class InstalledFileSpec:
    logical_path: str
    relative_to_family: str


@dataclass(frozen=True)
class LiteralSpec:
    identifier: str
    address: int
    width: int
    expected: int


@dataclass(frozen=True)
class U32TableSpec:
    identifier: str
    address: int
    values: tuple[int, ...]


@dataclass(frozen=True)
class PldStateSpec:
    state_id: int
    identifier: str
    component_id: int | None
    role: str
    name_address: int
    name: str


@dataclass(frozen=True)
class PldModeSequenceSpec:
    mode: int
    sequence: U32TableSpec | None


@dataclass(frozen=True)
class PldMissingSourcePolicySpec:
    component_id: int
    identifier: str
    state_table: U32TableSpec
    source_region_id: str
    source_handler_address: int
    missing_result_code: int
    missing_next_substate: int
    missing_condition: str
    support_region_ids: tuple[str, ...] = ()


@dataclass(frozen=True)
class PldSourceFailureOutcomeSpec:
    component_id: int
    identifier: str
    source_handler_address: int
    condition: str
    result_code: int
    next_substate: int


@dataclass(frozen=True)
class PldControlComponentSpec:
    component_id: int
    identifier: str
    state_table: U32TableSpec
    entry_region_id: str
    entry_handler_address: int
    role: str


@dataclass(frozen=True)
class PldPathSelectorSpec:
    selector: int
    identifier: str
    case_address: int
    segments: tuple[str, ...]


@dataclass(frozen=True)
class PldPeripheralComponentSpec:
    component_id: int
    identifier: str
    path_selector: int
    constructor_region_id: str
    validator_region_id: str
    selector_byte: int
    protocol_selector: int | None
    preconditions: tuple[str, ...]
    version_policy: str
    version_gate_region_id: str | None = None


@dataclass(frozen=True)
class DeviceTransitionSpec:
    identifier: str
    call_address: int
    target_literal_address: int
    target_address: int
    selected_device: int
    selector_addresses: tuple[int, ...]


@dataclass(frozen=True)
class LoadingJournalStatusFieldSpec:
    identifier: str
    component_ids: tuple[int, ...]
    offset: int


@dataclass(frozen=True)
class StagedComponentSpec:
    identifier: str
    component_id: int
    directory: str
    active: str
    backup: str
    temporary: str


@dataclass(frozen=True)
class StagedOperationSpec:
    identifier: str
    operation: str
    source: str | None
    destination: str | None
    checksum_after_copy: bool
    error_propagated: bool


@dataclass(frozen=True)
class PldSourceBridgeComponentSpec:
    identifier: str
    state_id: int
    component_id: int
    source_kind: str
    source_directory: str | None
    destination_selector: int


@dataclass(frozen=True)
class PldFlashBridgeComponentSpec:
    identifier: str
    state_id: int
    component_id: int
    event_table: U32TableSpec
    state_table: U32TableSpec
    source_kind: str
    source_family_domain: str
    source_segments: tuple[str, ...]
    source_storage_selector: int | None
