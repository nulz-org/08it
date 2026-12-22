"""Full APP RAM-module analysis and JSON report generation."""

from __future__ import annotations

from typing import TYPE_CHECKING

from tools._app_mfd_ram_module.specs import (
    CONTROL_BLOCK_ADDRESS,
    MASK32,
    ORIGINAL_POOL_BOUNDARY,
    RESERVED_POOL_BOUNDARY,
    REVIEWED_INSTRUCTIONS,
    REVIEWED_LITERALS,
    REVIEWED_REGIONS,
    REVIEWED_STRINGS,
    SCHEMA_VERSION,
    STAGE0_HOOKS,
    STAGE1_BUFFER_ADDRESS,
    STAGE1_BUFFER_CAPACITY,
    STAGE1_ENTRY_ADDRESS,
    STAGE1_HEADER_SIZE,
    STAGE1_MAGIC_BYTES,
    STAGE1_MAX_FILE_SIZE,
    STAGE1_MIN_FILE_SIZE,
    STAGE1_PATH,
    TARGET_APP_SHA256,
)
from tools._app_mfd_ram_module.verify import (
    compose_candidate,
    end_around_word_sum,
    verify_c_string,
    verify_hook,
    verify_instruction,
    verify_literal,
    verify_nop_inventory,
    verify_pool_boundary_occurrences,
    verify_region,
    verify_stage0_inputs,
)
from tools.app_image import (
    DEFAULT_MANIFEST_PATH,
    AddressMap,
    AppImageError,
    hex32,
    hex_offset,
    read_u32,
    verify_input,
)

if TYPE_CHECKING:
    from pathlib import Path


def _stage1_container_section() -> dict[str, object]:
    return {
        "path": STAGE1_PATH,
        "fixed_buffer": hex32(STAGE1_BUFFER_ADDRESS),
        "fixed_entry": hex32(STAGE1_ENTRY_ADDRESS),
        "buffer_capacity_bytes": STAGE1_BUFFER_CAPACITY,
        "maximum_file_size_bytes": STAGE1_MAX_FILE_SIZE,
        "minimum_file_size_bytes": STAGE1_MIN_FILE_SIZE,
        "oversize_rule": (
            "The loader owns 1408 bytes but rejects a read that occupies byte "
            "1408, leaving one in-buffer oversize sentinel."
        ),
        "header": [
            {
                "offset": hex32(0x00),
                "size_bytes": 4,
                "field": "magic",
                "value": STAGE1_MAGIC_BYTES.decode("ascii"),
            },
            {
                "offset": hex32(0x04),
                "size_bytes": 4,
                "field": "total_size",
                "encoding": "little-endian uint32",
            },
            {
                "offset": hex32(0x08),
                "size_bytes": 4,
                "field": "payload_crc32",
                "encoding": "stock CRC-32 over [0x0c,total_size)",
            },
        ],
        "payload_offset": hex32(STAGE1_HEADER_SIZE),
        "payload_entry": (
            "The first payload instruction is the only exported stage-1 entry."
        ),
        "entry_abi": {
            "r4": "event: 0 for the 20 ms worker, 1 for USB ready",
            "r5": f"fixed control block at {hex32(CONTROL_BLOCK_ADDRESS)}",
            "return": "ignored by stage 0",
        },
        "position_independent": True,
        "reload_policy": (
            "Stage 1 is persistent for one boot. A later USB-ready event calls "
            "the existing entry instead of overwriting its fixed buffer."
        ),
    }


def _stock_primitives_section() -> dict[str, object]:
    return {
        "allocation": {
            "malloc": hex32(0x08209608),
            "malloc_abi": "void *OSM_Malloc(uint32_t size_bytes)",
            "free": hex32(0x082096BC),
            "free_abi": "void OSM_Free(void *allocation)",
            "partition_malloc": hex32(0x09342C80),
            "partition_free": hex32(0x09342CA0),
            "ownership": (
                "Stage 0 does not allocate. Persistent stage 1 may use these calls "
                "for double-buffered dynamic modules and must free every rejected "
                "or quiesced allocation."
            ),
        },
        "file_input": {
            "eligibility": hex32(0x08F42CBC),
            "open": hex32(0x0933F560),
            "read": hex32(0x0933FA40),
            "close": hex32(0x0933F940),
            "crc32": hex32(0x0905D4E0),
            "path": STAGE1_PATH,
        },
        "cache_maintenance": {
            "dispatch_table": hex32(0x0A1CD2DC),
            "flush_slot_offset": hex32(0x10),
            "invalidate_slot_offset": hex32(0x14),
            "combined_sync_slot_offset": hex32(0x1C),
            "combined_sync": hex32(0x092E2E40),
            "abi": "int32_t cache_sync(void *address, uint32_t length)",
            "call_order": [
                "dispatch +0x10 with selector 1, address, and length",
                "on success, dispatch +0x14 with selector 0, address, and length",
            ],
            "stock_names": (
                "A graphics caller labels the two public dispatch wrappers as "
                "cache flush and cache invalidate operations."
            ),
            "write_precedent": (
                "The stock dynamic writer stores a word at a computed RAM address, "
                "flushes four bytes, and invokes the combined +0x1c operation."
            ),
            "runtime_boundary": (
                "The sequence establishes the cache-maintenance primitive needed "
                "after loading code. It does not prove that the selected allocation "
                "is executable on target hardware."
            ),
        },
        "bounded_wait": {
            "function": hex32(0x08209D50),
            "abi": "void OSM_TaskDelayMilliseconds(uint32_t milliseconds)",
            "derivation": (
                "The wrapper forwards its input into a conversion with decimal 10 "
                "and passes the converted value to the task-delay primitive."
            ),
        },
    }


def _architecture_and_boundary_sections() -> tuple[
    dict[str, str], dict[str, object], list[str]
]:
    selected_architecture = {
        "persistent_stage_0": (
            "The 384-byte APP cave contains three stock-preserving wrappers, a "
            "MFD-initialization ordering guard, bounded fixed-buffer reader, "
            "MFD1 size and CRC validation, USB recheck, cache synchronization, "
            "and stage-1 dispatch."
        ),
        "persistent_stage_1": (
            "Load at most 1407 bytes from /x/MFD1 into the fixed tail of the 4 KiB "
            "reservation. Keep it resident for the boot so registrations and "
            "callback addresses never point into replaceable memory."
        ),
        "dynamic_module": (
            "Stage 1 owns OSM_Malloc buffers, validates a larger development "
            "module in USB Manager context, and publishes a pending generation."
        ),
        "reload_owner": (
            "The 20 ms worker performs active-module transitions between calls. "
            "Persistent stage-1 callback code blocks new dispatch and accounts "
            "for in-flight callbacks before freeing an old allocation."
        ),
        "registration_limit": (
            "The first implementation keeps one fixed registered CAN identifier set; "
            "changed identifiers remain a restart or separately verified lifecycle."
        ),
    }
    implementation_boundary: dict[str, object] = {
        "established": [
            "the only long aligned SH-4 NOP run in the exact APP",
            "a 382-byte Ghidra-assembled and round-trip-decoded stage-0 fixture",
            "three exact stock-preserving hook replacements",
            "USB file input gated by a ready flag published last by MFD init",
            "first stage-1 call completed before worker-entry publication",
            "a bounded 14..1407-byte MFD1 container with payload CRC-32",
            "a complete candidate APP hash, boundary reservation, and checksum",
            "exact OSM_Malloc and OSM_Free entry points and partition targets",
            "exact cache dispatch initialization and combined synchronization ABI",
            "stock write-then-flush-and-invalidate precedent for a computed RAM address",
            "exact millisecond task-delay wrapper",
            "native USB eligibility, open, read, close, and CRC-32 primitives",
            "complete Ghidra p-code instruction and conditional-outcome coverage",
        ],
        "unresolved": [
            "target proof that the fixed reserved RAM executes SH-4 instructions",
            "target proof of dynamic-module publication and callback quiescence",
            "independent target execution of the separately checked MFDP module",
            "target stack, timing, heap-headroom, and repeated-reload measurements",
            "duplicate-media boot and rollback validation",
        ],
        "deployable": False,
        "source_app_modified": False,
        "physical_media_modified": False,
    }
    interpretation_limits = [
        (
            "The cache operation names are supported by stock diagnostic strings and "
            "call relationships; the exact recovered symbols are unavailable."
        ),
        (
            "Assembly and a write-and-cache-maintenance precedent are necessary but "
            "not sufficient evidence for executing the selected fixed RAM interval."
        ),
        (
            "The descriptor-init wrapper clears the ready flag before changing the "
            "control block and publishes it only after marker, ABI, and entry "
            "initialization. USB-before-MFD-init is rejected without file input, "
            "and the first validated stage-1 call precedes worker-entry publication."
        ),
        (
            "The Ghidra database is used for navigation only. Every durable primitive "
            "and instruction claim in this report is checked against APP bytes."
        ),
        "No source image, physical medium, target hardware, or CAN bus was modified.",
    ]
    return selected_architecture, implementation_boundary, interpretation_limits


def analyze_app(
    app_path: Path,
    manifest_record: dict[str, object],
    stage0_source: Path,
    stage0_blob_path: Path,
    logical_path: str = DEFAULT_MANIFEST_PATH,
) -> tuple[dict[str, object], bytes]:
    data, actual_sha256 = verify_input(app_path, manifest_record)
    if actual_sha256 != TARGET_APP_SHA256:
        raise AppImageError("APP.BIN is not the supported RAM-module target")
    mapping = AddressMap(read_u32(data, 0x10), len(data))

    regions = [verify_region(data, mapping, spec) for spec in REVIEWED_REGIONS]
    literals = [verify_literal(data, mapping, spec) for spec in REVIEWED_LITERALS]
    instructions = [
        verify_instruction(data, mapping, spec) for spec in REVIEWED_INSTRUCTIONS
    ]
    strings = [verify_c_string(data, mapping, spec) for spec in REVIEWED_STRINGS]
    nop_inventory = verify_nop_inventory(data, mapping)
    stage0_blob, stage0_record = verify_stage0_inputs(
        stage0_source,
        stage0_blob_path,
    )
    hooks = [verify_hook(data, mapping, spec) for spec in STAGE0_HOOKS]
    pool_boundaries = verify_pool_boundary_occurrences(data, mapping)

    checksum_offset = len(data) - 4
    original_validation = (
        end_around_word_sum(data[:-4]) + read_u32(data, checksum_offset)
    ) & MASK32
    if original_validation:
        raise AppImageError("source APP trailing checksum is invalid")
    candidate, candidate_record = compose_candidate(data, mapping, stage0_blob)
    selected_arch, impl_boundary, interp_limits = _architecture_and_boundary_sections()

    report: dict[str, object] = {
        "schema_version": SCHEMA_VERSION,
        "status": (
            "assembled fixed-RAM stage-0 fixture with complete Ghidra p-code "
            "coverage; stage 1 is verified separately; no target execution proof; "
            "not approved for deployment"
        ),
        "input": {
            "path": logical_path,
            "size_bytes": len(data),
            "sha256": actual_sha256,
            "mapping_base_address": hex32(mapping.base_address),
            "trailing_checksum": {
                "file_offset": hex_offset(checksum_offset),
                "stored_word": hex32(read_u32(data, checksum_offset)),
                "validation_value": hex32(original_validation),
            },
        },
        "reviewed_regions": regions,
        "reviewed_literals": literals,
        "reviewed_instructions": instructions,
        "reviewed_strings": strings,
        "executable_placement": nop_inventory,
        "stage0_fixture": {
            **stage0_record,
            "hook_literals": hooks,
            "pool_boundary": {
                "original": hex32(ORIGINAL_POOL_BOUNDARY),
                "modified": hex32(RESERVED_POOL_BOUNDARY),
                "reservation_size_bytes": 0x1000,
                "occurrences": pool_boundaries,
            },
            "contracts": {
                "descriptor_initialization": (
                    "clear the MFD-ready flag, ABI, and stage-1 entry, write the "
                    "MFD1 marker, publish MFD-ready last, and tail-call the original "
                    "HDLMFD_VcanInit"
                ),
                "usb_warning_publication": (
                    "call the stock warning writer for every selector, run stage-0 "
                    "only after selector 3 and completed MFD initialization, and "
                    "preserve the stock result; call validated stage 1 before "
                    "publishing its worker entry"
                ),
                "descriptor_worker": (
                    "call the stock native MFD update first, require the MFD1 marker "
                    "and exact fixed entry, call stage 1 with event 0, and preserve "
                    "the stock result"
                ),
            },
            "failure_policy": (
                "USB ready before MFD initialization and open, negative read, "
                "oversize, close, header, CRC-32, USB recheck, and cache-sync "
                "failures leave the published entry clear. Every successful open "
                "is followed by close."
            ),
        },
        "stage1_container": _stage1_container_section(),
        "stock_primitives": _stock_primitives_section(),
        "selected_architecture": selected_arch,
        "implementation_boundary": impl_boundary,
        "candidate_output": {
            **candidate_record,
            "artifact_policy": (
                "generated local work product; do not commit or write to physical media"
            ),
            "behavior": (
                "installs stage 0 and reserves RAM; the separately generated stage-1 "
                "payload is not embedded and target execution proof is absent"
            ),
        },
        "interpretation_limits": interp_limits,
    }
    return report, candidate
