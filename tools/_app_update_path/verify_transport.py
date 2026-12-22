"""Contract verifier for transport, DataVol, USB mass storage, and file wrappers."""

from __future__ import annotations

from typing import Any

from tools.app_image import (
    AddressMap,
    AppImageError,
    hex32,
)

from .constants import (
    BOOT_MODE_MAP,
    USB_ACCEPTED_MEDIA_TYPES,
    USB_BOOTSTRAP_PATH,
    USB_BOUNDED_READ_CAPACITY,
    USB_CANONICAL_READY_STATUS,
    USB_DATA_VOLUME_SLOT,
    USB_DEBUG_MARKER_PATH,
    USB_LOGICAL_ROOT,
    USB_MAXIMUM_PAYLOAD_BYTES,
    USB_MOUNT_DEVICE_PREFIX,
    USB_STAGE0_FIXTURE_SHA256,
    USB_STAGE1_MAXIMUM_FILE_BYTES,
    USB_STAGE1_PATH,
)
from .models_state import (
    data_volume_slot_name,
    decode_boot_mode,
    pld_object_backend_index,
    pldck_device_to_object,
)
from .primitives import (
    verify_device_transition,
    verify_literal,
    verify_u32_table,
)
from .tables_transport import (
    PACKAGE_DEVICE_TRANSITIONS,
    TRANSPORT_LITERALS,
    USB_STATE_TABLES,
)
from .verify_startup_gate import verify_startup_gate_establishment


def verify_transport_contract(
    data: bytes,
    mapping: AddressMap,
    strings_by_category: dict[str, list[dict[str, Any]]],
) -> dict[str, Any]:
    literals = [verify_literal(data, mapping, spec) for spec in TRANSPORT_LITERALS]
    usb_state_tables = [
        verify_u32_table(data, mapping, spec) for spec in USB_STATE_TABLES
    ]
    transitions = [
        verify_device_transition(data, mapping, spec)
        for spec in PACKAGE_DEVICE_TRANSITIONS
    ]
    observed_devices = sorted({item["selected_device"] for item in transitions})
    if observed_devices != [1, 6, 7]:
        raise AppImageError(
            f"unexpected package-device transition set: {observed_devices}"
        )

    startup_gates = verify_startup_gate_establishment(data, mapping)

    boot_modes = []
    for masked in sorted(BOOT_MODE_MAP):
        decoded = decode_boot_mode((~masked) & 0xFFFF)
        boot_modes.append(
            {
                "masked_value": f"0x{decoded['masked_value']:02x}",
                "mode": decoded["mode"],
                "code": f"0x{decoded['code']:02x}",
            }
        )

    return {
        "pldck_boot_comparison": {
            "command": "pldck",
            "registry_handler_address": hex32(0x082DAF74),
            "device_mapping": [
                {
                    "command_device": device,
                    "description": description,
                    "internal_object": pldck_device_to_object(device),
                }
                for device, description in ((1, "DVD"), (2, "legacy CF"))
            ],
            "accepted_operation_id": 1,
            "operation_scope": "compare BOOT area",
            "list_handler_address": hex32(0x082DB210),
            "selected_compare_handler_address": hex32(0x082DB09C),
            "strings": strings_by_category["pldck"]
            + strings_by_category["diagnostic_media"],
            "boundary": (
                "The command enumerates or compares BOOT candidates. It does not enter the "
                "normal full-package install state machine."
            ),
        },
        "pld_object_api": {
            "handler_address": hex32(0x082E2444),
            "data_volume_getter_address": hex32(0x083A467C),
            "device_to_backend_index": [
                {
                    "internal_object": device,
                    "backend_index": backend_index,
                    "backend_name": (
                        data_volume_slot_name(backend_index)
                        if backend_index is not None
                        else None
                    ),
                }
                for device in (6, 5, 1)
                for backend_index in (pld_object_backend_index(device),)
            ],
            "interpretation": {
                "6": "DVD DataVol slot 0",
                "5": "legacy CF DataVol slot 1",
                "1": "HDD DataVol slot 2",
            },
            "usb_data_volume_slot": 3,
            "usb_reachable_by_stock_pld_object_map": False,
        },
        "data_volume_media_map": {
            "get_object_address": hex32(0x083A467C),
            "table_lookup_address": hex32(0x083A4CA0),
            "object_table_address": hex32(0x0A884B78),
            "slots": [
                {
                    "slot": slot,
                    "name": data_volume_slot_name(slot),
                    "consumers": consumers,
                }
                for slot, consumers in (
                    (0, ["PLD object 6", "MUM DVD object"]),
                    (1, ["PLD object 5"]),
                    (2, ["PLD object 1", "MUM HDD object"]),
                    (3, ["USB manager", "MUM USB object"]),
                )
            ],
            "pld_object_5_slot": 1,
            "usb_manager_slot": 3,
            "pld_object_5_is_usb": False,
            "stock_pld_maps_any_object_to_usb": False,
            "usb_stack": {
                "manager_init_address": hex32(0x089D9280),
                "manager_object_init_address": hex32(0x089D98CC),
                "mass_storage_mount_address": hex32(0x084E9580),
                "mass_storage_worker_address": hex32(0x084E9BD4),
                "mount_entry": "catFsUsbMount2",
                "volume_mount_entry": "catFsUsbVolumeMount",
                "mass_storage_task": "USB2_mscd",
                "logical_root": USB_LOGICAL_ROOT,
            },
            "strings": strings_by_category["data_volume_media"]
            + strings_by_category["usb_storage"],
            "evidence_boundary": (
                "The MUM references establish the shared DVD, USB, and HDD DataVol slot names. "
                "They belong to the map-update subsystem and do not establish program-package "
                "acceptance from USB."
            ),
        },
        "usb_bootstrap_contract": {
            "status": (
                "stock interface evidence, descriptor-loader design, and relation to "
                "the separately hash-bound stage-0 fixture"
            ),
            "observed_stock_interfaces": {
                "data_volume_slot": USB_DATA_VOLUME_SLOT,
                "get_object_address": hex32(0x083A467C),
                "read_recognition_status_address": hex32(0x083A4964),
                "read_media_type_address": hex32(0x083A4880),
                "eligibility_consumer_address": hex32(0x08F42CBC),
                "eligibility_expression": (
                    "(recognition_status & 0x00000002) != 0 and "
                    "media_type in {0x00000008, 0x00000009}"
                ),
                "canonical_ready_status": hex32(USB_CANONICAL_READY_STATUS),
                "accepted_media_types": [
                    hex32(media_type) for media_type in USB_ACCEPTED_MEDIA_TYPES
                ],
                "get_object_return_codes": {
                    "success": 0,
                    "slot_unavailable": -1,
                    "invalid_output_or_slot": -2,
                },
                "read_field_invalid_output_or_object": -2,
                "state_tables": usb_state_tables,
                "published_sequences": {
                    "recognition_success": [
                        "media type manager index 1 -> DataVol value 0x00000008",
                        "publish scanned media-data mask",
                        "recognition manager index 2 -> DataVol value 0x00000002",
                        "warning manager index 3 -> DataVol value 0x00000000",
                    ],
                    "recognition_failure": [
                        "recognition manager index 1 -> DataVol value 0x00000001",
                        "warning manager index 0 -> DataVol value 0x00000002",
                    ],
                    "removal": [
                        "recognition manager index 3 -> DataVol value 0x00000010",
                        "media type manager index 0 -> DataVol value 0x0000000b",
                        "clear and republish media-data mask",
                        "warning manager index 3 -> DataVol value 0x00000000",
                    ],
                },
            },
            "mount_lifecycle": {
                "worker_address": hex32(0x084E9BD4),
                "insert_callback_address": hex32(0x084E9984),
                "remove_callback_address": hex32(0x084E9A44),
                "entry_count": 16,
                "entry_stride_bytes": 0x58,
                "states": [
                    "INITIAL",
                    "MEDIUM_CHECK",
                    "MOUNTED",
                    "MOUNT_FAIL",
                    "DELETE_WAIT",
                ],
                "boundary": (
                    "Physical insertion is not file readiness. The worker creates the block "
                    "device, checks media, scans supported FAT partitions, mounts a volume, and "
                    "can publish a failure or removal before a bootstrap file is usable."
                ),
            },
            "namespace": {
                "logical_root": USB_LOGICAL_ROOT,
                "logical_root_attach_address": hex32(0x084E3AE8),
                "underlying_mount_device_prefix": USB_MOUNT_DEVICE_PREFIX,
                "stock_paths": [
                    "/x/CIC",
                    "/x/USERDATA",
                    "/x/userdata",
                ],
                "path_rule": (
                    "Use the logical /x namespace. Do not construct application paths from the "
                    "lower-level /usb mount-table device-name prefix."
                ),
                "strings": strings_by_category["usb_bootstrap"],
            },
            "stock_debug_marker": {
                "probe_address": hex32(0x089DA0A8),
                "path": USB_DEBUG_MARKER_PATH,
                "path_builder": "%s/%s",
                "stat_address": hex32(0x0933B0C0),
                "evaluated_before_normal_recognition": True,
                "present_branch": (
                    "Starts the dedicated USB debug mode with argument 2, creates a binary "
                    "semaphore, and waits with timeout -1 instead of publishing the normal "
                    "recognition-success sequence in this handler."
                ),
                "reuse_for_bootstrap": False,
                "boundary": (
                    "The marker proves a stock APP file probe under /x. The downstream path is "
                    "verified separately as a USB CDC TTY that suppresses normal recognition, "
                    "does not return to /x in the reviewed APP path, and exits through reboot. It "
                    "is a diagnostic console rather than a bootstrap file transport."
                ),
            },
            "selected_stage0": {
                "status": (
                    "assembled nondeployable fixture verified by "
                    "refs/app-mfd-ram-module-evidence.json"
                ),
                "path": USB_STAGE1_PATH,
                "format": "MFD1 fixed-RAM persistent-core container",
                "maximum_file_bytes": USB_STAGE1_MAXIMUM_FILE_BYTES,
                "usb_wrapper_address": hex32(0x082D9680),
                "worker_wrapper_address": hex32(0x082D96A8),
                "initialization_wrapper_address": hex32(0x082D97AC),
                "mfd_initialization_ready_offset": hex32(0x08),
                "usb_before_mfd_initialization": "reject without file input",
                "fixed_buffer": hex32(0x0ECCDF90),
                "fixed_entry": hex32(0x0ECCDF9C),
                "candidate_output_sha256": USB_STAGE0_FIXTURE_SHA256,
                "first_stage1_call_before_publication": True,
                "stage1_evidence": "refs/app-mfd-stage1-evidence.json",
                "stage1_payload_sha256": (
                    "b2c68d2d77b2d5ada6e8ffe51381e0debd3bf921d97eae48ba08a666a1fb8ed7"
                ),
                "contract": (
                    "Stage 0 preserves stock calls, reads and validates MFD1 in USB "
                    "Manager context, rechecks eligibility, synchronizes caches, and "
                    "calls the fixed entry before publishing it. Stage 1 validates and "
                    "replaces MFM1 development modules."
                ),
                "deployable": False,
            },
            "proposed_loader": {
                "payload_path": USB_BOOTSTRAP_PATH,
                "payload_format": "MFDP binary descriptor table, format version 1",
                "maximum_payload_bytes": USB_MAXIMUM_PAYLOAD_BYTES,
                "bounded_read_capacity_bytes": USB_BOUNDED_READ_CAPACITY,
                "readiness_gate": {
                    "recognition_status": hex32(USB_CANONICAL_READY_STATUS),
                    "media_types": [
                        hex32(media_type) for media_type in USB_ACCEPTED_MEDIA_TYPES
                    ],
                },
                "file_api": {
                    "stat": {
                        "address": hex32(0x0933B0C0),
                        "abi": "stat(path, output)",
                        "behavior": (
                            "Opens with flags 0 and mode 0, obtains file metadata, always "
                            "closes an opened descriptor, and returns -1 when open fails."
                        ),
                        "loader_use": False,
                    },
                    "open": {
                        "address": hex32(0x0933F560),
                        "abi": "open(path, flags, mode)",
                        "read_only_call": "open(path, 0, 0)",
                        "failure": "negative result",
                    },
                    "read": {
                        "address": hex32(0x0933FA40),
                        "abi": "read(descriptor, buffer, count)",
                        "observed_return": "forwards the underlying signed result",
                        "stock_consumer_rule": "accept only the exact requested count",
                        "loader_interpretation": (
                            "negative rejects, positive accumulates, and zero terminates "
                            "as EOF; stock line reader 0x0933d1c0 directly establishes "
                            "the zero-result termination case"
                        ),
                        "zero_result_eof_consumer": hex32(0x0933D1C0),
                    },
                    "close": {
                        "address": hex32(0x0933F940),
                        "abi": "close(descriptor)",
                        "success": 0,
                    },
                    "seek": {
                        "address": hex32(0x0933FB20),
                        "abi": "lseek(descriptor, offset, whence)",
                        "whence_values": [0, 1, 2],
                        "loader_use": False,
                    },
                    "independent_consumer": {
                        "reader_address": hex32(0x0848CF94),
                        "fixed_record_reader_address": hex32(0x0848D1A0),
                        "observation": (
                            "The stock DSP path opens with flags 0 and mode 0. Its fixed "
                            "reader requires an exact seek result and an exact read count."
                        ),
                    },
                    "bounded_read_rule": (
                        "Do not depend on an unresolved stat structure layout. Read through "
                        "EOF in bounded chunks into a 709-byte buffer and reject as soon as "
                        "the one-byte oversize sentinel is occupied. Stock function "
                        "0x0933d1c0 directly treats a zero read result as termination."
                    ),
                },
                "lifecycle_hook": {
                    "status": (
                        "hash-bound behavior-preserving no-op baseline; selected stage 0 "
                        "dispatches this contract through persistent stage 1"
                    ),
                    "usb_manager_insert_handler": hex32(0x089D9920),
                    "warning_writer_literal": hex32(0x089D9ACC),
                    "original_target": hex32(0x089D9E34),
                    "wrapper_address": hex32(0x082D96C0),
                    "wrapper_source": "patches/app-mfd-bootstrap-wrappers.s",
                    "wrapper_contract": [
                        "preserve the selector and call the original warning writer",
                        "return immediately for selector 0 on recognition failure",
                        "attempt the bounded descriptor load only for selector 3 after the normal recognition-success publications",
                    ],
                    "task_context": (
                        "USB Manager already performs filesystem scans in this insertion "
                        "path. It stages a validated inactive slot. File I/O remains outside "
                        "the 20 ms HDLMFD worker, which alone activates pending generations "
                        "between descriptor-processing iterations."
                    ),
                },
                "sequence": [
                    "preserve the stock USB Manager warning publication",
                    "attempt only after the recognition-success selector and require status 2 with media type 8 or 9",
                    "open /x/V36MFD/mfd-parameters.app.bin with flags 0 and mode 0",
                    "read through EOF into the 709-byte sentinel buffer and always close the descriptor",
                    "validate magic, format, sizes, counts, reserved fields, target APP hash, and CRC-32",
                    "reread recognition status and media type and reject unless both remain eligible",
                    "require the candidate CAN ID set to equal the active registered ID set",
                    "write the validated inactive slot and commit pending_generation last",
                    "activate pending_generation only at an HDLMFD worker iteration boundary",
                ],
                "failure_policy": [
                    "absence or an unavailable slot preserves the compiled default table",
                    "status 1 or 0x10 rejects the pending generation and closes any open file",
                    "missing, oversized, short, malformed, or CRC-failing input is rejected whole",
                    "a removal or status change during the read rejects the pending generation",
                    "retry begins only after a fresh canonical-ready observation or explicit reload command",
                    "an in-session CAN ID set change is rejected because no manager-registration release path is verified",
                    "a second candidate waits while one pending generation still requires MFD worker activation",
                ],
                "publication": {
                    "storage_model": (
                        "two complete slots with pending generation committed last by the "
                        "USB loader and active generation changed only by the MFD worker"
                    ),
                    "fixed_runtime_layout": {
                        "base_address": hex32(0x0ECCD510),
                        "end_address_exclusive": hex32(0x0ECCE510),
                        "descriptor_slot_addresses": [
                            hex32(0x0ECCD610),
                            hex32(0x0ECCD8D8),
                        ],
                        "descriptor_slot_size_bytes": 712,
                        "evidence": "refs/app-mfd-ram-layout-evidence.json",
                        "reservation_fixture_sha256": (
                            "7eeba586335c402d6969698a77292cc346a5ba21c0963d01a981476bed630f40"
                        ),
                    },
                    "reader_rule": (
                        "The MFD worker completes its current iteration, adopts one pending "
                        "generation, and then uses that active slot for the next iteration."
                    ),
                    "writer_rule": (
                        "USB Manager writes only the inactive slot and does not stage another "
                        "candidate until the prior pending generation is activated."
                    ),
                    "hot_reload_scope": (
                        "Extraction geometry, scaling, validity, timeout, policy, and target "
                        "changes may reload when the unique CAN ID set is unchanged."
                    ),
                    "changed_id_scope": (
                        "A different CAN ID set requires a fresh registration lifecycle or a "
                        "future verified release operation; it is not an in-session swap."
                    ),
                },
                "retry_triggers": [
                    "a new transition from non-ready to canonical ready",
                    "an explicit reload request consumed in loader-capable task context",
                ],
                "execution_boundary": (
                    "The file ABI, zero-result EOF behavior, code placement, hook literal, "
                    "register and return preservation, replacement bytes, and no-op fixture "
                    "output hash are exact. The selected stage-0 bytes and fixed RAM layout "
                    "are assigned by separate hash-bound verifiers. Persistent stage 1, the "
                    "executable MFDP loader, explicit reload command transport, and target "
                    "execution tests remain unassigned."
                ),
            },
        },
        "normal_package_source_selection": {
            "state_address": hex32(0x0A6825EC),
            "initializer_address": hex32(0x082D1CC4),
            "getter_address": hex32(0x082D1D80),
            "setter_address": hex32(0x082D1D94),
            "classifier_address": hex32(0x082D2458),
            "classifier_recognized_devices": [1, 6],
            "classifier_rejects_object_5": True,
            "probe_rejected_device": 7,
            "observed_transition_devices": observed_devices,
            "object_5_selected_by_reviewed_transitions": False,
            "usb_data_volume_slot": 3,
            "stock_pld_usb_object": None,
            "stock_usb_full_package_available": False,
            "transitions": transitions,
            "structural_boundary": (
                "PLD object 5 resolves legacy CF DataVol slot 1, while the native USB manager "
                "resolves USB DataVol slot 3. The stock PLD object map has no USB entry, its "
                "normal source classifier recognizes only objects 1 and 6, and every reviewed "
                "direct transition selects 1, 6, or 7."
            ),
            "interpretation_limit": (
                "This excludes USB from the recovered stock PLD package path. A candidate patch "
                "could redirect object 5 from DataVol slot 1 to slot 3, but it would also need "
                "classifier acceptance and a controlled state transition before runtime use."
            ),
        },
        "candidate_pld_usb_adaptation": {
            "status": "design seam only; no binary patch emitted",
            "slot_redirection": {
                "address": hex32(0x082E2472),
                "current_instruction": "mov #1,r9",
                "current_word": "0xe901",
                "current_data_volume_slot": 1,
                "candidate_instruction": "mov #3,r9",
                "candidate_word": "0xe903",
                "candidate_data_volume_slot": 3,
            },
            "additional_required_changes": [
                "accept object 5 in the package-source classifier",
                "add a controlled state transition that selects object 5",
            ],
            "verification_boundary": (
                "The candidate has no output image, output hash, executable state-machine "
                "coverage, rollback proof, or hardware authorization."
            ),
        },
        "usb_named_boot_stage": {
            "early_dispatch_address": hex32(0x082D5D04),
            "handler_address": hex32(0x082D71B0),
            "compiled_loader_name": "PUD_PromUSBLoader",
            "entry_conditions": [
                {
                    "id": "boot_mode",
                    "getter_address": hex32(0x082C01C4),
                    "required_value": 1,
                    "source_register_address": hex32(0xB80F0022),
                },
                {
                    "id": "system_execution_mode",
                    "getter_address": hex32(0x082D63D8),
                    "required_value": 2,
                },
                {
                    "id": "runtime_predicate",
                    "handler_address": hex32(0x082BDE2C),
                    "required_value": 1,
                    "domain_meaning": (
                        "persistent SRAM system-block flag or backup region-0 word"
                    ),
                },
            ],
            "entry_condition_establishment": startup_gates,
            "boot_mode_decode": {
                "input_transform": "(~raw_16bit_word) & 0x38",
                "mapping": boot_modes,
            },
            "source_paths": [
                "/dev1/X2J/BOT/",
                "/dev1/X2J/SKIN/SPLASH/",
            ],
            "payload_loader_address": hex32(0x082D6B7E),
            "directory_scanner_address": hex32(0x082D6D04),
            "maximum_boot_payload_bytes": 0x00400000,
            "destination": "persistent FLASH",
            "staging_cleanup": (
                "After an opened BOOT staging directory is scanned, the routine calls deltree "
                "on that directory and only logs an UNDEL diagnostic if deletion fails."
            ),
            "strings": strings_by_category["boot_stage"],
            "classification": (
                "This is a startup-time BOOT and splash flash-programming stage that consumes "
                "a /dev1 staging tree. It does not load or execute APP.BIN."
            ),
            "interpretation_limit": (
                "The compiled loader name and one comparison message use USB terminology, while "
                "the opened source path is /dev1 and the payload log says HDD to FLASH. These "
                "facts do not establish direct file access to an external USB medium."
            ),
        },
        "development_transport_matrix": [
            {
                "id": "stock_dvd_full_package",
                "available_in_stock_app": True,
                "source_object": 6,
                "verified_scope": "full staged package including APP and component stages",
                "persistence": "persistent",
                "development_role": "release, recovery, and one-time bootstrap",
            },
            {
                "id": "legacy_cf_pldck",
                "available_in_stock_app": True,
                "source_object": 5,
                "data_volume_slot": 1,
                "verified_scope": "BOOT comparison only",
                "persistence": "none established",
                "development_role": "diagnosis only",
            },
            {
                "id": "stock_usb_data_volume",
                "available_in_stock_app": True,
                "source_object": None,
                "data_volume_slot": 3,
                "verified_scope": (
                    "USB mass-storage mount, /x namespace, stock file probe, and map-update access"
                ),
                "persistence": "none established for APP",
                "development_role": "native input for a custom bootstrap",
            },
            {
                "id": "stock_usb_full_package",
                "available_in_stock_app": False,
                "source_object": None,
                "data_volume_slot": 3,
                "verified_scope": "no PLD object mapping, classifier case, or reviewed transition",
                "persistence": "not applicable",
                "development_role": "unavailable without an APP patch",
            },
            {
                "id": "patched_pld_usb_candidate",
                "available_in_stock_app": False,
                "source_object": 5,
                "data_volume_slot": 3,
                "verified_scope": (
                    "candidate slot redirection plus classifier and state-entry changes"
                ),
                "persistence": "persistent full-package installer",
                "development_role": "experimental transport after complete verification",
            },
            {
                "id": "usb_named_boot_staging",
                "available_in_stock_app": True,
                "source_path": "/dev1/X2J/BOT/",
                "verified_scope": "staged BOOT and splash programming, not APP loading",
                "persistence": "persistent FLASH write with staging cleanup",
                "development_role": "not suitable for incremental APP development",
            },
            {
                "id": "native_nonpersistent_app_reload",
                "available_in_stock_app": False,
                "source_object": None,
                "verified_scope": "no recovered stock path",
                "persistence": "none",
                "development_role": "requires a custom bootstrap transport",
            },
        ],
        "development_conclusion": (
            "The recovered stock program updater has no USB source even though the native USB "
            "stack exposes DataVol slot 3 and logical root /x. A stock marker probe already checks "
            "/x/UsbDebugStart.ivanaX and switches to a separately verified USB CDC diagnostic "
            "console. That session suppresses normal /x recognition and exits through reboot, so "
            "it is not a same-session file reload channel. A PLD experiment would have to redirect "
            "legacy object 5 from slot 1 to slot 3, accept object 5 in the source classifier, and "
            "enter a controlled update state. Fast iteration uses a one-time DVD-installed stage "
            "0 that validates /x/MFD1 in fixed RAM. Persistent stage 1 then owns replaceable "
            "development code and atomically reloads /x/V36MFD/mfd-parameters.app.bin generations."
        ),
        "verified_literals": literals,
    }
