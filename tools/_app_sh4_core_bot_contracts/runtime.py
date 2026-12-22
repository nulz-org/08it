"""SH-4 cache coherence, RTOS task/ISR concurrency, heap geometry, and MFM1 cycle budget."""

from __future__ import annotations

from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from pathlib import Path

from tools._app_sh4_core_bot_contracts.specs import (
    CACHE_CCR_ADDRESS,
    CACHE_LIB_INIT_ADDRESS,
    CACHE_LIB_INIT_PTR_SLOT,
    CACHE_LIB_VTABLE_ADDRESS,
    CACHE_TEXT_UPDATE_ADDRESS,
    EXPECTED_BOOT_TASK_COUNT,
    FROZEN_MFM1_V5_LABELS,
    IMAGE_BSS_END_POOL_START,
    IMAGE_DATA_END_BSS_START,
    IMAGE_ENTRY_POINT,
    IMAGE_TEXT_END_DATA_START,
    IMAGE_TEXT_START,
    INT_STACK_SIZE,
    KEY_TASKS,
    OSM_TO_VXWORKS_PRIORITY_OFFSET,
    RESERVATION_SIZE,
    RESERVED_HEAP_SIZE,
    RESERVED_HEAP_START,
    ROOT_STACK_SIZE,
    SH4_OCBI_R0,
    SH4_OCBWB_R0,
    SH4_SYNCO,
    STOCK_HEAP_END,
    STOCK_HEAP_SIZE,
    STOCK_HEAP_START,
    SYS_MEM_TOP,
    TASK_NAME_POOL_END,
    TASK_NAME_POOL_START,
    _count_asm_labels,
    _read_cstr,
)
from tools.app_image import AddressMap, AppImageError, hex32, read_u16, read_u32


def _verify_cache_opcodes_and_ccr(app: bytes, mapping: AddressMap) -> None:
    expected_opcodes = (
        (0x092E1F2E, SH4_OCBWB_R0, "ocbwb @r0 (0x00b3)"),
        (0x092E1F4E, SH4_OCBI_R0, "ocbi @r0 (0x0093)"),
        (0x092E1FA0, SH4_SYNCO, "synco (0x00ab)"),
    )
    for addr, expected_word, label in expected_opcodes:
        actual = read_u16(app, mapping.address_to_offset(addr, 2))
        if actual != expected_word:
            raise AppImageError(
                f"expected {label} at {hex32(addr)}, got 0x{actual:04x}"
            )

    ccr_lit = read_u32(app, mapping.address_to_offset(0x092E1B78, 4))
    if ccr_lit != CACHE_CCR_ADDRESS:
        raise AppImageError(f"unexpected CCR literal {hex32(ccr_lit)}")
    nop_words = [
        read_u16(app, mapping.address_to_offset(0x092E1B64 + i * 2, 2))
        for i in range(8)
    ]
    if nop_words != [0x0009] * 8:
        raise AppImageError(
            "expected 8 architectural NOPs after CCR write at 0x092e1b62"
        )


def _verify_cache_coherence(app: bytes, mapping: AddressMap) -> dict[str, Any]:
    init_ptr = read_u32(app, mapping.address_to_offset(CACHE_LIB_INIT_PTR_SLOT, 4))
    if init_ptr != CACHE_LIB_INIT_ADDRESS:
        raise AppImageError(f"unexpected cacheLibInit pointer {hex32(init_ptr)}")

    expected_vtable_targets = {
        "vtable_base": (0x092E21CC, CACHE_LIB_VTABLE_ADDRESS),
        "enableRtn": (0x092E21D0, 0x092E2300),
        "disableRtn": (0x092E21D4, 0x092E2480),
        "flushRtn": (0x092E21D8, 0x092E2560),
        "invalidateRtn": (0x092E21DC, 0x092E2AC0),
        "clearRtn": (0x092E21E0, 0x092E2780),
        "textUpdateRtn": (0x092E21E4, CACHE_TEXT_UPDATE_ADDRESS),
        "pipeFlushRtn_synco": (0x092E21E8, 0x092E1FA0),
        "p2_mask": (0x092E21F4, 0x1FFFFFFF),
        "p2_base": (0x092E21F8, 0xA0000000),
    }
    for label, (slot, expected) in expected_vtable_targets.items():
        actual = read_u32(app, mapping.address_to_offset(slot, 4))
        if actual != expected:
            raise AppImageError(
                f"cache literal {label} at {hex32(slot)} expected {hex32(expected)}, got {hex32(actual)}"
            )

    _verify_cache_opcodes_and_ccr(app, mapping)

    def cache_range_accepted(address: int) -> bool:
        return (((address + 0x60000000) & 0xFFFFFFFF) > 0x1FFFFFFF) and (
            address <= 0xDFFFFFFF
        )

    range_checks = {
        "stage1_fixed_ram_p0": {
            "address": hex32(0x0ECCDF9C),
            "accepted": cache_range_accepted(0x0ECCDF9C),
        },
        "heap_p0_start": {
            "address": hex32(RESERVED_HEAP_START),
            "accepted": cache_range_accepted(RESERVED_HEAP_START),
        },
        "heap_p1_start": {
            "address": hex32(RESERVED_HEAP_START | 0x80000000),
            "accepted": cache_range_accepted(RESERVED_HEAP_START | 0x80000000),
        },
        "uncached_p2_rejected": {
            "address": hex32(0xA8002000),
            "accepted": cache_range_accepted(0xA8002000),
        },
    }
    if not (
        range_checks["stage1_fixed_ram_p0"]["accepted"]
        and range_checks["heap_p0_start"]["accepted"]
        and range_checks["heap_p1_start"]["accepted"]
        and not range_checks["uncached_p2_rejected"]["accepted"]
    ):
        raise AppImageError("SH-4 cache range gate check failed")

    return {
        "cache_lib_vtable": hex32(CACHE_LIB_VTABLE_ADDRESS),
        "cache_lib_init_ptr_slot": hex32(CACHE_LIB_INIT_PTR_SLOT),
        "cache_lib_init": hex32(CACHE_LIB_INIT_ADDRESS),
        "cache_text_update": hex32(CACHE_TEXT_UPDATE_ADDRESS),
        "flush_rtn": hex32(0x092E2560),
        "invalidate_rtn": hex32(0x092E2AC0),
        "dc_flush_ocbwb_entry": hex32(0x092E1F20),
        "dc_inval_ocbi_entry": hex32(0x092E1F40),
        "pipe_flush_synco_entry": hex32(0x092E1FA0),
        "ccr_write_p2_entry": hex32(0x092E1B60),
        "ccr_write_nop_count": 8,
        "p2_trampoline_conversion": "(addr & 0x1fffffff) | 0xa0000000",
        "range_gate": range_checks,
        "verdict": (
            "cacheTextUpdate (0x092e2e40) executes ocbwb D-cache flush + synco write-buffer barrier "
            "followed by P2-uncached I-cache line/tag-array or CCR.ICI invalidation and accepts both "
            "fixed P0 RAM (0x0eccdf9c) and P0/P1 OSM_Malloc heap allocations."
        ),
    }


def _extract_boot_task_names(app: bytes, mapping: AddressMap) -> list[str]:
    pool_start_off = mapping.address_to_offset(TASK_NAME_POOL_START, 1)
    pool_end_off = mapping.address_to_offset(TASK_NAME_POOL_END, 1)
    pos = pool_start_off
    boot_task_names: list[str] = []
    while pos < pool_end_off:
        if app[pos] == 0:
            pos += 1
            continue
        zero = app.find(b"\x00", pos, pool_end_off)
        if zero == -1:
            break
        boot_task_names.append(app[pos:zero].decode("ascii"))
        pos = zero + 1
    if len(boot_task_names) != EXPECTED_BOOT_TASK_COUNT:
        raise AppImageError(
            f"expected {EXPECTED_BOOT_TASK_COUNT} boot task names, found {len(boot_task_names)}"
        )
    return boot_task_names


def _verify_concurrency_and_tasks(app: bytes, mapping: AddressMap) -> dict[str, Any]:
    chain_literals = {
        "pdic_scif_connect_isr_target": (0x082FEFCC, 0x082FFE04),
        "pdic_scif_int_connect_wrapper": (0x082FEFD0, 0x0820B900),
        "pdic_scif_rx_handler": (0x082FFE60, 0x083012D6),
        "gdic_uartn_ios_cbr": (0x0830B95C, 0x0830BCD4),
        "gdic_uartn_ios_connect_cbr": (0x0830B960, 0x082FBDF4),
        "gdic_uartn_rx_dispatch": (0x0830BD3C, 0x0830C1CC),
        "gdic_uartn_bcc_notify": (0x0830C2D0, 0x0830C8EC),
        "gdic_scpu_device_name_ptr": (0x08856098, 0x097FCDBC),
        "gdic_scpu_uartn_create": (0x08856094, 0x0830B81A),
        "gdic_scpu_ios_cbr": (0x0885609C, 0x08858B28),
        "gdic_scpu_rx_dispatch": (0x08858C9C, 0x0885A868),
        "gdic_scpu_data_recv": (0x0885A9B8, 0x0885B186),
        "mgr_can_callback_reg": (0x08B3E7F8, 0x08B3ECC4),
        "mgr_can_lock_int_context": (0x08B3EEE8, 0x0933F500),
        "mgr_can_lock_task_lock": (0x08B3EEEC, 0x0936F160),
        "mgr_can_unlock_int_context": (0x08B3EF0C, 0x0933F500),
        "mgr_can_unlock_task_unlock": (0x08B3EF10, 0x0936F1E0),
    }
    for label, (slot, expected) in chain_literals.items():
        actual = read_u32(app, mapping.address_to_offset(slot, 4))
        if actual != expected:
            raise AppImageError(
                f"concurrency literal {label} at {hex32(slot)} expected {hex32(expected)}, got {hex32(actual)}"
            )
    scpu_dev_name = _read_cstr(app, mapping, 0x097FCDBC)
    if scpu_dev_name != "/SUBCPU":
        raise AppImageError(f"expected '/SUBCPU' at 0x097fcdbc, got {scpu_dev_name!r}")

    boot_task_names = _extract_boot_task_names(app, mapping)

    verified_tasks: list[dict[str, Any]] = []
    for task in KEY_TASKS:
        name_addr = read_u32(app, mapping.address_to_offset(task.name_ptr_slot, 4))
        actual_name = _read_cstr(app, mapping, name_addr)
        if actual_name != task.name:
            raise AppImageError(
                f"task slot {hex32(task.name_ptr_slot)} expected {task.name!r}, got {actual_name!r}"
            )
        actual_entry = read_u32(app, mapping.address_to_offset(task.entry_ptr_slot, 4))
        if actual_entry != task.expected_entry:
            raise AppImageError(
                f"task {task.name} entry slot {hex32(task.entry_ptr_slot)} expected "
                f"{hex32(task.expected_entry)}, got {hex32(actual_entry)}"
            )
        verified_tasks.append(
            {
                "name": task.name,
                "osm_priority": task.osm_priority,
                "vxworks_priority": task.osm_priority + OSM_TO_VXWORKS_PRIORITY_OFFSET,
                "stack_size_bytes": task.stack_size_bytes,
                "entry_address": hex32(actual_entry),
                "name_ptr_slot": hex32(task.name_ptr_slot),
            }
        )

    return {
        "mgr_can_callback_context": "SH-4 SCIF hardware ISR (intContext() != 0, 8000-byte VxWorks interrupt stack)",
        "isr_call_chain": [
            "0x082fefa6 (PDIC_SCIF_connectHandler -> intConnect 0x0820b900)",
            "0x082ffe04 (PDIC_SCIF hardware ISR)",
            "0x083012d6 (PDIC_SCIF RX ISR handler)",
            "0x0830bcd4 (GDIC_UARTN IOS_connectCbr callback)",
            "0x0830c1cc -> 0x0830c8ec (GDIC_UARTN frame parser + BCC + ACK + callback)",
            "0x08858b28 (GDIC_SCPU /SUBCPU IOS_CBREV_RCV callback)",
            "0x0885a868 -> 0x0885b186 (GDIC_SCPU DATA_RECV_CMD 0x62/0x64)",
            "0x08b3ecc4 (MGR_MCAN_Call_Back)",
            "0x0ecce440 (stage1_can_callback -> MFM1 module_callback)",
        ],
        "osm_task_create_address": hex32(0x082099DC),
        "vxworks_priority_formula": "vx_priority = osm_priority + 100 (lower value preempts higher value)",
        "boot_task_spawner_address": hex32(0x08211638),
        "boot_task_count": len(boot_task_names),
        "key_tasks": verified_tasks,
        "safety_audit": {
            "stage1_can_callback_isr_safe": True,
            "stage1_tas_b_deadlock_free": True,
            "double_buffer_mailbox_single_core_sound": True,
            "mfm1_v5_event7_preemption_guard": {
                "severity": "resolved_in_mfm1_v5",
                "preemptor_task": "SYS_shell (VxWorks prio 102)",
                "preempted_task": "HDLMFD_Task (VxWorks prio 151)",
                "location": "patches/app-mfd-parameter-module.s (module_console_adopt_candidate)",
                "mechanism": (
                    "SYS_shell (prio 102) strictly preempts HDLMFD_Task (prio 151). "
                    "MFM1 v4 unconditionally wrote callbacks_blocked=1 in event 7 and "
                    "cleared it in module_console_adopt_unblock_reject on race failure. "
                    "MFM1 v5 atomically claims callbacks_blocked via SH-4 tas.b @r1 and "
                    "branches directly to module_console_adopt_reject if already nonzero, "
                    "preserving stage1_worker's lock (verified in Ghidra and QEMU "
                    "console-module-adopt-callback-blocked-race), and rejects G-force "
                    "float32* pointer targets 0x0f..0x15 on-target."
                ),
            },
        },
    }


def _verify_heap_and_header(app: bytes, mapping: AddressMap) -> dict[str, Any]:
    expected_header_words = {
        "marker0": (0x08002000, 0xFFFFFFFF),
        "entry_point": (0x08002004, IMAGE_ENTRY_POINT),
        "zero_word": (0x08002008, 0x00000000),
        "marker1": (0x0800200C, 0xFFFFFFFF),
        "text_start": (0x08002010, IMAGE_TEXT_START),
        "text_end": (0x08002014, IMAGE_TEXT_END_DATA_START),
        "data_start": (0x08002018, IMAGE_TEXT_END_DATA_START),
        "data_end": (0x0800201C, IMAGE_DATA_END_BSS_START),
        "bss_start": (0x08002020, IMAGE_DATA_END_BSS_START),
        "bss_end": (0x08002024, IMAGE_BSS_END_POOL_START),
    }
    header_report: dict[str, str] = {}
    for name, (addr, expected) in expected_header_words.items():
        actual = read_u32(app, mapping.address_to_offset(addr, 4))
        if actual != expected:
            raise AppImageError(
                f"APP header {name} at {hex32(addr)} expected {hex32(expected)}, got {hex32(actual)}"
            )
        header_report[name] = hex32(actual)

    sys_mem_top_lit = read_u32(app, mapping.address_to_offset(0x0800375C, 4))
    pool_start_lit = read_u32(app, mapping.address_to_offset(0x09F65148, 4))
    if sys_mem_top_lit != SYS_MEM_TOP:
        raise AppImageError(f"unexpected sysMemTop literal {hex32(sys_mem_top_lit)}")
    if pool_start_lit != IMAGE_BSS_END_POOL_START:
        raise AppImageError(f"unexpected pMemPoolStart literal {hex32(pool_start_lit)}")

    return {
        "prm_tbl_top": header_report,
        "symbol_roles": {
            "0x09f63f70": "text_end / data_start (verified by BOT0001 SYS_Fil_appliBssInitial 0x0003021c)",
            "0x0a1cf3d0": "data_end / bss_start and trailing 4-byte APP checksum word (APP.BIN ends at 0x0a1cf3d4)",
            "0x0eccd510": "bss_end / kernel pMemPoolStart (FREE_RAM_ADRS; also duplicated at 0x080022d8 and 0x09f65148)",
        },
        "mem_sys_part_control": hex32(0x0CB5CCD4),
        "sys_mem_top": hex32(SYS_MEM_TOP),
        "root_stack_bytes": ROOT_STACK_SIZE,
        "interrupt_stack_bytes": INT_STACK_SIZE,
        "stock_system_partition_start": hex32(STOCK_HEAP_START),
        "stock_system_partition_end": hex32(STOCK_HEAP_END),
        "stock_system_partition_bytes": STOCK_HEAP_SIZE,
        "stock_system_partition_mib": round(STOCK_HEAP_SIZE / (1024 * 1024), 4),
        "reservation_bytes": RESERVATION_SIZE,
        "reserved_system_partition_start": hex32(RESERVED_HEAP_START),
        "reserved_system_partition_bytes": RESERVED_HEAP_SIZE,
        "reservation_fraction_percent": round(
            RESERVATION_SIZE * 100.0 / STOCK_HEAP_SIZE, 6
        ),
    }


def _compute_mfm1_budget(
    stage1_path: Path, mfm1_path: Path | None = None
) -> dict[str, Any]:
    s1 = _count_asm_labels(stage1_path)
    m1 = (
        _count_asm_labels(mfm1_path)
        if (mfm1_path is not None and mfm1_path.is_file())
        else FROZEN_MFM1_V5_LABELS
    )

    s1_fixed = (
        s1["stage1_can_callback"]
        + s1["stage1_callback_found"]
        + s1["stage1_callback_return"]
    )
    s1_per_frame = s1["stage1_callback_find"]
    m1_cb_fixed = (
        m1["module_callback"]
        + m1["module_callback_lookup"]
        + m1["module_callback_found"]
        + m1["module_callback_clear"]
        + m1["module_callback_return"]
    )
    m1_cb_per_frame = m1["module_callback_find_loop"]
    stock_cb_calls_est = 50

    worker_overhead = (
        m1["module_event_worker"]
        + m1["module_event_worker_ready"]
        + m1["module_run_worker"]
        + m1["module_worker_timeouts"]
        + m1["module_worker_done"]
    )
    eval_worst = (
        m1["module_evaluate_descriptor"]
        + m1["module_evaluate_no_min"]
        + m1["module_evaluate_no_max"]
        + m1["module_evaluate_convert"]
        + m1["module_evaluate_ok"]
        + m1["module_evaluate_return"]
        + m1["module_extract_raw"]
        + m1["module_extract_multi"]
        + m1["module_extract_little_loop"] * 4
        + m1["module_extract_sign"]
        + m1["module_extract_return"]
        + m1["module_raw_to_float"]
        + m1["module_raw_to_float_return"]
        + m1["module_hmi_address"]
    )
    worker_per_desc = (
        m1["module_worker_frame_loop"]
        + m1["module_worker_descriptor_loop"]
        + eval_worst
        + m1["module_worker_next_frame"]
        + m1["module_worker_timeout_loop"]
        + m1["module_apply_timeout"]
        + m1["module_timeout_return"]
    )

    crc32_insns_per_byte = 10
    mfm1_64k_crc_insns = 65536 * crc32_insns_per_byte
    mfdp_708b_crc_insns = 708 * crc32_insns_per_byte

    def time_bounds_us(insns: int) -> dict[str, float]:
        return {
            "nominal_400mhz_1p5cpi_us": round(insns * 1.5 / 400.0, 2),
            "conservative_200mhz_2p0cpi_us": round(insns * 2.0 / 200.0, 2),
        }

    def callback_budget(n_frames: int) -> dict[str, Any]:
        insns = (
            s1_fixed
            + s1_per_frame * n_frames
            + m1_cb_fixed
            + m1_cb_per_frame * n_frames
            + stock_cb_calls_est
        )
        return {
            "frames": n_frames,
            "worst_case_instructions": insns,
            **time_bounds_us(insns),
        }

    def worker_budget(n_desc: int) -> dict[str, Any]:
        insns = worker_overhead + worker_per_desc * n_desc
        bounds = time_bounds_us(insns)
        return {
            "descriptors": n_desc,
            "worst_case_instructions": insns,
            **bounds,
            "conservative_percent_of_20ms_tick": round(
                bounds["conservative_200mhz_2p0cpi_us"] * 100.0 / 20_000.0, 4
            ),
        }

    return {
        "assumptions": {
            "nominal_clock_mhz": 400,
            "nominal_cpi": 1.5,
            "conservative_clock_mhz": 200,
            "conservative_cpi": 2.0,
            "crc32_0x0905d4e0_insns_per_byte": crc32_insns_per_byte,
        },
        "callback_isr_worst_case": {
            "n12_safe_targets": callback_budget(12),
            "n17_wire_ceiling": callback_budget(17),
        },
        "worker_20ms_worst_case": {
            "n10_scalar_int32": worker_budget(10),
            "n12_safe_targets": worker_budget(12),
            "n17_wire_ceiling": worker_budget(17),
        },
        "validation_worst_case": {
            "mfdp_708b_crc32": {
                "size_bytes": 708,
                "instructions": mfdp_708b_crc_insns,
                **time_bounds_us(mfdp_708b_crc_insns),
            },
            "mfm1_65536b_crc32": {
                "size_bytes": 65536,
                "instructions": mfm1_64k_crc_insns,
                **time_bounds_us(mfm1_64k_crc_insns),
                "execution_context": "USB / console adoption path, not 20 ms worker hot path",
            },
        },
    }
