"""Triple APP.BIN composition and static binary patch helpers."""

from __future__ import annotations

import itertools
import struct
from typing import Any

from tools._app_mfd_persistent_bundle.constants import (
    CARWINGS_PATCH_SITES,
    DIAL_DIGITAL_FMT_HOOK_VA,
    DIAL_L0_GUARD_HOOK_VA,
    DIAL_READOUT_DEFAULT_BRA_ORIG,
    DIAL_READOUT_DEFAULT_BRA_PATCHED,
    DIAL_READOUT_DEFAULT_BRA_VA,
    DIAL_READOUT_JT_ORIG,
    DIAL_READOUT_JT_PATCHED,
    DIAL_READOUT_JT_VA,
    DIAL_READOUT_SNPRINTF_LITERALS,
    EMBEDDED_CODE_VA,
    EVENT_CARWINGS,
    EVENT_FUNCTION,
    FILE_READ_LITERAL_VA,
    FILTER_DOTFILE_VA,
    HDDCHECK_REMOVE_LITERAL_VA,
    MEDIA_PROBE_ORIG,
    MEDIA_PROBE_PATCH_VA,
    MEDIA_PROBE_PATCHED,
    MFD_VEHICLE_TYPE_GATE_PATCHES,
    NEEDLE_LINEAR_EXT6_ORIG,
    NEEDLE_LINEAR_EXT6_PATCHED,
    NEEDLE_LINEAR_EXT6_VA,
    NEEDLE_LINEAR_EXT8_ORIG,
    NEEDLE_LINEAR_EXT8_PATCHED,
    NEEDLE_LINEAR_EXT8_VA,
    PICKER_CID_LIT_ORIG,
    PICKER_CID_LIT_PATCHED,
    PICKER_CID_LIT_VA,
    PICKER_COUNT_ORIG,
    PICKER_COUNT_PATCHED,
    PICKER_COUNT_VAS,
    PICKER_HIGHLIGHT_COUNT_ORIG,
    PICKER_HIGHLIGHT_COUNT_PATCHED,
    PICKER_HIGHLIGHT_COUNT_VA,
    PICKER_STR_LIT_ORIG,
    PICKER_STR_LIT_PATCHED,
    PICKER_STR_LIT_VA,
    PLD_COPY_READ_LITERAL_VA,
    PLD_OPEN_APP_LITERAL_VA,
    PLD_OPEN_CNF_LITERAL_VA,
    PLD_OPEN_NONEMPTY_VA,
    PLD_READ_CHUNKED_EXACT_VA,
    PLD_SUM_READ_LITERAL_VA,
    RETRIEVE_METRIC_HOOK_VA,
    STAGE2_LAYER0_GUARD_LIT_VA,
    STAGE2_LAYER0_SW_ORIG,
    STAGE2_LAYER0_SW_PATCHED,
    STAGE2_LAYER0_SW_VA,
    STAGE2_LAYER1_SW_ORIG,
    STAGE2_LAYER1_SW_PATCHED,
    STAGE2_LAYER1_SW_VA,
    STAGE2_LAYER2_SW_ORIG,
    STAGE2_LAYER2_SW_PATCHED,
    STAGE2_LAYER2_SW_VA,
    STAGE2_RETRIEVE_LITERALS,
    STOCK_DIAL_L0_DRAW_VA,
    STOCK_DIAL_SNPRINTF_VA,
    STOCK_HDDCHECK_STS_VA,
    STOCK_PLD_OPEN_VA,
    STOCK_PLD_READ_VA,
    STOCK_RETRIEVE_METRIC_VA,
    STOCK_SYS_LOAD_READ_VA,
    STOCK_USB_WARNING_VA,
    UNIT_UPDATER_TBL_ORIG,
    UNIT_UPDATER_TBL_PATCHED,
    UNIT_UPDATER_TBL_VA,
    USB_DEV_VALIDATOR_ORIG,
    USB_DEV_VALIDATOR_PATCHED,
    USB_DEV_VALIDATOR_VA,
    USB_EJECT_REBOOT_WRAPPER_VA,
    USB_HDDCHECK_REMOVE_WRAPPER_VA,
    USB_HOOK_LITERAL_VA,
    USB_PLD_AUTO_WRAPPER_VA,
    USB_REMOVE_WARNING_LITERALS,
    VCAN_INIT_SKIP_DEAD_R35_PATCHES,
    WORKER_HOOK_LITERAL_VA,
    diff_non_checksum_offsets,
    min_span_gap,
    offsets_to_spans,
    recompute_app_trailing_checksum,
    sha256_bytes,
    verify_bot_and_pld_app_contract,
)
from tools.app_image import AddressMap, hex32
from tools.app_localization_option_a_patch import (
    APP_RUNTIME_BASE,
    apply_option_a_patch,
)
from tools.app_mfd_ram_module import compose_candidate
from tools.app_pld_usb_object5_patch import apply_pld_usb_patch
from tools.qemu_sh4_execution import STAGE0_USB_ENTRY, STAGE0_WORKER_ENTRY


class AppPatcher:
    """Checked in-place byte and u32 patcher over an APP.BIN buffer."""

    def __init__(self, buf: bytearray, amap: AddressMap) -> None:
        self.buf = buf
        self.amap = amap

    def exact(self, va: int, orig: bytes, patched: bytes, label: str) -> None:
        off = self.amap.address_to_offset(va)
        cur = bytes(self.buf[off : off + len(orig)])
        if cur != orig:
            raise ValueError(
                f"{label} at {hex32(va)}: expected {orig.hex()}, got {cur.hex()}"
            )
        self.buf[off : off + len(patched)] = patched

    def u32(self, va: int, orig: int, patched: int, label: str) -> None:
        off = self.amap.address_to_offset(va)
        cur = struct.unpack_from("<I", self.buf, off)[0]
        if cur != orig:
            raise ValueError(
                f"{label} at {hex32(va)}: expected {hex32(orig)}, got {hex32(cur)}"
            )
        struct.pack_into("<I", self.buf, off, patched)


def _compute_pairwise_gaps(
    keys: list[str], indiv_spans: dict[str, list[tuple[int, int]]]
) -> dict[str, int]:
    pairwise_gaps: dict[str, int] = {}
    for i, k1 in enumerate(keys):
        for k2 in keys[i + 1 :]:
            gap = min_span_gap(indiv_spans[k1], indiv_spans[k2])
            if gap < 0:
                raise ValueError(
                    f"Overlapping non-checksum spans between {k1} and {k2}"
                )
            pairwise_gaps[f"{k1}__vs__{k2}"] = gap
    return pairwise_gaps


def _verify_triple_permutations(
    x2j: bytes,
    keys: list[str],
    indiv_deltas: dict[str, list[tuple[int, int, bytes]]],
    direct_abc: bytes,
) -> dict[str, str]:
    perm_hashes: dict[str, str] = {}
    for order in itertools.permutations(keys):
        cur = bytearray(x2j)
        for k in order:
            for s, e, patch_bytes in indiv_deltas[k]:
                cur[s:e] = patch_bytes
        recompute_app_trailing_checksum(cur)
        cur_bytes = bytes(cur)
        label = " -> ".join(k.split("_", 1)[0] for k in order)
        perm_hashes[label] = sha256_bytes(cur_bytes)
        if cur_bytes != direct_abc:
            raise ValueError(f"Non-commutative triple composition for order {label}")
    return perm_hashes


def compose_triple_app(
    x2j: bytes,
    compact_payloads: dict[int, bytes],
    stage0_blob: bytes,
    *,
    byte_packed: bool = False,
) -> tuple[bytes, dict[str, Any]]:
    """Apply Option A Compact (A), stage-0 + 4 KiB RAM (B), and PLD object 5 -> USB (C)."""
    am = AddressMap(APP_RUNTIME_BASE, len(x2j))

    def step_a(blob: bytes) -> bytes:
        out, _ = apply_option_a_patch(
            blob,
            compact_payloads,
            original_x2j_blob=x2j,
            byte_packed=byte_packed,
        )
        return out

    def step_b(blob: bytes) -> bytes:
        out, _ = compose_candidate(blob, am, stage0_blob)
        return out

    def step_c(blob: bytes) -> bytes:
        out, _ = apply_pld_usb_patch(blob)
        return out

    steps = {
        "A_option_a_compact": step_a,
        "B_stage0_ram": step_b,
        "C_pld_usb_obj5": step_c,
    }
    indiv_blobs = {k: fn(x2j) for k, fn in steps.items()}
    indiv_offsets = {
        k: diff_non_checksum_offsets(x2j, b) for k, b in indiv_blobs.items()
    }
    indiv_spans = {k: offsets_to_spans(offs) for k, offs in indiv_offsets.items()}
    indiv_deltas = {
        k: [(s, e, indiv_blobs[k][s:e]) for s, e in spans]
        for k, spans in indiv_spans.items()
    }
    keys = list(steps.keys())
    pairwise_gaps = _compute_pairwise_gaps(keys, indiv_spans)
    direct_abc = step_c(step_b(indiv_blobs["A_option_a_compact"]))
    perm_hashes = _verify_triple_permutations(x2j, keys, indiv_deltas, direct_abc)
    bot_pld_check = verify_bot_and_pld_app_contract(direct_abc)
    assert bot_pld_check["all_valid"] is True
    return direct_abc, {
        "deployable": False,
        "triple_composite_sha256": sha256_bytes(direct_abc),
        "individual_non_checksum_bytes": {k: len(v) for k, v in indiv_offsets.items()},
        "individual_non_checksum_span_counts": {
            k: len(v) for k, v in indiv_spans.items()
        },
        "pairwise_minimum_gap_bytes": pairwise_gaps,
        "all_pairs_strictly_disjoint": all(g >= 0 for g in pairwise_gaps.values()),
        "all_6_permutations_byte_identical": len(set(perm_hashes.values())) == 1,
        "permutation_sha256": perm_hashes,
        "bot_and_pld_validation": bot_pld_check,
    }


def apply_usb_and_button_patches(patcher: AppPatcher) -> list[dict[str, str]]:
    """Apply descriptor/USB hooks, CARWINGS->FUNCTION remap, and USB PLD fixes."""
    patcher.u32(
        WORKER_HOOK_LITERAL_VA, STAGE0_WORKER_ENTRY, EMBEDDED_CODE_VA, "worker_hook"
    )
    patcher.u32(
        USB_HOOK_LITERAL_VA, STAGE0_USB_ENTRY, USB_PLD_AUTO_WRAPPER_VA, "usb_hook"
    )

    button_sites_meta: list[dict[str, str]] = []
    for label, va in CARWINGS_PATCH_SITES:
        patcher.u32(va, EVENT_CARWINGS, EVENT_FUNCTION, label)
        button_sites_meta.append(
            {
                "id": label,
                "address": hex32(va),
                "file_offset": hex32(patcher.amap.address_to_offset(va)),
                "original": hex32(EVENT_CARWINGS),
                "patched": hex32(EVENT_FUNCTION),
            }
        )

    patcher.exact(
        MEDIA_PROBE_PATCH_VA, MEDIA_PROBE_ORIG, MEDIA_PROBE_PATCHED, "media_probe"
    )
    patcher.u32(
        FILE_READ_LITERAL_VA, STOCK_SYS_LOAD_READ_VA, FILTER_DOTFILE_VA, "sys_load_read"
    )
    for lit_va in (PLD_SUM_READ_LITERAL_VA, PLD_COPY_READ_LITERAL_VA):
        patcher.u32(lit_va, STOCK_PLD_READ_VA, PLD_READ_CHUNKED_EXACT_VA, "pld_read")
    for lit_va in (PLD_OPEN_APP_LITERAL_VA, PLD_OPEN_CNF_LITERAL_VA):
        patcher.u32(lit_va, STOCK_PLD_OPEN_VA, PLD_OPEN_NONEMPTY_VA, "pld_open")
    for lit_va in USB_REMOVE_WARNING_LITERALS:
        patcher.u32(
            lit_va,
            STOCK_USB_WARNING_VA,
            USB_EJECT_REBOOT_WRAPPER_VA,
            "usb_remove_warn",
        )
    patcher.u32(
        HDDCHECK_REMOVE_LITERAL_VA,
        STOCK_HDDCHECK_STS_VA,
        USB_HDDCHECK_REMOVE_WRAPPER_VA,
        "hddcheck_remove",
    )
    patcher.exact(
        USB_DEV_VALIDATOR_VA,
        USB_DEV_VALIDATOR_ORIG,
        USB_DEV_VALIDATOR_PATCHED,
        "usb_dev_validator",
    )
    return button_sites_meta


def apply_mfd_and_vcan_patches(patcher: AppPatcher) -> None:
    """Apply Stage 1 presentation, Stage 2 custom slot, and HDLMFD_VcanInit patches."""
    exact_patches = (
        (
            UNIT_UPDATER_TBL_VA,
            UNIT_UPDATER_TBL_ORIG,
            UNIT_UPDATER_TBL_PATCHED,
            "unit_updater_tbl",
        ),
        (
            NEEDLE_LINEAR_EXT6_VA,
            NEEDLE_LINEAR_EXT6_ORIG,
            NEEDLE_LINEAR_EXT6_PATCHED,
            "needle_ext6",
        ),
        (
            NEEDLE_LINEAR_EXT8_VA,
            NEEDLE_LINEAR_EXT8_ORIG,
            NEEDLE_LINEAR_EXT8_PATCHED,
            "needle_ext8",
        ),
        (
            PICKER_HIGHLIGHT_COUNT_VA,
            PICKER_HIGHLIGHT_COUNT_ORIG,
            PICKER_HIGHLIGHT_COUNT_PATCHED,
            "picker_highlight_count",
        ),
        (
            DIAL_READOUT_DEFAULT_BRA_VA,
            DIAL_READOUT_DEFAULT_BRA_ORIG,
            DIAL_READOUT_DEFAULT_BRA_PATCHED,
            "dial_default_bra",
        ),
        (DIAL_READOUT_JT_VA, DIAL_READOUT_JT_ORIG, DIAL_READOUT_JT_PATCHED, "dial_jt"),
        (
            STAGE2_LAYER0_SW_VA,
            STAGE2_LAYER0_SW_ORIG,
            STAGE2_LAYER0_SW_PATCHED,
            "stage2_layer0_sw",
        ),
        (
            STAGE2_LAYER1_SW_VA,
            STAGE2_LAYER1_SW_ORIG,
            STAGE2_LAYER1_SW_PATCHED,
            "stage2_layer1_sw",
        ),
        (
            STAGE2_LAYER2_SW_VA,
            STAGE2_LAYER2_SW_ORIG,
            STAGE2_LAYER2_SW_PATCHED,
            "stage2_layer2_sw",
        ),
    )
    for va, orig, patched, label in exact_patches:
        patcher.exact(va, orig, patched, label)
    for pcnt_va in PICKER_COUNT_VAS:
        patcher.exact(pcnt_va, PICKER_COUNT_ORIG, PICKER_COUNT_PATCHED, "picker_count")
    patcher.u32(
        PICKER_STR_LIT_VA, PICKER_STR_LIT_ORIG, PICKER_STR_LIT_PATCHED, "picker_str_lit"
    )
    patcher.u32(
        PICKER_CID_LIT_VA, PICKER_CID_LIT_ORIG, PICKER_CID_LIT_PATCHED, "picker_cid_lit"
    )
    for lit_va in DIAL_READOUT_SNPRINTF_LITERALS:
        patcher.u32(
            lit_va, STOCK_DIAL_SNPRINTF_VA, DIAL_DIGITAL_FMT_HOOK_VA, "dial_snprintf"
        )
    for lit_va in STAGE2_RETRIEVE_LITERALS:
        patcher.u32(
            lit_va,
            STOCK_RETRIEVE_METRIC_VA,
            RETRIEVE_METRIC_HOOK_VA,
            "stage2_retrieve_metric",
        )
    patcher.u32(
        STAGE2_LAYER0_GUARD_LIT_VA,
        STOCK_DIAL_L0_DRAW_VA,
        DIAL_L0_GUARD_HOOK_VA,
        "stage2_layer0_guard",
    )
    for label, va, orig, patched in VCAN_INIT_SKIP_DEAD_R35_PATCHES:
        patcher.exact(va, orig, patched, label)


def apply_mfd_vehicle_type_gate_patches(
    patcher: AppPatcher, *, enabled: bool = True
) -> dict[str, Any]:
    """Bypass the two MFD VehicleType == 0x5245 startup gates (leave EMS_mgr intact)."""
    sites_meta: list[dict[str, str]] = []
    for label, va, orig, patched in MFD_VEHICLE_TYPE_GATE_PATCHES:
        off = patcher.amap.address_to_offset(va)
        cur = bytes(patcher.buf[off : off + len(orig)])
        if cur != orig:
            raise ValueError(
                f"{label} at {hex32(va)}: expected {orig.hex()}, got {cur.hex()}"
            )
        if enabled:
            patcher.exact(va, orig, patched, label)
        sites_meta.append(
            {
                "id": label,
                "address": hex32(va),
                "file_offset": hex32(off),
                "original": orig.hex(),
                "applied": (patched if enabled else orig).hex(),
            }
        )
    return {
        "enabled": enabled,
        "preserved_ems_mgr_gates": ["0x08212bb4", "0x08212f7a"],
        "sites": sites_meta,
    }
