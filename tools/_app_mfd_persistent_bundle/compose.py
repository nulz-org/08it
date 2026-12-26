"""Persistent Layer 2 APP.BIN bundle composition and metadata builder."""

from __future__ import annotations

from dataclasses import dataclass
import struct
from typing import TYPE_CHECKING, Any

from tools._app_mfd_persistent_bundle.constants import (
    AUTOLOAD_MFDC_SIZE_LIT_VA,
    AUTOLOAD_MFDC_VA_LIT_VA,
    AUTOLOAD_MFDM_BYTES_LIT_VA,
    AUTOLOAD_MFDM_VA_LIT_VA,
    AUTOLOAD_MFDM_WORDS_LIT_VA,
    DEFAULT_AUTOLOAD_BIN,
    DIAL_DIGITAL_FMT_HOOK_VA,
    DIAL_READOUT_SNPRINTF_LITERALS,
    EMBEDDED_CODE_SIZE,
    EMBEDDED_CODE_VA,
    EMBEDDED_MFD1_SLOT_SIZE,
    EMBEDDED_MFD1_VA,
    EMBEDDED_MFDC_CAVE_END_VA,
    EMBEDDED_MFDC_VA,
    EMBEDDED_MFDM_SLOT_SIZE,
    EMBEDDED_MFDM_VA,
    EMBEDDED_TOML_VA,
    EXPECTED_AUTOLOAD_BIN_SHA256,
    INDEX_LANG_DESC_META_ORIG,
    INDEX_LANG_DESC_META_PATCHED,
    INDEX_LANG_DESC_META_VA,
    INDEX_LANG_DESC_TABLE_ORIG,
    INDEX_LANG_DESC_TABLE_PATCHED,
    INDEX_LANG_DESC_TABLE_VA,
    NEEDLE_LINEAR_EXT6_VA,
    NEEDLE_LINEAR_EXT8_VA,
    OPTION_A_POOL_END_VA,
    PICKER_COUNT_VAS,
    PICKER_HIGHLIGHT_COUNT_VA,
    UNIT_UPDATER_TBL_VA,
    VMENU_CAVE_END_VA,
    WORKER_HOOK_LITERAL_VA,
    resolve_bundle_blob_path,
    sha256_bytes,
)
from tools._app_mfd_persistent_bundle.patches import (
    AppPatcher,
    apply_mfd_and_vcan_patches,
    apply_mfd_vehicle_type_gate_patches,
    apply_usb_and_button_patches,
    compose_triple_app,
)
from tools.app_carplay_streamer import (
    CARPLAY_CODE_MAX_SIZE,
    CARPLAY_STATE_SIZE,
    CARPLAY_STATE_VA,
    CARPLAY_VA,
    DEFAULT_CARPLAY_BIN,
    load_carplay_blob,
)
from tools.app_image import AddressMap, hex32
from tools.app_localization_full_en import (
    build_compact_option_a_slot_payloads,
    build_full_en_option_a_slot_payloads,
)
from tools.app_localization_option_a_patch import (
    APP_RUNTIME_BASE,
    DEFAULT_X2J_APP,
    load_verified_stage0_blob,
)
from tools.app_mfd_ecu_control import (
    DEFAULT_ECU_CTRL_BIN,
    ECU_CTRL_BSS_END_VA,
    ECU_CTRL_CODE_MAX_SIZE,
    ECU_CTRL_VA,
    load_ecu_control_blob,
)
from tools.app_mfd_monitor import (
    DEFAULT_MFD_MON_BIN,
    MFD_MON_CODE_MAX_SIZE,
    MFD_MON_STATE_SIZE,
    MFD_MON_STATE_VA,
    MFD_MON_VA,
    load_mfd_mon_blob,
)
from tools.app_mfd_phase_c import (
    DEFAULT_PHASE_C_BIN,
    INDEX_TABLE_CAVE_END_VA,
    PHASE_C_BSS_END_VA,
    PHASE_C_CODE_MAX_SIZE,
    PHASE_C_MLG_HDR_MAX_SIZE,
    PHASE_C_MLG_HDR_VA,
    PHASE_C_VA,
    build_mlg_header_blob,
    load_phase_c_blob,
)
from tools.app_mfd_stage1 import DEFAULT_STAGE1_MFD1
from tools.app_mfd_toml_compiler import (
    DEFAULT_TOML_COMPILER_BIN,
    load_toml_compiler_blob,
)
from tools.app_mfd_ui import (
    DEFAULT_MFD_UI_BIN,
    MFD_UI_CODE_MAX_SIZE,
    MFD_UI_VA,
    load_mfd_ui_blob,
)
from tools.app_mfd_v6_config_module import (
    DEFAULT_CUSTOM_TOML,
    DEFAULT_V6_CODE_BIN,
    build_v6_mfdm,
)
from tools.app_update_path import end_around_word_sum, trailing_checksum_observation
from tools.mfd_config import CompiledMfdConfig, compile_mfd_config_toml

if TYPE_CHECKING:
    from pathlib import Path


@dataclass(frozen=True)
class _LoadedBundlePayloads:
    autoload_buf: bytes
    mfd1: bytes
    compiled_cfg: CompiledMfdConfig
    mfdc_blob: bytes
    mfdm: bytes
    toml_compiler_blob: bytes
    mfd_ui_blob: bytes
    phase_c_blob: bytes
    mlg_hdr_blob: bytes
    ecu_ctrl_blob: bytes
    mfd_mon_blob: bytes
    carplay_blob: bytes
    mfd_mon_bss_end_va: int
    carplay_bss_end_va: int
    config_toml_path: Path


def _check_slot_limit(name: str, blob: bytes, limit: int, desc: str) -> None:
    if len(blob) > limit:
        raise ValueError(f"Embedded {name} ({len(blob)} B) exceeds {desc} ({limit} B)")


def _load_and_validate_payloads(
    *,
    autoload_bin_path: Path,
    mfd1_path: Path,
    v6_code_path: Path,
    config_toml_path: Path,
) -> _LoadedBundlePayloads:
    autoload_bin = autoload_bin_path.read_bytes()
    if len(autoload_bin) != EMBEDDED_CODE_SIZE:
        raise ValueError(
            f"autoload code size {len(autoload_bin)} != {EMBEDDED_CODE_SIZE}"
        )
    if sha256_bytes(autoload_bin) != EXPECTED_AUTOLOAD_BIN_SHA256:
        raise ValueError(
            f"autoload code SHA-256 mismatch: {sha256_bytes(autoload_bin)}"
        )

    mfd1 = mfd1_path.read_bytes()
    if len(mfd1) != 1406:
        raise ValueError(f"Expected 1406-byte MFD1, got {len(mfd1)}")

    compiled_cfg = compile_mfd_config_toml(config_toml_path)
    mfdc_blob = compiled_cfg.binary
    mfdm = build_v6_mfdm(compiled_cfg.can_ids, code_path=v6_code_path)
    if len(mfdm) % 4 != 0:
        raise ValueError(f"MFDM-v6 container size {len(mfdm)} must be 4-byte aligned")

    mfdm_end_va = EMBEDDED_MFDM_VA + len(mfdm)
    mfdm_slot_end_va = EMBEDDED_MFDM_VA + EMBEDDED_MFDM_SLOT_SIZE
    if mfdm_end_va > mfdm_slot_end_va:
        raise ValueError(
            f"Embedded MFDM overflows 64 KiB VMENU slot: "
            f"{hex32(mfdm_end_va)} > {hex32(mfdm_slot_end_va)} "
            f"(excess {mfdm_end_va - mfdm_slot_end_va} bytes)"
        )

    mfdc_end_va = EMBEDDED_MFDC_VA + len(mfdc_blob)
    if mfdc_end_va > EMBEDDED_TOML_VA:
        raise ValueError(
            f"Embedded MFDC overflows into TOML compiler slot: "
            f"{hex32(mfdc_end_va)} > {hex32(EMBEDDED_TOML_VA)} "
            f"(excess {mfdc_end_va - EMBEDDED_TOML_VA} bytes)"
        )

    toml_compiler_blob = load_toml_compiler_blob(
        resolve_bundle_blob_path("DEFAULT_TOML_COMPILER_BIN", DEFAULT_TOML_COMPILER_BIN)
    )
    toml_end_va = EMBEDDED_TOML_VA + len(toml_compiler_blob)
    if toml_end_va > EMBEDDED_MFDC_CAVE_END_VA:
        raise ValueError(
            f"Embedded TOML compiler overflows reclaimed INDEX cave end: "
            f"{hex32(toml_end_va)} > {hex32(EMBEDDED_MFDC_CAVE_END_VA)}"
        )

    mfd_ui_blob = load_mfd_ui_blob(
        resolve_bundle_blob_path("DEFAULT_MFD_UI_BIN", DEFAULT_MFD_UI_BIN)
    )
    _check_slot_limit("MFD_UI", mfd_ui_blob, MFD_UI_CODE_MAX_SIZE, "64 KiB VMENU slot")

    phase_c_blob = load_phase_c_blob(
        resolve_bundle_blob_path("DEFAULT_PHASE_C_BIN", DEFAULT_PHASE_C_BIN)
    )
    _check_slot_limit(
        "MFD_LOG", phase_c_blob, PHASE_C_CODE_MAX_SIZE, "64 KiB VMENU slot"
    )

    mlg_hdr_blob = build_mlg_header_blob()
    _check_slot_limit("MLG header", mlg_hdr_blob, PHASE_C_MLG_HDR_MAX_SIZE, "slot")

    ecu_ctrl_blob = load_ecu_control_blob(
        resolve_bundle_blob_path("DEFAULT_ECU_CTRL_BIN", DEFAULT_ECU_CTRL_BIN)
    )
    _check_slot_limit(
        "ECU_CTRL", ecu_ctrl_blob, ECU_CTRL_CODE_MAX_SIZE, "64 KiB VMENU slot"
    )

    mfd_mon_blob = load_mfd_mon_blob(
        resolve_bundle_blob_path("DEFAULT_MFD_MON_BIN", DEFAULT_MFD_MON_BIN)
    )
    _check_slot_limit(
        "MFD_MON", mfd_mon_blob, MFD_MON_CODE_MAX_SIZE, "64 KiB VMENU slot"
    )
    mfd_mon_bss_end_va = MFD_MON_STATE_VA + MFD_MON_STATE_SIZE

    carplay_blob = load_carplay_blob(
        resolve_bundle_blob_path("DEFAULT_CARPLAY_BIN", DEFAULT_CARPLAY_BIN)
    )
    _check_slot_limit(
        "CARPLAY", carplay_blob, CARPLAY_CODE_MAX_SIZE, "64 KiB VMENU slot"
    )
    carplay_bss_end_va = CARPLAY_STATE_VA + CARPLAY_STATE_SIZE
    if carplay_bss_end_va > INDEX_TABLE_CAVE_END_VA:
        raise ValueError(
            f"Static BSS end {hex32(carplay_bss_end_va)} exceeds reclaimed INDEX table cave "
            f"{hex32(INDEX_TABLE_CAVE_END_VA)}"
        )

    autoload_buf = bytearray(autoload_bin)
    struct.pack_into(
        "<I", autoload_buf, AUTOLOAD_MFDM_VA_LIT_VA - EMBEDDED_CODE_VA, EMBEDDED_MFDM_VA
    )
    struct.pack_into(
        "<I",
        autoload_buf,
        AUTOLOAD_MFDM_WORDS_LIT_VA - EMBEDDED_CODE_VA,
        len(mfdm) // 4,
    )
    struct.pack_into(
        "<I", autoload_buf, AUTOLOAD_MFDM_BYTES_LIT_VA - EMBEDDED_CODE_VA, len(mfdm)
    )
    struct.pack_into(
        "<I", autoload_buf, AUTOLOAD_MFDC_VA_LIT_VA - EMBEDDED_CODE_VA, EMBEDDED_MFDC_VA
    )
    struct.pack_into(
        "<I", autoload_buf, AUTOLOAD_MFDC_SIZE_LIT_VA - EMBEDDED_CODE_VA, len(mfdc_blob)
    )
    return _LoadedBundlePayloads(
        autoload_buf=bytes(autoload_buf),
        mfd1=mfd1,
        compiled_cfg=compiled_cfg,
        mfdc_blob=mfdc_blob,
        mfdm=mfdm,
        toml_compiler_blob=toml_compiler_blob,
        mfd_ui_blob=mfd_ui_blob,
        phase_c_blob=phase_c_blob,
        mlg_hdr_blob=mlg_hdr_blob,
        ecu_ctrl_blob=ecu_ctrl_blob,
        mfd_mon_blob=mfd_mon_blob,
        carplay_blob=carplay_blob,
        mfd_mon_bss_end_va=mfd_mon_bss_end_va,
        carplay_bss_end_va=carplay_bss_end_va,
        config_toml_path=config_toml_path,
    )


def _embed_all_payloads(patcher: AppPatcher, payloads: _LoadedBundlePayloads) -> None:
    buf, amap = patcher.buf, patcher.amap
    tail_off = amap.address_to_offset(EMBEDDED_CODE_VA)
    tail_end_off = amap.address_to_offset(EMBEDDED_MFD1_VA + EMBEDDED_MFD1_SLOT_SIZE)
    if any(buf[tail_off:tail_end_off]):
        raise ValueError(
            f"Option A tail [{hex32(EMBEDDED_CODE_VA)}, {hex32(EMBEDDED_MFD1_VA + EMBEDDED_MFD1_SLOT_SIZE)}) "
            "is not empty zero padding!"
        )
    for slot_name, slot_va, slot_sz in (
        ("MFDM", EMBEDDED_MFDM_VA, EMBEDDED_MFDM_SLOT_SIZE),
        ("MFD_UI", MFD_UI_VA, MFD_UI_CODE_MAX_SIZE),
        ("MFD_LOG", PHASE_C_VA, PHASE_C_CODE_MAX_SIZE),
        ("ECU_CTRL", ECU_CTRL_VA, ECU_CTRL_CODE_MAX_SIZE),
        ("MFD_MON", MFD_MON_VA, MFD_MON_CODE_MAX_SIZE),
        ("CARPLAY", CARPLAY_VA, CARPLAY_CODE_MAX_SIZE),
    ):
        slot_off = amap.address_to_offset(slot_va)
        if any(buf[slot_off : slot_off + slot_sz]):
            raise ValueError(
                f"VMENU {slot_name} slot [{hex32(slot_va)}, {hex32(slot_va + slot_sz)}) "
                "is not empty zero padding!"
            )

    buf[tail_off : tail_off + EMBEDDED_CODE_SIZE] = payloads.autoload_buf

    mfd1_off = amap.address_to_offset(EMBEDDED_MFD1_VA)
    buf[mfd1_off : mfd1_off + len(payloads.mfd1)] = payloads.mfd1
    buf[mfd1_off + len(payloads.mfd1) : mfd1_off + EMBEDDED_MFD1_SLOT_SIZE] = (
        b"\x00" * (EMBEDDED_MFD1_SLOT_SIZE - len(payloads.mfd1))
    )

    mfdm_off = amap.address_to_offset(EMBEDDED_MFDM_VA)
    buf[mfdm_off : mfdm_off + len(payloads.mfdm)] = payloads.mfdm

    patcher.u32(
        INDEX_LANG_DESC_TABLE_VA,
        INDEX_LANG_DESC_TABLE_ORIG,
        INDEX_LANG_DESC_TABLE_PATCHED,
        "index_lang_desc_table",
    )
    patcher.u32(
        INDEX_LANG_DESC_META_VA,
        INDEX_LANG_DESC_META_ORIG,
        INDEX_LANG_DESC_META_PATCHED,
        "index_lang_desc_meta",
    )
    mfdc_off = amap.address_to_offset(EMBEDDED_MFDC_VA)
    mfdc_cave_end_off = amap.address_to_offset(EMBEDDED_MFDC_CAVE_END_VA)
    buf[mfdc_off:mfdc_cave_end_off] = b"\x00" * (mfdc_cave_end_off - mfdc_off)
    buf[mfdc_off : mfdc_off + len(payloads.mfdc_blob)] = payloads.mfdc_blob
    toml_off = amap.address_to_offset(EMBEDDED_TOML_VA)
    buf[toml_off : toml_off + len(payloads.toml_compiler_blob)] = (
        payloads.toml_compiler_blob
    )

    for va, blob in (
        (MFD_UI_VA, payloads.mfd_ui_blob),
        (PHASE_C_VA, payloads.phase_c_blob),
        (ECU_CTRL_VA, payloads.ecu_ctrl_blob),
        (MFD_MON_VA, payloads.mfd_mon_blob),
        (CARPLAY_VA, payloads.carplay_blob),
    ):
        off = amap.address_to_offset(va)
        buf[off : off + len(blob)] = blob

    mlg_hdr_off = amap.address_to_offset(PHASE_C_MLG_HDR_VA)
    idx_tbl_end_off = amap.address_to_offset(INDEX_TABLE_CAVE_END_VA)
    buf[mlg_hdr_off:idx_tbl_end_off] = b"\x00" * (idx_tbl_end_off - mlg_hdr_off)
    buf[mlg_hdr_off : mlg_hdr_off + len(payloads.mlg_hdr_blob)] = payloads.mlg_hdr_blob


def _build_embedded_autoload_meta(payloads: _LoadedBundlePayloads) -> dict[str, Any]:
    mfdm_end_va = EMBEDDED_MFDM_VA + len(payloads.mfdm)
    mfdm_slot_end_va = EMBEDDED_MFDM_VA + EMBEDDED_MFDM_SLOT_SIZE
    mfdc_end_va = EMBEDDED_MFDC_VA + len(payloads.mfdc_blob)
    toml_end_va = EMBEDDED_TOML_VA + len(payloads.toml_compiler_blob)
    compiled_cfg = payloads.compiled_cfg
    return {
        "worker_hook_literal_va": hex32(WORKER_HOOK_LITERAL_VA),
        "code_va": hex32(EMBEDDED_CODE_VA),
        "code_size": EMBEDDED_CODE_SIZE,
        "code_sha256": sha256_bytes(payloads.autoload_buf),
        "mfd1_va": hex32(EMBEDDED_MFD1_VA),
        "mfd1_size": len(payloads.mfd1),
        "mfd1_sha256": sha256_bytes(payloads.mfd1),
        "mfdm_va": hex32(EMBEDDED_MFDM_VA),
        "mfdm_size": len(payloads.mfdm),
        "mfdm_sha256": sha256_bytes(payloads.mfdm),
        "mfdc_va": hex32(EMBEDDED_MFDC_VA),
        "mfdc_size": len(payloads.mfdc_blob),
        "mfdc_sha256": sha256_bytes(payloads.mfdc_blob),
        "toml_compiler_va": hex32(EMBEDDED_TOML_VA),
        "toml_compiler_size": len(payloads.toml_compiler_blob),
        "toml_compiler_sha256": sha256_bytes(payloads.toml_compiler_blob),
        "mfd_ui_va": hex32(MFD_UI_VA),
        "mfd_ui_size": len(payloads.mfd_ui_blob),
        "mfd_ui_headroom_bytes": MFD_UI_CODE_MAX_SIZE - len(payloads.mfd_ui_blob),
        "mfd_ui_sha256": sha256_bytes(payloads.mfd_ui_blob),
        "phase_c_va": hex32(PHASE_C_VA),
        "phase_c_size": len(payloads.phase_c_blob),
        "phase_c_headroom_bytes": PHASE_C_CODE_MAX_SIZE - len(payloads.phase_c_blob),
        "phase_c_sha256": sha256_bytes(payloads.phase_c_blob),
        "phase_c_bss_end_va": hex32(PHASE_C_BSS_END_VA),
        "mlg_hdr_va": hex32(PHASE_C_MLG_HDR_VA),
        "mlg_hdr_size": len(payloads.mlg_hdr_blob),
        "ecu_control_va": hex32(ECU_CTRL_VA),
        "ecu_control_size": len(payloads.ecu_ctrl_blob),
        "ecu_control_headroom_bytes": ECU_CTRL_CODE_MAX_SIZE
        - len(payloads.ecu_ctrl_blob),
        "ecu_control_sha256": sha256_bytes(payloads.ecu_ctrl_blob),
        "ecu_control_bss_end_va": hex32(ECU_CTRL_BSS_END_VA),
        "mfd_mon_va": hex32(MFD_MON_VA),
        "mfd_mon_size": len(payloads.mfd_mon_blob),
        "mfd_mon_headroom_bytes": MFD_MON_CODE_MAX_SIZE - len(payloads.mfd_mon_blob),
        "mfd_mon_sha256": sha256_bytes(payloads.mfd_mon_blob),
        "mfd_mon_bss_end_va": hex32(payloads.mfd_mon_bss_end_va),
        "carplay_va": hex32(CARPLAY_VA),
        "carplay_size": len(payloads.carplay_blob),
        "carplay_headroom_bytes": CARPLAY_CODE_MAX_SIZE - len(payloads.carplay_blob),
        "carplay_sha256": sha256_bytes(payloads.carplay_blob),
        "carplay_bss_end_va": hex32(payloads.carplay_bss_end_va),
        "vmenu_free_tail_bytes": VMENU_CAVE_END_VA
        - (CARPLAY_VA + CARPLAY_CODE_MAX_SIZE),
        "phase_c_cave_headroom_bytes": INDEX_TABLE_CAVE_END_VA
        - payloads.carplay_bss_end_va,
        "config_toml": str(payloads.config_toml_path),
        "can_ids": [f"0x{cid:03x}" for cid in compiled_cfg.can_ids],
        "descriptor_count": len(compiled_cfg.descriptors),
        "custom_string_count": len(compiled_cfg.str_binds),
        "ram_patch_count": len(compiled_cfg.ram_patches),
        "remaining_pool_headroom_bytes": OPTION_A_POOL_END_VA
        - (EMBEDDED_MFD1_VA + EMBEDDED_MFD1_SLOT_SIZE),
        "mfdm_slot_headroom_bytes": mfdm_slot_end_va - mfdm_end_va,
        "mfdc_headroom_before_toml_bytes": EMBEDDED_TOML_VA - mfdc_end_va,
        "toml_cave_headroom_bytes": EMBEDDED_MFDC_CAVE_END_VA - toml_end_va,
        "mfdc_cave_headroom_bytes": EMBEDDED_MFDC_CAVE_END_VA - toml_end_va,
    }


def compose_persistent_app(  # noqa: PLR0913
    *,
    x2j_path: Path = DEFAULT_X2J_APP,
    x2e_path: Path | None = None,
    autoload_bin_path: Path = DEFAULT_AUTOLOAD_BIN,
    mfd1_path: Path = DEFAULT_STAGE1_MFD1,
    v6_code_path: Path = DEFAULT_V6_CODE_BIN,
    config_toml_path: Path = DEFAULT_CUSTOM_TOML,
    full_en: bool = True,
    bypass_mfd_vehicle_type_gate: bool = True,
) -> tuple[bytes, dict[str, Any]]:
    """Compose the Stage 1 persistent APP.BIN and verify every byte contract."""
    x2j_bytes = x2j_path.read_bytes()
    x2e_bytes = (
        x2e_path.read_bytes() if x2e_path is not None and x2e_path.is_file() else None
    )
    if full_en:
        compact_payloads, localization_meta = build_full_en_option_a_slot_payloads(
            x2j_bytes, x2e_bytes
        )
    else:
        compact_payloads = build_compact_option_a_slot_payloads(x2j_bytes, x2e_bytes)
        localization_meta = {"mode": "option_a_compact_self_contained"}
    triple_bytes, _triple_meta = compose_triple_app(
        x2j_bytes,
        compact_payloads,
        load_verified_stage0_blob(),
        byte_packed=True,
    )
    payloads = _load_and_validate_payloads(
        autoload_bin_path=autoload_bin_path,
        mfd1_path=mfd1_path,
        v6_code_path=v6_code_path,
        config_toml_path=config_toml_path,
    )

    amap = AddressMap(APP_RUNTIME_BASE, len(triple_bytes))
    buf = bytearray(triple_bytes)
    patcher = AppPatcher(buf, amap)
    _embed_all_payloads(patcher, payloads)
    button_sites_meta = apply_usb_and_button_patches(patcher)
    apply_mfd_and_vcan_patches(patcher)
    mfd_gate_meta = apply_mfd_vehicle_type_gate_patches(
        patcher, enabled=bypass_mfd_vehicle_type_gate
    )

    body_sum = end_around_word_sum(bytes(buf[:-4]))
    struct.pack_into("<I", buf, len(buf) - 4, (-body_sum) & 0xFFFFFFFF)
    final_bytes = bytes(buf)
    chk = trailing_checksum_observation(final_bytes)
    if not chk["valid_as_complete_descriptor_region"]:
        raise ValueError(f"Final trailing checksum invalid: {chk}")

    meta: dict[str, Any] = {
        "base_triple_sha256": sha256_bytes(triple_bytes),
        "output_size_bytes": len(final_bytes),
        "output_sha256": sha256_bytes(final_bytes),
        "trailing_checksum": chk,
        "localization": localization_meta,
        "button_remap": button_sites_meta,
        "mfd_vehicle_type_gate_patch": mfd_gate_meta,
        "stage1_patches": {
            "unit_updater_tbl": hex32(UNIT_UPDATER_TBL_VA),
            "needle_linear_ext6": hex32(NEEDLE_LINEAR_EXT6_VA),
            "needle_linear_ext8": hex32(NEEDLE_LINEAR_EXT8_VA),
            "picker_unlock_counts": [hex32(v) for v in PICKER_COUNT_VAS],
            "picker_highlight_count": hex32(PICKER_HIGHLIGHT_COUNT_VA),
            "dial_digital_fmt_hook": hex32(DIAL_DIGITAL_FMT_HOOK_VA),
            "dial_snprintf_literals": [
                hex32(v) for v in DIAL_READOUT_SNPRINTF_LITERALS
            ],
        },
        "embedded_autoload": _build_embedded_autoload_meta(payloads),
    }
    return final_bytes, meta
