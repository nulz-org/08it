"""Build and QEMU-verify the Stage 1 persistent X2J92044 APP.BIN bundle.

Extends the triple composite (Option A Compact EN + stage-0 + 14-byte PLD USB)
with persistent customizations so the unit boots directly into a declarative,
USB-hot-reloadable custom MFD setup without requiring a USB stick at boot:
  1. Hardware button remap: CARWINGS (key_no 0x33, event 0x1036) -> FUNCTION
     (event 0x105c, opens MFD) in Table[7] (0x09ec6cec, csw=0x5e) and fallback
     Table[11] (0x09ec732c, csw=0xd0). Secret key combos run before center-
     switch table lookup and remain intact.
  2. Cold-boot embedded autoload: places `boot_worker_wrapper` + USB PLD/eject
     wrappers + `dial_digital_fmt_hook` (assembled via Ghidra AssembleSh4.java)
     plus byte-identical MFD1 (stage-1), MFDM-v6 (unified fixed-point + float32
     graph runtime), and compiled MFDC binary (from configs/custom-mfd.toml)
     in the unused aligned tail of the Option A Compact string pool
     (0x098D7204..0x098D922E).
  3. Permanent Stage 1 MFD presentation patches in APP.BIN:
     - Disable stock unit-switch clobber on custom dials 4 & 7 (0x091f3d0c).
     - Linearize stock boost/timing needle math on ext 6 & ext 8 (0x091f398e/94).
     - Unlock all 19 MFD parameters in the Big Meter picker (palette 0,
       0x091e735a / 0x091e74e8 / 0x091e74ec).
     - Enable per-dial digital readouts across all 10 dials via
       `dial_digital_fmt_hook` (0x091f2dce / 0x091f2ddc..0x091f2dee /
       0x091f2fc8 / 0x091f30ac).
  4. Native USB PLD update + USB-unplug auto-reboot + 5-second USB hot-reload
     of `/x/MFD/config.toml` or `/x/MFD/config.bin` when USB does not contain `APP0001`.
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys
from typing import Any

if __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from tools._app_mfd_persistent_bundle.compose import compose_persistent_app
from tools._app_mfd_persistent_bundle.constants import (
    AUTOLOAD_MFDC_SIZE_LIT_VA,
    AUTOLOAD_MFDC_VA_LIT_VA,
    AUTOLOAD_MFDM_BYTES_LIT_VA,
    AUTOLOAD_MFDM_VA_LIT_VA,
    AUTOLOAD_MFDM_WORDS_LIT_VA,
    CARWINGS_PATCH_SITES,
    DEFAULT_AUTOLOAD_BIN,
    DIAL_DIGITAL_FMT_HOOK_VA,
    DIAL_L0_GUARD_HOOK_VA,
    DIAL_PCT_D_STR_VA,
    DIAL_READOUT_DEFAULT_BRA_ORIG,
    DIAL_READOUT_DEFAULT_BRA_PATCHED,
    DIAL_READOUT_DEFAULT_BRA_VA,
    DIAL_READOUT_JT_ORIG,
    DIAL_READOUT_JT_PATCHED,
    DIAL_READOUT_JT_VA,
    DIAL_READOUT_SNPRINTF_LITERALS,
    DIAL_STARS_STR_VA,
    EJECT_BZERO_VA,
    EJECT_OSM_SEND_VA,
    EMBEDDED_CODE_SIZE,
    EMBEDDED_CODE_VA,
    EMBEDDED_END_VA,
    EMBEDDED_MFD1_SLOT_SIZE,
    EMBEDDED_MFD1_VA,
    EMBEDDED_MFDC_CAVE_END_VA,
    EMBEDDED_MFDC_SIZE,
    EMBEDDED_MFDC_VA,
    EMBEDDED_MFDM_END_VA,
    EMBEDDED_MFDM_SIZE,
    EMBEDDED_MFDM_SLOT_SIZE,
    EMBEDDED_MFDM_VA,
    EMBEDDED_TOML_VA,
    EVENT_CARWINGS,
    EVENT_FUNCTION,
    EXPECTED_AUTOLOAD_BIN_SHA256,
    FILE_READ_LITERAL_VA,
    FILTER_DOTFILE_VA,
    HDDCHECK_REMOVE_LITERAL_VA,
    INDEX_LANG_DESC_META_ORIG,
    INDEX_LANG_DESC_META_PATCHED,
    INDEX_LANG_DESC_META_VA,
    INDEX_LANG_DESC_TABLE_ORIG,
    INDEX_LANG_DESC_TABLE_PATCHED,
    INDEX_LANG_DESC_TABLE_VA,
    MEDIA_PROBE_ORIG,
    MEDIA_PROBE_PATCH_VA,
    MEDIA_PROBE_PATCHED,
    MFD_ROOT_INIT_GATE_BRANCH_VA,
    MFD_ROOT_INIT_GATE_ENTRY_VA,
    MFD_ROOT_INIT_GATE_EXIT_VA,
    MFD_ROOT_INIT_GATE_ORIG,
    MFD_ROOT_INIT_GATE_PATCHED,
    MFD_TASK_GATE_BRANCH_VA,
    MFD_TASK_GATE_ENTRY_VA,
    MFD_TASK_GATE_EXIT_VA,
    MFD_TASK_GATE_ORIG,
    MFD_TASK_GATE_PATCHED,
    MFD_VEHICLE_TYPE_GATE_PATCHES,
    MMAIN001_BYTES,
    NEEDLE_LINEAR_EXT6_ORIG,
    NEEDLE_LINEAR_EXT6_PATCHED,
    NEEDLE_LINEAR_EXT6_VA,
    NEEDLE_LINEAR_EXT8_ORIG,
    NEEDLE_LINEAR_EXT8_PATCHED,
    NEEDLE_LINEAR_EXT8_VA,
    OPTION_A_POOL_END_VA,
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
    REBOOT_CB_PTR_VA,
    RETRIEVE_METRIC_HOOK_VA,
    SRAM_BOOT_MAGIC_LIT_VA,
    STAGE2_EXT_INPUT_PTR_VA,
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
    SYS_PWR_TASK_PTR_VA,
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
    VCAN_INIT_REG_HELPER_VA,
    VCAN_INIT_SKIP_DEAD_R35_PATCHES,
    VCAN_INIT_VA,
    VMENU_CAVE_END_VA,
    VMENU_CAVE_START_VA,
    WORKER_HOOK_LITERAL_VA,
    ZZATTRIB_BYTES,
    diff_non_checksum_offsets,
    emit_pld_tree,
    min_span_gap,
    offsets_to_spans,
    sha256_bytes,
    verify_bot_and_pld_app_contract,
)
from tools._app_mfd_persistent_bundle.patches import compose_triple_app
from tools._app_mfd_persistent_bundle.qemu_coldboot_and_pld import (
    verify_persistent_bundle_in_qemu,
)
from tools.app_carplay_streamer import DEFAULT_CARPLAY_BIN
from tools.app_localization_option_a_patch import (
    APP_RUNTIME_BASE,
    DEFAULT_X2E_APP,
    DEFAULT_X2J_APP,
)
from tools.app_mfd_ecu_control import DEFAULT_ECU_CTRL_BIN
from tools.app_mfd_monitor import DEFAULT_MFD_MON_BIN
from tools.app_mfd_phase_c import DEFAULT_PHASE_C_BIN
from tools.app_mfd_stage1 import DEFAULT_STAGE1_MFD1
from tools.app_mfd_toml_compiler import DEFAULT_TOML_COMPILER_BIN
from tools.app_mfd_ui import DEFAULT_MFD_UI_BIN
from tools.app_mfd_v6_config_module import DEFAULT_CUSTOM_TOML, DEFAULT_V6_CODE_BIN
from tools.mfd_config import compile_mfd_config_toml
from tools.qemu_sh4_execution import STAGE0_WORKER_ENTRY

__all__ = [
    "APP_RUNTIME_BASE",
    "AUTOLOAD_MFDC_SIZE_LIT_VA",
    "AUTOLOAD_MFDC_VA_LIT_VA",
    "AUTOLOAD_MFDM_BYTES_LIT_VA",
    "AUTOLOAD_MFDM_VA_LIT_VA",
    "AUTOLOAD_MFDM_WORDS_LIT_VA",
    "CARWINGS_PATCH_SITES",
    "DEFAULT_AUTOLOAD_BIN",
    "DEFAULT_CARPLAY_BIN",
    "DEFAULT_CUSTOM_TOML",
    "DEFAULT_ECU_CTRL_BIN",
    "DEFAULT_MFD_MON_BIN",
    "DEFAULT_MFD_UI_BIN",
    "DEFAULT_PHASE_C_BIN",
    "DEFAULT_STAGE1_MFD1",
    "DEFAULT_TOML_COMPILER_BIN",
    "DEFAULT_V6_CODE_BIN",
    "DEFAULT_X2E_APP",
    "DEFAULT_X2J_APP",
    "DIAL_DIGITAL_FMT_HOOK_VA",
    "DIAL_L0_GUARD_HOOK_VA",
    "DIAL_PCT_D_STR_VA",
    "DIAL_READOUT_DEFAULT_BRA_ORIG",
    "DIAL_READOUT_DEFAULT_BRA_PATCHED",
    "DIAL_READOUT_DEFAULT_BRA_VA",
    "DIAL_READOUT_JT_ORIG",
    "DIAL_READOUT_JT_PATCHED",
    "DIAL_READOUT_JT_VA",
    "DIAL_READOUT_SNPRINTF_LITERALS",
    "DIAL_STARS_STR_VA",
    "EJECT_BZERO_VA",
    "EJECT_OSM_SEND_VA",
    "EMBEDDED_CODE_SIZE",
    "EMBEDDED_CODE_VA",
    "EMBEDDED_END_VA",
    "EMBEDDED_MFD1_SLOT_SIZE",
    "EMBEDDED_MFD1_VA",
    "EMBEDDED_MFDC_CAVE_END_VA",
    "EMBEDDED_MFDC_SIZE",
    "EMBEDDED_MFDC_VA",
    "EMBEDDED_MFDM_END_VA",
    "EMBEDDED_MFDM_SIZE",
    "EMBEDDED_MFDM_SLOT_SIZE",
    "EMBEDDED_MFDM_VA",
    "EMBEDDED_TOML_VA",
    "EVENT_CARWINGS",
    "EVENT_FUNCTION",
    "EXPECTED_AUTOLOAD_BIN_SHA256",
    "FILE_READ_LITERAL_VA",
    "FILTER_DOTFILE_VA",
    "HDDCHECK_REMOVE_LITERAL_VA",
    "INDEX_LANG_DESC_META_ORIG",
    "INDEX_LANG_DESC_META_PATCHED",
    "INDEX_LANG_DESC_META_VA",
    "INDEX_LANG_DESC_TABLE_ORIG",
    "INDEX_LANG_DESC_TABLE_PATCHED",
    "INDEX_LANG_DESC_TABLE_VA",
    "MEDIA_PROBE_ORIG",
    "MEDIA_PROBE_PATCHED",
    "MEDIA_PROBE_PATCH_VA",
    "MFD_ROOT_INIT_GATE_BRANCH_VA",
    "MFD_ROOT_INIT_GATE_ENTRY_VA",
    "MFD_ROOT_INIT_GATE_EXIT_VA",
    "MFD_ROOT_INIT_GATE_ORIG",
    "MFD_ROOT_INIT_GATE_PATCHED",
    "MFD_TASK_GATE_BRANCH_VA",
    "MFD_TASK_GATE_ENTRY_VA",
    "MFD_TASK_GATE_EXIT_VA",
    "MFD_TASK_GATE_ORIG",
    "MFD_TASK_GATE_PATCHED",
    "MFD_VEHICLE_TYPE_GATE_PATCHES",
    "MMAIN001_BYTES",
    "NEEDLE_LINEAR_EXT6_ORIG",
    "NEEDLE_LINEAR_EXT6_PATCHED",
    "NEEDLE_LINEAR_EXT6_VA",
    "NEEDLE_LINEAR_EXT8_ORIG",
    "NEEDLE_LINEAR_EXT8_PATCHED",
    "NEEDLE_LINEAR_EXT8_VA",
    "OPTION_A_POOL_END_VA",
    "PICKER_CID_LIT_ORIG",
    "PICKER_CID_LIT_PATCHED",
    "PICKER_CID_LIT_VA",
    "PICKER_COUNT_ORIG",
    "PICKER_COUNT_PATCHED",
    "PICKER_COUNT_VAS",
    "PICKER_HIGHLIGHT_COUNT_ORIG",
    "PICKER_HIGHLIGHT_COUNT_PATCHED",
    "PICKER_HIGHLIGHT_COUNT_VA",
    "PICKER_STR_LIT_ORIG",
    "PICKER_STR_LIT_PATCHED",
    "PICKER_STR_LIT_VA",
    "PLD_COPY_READ_LITERAL_VA",
    "PLD_OPEN_APP_LITERAL_VA",
    "PLD_OPEN_CNF_LITERAL_VA",
    "PLD_OPEN_NONEMPTY_VA",
    "PLD_READ_CHUNKED_EXACT_VA",
    "PLD_SUM_READ_LITERAL_VA",
    "REBOOT_CB_PTR_VA",
    "RETRIEVE_METRIC_HOOK_VA",
    "SRAM_BOOT_MAGIC_LIT_VA",
    "STAGE0_WORKER_ENTRY",
    "STAGE2_EXT_INPUT_PTR_VA",
    "STAGE2_LAYER0_GUARD_LIT_VA",
    "STAGE2_LAYER0_SW_ORIG",
    "STAGE2_LAYER0_SW_PATCHED",
    "STAGE2_LAYER0_SW_VA",
    "STAGE2_LAYER1_SW_ORIG",
    "STAGE2_LAYER1_SW_PATCHED",
    "STAGE2_LAYER1_SW_VA",
    "STAGE2_LAYER2_SW_ORIG",
    "STAGE2_LAYER2_SW_PATCHED",
    "STAGE2_LAYER2_SW_VA",
    "STAGE2_RETRIEVE_LITERALS",
    "STOCK_DIAL_L0_DRAW_VA",
    "STOCK_DIAL_SNPRINTF_VA",
    "STOCK_HDDCHECK_STS_VA",
    "STOCK_PLD_OPEN_VA",
    "STOCK_PLD_READ_VA",
    "STOCK_RETRIEVE_METRIC_VA",
    "STOCK_SYS_LOAD_READ_VA",
    "STOCK_USB_WARNING_VA",
    "SYS_PWR_TASK_PTR_VA",
    "UNIT_UPDATER_TBL_ORIG",
    "UNIT_UPDATER_TBL_PATCHED",
    "UNIT_UPDATER_TBL_VA",
    "USB_DEV_VALIDATOR_ORIG",
    "USB_DEV_VALIDATOR_PATCHED",
    "USB_DEV_VALIDATOR_VA",
    "USB_EJECT_REBOOT_WRAPPER_VA",
    "USB_HDDCHECK_REMOVE_WRAPPER_VA",
    "USB_HOOK_LITERAL_VA",
    "USB_PLD_AUTO_WRAPPER_VA",
    "USB_REMOVE_WARNING_LITERALS",
    "VCAN_INIT_REG_HELPER_VA",
    "VCAN_INIT_SKIP_DEAD_R35_PATCHES",
    "VCAN_INIT_VA",
    "VMENU_CAVE_END_VA",
    "VMENU_CAVE_START_VA",
    "WORKER_HOOK_LITERAL_VA",
    "ZZATTRIB_BYTES",
    "compose_persistent_app",
    "compose_triple_app",
    "diff_non_checksum_offsets",
    "emit_pld_tree",
    "main",
    "min_span_gap",
    "offsets_to_spans",
    "sha256_bytes",
    "verify_bot_and_pld_app_contract",
    "verify_persistent_bundle_in_qemu",
]


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(
        description="Build and QEMU-verify the Stage 1 persistent X2J92044 APP.BIN bundle."
    )
    p.add_argument(
        "--config-toml",
        type=Path,
        default=DEFAULT_CUSTOM_TOML,
        help="Declarative TOML config to bake as cold-boot default",
    )
    p.add_argument(
        "--verify-qemu",
        action="store_true",
        help="Run full live QEMU SH-4 verification",
    )
    p.add_argument("--qemu", default="qemu-system-sh4")
    p.add_argument(
        "--emit-pld-tree",
        type=Path,
        help="Write PLD tree (MMAIN001.DAT + ZZPROG/X2J/APP/APP0001)",
    )
    p.add_argument(
        "--emit-usb-config",
        type=Path,
        help="Write standalone USB hot-reload MFD/config.bin into directory",
    )
    p.add_argument("--emit-app", type=Path, help="Write standalone APP.BIN file")
    p.add_argument(
        "--no-mfd-gate-patch",
        action="store_true",
        help="Keep stock VehicleType == 0x5245 MFD startup gates unpatched",
    )
    args = p.parse_args(argv)

    app_bytes, meta = compose_persistent_app(
        config_toml_path=args.config_toml,
        bypass_mfd_vehicle_type_gate=not args.no_mfd_gate_patch,
    )
    out: dict[str, Any] = {"bundle": meta}

    if args.verify_qemu:
        out["qemu_verification"] = verify_persistent_bundle_in_qemu(
            app_bytes, config_toml_path=args.config_toml, qemu_executable=args.qemu
        )

    if args.emit_pld_tree is not None:
        out["emitted_pld_tree"] = {
            "path": str(args.emit_pld_tree),
            "files": emit_pld_tree(args.emit_pld_tree, app_bytes),
        }

    if args.emit_usb_config is not None:
        compiled = compile_mfd_config_toml(args.config_toml)
        cfg_file = args.emit_usb_config / "MFD" / "config.bin"
        cfg_file.parent.mkdir(parents=True, exist_ok=True)
        cfg_file.write_bytes(compiled.binary)
        out["emitted_usb_config"] = {
            "path": str(cfg_file),
            "size_bytes": len(compiled.binary),
            "sha256": sha256_bytes(compiled.binary),
        }

    if args.emit_app is not None:
        args.emit_app.parent.mkdir(parents=True, exist_ok=True)
        args.emit_app.write_bytes(app_bytes)
        out["emitted_app"] = str(args.emit_app)

    print(json.dumps(out, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
