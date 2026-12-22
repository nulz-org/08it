"""Verify X2J92044 MFD physical/alternate entry, HDM/override gates, and V36 hardware contracts.

Produces deterministic, hash-bound JSON evidence for:
1. Exhaustive physical switch table audit (12 center-switch tables at 0x09ec605c/0x09ec6130,
   8 secondary/steering/rear/IR/remote tables, HMI_sw_unitid.csw default 0xd0, `switch`
   console command 0x0914e900, [I<<] key-remap 0x0914c684, and 4 hardware secret key-combo
   state machines at 0x0914d390/0x0914d57c/0x0914dc04).
2. Alternate MFD entry via Voice Menu (`Vmenu_GUI_hideSheet` 0x08f3da8c, category 0x12,
   module 0x30) and touchscreen `hms_picture` action 9 (`aLONGTOUCH` 0x08ad3860).
3. Complete resolution of the `0x105c` navigation override (`0x090c740c`: HUP HDD map-update
   flag 0x0a067bc8 via 0x08d55fcc/fe0/6000 and OBJ[2] state 0x08a84b50) and the 30-predicate
   `HDM_Screen_JudgeInterrupt` matrix (`0x09bcf968`, `0x09bd05dc`, `0x0a046058`) for
   MFD module 0x35, Vmenu module 0x30, and nav-override module 0x5b.
4. `HDLMFD_RootInit` (0x09200ecc) / `HDLMFD_Task` (0x09200c1c) / `EMS_Mgr_initByRoot`
   (0x0928953c) startup dependencies and exhaustive `SYS_CNF_autoSelRead` (0x082c5330)
   88-literal audit + central feature-flag gate (`0x08c6c48c`, 22 cases, zero MFD callers).
5. Software-side V36 hardware contracts:
   - Parking brake (`BRK` bit 6 / 0x00040) fixed polarity in `/SIGNAL` (`0x0963ac60`) and
     `GMGR_SGNL` (`0x0831a970` inversion mask 0x00020390 vs non-inverted 0x0001fc6f), plus
     Renault-only CAN signal fallback (`0x09642d08`, `navi_type & 7 == 4`).
   - Camera (`DataId 27`/`28`, `SYS_INF_NAVT_SCAMERA` bit 0x20, `PMGR_Camera_CenterPNTStart`
     0x09264c2c CAN 0x002/0x7c0 dependency, and `GMGR_SGNL` video-mux 0x0831aa28).
   - Audio/Amplifier (`DataId 31 Output information` 0/1/2 packing in 0x08d7ebac, cache
     0x084805a0, sound-tuning dispatch 0x08814a24, and PREMIUM/amp selector 0x08830488).
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys
from typing import Any

if __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from tools._app_mfd_entry_v36_contracts import (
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
    analyze_hdlmfd_and_syscnf,
    analyze_mfd_entry_and_hdm,
    analyze_switch_tables,
    analyze_v36_hardware_subsystems,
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
from tools.memgraph.model import read_registry, verify_image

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
    "build_report",
    "cstr",
    "find_aligned_u32",
    "i16",
    "i32",
    "main",
    "sha256_bytes",
    "u8",
    "u16",
    "u32",
    "verify_regions",
]


def build_report(root: Path = ROOT) -> dict[str, Any]:
    registry = read_registry(root / "defs" / "firmware-images.toml", root=root)
    app_img = registry["x2j-app-x2j92044"]
    app_path = verify_image(app_img, root=root)
    blob = app_path.read_bytes()

    return {
        "schema_version": SCHEMA_VERSION,
        "app_input": {
            "id": app_img.id,
            "release": app_img.release,
            "size_bytes": app_img.size_bytes,
            "sha256": app_img.sha256,
        },
        "verified_regions": verify_regions(blob),
        "physical_switch_and_console_entry": analyze_switch_tables(blob),
        "mfd_entry_override_and_hdm": analyze_mfd_entry_and_hdm(blob),
        "hdlmfd_startup_and_syscnf_audit": analyze_hdlmfd_and_syscnf(blob),
        "v36_hardware_subsystems": analyze_v36_hardware_subsystems(blob),
        "safety": {
            "source_images_modified": False,
            "target_hardware_touched": False,
            "out_of_scope_user_data_accessed": False,
        },
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--output",
        type=Path,
        default=ROOT / "refs" / "app-mfd-entry-v36-contracts-evidence.json",
        help="Output JSON evidence path",
    )
    args = parser.parse_args(argv)
    report = build_report(ROOT)
    out_path = args.output if args.output.is_absolute() else (ROOT / args.output)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print(f"Wrote {out_path} ({out_path.stat().st_size} bytes)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
