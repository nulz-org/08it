"""Verify X2J92044 APP.BIN MFD UI/touch/custom-screen contracts and the exact
code-patch surface for lifting the 33 content-ID / 11 scene ceiling:

1. All 19 MFD_ID_SHEET_* sheets and the 17-entry custom paint callback table
   (0x09990d28..0x09990d68) targeting the 800x480 WVGA display.
2. Exact hms_cbitable interactive button/menu callback bindings for
   MFD_ID_SHEET_MULTI_METER_FOOTER_MENU (0x09f01220..0x09f01244) and
   MFD_ID_SHEET_MFD_NISMO_MODE (0x09f01330..0x09f01378).
3. Complete verified hms UI + GDI + FDL Font custom canvas primitive table
   (0x091f9f7c declarative canvas, setColor, fillRect, drawImage, dynamic
   hms_string creation, FDL Font drawString, hms_menu_setItems, click index).
4. Complete 10-function code-patch blueprint for lifting the 33 content-ID /
   11 scene ceiling, grounded by exhaustive aligned literal scans of APP.BIN.
"""

from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import re
import struct
import sys
from typing import Any

if __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from tools.app_image import AddressMap, hex32
from tools.app_sh4_core_bot_contracts import (
    DEFAULT_APP_PATH,
    EXPECTED_APP_SHA256,
    EXPECTED_APP_SIZE,
)

SCHEMA_VERSION = 1
ROOT = Path(__file__).resolve().parents[1]
APP_BASE = 0x08002000
DEFAULT_OUTPUT_PATH = Path("refs/app-mfd-ui-touch-contracts-evidence.json")

CUSTOM_PAINT_TABLE_VA = 0x09990D28
CUSTOM_PAINT_TABLE_COUNT = 17

FOOTER_MENU_CBITABLE_VA = 0x09F01220
NISMO_CBITABLE_VA = 0x09F01330

VERIFIED_UI_FUNCTIONS: list[dict[str, Any]] = [
    {
        "name": "MFD_FooterMenu_open",
        "va": 0x091EF120,
        "size": 162,
        "role": "Opens MFD_ID_SHEET_MULTI_METER_FOOTER_MENU, populates hms_menu via 0x08a85c60(menu, items, count), sets checked state via 0x08ac7ce8, focuses sheet via 0x08a9c760",
    },
    {
        "name": "MFD_FooterMenu_onSelect",
        "va": 0x091EF210,
        "size": 102,
        "role": "Handles menu item click (event 0x80): queries clicked index (0x08ac7724), maps to item cmd_id (0x08ac8c30), updates state (0x08ac7ce8), redraws item (0x08abc3e8)",
    },
    {
        "name": "MFD_Nismo_toggleHandler",
        "va": 0x091EF430,
        "size": 186,
        "role": "Handles touch/dial click (event 0x800000), creates dynamic hms_string from C-string (0x08adc39c), updates button text (0x091e90f4), frees string (0x08adc478), invalidates widget (0x08a9a59c)",
    },
    {
        "name": "MFD_CustomPaint_background800x480",
        "va": 0x091EF5D0,
        "size": 152,
        "role": "Entry 0 of 17-entry custom paint table (0x09990d28): void(gc, x, y); clears 800x480 canvas (0x01df0320) via GDI_setColor (0x0800cdcc) + GDI_fillRect (0x08014bdc) or draws resource via 0x091f9ce0",
    },
    {
        "name": "MFD_drawImageResource",
        "va": 0x091F9D08,
        "size": 250,
        "role": "Draws an RCL/PNG resource ID onto gc at (x, y) with optional background fill and tint",
    },
    {
        "name": "MFD_drawCanvasItems",
        "va": 0x091F9F7C,
        "size": 406,
        "role": "Declarative MFD canvas renderer (32 callers): iterates 36-byte (0x24) item descriptors supporting type 1 = image (0x091f9ce0), type 2 = RGB filled rect (0x091f9e3c + 0x08014bdc), type 3 = FDL Font text (0x0800a0ec + 0x08adc248 + 0x091fa8e8)",
    },
]

VERIFIED_PRIMITIVE_BINDINGS: dict[str, tuple[int, int, str]] = {
    "hms_getActiveScreen": (
        0x091EF1C4,
        0x08AAAA18,
        "Returns active hms root screen handle",
    ),
    "hms_findWidget": (
        0x091EF1CC,
        0x08A9A618,
        "Looks up widget handle by sheet and widget ID",
    ),
    "hms_invalidateWidget": (0x091EF1D4, 0x08A9A59C, "Schedules widget redraw"),
    "hms_menu_setItems": (
        0x091EF1F0,
        0x08A85C60,
        "Binds descriptor array + item count to an interactive hms_menu",
    ),
    "hms_menu_setItemState": (
        0x091EF1F8,
        0x08AC7CE8,
        "Sets ON/OFF toggle state of menu item by index",
    ),
    "hms_menu_redrawItem": (
        0x091EF204,
        0x08ABC3E8,
        "Redraws a single hms_menu item row",
    ),
    "hms_menu_getSelectedIndex": (
        0x091EF278,
        0x08AC7724,
        "Returns clicked/selected hms_menu item index (or -1)",
    ),
    "hms_menu_getItemCmdId": (
        0x091EF27C,
        0x08AC8C30,
        "Maps hms_menu item index to descriptor cmd_id",
    ),
    "hms_sheet_focus": (
        0x091EF208,
        0x08A9C760,
        "Brings sheet to front / activates focus",
    ),
    "hms_string_fromCstr": (
        0x091EF514,
        0x08ADC39C,
        "Creates dynamic hms_string from arbitrary runtime C-string + encoding (0x09fe6958)",
    ),
    "hms_string_fromId": (
        0x091FA124,
        0x08ADC248,
        "Creates hms_string from built-in string table ID",
    ),
    "hms_string_destroy": (0x091EF524, 0x08ADC478, "Frees an allocated hms_string"),
    "hms_widget_setText": (
        0x091EF520,
        0x091E90F4,
        "Sets dynamic text on an hms button/label widget",
    ),
    "GDI_setRgbColor": (
        0x091EF66C,
        0x0800CDCC,
        "Sets RGB color on graphics context gc",
    ),
    "GDI_setFgBgColor": (
        0x091FA118,
        0x091F9E3C,
        "Sets foreground/background RGB color pair on gc",
    ),
    "GDI_fillRect": (0x091EF694, 0x08014BDC, "Fills rectangle (x0, y0, x1, y1) on gc"),
    "GDI_setFontSize": (
        0x091FA120,
        0x0800A0EC,
        "Sets FDL Font pixel width/height on gc",
    ),
    "MFD_drawString": (
        0x091FA128,
        0x091FA8E8,
        "Draws proportional anti-aliased FDL Font hms_string onto gc",
    ),
    "MFD_drawImage": (
        0x091FA114,
        0x091F9CE0,
        "Draws built-in RCL/PNG image resource onto gc",
    ),
}

EXTENSIBILITY_TABLE_TARGETS: list[tuple[str, int, int]] = [
    ("scene_table_11x8", 0x0A170880, 2),
    ("input_value_33x3", 0x0A1709E0, 10),
    ("poll_divider_33x2", 0x0A170B6C, 1),
    ("custom_palette_ram_4x7", 0x0C821DFC, 9),
]


def _scan_aligned_u32_refs(data: bytes, amap: AddressMap, target_va: int) -> list[str]:
    pat = struct.pack("<I", target_va)
    pos = 0
    hits: list[str] = []
    while True:
        idx = data.find(pat, pos)
        if idx < 0:
            break
        if idx % 4 == 0:
            hits.append(hex32(amap.offset_to_address(idx)))
        pos = idx + 4
    return hits


def _read_u32(data: bytes, amap: AddressMap, va: int) -> int:
    return struct.unpack_from("<I", data, amap.address_to_offset(va))[0]


def _read_cbi_entries(
    data: bytes, amap: AddressMap, start_va: int, count: int
) -> list[dict[str, str]]:
    return [
        {
            "entry_va": hex32(start_va + i * 12),
            "widget_id_ptr": hex32(_read_u32(data, amap, start_va + i * 12)),
            "event_code": hex32(_read_u32(data, amap, start_va + i * 12 + 4)),
            "callback_va": hex32(_read_u32(data, amap, start_va + i * 12 + 8)),
        }
        for i in range(count)
    ]


def _verify_paint_table(data: bytes, amap: AddressMap) -> list[dict[str, Any]]:
    paint_entries: list[dict[str, Any]] = []
    for i in range(CUSTOM_PAINT_TABLE_COUNT):
        slot_va = CUSTOM_PAINT_TABLE_VA + i * 4
        fn_va = _read_u32(data, amap, slot_va)
        if not (0x091E0000 <= fn_va <= 0x09200000):
            raise ValueError(f"Paint table entry {i} out of MFD range: {hex32(fn_va)}")
        paint_entries.append(
            {"index": i, "slot_address": hex32(slot_va), "callback_va": hex32(fn_va)}
        )
    return paint_entries


def _verify_cbitables(
    data: bytes, amap: AddressMap
) -> tuple[list[dict[str, str]], list[dict[str, str]]]:
    footer_cbi = _read_cbi_entries(data, amap, FOOTER_MENU_CBITABLE_VA, 3)
    assert footer_cbi[0]["callback_va"] == "0x091ef11c"
    assert footer_cbi[0]["event_code"] == "0x00000004"
    assert footer_cbi[2]["callback_va"] == "0x091ef20c"
    assert footer_cbi[2]["event_code"] == "0x00000080"

    nismo_cbi = _read_cbi_entries(data, amap, NISMO_CBITABLE_VA, 6)
    assert nismo_cbi[0]["callback_va"] == "0x091ef374"
    assert nismo_cbi[0]["event_code"] == "0x00000004"
    assert nismo_cbi[5]["callback_va"] == "0x091ef430"
    assert nismo_cbi[5]["event_code"] == "0x00800000"
    return footer_cbi, nismo_cbi


def _verify_primitives(data: bytes, amap: AddressMap) -> dict[str, dict[str, str]]:
    primitives: dict[str, dict[str, str]] = {}
    for pname, (lit_va, expected_fn, desc) in VERIFIED_PRIMITIVE_BINDINGS.items():
        actual = _read_u32(data, amap, lit_va)
        if actual != expected_fn:
            raise ValueError(
                f"Primitive {pname} @ {hex32(lit_va)} = {hex32(actual)} != {hex32(expected_fn)}"
            )
        primitives[pname] = {
            "literal_va": hex32(lit_va),
            "target_va": hex32(actual),
            "role": desc,
        }
    return primitives


def _verify_extensibility_refs(data: bytes, amap: AddressMap) -> dict[str, Any]:
    extensibility_refs: dict[str, Any] = {}
    for tname, tva, expected_count in EXTENSIBILITY_TABLE_TARGETS:
        refs = _scan_aligned_u32_refs(data, amap, tva)
        if len(refs) != expected_count:
            raise ValueError(
                f"Expected {expected_count} refs to {tname} ({hex32(tva)}), got {len(refs)}"
            )
        extensibility_refs[tname] = {
            "table_va": hex32(tva),
            "aligned_literal_ref_count": len(refs),
            "ref_addresses": refs,
        }
    return extensibility_refs


def build_evidence(root: Path = ROOT) -> dict[str, Any]:
    app_path = root / DEFAULT_APP_PATH
    data = app_path.read_bytes()
    app_sha = hashlib.sha256(data).hexdigest()
    if len(data) != EXPECTED_APP_SIZE or app_sha != EXPECTED_APP_SHA256:
        raise ValueError("X2J92044 APP.BIN identity mismatch")
    amap = AddressMap(APP_BASE, len(data))

    # 1. All MFD_ID_SHEET_* strings
    sheets = [
        {
            "address": hex32(amap.offset_to_address(m.start())),
            "name": m.group(0).decode("ascii"),
        }
        for m in re.finditer(rb"MFD_ID_SHEET_[A-Za-z0-9_]+", data)
    ]
    if len(sheets) != 19:
        raise ValueError(f"Expected 19 MFD_ID_SHEET_* strings, found {len(sheets)}")

    # 2. 17-entry custom paint callback table (0x09990d28..0x09990d68)
    paint_entries = _verify_paint_table(data, amap)

    # Verify screen geometry constant 0x01df0320 (800 x 480) in 0x091ef5d0
    screen_dim_word = _read_u32(data, amap, 0x091EF668)
    if screen_dim_word != 0x01DF0320:
        raise ValueError(
            f"Expected 0x01df0320 (800x480) at 0x091ef668, got {hex32(screen_dim_word)}"
        )

    # 3. hms_cbitable interactive bindings (FOOTER_MENU and NISMO_MODE)
    footer_cbi, nismo_cbi = _verify_cbitables(data, amap)

    # 4. Verify all 19 hms / GDI / FDL Font primitive bindings
    primitives = _verify_primitives(data, amap)

    # 5. Hash-ground reviewed UI functions
    functions_out: list[dict[str, Any]] = []
    for fn in VERIFIED_UI_FUNCTIONS:
        off = amap.address_to_offset(fn["va"])
        blob = data[off : off + fn["size"]]
        functions_out.append(
            {
                "name": fn["name"],
                "address": hex32(fn["va"]),
                "file_offset": hex32(off),
                "size_bytes": fn["size"],
                "sha256": hashlib.sha256(blob).hexdigest(),
                "role": fn["role"],
            }
        )

    # 6. Exhaustive code-patch reference map for lifting 33 content IDs / 11 scenes
    extensibility_refs = _verify_extensibility_refs(data, amap)
    canvas_callers = _scan_aligned_u32_refs(data, amap, 0x091F9F7C)

    return {
        "schema_version": SCHEMA_VERSION,
        "app_sha256": app_sha,
        "app_size_bytes": len(data),
        "display_geometry": {
            "width_px": screen_dim_word & 0xFFFF,
            "height_px": ((screen_dim_word >> 16) & 0xFFFF) + 1,
            "packed_literal_va": "0x091ef668",
            "packed_literal_value": hex32(screen_dim_word),
        },
        "mfd_sheets": {
            "count": len(sheets),
            "sheets": sheets,
        },
        "custom_paint_table": {
            "table_va": hex32(CUSTOM_PAINT_TABLE_VA),
            "entry_count": len(paint_entries),
            "signature": "void paint(void *gc, short x, short y)",
            "entries": paint_entries,
        },
        "interactive_cbitables": {
            "record_size_bytes": 12,
            "record_layout": "{ u32 widget_id_ptr, u32 event_code, u32 callback_fn }",
            "event_codes": {
                "0x00000001": "widget_init_or_show",
                "0x00000004": "sheet_open_or_widget_exit",
                "0x00000080": "hms_menu_item_selected",
                "0x00400000": "button_press_or_focus",
                "0x00800000": "button_click_activate_touch_or_dial",
                "0x80000003": "sheet_close_destroy",
            },
            "footer_menu_cbitable": footer_cbi,
            "nismo_mode_cbitable": nismo_cbi,
            "footer_menu_item_descriptor_va": "0x0a171f50",
            "footer_menu_item_stride_bytes": 32,
        },
        "verified_ui_and_gdi_primitives": primitives,
        "declarative_canvas_caller_count": len(canvas_callers),
        "reviewed_functions": functions_out,
        "code_patch_extensibility_blueprint": {
            "table_literal_references": extensibility_refs,
            "concentrated_function_cluster": [
                "0x091e3158 (MFD_HMI_paletteInitHandler)",
                "0x091e38dc (MFD_HMI_periodicUpdateHandler)",
                "0x091e44b8 (MFD_HMI_retrieveMetric)",
                "0x091e5730 (MFD_sceneTableInit)",
                "0x091e58d8 (MFD_HMI_setSourceOverride)",
                "0x091e5904 (MFD_sceneTableSave)",
                "0x091e5b08 (MFD_sceneRangeCheck)",
                "0x091e5b58 (MFD_customPaletteAccessor)",
                "0x091e6f00 (MFD_customPaletteHelper)",
                "0x091e6f98 (MFD_HMI_getContentUpdatePeriod)",
                "0x091e7040 (MFD_mtrinfoRestore)",
                "0x091efd9c (MFD_HMI_drawSwitch)",
                "0x09218e2c (MTRINFO_124B_sizeGuard)",
            ],
            "recommended_persistence_for_extended_layouts": "/x/V36MFD/ (outside /USER/MFD and /MFD deleted by CLEAR_ALL 0x11da)",
        },
        "custom_vq_control_screen_architecture": {
            "level_1_hms_menu_control": {
                "hook_points": [
                    "0x09f01228 (MFD_ID_SHEET_MULTI_METER_FOOTER_MENU open -> 0x091ef11c)",
                    "0x09f01240 (hms_menu item select event 0x80 -> 0x091ef20c)",
                ],
                "capabilities": [
                    "Touch + rotary dial multi-item menu via hms_menu_setItems (0x08a85c60)",
                    "Per-row ON/OFF checkmarks via 0x08ac7ce8 and dynamic text via 0x08adc39c + 0x091e90f4",
                    "Direct 0x6FF CRC-16 CAN TX via MGR_Can_write (0x08b3ec38) from task context",
                ],
                "target_vq_controls": [
                    "Telemetry START / STOP / AUTOSTART (0x6FF opcodes 0x01/0x02/0x03)",
                    "Dynamic Watch preset select / WATCH_CLEAR (0x6FF opcodes 0x10/0x11/0x12)",
                    "Future ECU 0x6FF opcodes: Map Switching 1..5, Launch Control RPM +/-, Rotational Idle ON/OFF",
                ],
            },
            "level_2_full_custom_canvas": {
                "hook_points": [
                    "0x09990d28..0x09990d68 (17-entry custom paint table: void paint(gc, x, y))",
                    "0x09f01330..0x09f01374 (Nismo/SelfCheck sheet hms_cbitable click/show/exit hooks)",
                ],
                "primitives": [
                    "GDI_setRgbColor (0x0800cdcc)",
                    "GDI_setFgBgColor (0x091f9e3c)",
                    "GDI_fillRect (0x08014bdc)",
                    "GDI_setFontSize (0x0800a0ec)",
                    "hms_string_fromCstr (0x08adc39c) + MFD_drawString (0x091fa8e8) + hms_string_destroy (0x08adc478)",
                    "MFD_drawImage (0x091f9ce0)",
                    "MFD_drawCanvasItems (0x091f9f7c)",
                ],
            },
        },
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, default=None)
    parser.add_argument("--check", type=Path, default=None)
    args = parser.parse_args(argv)

    evidence = build_evidence(ROOT)
    rendered = json.dumps(evidence, indent=2, sort_keys=True) + "\n"

    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(rendered, encoding="utf-8")

    if args.check:
        expected = args.check.read_text(encoding="utf-8")
        if rendered != expected:
            print(
                f"ERROR: generated evidence differs from {args.check}", file=sys.stderr
            )
            return 1
        print(f"OK: {args.check} matches")
    elif not args.output:
        print(rendered, end="")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
