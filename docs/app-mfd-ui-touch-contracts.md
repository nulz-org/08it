# MFD UI / Touch / Custom Screen Contracts & Slot/Scene Code-Patch Blueprint

## Evidence boundary

This specification documents machine-verified UI, touch, graphics, and layout
contracts on `X2J92044 APP.BIN` (`b5c3613aa2a06a81a447097b11d0b39af3c20291c1b471f34e9c23b9732504a6`).

Verify offline:

```sh
uv run python tools/app_mfd_ui_touch_contracts.py \
  --check refs/app-mfd-ui-touch-contracts-evidence.json
uv run pytest tests/test_app_mfd_ui_touch_contracts.py -v
```

## 1. MFD sheets, `hms_cbitable` touch/dial dispatch, and `800 x 480` GDI canvas

`X2J92044 APP.BIN` registers **19** `MFD_ID_SHEET_*` screens (including
`MULTI_METER`, `MULTI_METER_PALETTE`, `MULTI_METER_MENU`,
`MULTI_METER_FOOTER_MENU`, `MULTI_METER_DIALOG`, `FULLSCREEN_CTRL`,
`MFD_SELFCHK1..4`, and `MFD_NISMO_MODE`) targeting an **`800 x 480`** display
(`0x01df0320` at `0x091ef668`).

Interactive touch and rotary-dial events dispatch through 12-byte
`hms_cbitable` records (`{ u32 widget_id_ptr, u32 event_code, u32 callback_fn }`):

- **`MFD_ID_SHEET_MULTI_METER_FOOTER_MENU` (`0x09f01220..0x09f01244`)**:
  - `0x09f01228`: sheet open (`event 0x00000004`) -> `0x091ef11c` / `0x091ef120`,
    populating an interactive `hms_menu` via `hms_menu_setItems` (`0x08a85c60`,
    32-byte item descriptors at `0x0a171f50`), setting toggle states via
    `0x08ac7ce8`, and focusing the sheet via `0x08a9c760`.
  - `0x09f01240`: menu item selection (`event 0x00000080`) -> `0x091ef20c` /
    `0x091ef210`, reading the clicked row index (`0x08ac7724`), mapping it to
    descriptor `cmd_id` (`0x08ac8c30`), updating row state (`0x08ac7ce8`), and
    redrawing the single row (`0x08abc3e8`).
- **`MFD_ID_SHEET_MFD_NISMO_MODE` (`0x09f01330..0x09f01374`)**:
  - `0x09f01338`: sheet open (`0x00000004`) -> `0x091ef374`.
  - `0x09f01350..0x09f01374`: button events `{0x1, 0x4, 0x400000, 0x800000}`
    (where `0x00800000` is touch/dial click activation) -> `0x091ef430`,
    demonstrating dynamic runtime C-string button text updates via
    `hms_string_fromCstr` (`0x08adc39c`, encoding `0x09fe6958`) ->
    `hms_widget_setText` (`0x091e90f4`) -> `hms_string_destroy` (`0x08adc478`)
    -> `hms_invalidateWidget` (`0x08a9a59c`).

## 2. Custom graphics primitives & 17-entry paint callback table

Table **`0x09990d28..0x09990d68`** stores **17** direct custom paint callbacks
(`void paint(void *gc, short x, short y)`). Entry 0 (`0x091ef5d0`) and the
32-caller declarative MFD canvas renderer **`MFD_drawCanvasItems`**
(`0x091f9f7c`, 36-byte item descriptors for image / filled-rect / text) expose
every low-level primitive needed for an arbitrary custom screen:

| Primitive | Address | Role |
|---|---:|---|
| `GDI_setRgbColor` | `0x0800cdcc` | Set raw RGB color on `gc` |
| `GDI_setFgBgColor` | `0x091f9e3c` | Set foreground/background RGB pair |
| `GDI_fillRect` | `0x08014bdc` | Fill rectangle `(x0, y0, x1, y1)` |
| `GDI_setFontSize` | `0x0800a0ec` | Set `FDL Font` pixel width/height |
| `hms_string_fromCstr` | `0x08adc39c` | Allocate `hms_string` from arbitrary C-string |
| `MFD_drawString` | `0x091fa8e8` | Render anti-aliased `FDL Font` text on `gc` |
| `hms_string_destroy` | `0x08adc478` | Free `hms_string` |
| `MFD_drawImage` | `0x091f9ce0` | Render RCL/PNG resource ID onto `gc` |
| `MFD_drawCanvasItems` | `0x091f9f7c` | Batch renderer for image/rect/text item lists |

## 3. Interactive `VQ ECU Control` screen paths

Combined with the verified task-context `0x6FF` CAN TX bridge
(`docs/app-can-tx-contracts.md`), two clean integration levels are available
without modifying NOR Flash:

1. **Level 1 (`hms_menu` control panel)**: hook `0x09f01228` (`open`) and
   `0x09f01240` (`select`) in `MFD_ID_SHEET_MULTI_METER_FOOTER_MENU` to expose
   a multi-row touch + rotary-dial control menu for JK08A Telemetry
   (`START`/`STOP`/`AUTOSTART`), `Dynamic Watch` presets, and future `0x6FF`
   ECU opcodes (Map Switching `1..5`, Launch Control RPM `+/-`, Rotational Idle).
2. **Level 2 (Full `800 x 480` custom canvas)**: hook an entry in custom paint
   table `0x09990d28..0x09990d68` plus its `hms_cbitable` click handler to draw
   arbitrary bars, live ECU status strings (`active_map_index`,
   `rolling_launch_phase`, `abort_reason`, `cmd_status`), and interactive touch
   controls using the verified GDI + `FDL Font` primitives.

## 4. Code-patch blueprint for lifting the `33` content-ID / `11` scene ceiling

While pure-data edits cannot exceed `33` content IDs or `11` scenes, exhaustive
aligned literal scans confirm that all four core MFD layout tables are accessed
by a small, concentrated cluster of **13 functions** inside
`0x091e3158..0x09218e2c`:

- `0x0a170880` (`11 x 8` scene table): **2** refs (`0x091e5730`, `0x091e5904`)
- `0x0a1709e0` (`33 x 3` `Input Value` table): **10** refs across **2** functions (`0x091e44b8`, `0x091e58d8`)
- `0x0a170b6c` (`33 x 2` polling divider table): **1** ref (`0x091e6f98`)
- `0x0c821dfc` (`4 x 7` Custom palette RAM): **9** refs across **8** functions (`0x091e3158`, `0x091e38dc`, `0x091e5730`, `0x091e5904`, `0x091e5b08`, `0x091e5b58`, `0x091e6f00`, `0x091e7040`)
- Plus `0x091efd9c` (draw switch) and `0x09218e2c` (`MTRINFO.dat` 124-byte guard;
  extended layouts should persist under `/x/V36MFD/` outside `/USER/MFD` and
  `/MFD`).
