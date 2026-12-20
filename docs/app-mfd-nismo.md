# APP MFD Nismo controls

## Evidence boundary

This analysis is bound to `X2J/APP/APP.BIN` with SHA-256
`b5c3613aa2a06a81a447097b11d0b39af3c20291c1b471f34e9c23b9732504a6`.
The deterministic verifier checks the exact input against the HDD1 manifest,
verifies the reviewed SH-4 regions and literal loads, and emits:

```sh
python3 tools/app_mfd_nismo.py work/hdd1-root/X2J/APP/APP.BIN \
  --manifest refs/mk4050gac-hdd1-manifest.json \
  --output refs/app-mfd-nismo-evidence.json
```

The related lap, travel, UI-property, and file contracts are independently
verified by `tools/app_mfd_laplog.py` and documented in
[`app-mfd-laplog.md`](app-mfd-laplog.md). Complete `0x05f0` status-word
bindings, `OBJ_DriveInfo` USB enum proof, direct UI string bindings (`0x1fd4`,
`0x2048..0x204a`, `0x2171`, `0x2179..0x217b`), isolated `HDLMFD_File` error
recovery, HDD `/USER/MFD/MTR/MTRINFO.dat` persistence, and Nismo gate-absence
proof are verified by `tools/app_mfd_nismo_laplog_contracts.py` and documented
in [`app-mfd-nismo-laplog-contracts.md`](app-mfd-nismo-laplog-contracts.md).

No console command was executed, no CAN frame was read or transmitted, and no
application, configuration, storage medium, or target hardware was modified.

## Special-function entry

The registered `mfd` command documents `p1=2` as software-event injection and
`p2=6` as `SFUNCTIONNSM`. The verified byte dispatch maps this pair to internal
event `0x1137` through sender `0x091e0fa8`. This gives the static command
candidate:

```text
mfd 2 6
```

The receiver at `0x091e3864` obtains the translated current scene and compares
it with `8`. A match opens `MFD_ID_SHEET_MFD_NISMO_MODE` through resource
global `0x09990f3c`; a mismatch prints:

```text
SFUNCTIONNSM is active only Gear Position PAGE
```

Scene `8` is therefore directly identified as the Gear Position page. The
command candidate is not a validated hardware procedure.

## Bound resources and callbacks

The application contains all three Nismo resource identifiers:

- `MFD_ID_BUTTON_MFD_NISMO_BUTTON_TEXT`
- `MFD_ID_BUTTON_MFD_NISMO_BUTTON1`
- `MFD_ID_SHEET_MFD_NISMO_MODE`

The sheet identifier is immediately bound to handler `0x091ef5d0`. The
callback table at `0x09f01330` binds the Nismo sheet to status render handler
`0x091ef374` and the Nismo button to toggle handler `0x091ef430`. A shared
framework handler processes the second sheet event. The render and toggle
paths select the compiled strings `NISMO[ON]` and `NISMO[OFF]` from the current
state.

These relationships prove that the Nismo control is compiled and connected to
the MFD event framework. They do not prove that it is visible in every vehicle
or destination configuration.

## State and persistence

Two adjacent state words have distinct meanings:

| State | Address | Initial value | Getter | Setter |
|---|---:|---:|---:|---:|
| Nismo mode | `0x0a171c44` | `0` | `0x091e915c` | `0x091e9170` |
| `LapLogSw` | `0x0a171c40` | `0` | `0x091e9148` | `0x091e9134` |

An exhaustive PC-relative load scan over the reviewed file-backed code range
finds every direct access to these words in the four accessors. The Nismo
getter has four call sites: status rendering, toggling, persistence, and one
runtime footer-button handler.

The toggle handler computes the new Nismo value as `old_state == 0`. Both paths
that complete a transition to `NISMO[OFF]` write zero through the `LapLogSw`
setter. The lap-log switch is therefore dependent on Nismo mode rather than a
second name for the same flag.

Save handler `0x091e6fd4` sends message `0x119e` only after ready flag
`0x0a170ce8` equals `1`. Its 124-byte buffer contains:

| Field | Buffer offset | Runtime address |
|---|---:|---:|
| Nismo mode | `0x74` | `0x0c82a044` |
| `LapLogSw` | `0x78` | `0x0c82a048` |

Restore handler `0x091e7040` writes both values through their setters and then
sets the ready flag to `1`. A restored Nismo value other than `1` forces the
lap-log switch to zero. Separate compiled answer diagnostics name the two UI
operations as `LapLogSw_SAVE_ANS` and `NISMO_MODE_SAVE_ANS`, while both
controls use the same state-save request.

## Main Nismo runtime effect

The only Nismo getter call outside rendering, toggling, and persistence is in
handler `0x091e22c4`. Its callback table associates three events with
`MFD_ID_BUTTON_FOOTER_MENU_BTN`, resource global `0x09990e4c`. Event `4`
requires:

1. Nismo mode equals `1`.
2. The current object equals `MFD_ID_SHEET_MULTI_METER`, resource global
   `0x09990ef4`.
3. The translated current scene equals `10`.

The common property-copy path identifies the two invoked UI operations as the
`Activity` setter at `0x08a993ac` and the `AutoSleepMode` setter at
`0x08a9d01c`. The handler enables the footer-menu button and selects its sleep
behavior from a secondary scene state.

Translated scene `10` emits the complete `LAP_START`, `LAP_MARK`, and
`LAP_STOP` request family and is identified as Time Logger with high
confidence. This name is based on converging static evidence rather than a
recovered direct scene-name symbol.

The footer-menu sheet initializes the same button as inactive, obtains
`MFD_ID_MENU_FOOTER_MENU`, reads `LapLogSw`, and binds menu event `0x80` to the
lap-log toggle. The compiled UI strings include `USB LOGGING`, `NO USB`, and
`USB FULL`. This establishes Nismo's concrete runtime scope as access to the
Time Logger footer control for optional detailed logging. The final visible
label-to-setter binding remains a strong inference pending runtime observation.

## Lap-log behavior

Message `0x1195` is `LAP_START`. The HMI sends operation `1`, the originating
event value in `data[0]`, and an optional detailed-log request in `data[1]`.
`data[1]` equals `1` only when `LapLogSw` is enabled and the reduced HMI status
is zero.

The HDLMFD handler initializes ordinary lap timing independently. It enters the
additional detailed-log initializer only when `data[1]` equals `1` and status
mask `0x05f0` is clear. Detailed records use `/MFD/TLOG`; ordinary lap-time
records use `/USER/MFD/TIME`.

This behavior is the recovered Nismo feature in the reviewed APP image. No
Nismo consumer registers another CAN identifier, changes a gauge scale, adds a
metric, or selects alternative gauge graphics.

## Activation implications

The statically supported control-flow sequence is:

1. Start the MFD tasks through the separately verified `0x5245` vehicle-type
   gate.
2. Enter translated scene `8`, the Gear Position page.
3. Invoke software event `0x1137`, exposed by static command candidate
   `mfd 2 6`, to open the Nismo sheet.
4. Change the persistent Nismo state through the bound UI callback.
5. Enter Time Logger and use the enabled footer control to change `LapLogSw`.

This is a control-flow description, not a safe activation procedure. Hardware
use still requires a captured original configuration, a verified restore path,
known persistence behavior, a software-equivalent harness, and duplicate
media with rollback.

## Remaining verification

- Bind every reduced HMI and HDLMFD readiness bit to its physical condition.
- Exercise both `LAP_START data[1]` values and all `0x05f0` mask boundaries.
- Verify missing-media, full-media, file-open, and write-error behavior.
- Verify visibility, persistence, reset, and rollback in a software harness.
- Trace the detailed logger to its selected DataVol slot, then verify its media
  behavior on a controlled target.
