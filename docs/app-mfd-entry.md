# APP.BIN main MFD software entry

## Evidence identity

This analysis applies only to `X2J/APP/APP.BIN` with SHA-256
`b5c3613aa2a06a81a447097b11d0b39af3c20291c1b471f34e9c23b9732504a6`.
The application is mapped as little-endian SH-4 code at `0x08002000`.

Generate the machine-readable report with:

```sh
python3 tools/app_mfd_entry.py \
  work/hdd1-root/X2J/APP/APP.BIN \
  --manifest refs/mk4050gac-hdd1-manifest.json \
  --output refs/app-mfd-entry-evidence.json
```

The verifier rejects a different APP hash, changed reviewed code regions,
changed jump tables, changed event literals, changed message fields, changed
resource catalogs, or changed callback records.

## Result

Software event `0x105c`, named `FUNCTION` by the compiled `mfd` help, is the
verified software entry to the main MFD sheet selector. The complete static
path is:

```text
mfd 2 0
  -> event 0x105c
  -> kind-1 message, event at +0x0c
  -> dispatcher 0x08a8d5a8
  -> selector 0x08a8dcec
  -> optional navigation override through module 0x5b
  -> fallback module 0x35, MFD_ID_SHEET_MULTI_METER
```

The final fallback pair is:

| Field | Compiled value |
|---|---:|
| Module | `0x35` |
| Sheet global | `0x09990ef4` |
| Resource ID | `0x01a02711` |
| Resource name | `MFD_ID_SHEET_MULTI_METER` |
| Resolver | `0x08c1648c` |

This is a static selector path, not a runtime screen observation. The resolver
must return 1 for the success branch, and the separately verified MFD startup
gates must have created and initialized the MFD tasks.

## Console event construction

The registered lowercase `mfd` handler was verified separately. Its compiled
help identifies `p1=2` as `send SW Event` and assigns these `p2` values:

| `p2` | Name | Event | Case |
|---:|---|---:|---:|
| 0 | `FUNCTION` | `0x105c` | `0x091e1294` |
| 1 | `STARTSTOP` | `0x10a8` | `0x091e12a0` |
| 2 | `MARKER` | `0x10a6` | `0x091e12ac` |
| 3 | `SELFCHK` | `0x1122` | `0x091e12b8` |
| 4 | `FUNCTIONCHK` | `0x1134` | `0x091e12c4` |
| 5 | `PRE1` | `0x1007` | `0x091e12d0` |
| 6 | `SFUNCTIONNSM` | `0x1137` | `0x091e12dc` |

All seven cases call helper `0x091e0fa8`. For `mfd 2 0`, the helper calls
trace function `0x0820ac14` with this exact format and hard-button ID `0x105c`:

```text
[HARD] PostEvent HARD (hardbtnid = 0x%x)
```

Address `0x09efabec` is the format string, not an event object. The helper then
constructs a 44-byte message:

| Offset | Value |
|---:|---|
| `+0x00` | kind `1` |
| `+0x04` | source `2` |
| `+0x08` | `0` |
| `+0x0c` | event `0x105c` |
| `+0x18` | sequence returned by `0x09370340` |

It submits that message through `0x08aeb9f8`, changes the kind to 2, and
submits the follow-up through `0x08aeb8d4` with delay value 100. The command
candidate was not executed.

## Main dispatcher and selector

Function `0x08a8d5a8` loads message kind from `+0x00`, a value from `+0x08`,
and the software event from `+0x0c`. Its six-entry signed jump table maps kind
1 to `0x08a8d5f4`.

The kind-1 comparison tree derives the exact target event as:

```text
0x109a - 0x2c - 0x10 - 2 = 0x105c
```

The equality branch at `0x08a8d78a` reaches selector `0x08a8dcec`.

The selector first calls `0x090c740c`. That helper can return either
`NAVI_ID_SHEET_ISA_DIRECTION`, `SMNU_ID_SHEET_AREA_SELECT_LIST`, or zero. A
nonzero result is offered to resolver `0x08c1648c` with module `0x5b`. A
resolver return value of 1 diverts the path before the main MFD fallback.

If the override is zero or rejected, the selector dereferences global
`0x09990ef4` and offers `MFD_ID_SHEET_MULTI_METER` to the same resolver with
module `0x35`. A return value of 1 stores the selected sheet state and invokes
follow-up `0x08a8bee4` with argument `0x12`.

The meanings of the navigation state query at `0x08d55fe0` and predicate at
`0x08a84b50` remain unresolved. Runtime validation must record their values so
that an apparent diversion is not misclassified as MFD initialization failure.

## Internal HMI event path

An independent HMI callback at `0x091ec3dc` handles lifecycle event
`0x00800000`, calls action decoder `0x08ad3860`, and dispatches results 1
through 9. Action 9 reaches `0x091ec4ea`, logs hard-button ID `0x105c` through
the same trace function with this exact format, and emits a local notification:

```text
[HARD] PostEvent aLONGTOUCH (hardbtnid = 0x%x)
```

Address `0x09efefac` is the format string, not an event object.

| Offset | Value |
|---:|---|
| `+0x00` | kind `5` |
| `+0x04` | source `2` |
| `+0x08` | `0` |
| `+0x0c` | event `0x105c` |

The main dispatcher's kind-5 table maps event `0x105c` to common terminal
`0x08a8ea60`, not to the kind-1 selector. The physical control that produces
action 9 remains unknown, but there is no separate event-post object at
`0x09efefac`.

## Stored GT predicate consumers

The stored result of the non-HEV GT predicate at `0x0a01cadc` has four direct
consumers. Their selected resources assign them to navigation input and route
selection rather than main MFD entry.

| Consumer | Verified role when GT is true |
|---:|---|
| `0x08b01fc8` | Selects `INPUT`, `DELETE`, `CONVERT`, `KEYBOARD_TYPE`, and `AND_SEARCH` instead of four search and numeric-input buttons |
| `0x08b021be` | Changes activity and related behavior for route-reference `OUT` and route-selection scroll controls |
| `0x08b0250c` | Selects a 5-row by 11-column input mapping instead of the 4-row mapping when the adjacent mode flag is zero |
| `0x08b0257c` | Selects the output resource list at stack offset `0x01ac` instead of `0x019c` |

The reviewed consumer ranges contain no direct literal for main MFD sheet
global `0x09990ef4`. This absence is a narrow direct-reference result, not a
proof that no deeper framework call can eventually reach an MFD object.

## GT-gated INFO record kind 7

The navigation INFO menu uses compiled record lists of 17 and 13 kinds. Filter
`0x08ee489c` calls the non-HEV GT predicate only for kind 7. Dispatcher
`0x08ee3e10` maps kind 7 to hidden sheet global `0x099d5b58`, whose resource ID
is `0x01a011d3`.

This hidden sheet is not `MFD_ID_SHEET_MULTI_METER`. Three independent static
links identify it as an EMS/EcoScore navigation path:

1. Its navigation catalog neighborhood contains the complete named
   `SETTING_ECO`, `EMS`, and `ECOSCORE` sheet family, followed by the hidden
   sequential sheet IDs.
2. Its callback table at `0x09f44fe0` pairs the hidden sheet with the explicitly
   named menu `NAVI_ID_MENU_ECOSCORE_INFO_FULL`.
3. The bound handlers are in the `0x0928ed74` through `0x0928f078` range beside
   compiled `EMS_mgr` and EcoScore diagnostics.

Handler `0x0928f078` maps action `0x64` to another hidden sheet at global
`0x099d5b50`. This strengthens the menu-family assignment but does not recover
the final visible Japanese page title.

## Availability and entry consequence

The current static activation model has separate responsibilities:

1. Effective VehicleType `0x5245` makes the MFD subsystem available by creating
   and initializing its tasks.
2. `HevType == 0` plus VehicleType `0x5245` enables the stored GT predicate.
3. Hard-button/event ID `0x105c` enters the main MFD sheet selector through
   message kind 1 after the subsystem is available.
4. Resolver and navigation-override state determine the final sheet result.

No evidence identifies configuration item `Drive information` as a required
input to this chain. It remains a baseline value to capture, not an activation
prerequisite.

The `0x105c` route is not an additional activation requirement. Runtime tracing
of its navigation override and resolver is only needed if the confirmed
VehicleType procedure makes MFD available but the sheet does not open. See
[`app-mfd-entry-v36-contracts.md`](app-mfd-entry-v36-contracts.md) for the
complete physical switch-table audit (`0x09ec605c`/`0x09ec6130`), the alternate
Voice Menu entry (`0x08f3da8c`), the resolved `HUP` override (`0x0a067bc8`) and
`HDM_Screen_JudgeInterrupt` 30-predicate matrix, `hms_picture` action 9, and
the `SYS_CNF` / V36 hardware subsystem contracts (`BRK`, camera, audio/amp). No
configuration write, CAN transmission, storage-media write, or target hardware
operation was performed during this analysis.
