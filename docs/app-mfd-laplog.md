# APP MFD lap, travel, and detailed-log contract

## Evidence boundary

This analysis applies only to `X2J/APP/APP.BIN` with SHA-256
`b5c3613aa2a06a81a447097b11d0b39af3c20291c1b471f34e9c23b9732504a6`.
The deterministic verifier checks the input against the HDD1 manifest, verifies
reviewed SH-4 regions and literal loads, reconstructs the compiled MFD resource
catalogs, and emits:

```sh
python3 tools/app_mfd_laplog.py work/hdd1-root/X2J/APP/APP.BIN \
  --manifest refs/mk4050gac-hdd1-manifest.json \
  --output refs/app-mfd-laplog-evidence.json
```

Complete `0x05f0` status-word bit definitions, `OBJ_DriveInfo` `MediaType == 8`
(`USB`) resolution, direct UI string bindings (`0x1fd4`, `0x2048..0x204a`,
`0x2171`, `0x2179..0x217b`), `HDLMFD_File` error/retry isolation, and
`/USER/MFD/MTR/MTRINFO.dat` persistence are documented in
[`app-mfd-nismo-laplog-contracts.md`](app-mfd-nismo-laplog-contracts.md).

No console command was executed, no CAN frame was read or transmitted, and no
application, configuration, storage medium, or target hardware was modified.

## HMI to HDLMFD message format

Sender `0x091e84d4` constructs a 32-byte message and submits it to queue
`0x0cbfed44` through function `0x08209d74`.

| Offset | Width | Field | Source |
|---:|---:|---|---|
| `0x08` | 2 | request ID | `R4` |
| `0x0a` | 2 | operation | `R5` |
| `0x0c` | 4 | `data[0]` | `R6` |
| `0x10` | 4 | `data[1]` | `R7` |
| `0x14` | 4 | `data[2]` | stack argument 0 |
| `0x18` | 4 | `data[3]` | stack argument 1 |
| `0x1c` | 4 | `data[4]` | stack argument 2 |

The six consecutive dispatch records at `0x09f03a88` establish the following
request family:

| Request | Name | HDLMFD handler | Answer code |
|---:|---|---:|---:|
| `0x1195` | `LAP_START` | `0x09212670` | `0x00530001` |
| `0x1196` | `LAP_MARK` | `0x092128e0` | `0x00530002` |
| `0x1197` | `LAP_STOP` | `0x09212c2c` | `0x00530003` |
| `0x1198` | `TRAVEL_START` | `0x0921320c` | `0x00530004` |
| `0x1199` | `TRAVEL_MARK` | `0x092133e4` | `0x00530005` |
| `0x119a` | `TRAVEL_STOP` | `0x092137f8` | `0x00530006` |

Each name is also present in a compiled answer diagnostic. The HMI event
handler at `0x091e68ac` emits all three LAP requests for translated scene `10`
and all three TRAVEL requests for scene `11`.

Scene `11` is directly named `Drivers Notes` by a compiled diagnostic. Scene
`10` is identified as `Time Logger` with high confidence from its complete LAP
request set, its adjacency to the directly named scene, and the compiled
`TIME LOGGER` display string. No recovered symbol directly binds the numeric
value `10` to that name.

## LAP_START payload and detailed-log gate

For request `0x1195`, the HMI sender uses operation `1`. `data[0]` contains the
32-bit value at offset `0x18` in the originating HMI event. `data[2]` through
`data[4]` are zero.

`data[1]` is the optional detailed-log request:

- it is `1` only when `LapLogSw` equals `1` and the reduced HMI status equals
  zero;
- it is `0` for every other reviewed branch;
- it does not control ordinary lap timing.

Handler `0x09212670` calculates the current HDLMFD status through
`0x0920ee48`. After its ordinary status checks, it calls ordinary lap-timer
initializer `0x09210474` before testing `data[1]`. When `data[1]` equals `1`
and status mask `0x05f0` is clear, it also calls detailed initializer
`0x0921078c` and writes detailed-log state `1` at `0x0c9e63e8`.

The detailed initializer clears `0x21778` bytes at `0x0ec46dc0`, associates
the operation with request `0x1195`, and calls separate file and record setup
routines. This establishes that `LapLogSw` requests an additional recording
path; it is not another name for the ordinary lap timer.

The reduced HMI status can return zero or codes `0x17`, `0x19`, and `0x28`
from selected current-status conditions. Static analysis does not yet assign a
physical condition to every status bit, so the verifier retains the neutral
status terminology.

## Nismo footer-menu effect

The compiled identifier strings and sequential resource-ID tables give exact
names to the globals used by the Nismo and LapLog paths:

| Global | Resource ID | Identifier |
|---:|---:|---|
| `0x09990e4c` | `0x0170271e` | `MFD_ID_BUTTON_FOOTER_MENU_BTN` |
| `0x09990edc` | `0x01702742` | `MFD_ID_BUTTON_MFD_NISMO_BUTTON1` |
| `0x09990ef0` | `0x01902715` | `MFD_ID_MENU_FOOTER_MENU` |
| `0x09990ef4` | `0x01a02711` | `MFD_ID_SHEET_MULTI_METER` |
| `0x09990f24` | `0x01a0271d` | `MFD_ID_SHEET_MULTI_METER_FOOTER_MENU` |
| `0x09990f3c` | `0x01a02723` | `MFD_ID_SHEET_MFD_NISMO_MODE` |

The common control property-copy sequence independently identifies function
`0x08a993ac` as the `Activity` setter and `0x08a9d01c` as the
`AutoSleepMode` setter.

Handler `0x091e22c4` is registered for three events on
`MFD_ID_BUTTON_FOOTER_MENU_BTN`. Its event-4 path requires:

1. Nismo mode equals `1`.
2. The current object equals `MFD_ID_SHEET_MULTI_METER`.
3. The translated current scene equals `10`.

The handler then sets `Activity` on the footer-menu button and adjusts its
`AutoSleepMode` according to a secondary scene state. The footer-menu sheet
initializer initially sets the same button's `Activity` to zero, obtains
`MFD_ID_MENU_FOOTER_MENU`, reads `LapLogSw`, and configures the menu. Event
`0x80` on that menu reaches the `LapLogSw` toggle handler.

This chain identifies the concrete Nismo runtime effect as access to the
Time Logger footer-menu control for optional detailed logging. The same UI
resource set contains `USB LOGGING`, `NO USB`, and `USB FULL`. The final
binding between the visible `USB LOGGING` label and the `LapLogSw` setter is a
strong inference pending runtime observation.

No reviewed Nismo path adds a gauge, changes a gauge scale, or registers a new
CAN identifier.

## File contract

Ordinary lap records and optional detailed records use separate compiled path
families:

| Role | Prefix | Temporary path | Root |
|---|---|---|---|
| Lap-time list | n/a | n/a | `/USER/MFD/CTL/TIMELIST.dat` |
| Ordinary lap records | `TIME` | `/USER/MFD/TIME/TIMETEMP.dat` | `/USER/MFD/TIME` |
| Detailed LapLog records | `TLOG` | `/MFD/TLOG/TLOGTEMP.dat` | `/MFD/TLOG` |

Serializer `0x09219f68` consumes 32-byte records and emits comma-separated text
with this compiled header:

```text
Date,Clock,Button,Sect,Section Time,Total Time
```

The four compiled row labels are `START`, `STOP`, `MARKER`, and `END` with
fixed comma padding in the byte stream.

The visible HMI uses `USB` terminology, while internal diagnostics include
`CF -> HDD COPY` and a `file_num_laplog_cf` counter. The static evidence proves
these labels, paths, and control flows, but it does not establish whether USB
and CF name distinct physical media or different software layers for the same
target path.

## Verification consequences

A software-equivalent harness must cover:

- `LAP_START` with `data[1]` equal to both `0` and `1`;
- every relevant `0x05f0` readiness bit and the reduced HMI status outcomes;
- ordinary timing with detailed logging disabled or rejected;
- file-open, missing-media, and full-media failures;
- `START`, `MARKER`, `STOP`, and `END` serialization;
- Nismo OFF clearing `LapLogSw` and hiding or disabling the footer control;
- state save, restore, reset, and rollback behavior.

The current result is a static contract for one exact APP hash. It is not a
validated console procedure or authorization to modify configuration, media,
or hardware.
