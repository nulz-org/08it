# APP.BIN MFD activation path

## Evidence identity

This analysis applies only to `X2J/APP/APP.BIN` with SHA-256
`b5c3613aa2a06a81a447097b11d0b39af3c20291c1b471f34e9c23b9732504a6`.
The application is mapped as little-endian SH-4 code at `0x08002000`.

Generate the machine-readable report with:

```sh
python3 tools/app_mfd_activation.py work/hdd1-root/X2J/APP/APP.BIN \
  --manifest refs/mk4050gac-hdd1-manifest.json \
  --output refs/app-mfd-activation-evidence.json
```

The verifier rejects a different APP hash, changed instructions, changed
literal targets, a changed vehicle-type constant, changed task contracts, or a
changed console write path.

## Startup path to the secondary entry

The primary APP initializer registers `0x092a4ec0` as a code pointer with
`0x0936a100`. The registered function performs application subsystem
initialization and ends with a call to `0x08004ac0`.

The relevant static path is:

```text
APP entry 0x08002500
  -> primary initializer 0x092a4dc0
  -> registration wrapper 0x0936a100 with code pointer 0x092a4ec0

scheduled initialization task 0x092a4ec0
  -> callback dispatcher 0x08004ac0
  -> callback slot 0x09f67788
  -> secondary entry 0x08211638
```

The callback dispatcher reaches this slot on a conditional path. It is not an
unconditional direct call from the primary entry. The slot contains
`0x08211638`, and APP header offset `0x104` contains the same address. This
agreement identifies `0x08211638` as the secondary application entry used by
the observed callback path.

## Root configuration reads

The secondary entry calls four adjacent configuration getters and stores their
results in a local configuration block:

| Getter | Source | Data ID | Result | Storage |
|---|---|---:|---|---|
| `root_getNaviType_Const` at `0x08211534` | `SYS_InfoRead` | `0x3e` | Low three bits, or `0xff` on failure | `r14+4` |
| `root_getVehicleType` at `0x08211578` | `SYS_CNF_autoSelRead` | 1 | Zero-extended 16-bit value, or `0xffff` on failure | `r14` |
| `root_getHevType` at `0x082115b8` | `SYS_CNF_autoSelRead` | 20 | Zero-extended byte, or `0xff` on failure | `r14+8` |
| `root_getDopType` at `0x082115f8` | `SYS_CNF_autoSelRead` | 22 | Zero-extended byte, or `0xff` on failure | `r14+12` |

Function `0x08211578` calls `0x082c5330` with data ID `1`, a caller-provided
buffer, and length `2`. Its direct error string identifies the operation as
`root_getVehicleType` calling `SYS_CNF_autoSelRead`. On failure it substitutes
`0xffff`; on success it returns the zero-extended 16-bit value.

These observations bind the local value at `r14` to the two-byte vehicle-type
configuration item. The adjacent getters are not the first four `SYS_CNF`
items. In particular, `NaviType_Const` is a separate `SYS_InfoRead` value used
by the CNFTBL selector. Its full selection path is documented in
[`app-configuration-selection.md`](app-configuration-selection.md).

## Complete direct startup gate set

At `0x08212af6`, the secondary entry loads the 16-bit constant `0x5245` from
literal address `0x08212c26`, compares it with the vehicle type stored at
`r14`, and branches to `0x08212b4a` when the values are not equal. That branch
skips both MFD task creation calls.

When the value equals `0x5245`, the code calls the task and message-queue
creation wrapper at `0x082099dc` twice:

| Task | Entry | Caller priority | Stack-size argument | Final argument | Result storage |
|---|---:|---:|---:|---:|---:|
| `HDLMFD_Task` | `0x09200c1c` | `0x33` | `0x2710` (10000) | `0x40` | `0x0cbfed44` |
| `HDLMFD_File` | `0x09216510` | `0x40` | `0x1f40` (8000) | `0x40` | `0x0cbfeb08` |

The wrapper calls underlying target `0x0936dbc0` for task creation and
`0x0936a360` for an associated message queue. Its failure path references the
literal string `TaskCreate`. The exact semantic names of every wrapper
argument remain unassigned; the table records only values established by the
call sites.

`HDLMFD_Task` initializes its subsystem and then repeatedly receives and
dispatches messages. `HDLMFD_File` has a similar receive and dispatch loop for
file operations. Static creation of these tasks does not prove successful MFD
initialization or visible pages at runtime.

The reviewed secondary-entry range `[0x08211638, 0x08212fdc)` contains four
direct PC-relative loads of `0x5245`:

| Load | Condition | Effect when true |
|---:|---|---|
| `0x08212af6` | `VehicleType == 0x5245` | Create `HDLMFD_Task` and `HDLMFD_File` |
| `0x08212bb4` | `HevType == 0` and `VehicleType == 0x5245` | Create `EMS_mgr` |
| `0x08212f54` | `VehicleType == 0x5245` | Call `HDLMFD_RootInit` at `0x09200ecc` |
| `0x08212f7a` | `HevType == 0` and `VehicleType == 0x5245` | Call `EMS_Mgr_initByRoot` at `0x0928953c` |

The `EMS_mgr` task entry is `0x0928904c`. Its observed creation arguments are
priority `0x74`, stack size `0x2ee0` (12000), final argument `0x20`, and result
storage `0x0cbfeb7c`. The embedded task name does not establish the complete
semantics of this subsystem.

`HDLMFD_RootInit` is identified by its power-notification error diagnostic.
`EMS_Mgr_initByRoot` is identified by its direct call diagnostic. These are
separate gated root-initialization calls in addition to task creation.

The four-load inventory is complete only for direct PC-relative word loads in
the reviewed secondary-entry range. It does not exclude independent
vehicle-type reads, indirect comparisons, or table-driven behavior elsewhere
in `APP.BIN`.

## Console write path

The application contains this command contract:

```text
sys 2 9 Table DataId WriteData
```

Its embedded help identifies function `9` as normal `SYS_CNF_write`, table `1`
as `ConfigTable`, and data ID `1` as `Vehicle type`. The `sys` group-2 dispatch
record selects handler `0x082c65f8`.

The handler stores the 32-bit `WriteData` argument at stack offset `0x07b8`.
The normal function-9 path passes that same address to `0x082c5754`, the
`SYS_CNF_write` implementation selected by the embedded help. The configuration
metadata record for data ID `1` declares a size of two bytes. On this
little-endian application, `0x00005245` therefore supplies payload bytes
`45 52`, whose 16-bit numeric value is `0x5245`.

The statically derived command candidate is:

```text
sys 2 9 1 1 0x5245
```

This is evidence about command parsing and control flow, not an approved
hardware procedure. Console availability, the active table before and after
the write, persistence, reset behavior, and rollback have not been verified on
the owned unit. The separately verified read-only baseline candidates and
`ConfigTable` to `DefaultTable` precedence are documented in
[`app-configuration-selection.md`](app-configuration-selection.md).

## Persistent APP.BIN MFD gate patch

The persistent bundle builder (`tools/app_mfd_persistent_bundle.py`,
`tools/build_firmware.py`, and `tools/install.py`) bypasses the two MFD
`VehicleType == 0x5245` branches by default (opt-out via `--no-mfd-gate-patch`):

| Branch VA | File offset | Stock instruction | Patched instruction | Effect |
|---:|---:|---|---|---|
| `0x08212afc` | `0x00210afc` | `25 8b` (`bf 0x08212b4a`) | `09 00` (`nop`) | Always creates `HDLMFD_Task` (`0x09200c1c`) and `HDLMFD_File` (`0x09216510`) |
| `0x08212f5a` | `0x00210f5a` | `05 8b` (`bf 0x08212f68`) | `09 00` (`nop`) | Always calls `HDLMFD_RootInit` (`0x09200ecc`) |

The two `EMS_mgr` gates (`0x08212bb4` and `0x08212f7a`) remain unpatched, and
NOR PROM Block 3 `VehicleType` stays at its factory vehicle value. This allows
cold-boot FAT32 USB installation to activate MFD on non-GT-R vehicles without a
USB CDC `sys 2 9 1 1 0x5245` session and without platform-wide side effects on
non-MFD `VehicleType` consumers (such as IOM speed-pulse filtering or CONSULT
identification).

## Safety and interpretation boundary

- No application image, configuration table, storage medium, or target
  hardware was modified during this analysis.
- Vehicle type is a platform-wide selector. Setting `0x5245` can activate
  model-specific behavior beyond the two MFD tasks.
- Required R35 CAN signals may be absent or semantically different on the V36
  bus. Task activation alone is not sufficient for safe operation.
- A hardware test requires a configuration backup, an independently verified
  restore path, captured baseline values, and a duplicate-media rollback path.
- The next activation target is every independent read of vehicle-type data ID
  1 and the MFD initialization failure path, not a direct configuration write.
