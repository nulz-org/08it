# APP.BIN MFD HMI source override

## Evidence boundary

This document describes static behavior in the exact `X2J/APP/APP.BIN` input
with SHA-256
`b5c3613aa2a06a81a447097b11d0b39af3c20291c1b471f34e9c23b9732504a6`.
The application is mapped at `0x08002000`.

`tools/app_mfd_hmi_sources.py` verifies the input against the HDD1 manifest,
checks the registered `mfd` command and both relevant command branches,
verifies the source and palette setters, decodes the content dispatch and
compiled scene tables, covers all dispatched internal indices `2..32`,
inventories direct source-table references, and emits a deterministic JSON
report:

```sh
python3 tools/app_mfd_hmi_sources.py work/hdd1-root/X2J/APP/APP.BIN \
  --manifest refs/mk4050gac-hdd1-manifest.json \
  --output refs/app-mfd-hmi-sources-evidence.json
```

The result is byte-identified static evidence. No console command was executed,
and console transport or production reachability has not been established.

[`app-mfd-can-hmi.md`](app-mfd-can-hmi.md) applies this source model to the
APP-only `0x59a` and `0x2d5` content paths and verifies their final result
encodings, unit helpers, and composite fields.

## Debug control paths

The command registry record at `0x09f50580` binds the lowercase name `mfd` to
handler `0x091e1028`. Two branches expose the source and layout controls.

The `p1=5` branch starts at `0x091e1312`. Its argument flow gives this candidate
syntax:

```text
mfd 5 <contents_id> <mode> <value0> <value1>
```

Content ID zero prints help. IDs 1 through 33 select one source record after
subtracting one from the ID. An ID greater than 33 applies the mode and values
to all 33 records. The mode is also converted from a one-based command value to
the stored zero-based value.

The `p1=6` branch starts at `0x091e1580`. Its argument flow gives this candidate
syntax:

```text
mfd 6 <scene_no> <palette_no> <contents_id>
```

The compiled help defines scene numbers 0 through 11 and seven palette
positions. The handler subtracts one from the palette number and content ID,
then calls the palette setter at `0x091e5904`. The setter uses the 11 records at
`0x0a170880`; each 32-byte record contains one scene number followed by seven
internal content indices. It updates the writable runtime table at
`0x0c821dfc`.

These paths describe a debug interface contract. They are not an approved
hardware procedure. Input validation, transport access, persistence, and
recovery behavior remain unverified.

## Source table and modes

The source setter at `0x091e58d8` addresses 33 writable 12-byte records from
`0x0a1709e0`:

| Offset | Size | Field |
|---:|---:|---|
| `+0x00` | 4 | Stored source mode |
| `+0x04` | 4 | `value0` |
| `+0x08` | 4 | `value1` |

The setter always stores the mode. It stores both values only for internal mode
2. Every file-backed initial record is zero, so the initial source mode is
V-CAN.

The write order is `mode`, `value0`, then `value1`. The 40-byte setter contains
no lock, queue operation, or critical-section call. A concurrent reader can
therefore observe Input Value mode before the first values are published, or a
mixed old/new pair during a recurring update. It is not used as the recurring
descriptor-producer interface.

All record fields are four-byte aligned. The 17 scalar consumers load mode
first and load one aligned `value0` word only when mode equals 2. A scalar-only
publisher can therefore store `value0` first and mode 2 last; route disable
stores mode 0 and retains the last complete value. The exhaustive atomic-word
interleaving model permits only the previous route, previous complete word, or
new complete word. This protocol requires exclusive slot ownership, compiler
ordering, and atomic aligned 32-bit target access. It does not cover the packed
speed and gear consumers because they read independently stored halves.

| Command mode | Stored mode | Compiled help name | Static behavior |
|---:|---:|---|---|
| 1 | 0 | `V-CAN` | Use the compiled metric path |
| 2 | 1 | `Dummy Data` | Use the compiled debug-data path |
| 3 | 2 | `Input Value` | Use values retained in the source record |

The source-aware retrieval function at `0x091e44b8` dispatches internal content
indices 2 through 32. The named range through index 24 is affected by a
one-entry discrepancy in the debug help. The remaining dispatch entries have
verified Input Value behavior even where their semantic names remain unknown.

## Runtime content IDs

The `p1=5` help prints a contiguous list of IDs 3 through 24. That list is stale
from at least gear position onward. The independent `p1=6` path loads the
runtime IDs as immediate values and the compiled scene table uses the same
zero-based indices:

| Identifier | `p1=5` printed ID | Verified runtime ID |
|---|---:|---:|
| `HMI_MFD_ID_GEAR_POSITION` | 20 | 21 |
| `HMI_MFD_ID_STEERING_ANGLE` | 21 | 22 |

The missing runtime slot at external ID 20 is an extra G-force variant. Ordering
and the nearby diagnostic text make longitudinal G the leading interpretation,
but no surviving enum-name string proves that name. Brake-fluid pressure,
smart graph, and GPS clock consequently shift to candidate external IDs 23, 24,
and 25. The first two also have independent consumer semantics; the GPS-clock
placement still requires an independent consumer trace.

The `p1=6` help also prints a nominal content range of 1 through 26 while the
same code path emits `HMI_MFD_ID_CIRCUIT_MODE` with hardcoded external ID 33.
The prose ranges in these debug help strings are therefore not authoritative
enum bounds.

## Reviewed input-value behavior

`request` is the numeric `HDLMFD_Getval` request used by the V-CAN path. An
empty request cell means that this review did not bind the content slot to a
numeric request; it does not mean the content lacks a compiled data source.

| External ID | Internal index | Content | Request | Input-value result |
|---:|---:|---|---|---|
| 3 | 2 | Engine coolant temperature | 3 | `value0` |
| 4 | 3 | Engine oil temperature | 4 | `value0` |
| 5 | 4 | Engine oil pressure | 5 | `value0` |
| 6 | 5 | Transmission oil pressure | 8 | `value0` |
| 7 | 6 | Transmission oil temperature | 7 | `value0` |
| 8 | 7 | Boost pressure | 6 | `value0` |
| 9 | 8 | Vehicle speed | 12 | Packed pair |
| 10 | 9 | Accelerator opening | 11 | `value0` |
| 11 | 10 | Torque distribution | 14 | `value0` |
| 12 | 11 | Fuel remainder | 25, 58, 57 | `value0` |
| 13 | 12 | Distance to empty | | Source table bypassed |
| 14 | 13 | Fuel consumption | 20 | `value0` |
| 15 | 14 | Fuel efficiency | 23 | Zero |
| 16 | 15 | Absolute G | 15, 16 | `value0` |
| 17 | 16 | Acceleration G | 15 | `value0` |
| 18 | 17 | Braking G | 15 | `value0` |
| 19 | 18 | Lateral G | 16 | `value0` |
| 20 | 19 | Extra G-force variant, likely longitudinal | 15 | `value0` |
| 21 | 20 | Gear position | | Packed pair |
| 22 | 21 | Steering angle | 17, 13 | `value0` |
| 23 | 22 | Brake-fluid pressure | 9 | `value0` |
| 24 | 23 | Smart graph | 13 | Zero |
| 25 | 24 | GPS-clock candidate | | Source table bypassed |
| 26 | 25 | Unresolved runtime content 26 | | Zero |
| 27 | 26 | Unresolved runtime content 27 | | Source table bypassed |
| 28 | 27 | Unresolved runtime content 28 | | Zero |
| 29 | 28 | Unresolved runtime content 29 | | Zero |
| 30 | 29 | Unresolved runtime content 30 | | Zero |
| 31 | 30 | Unresolved runtime content 31 | | Source table bypassed |
| 32 | 31 | Unresolved runtime content 32 | | Source table bypassed |
| 33 | 32 | Circuit mode | | Global `0x0a17087c`; source table bypassed |

For scalar slots, the returned 32-bit result is `value0 & 0xffffffff` and
`value1` is not consumed. Vehicle speed and gear position return:

```text
((value0 & 0xffff) << 16) | (value1 & 0xffff)
```

Fuel efficiency and smart graph leave the initialized result at zero in input
mode. Distance to empty and the GPS-clock candidate dispatch to a hardwired
dummy or history path without consulting the source record.

External IDs 26 through 33 expose no additional Input Value consumer. The full
verified set contains 19 usable records: scalar IDs `3..8`, `10..12`, `14`,
`16..20`, `22`, and `23`, plus packed-pair IDs `9` and `21`.

Fuel remainder is a composite in V-CAN mode. Request 25 supplies the fuel
amount, request 58 supplies the unscaled distance-to-empty value, and request
57 supplies the low-fuel flag. The adjacent dummy-data path instead calls
requests 25 and 26; those calls do not describe the V-CAN dependency set.

These values are final HMI result encodings. They are not proven physical-unit
inputs for every gauge, and the downstream formatting, clamping, status bits,
and history behavior still require per-content verification.

## Direct reference boundary

The exact little-endian setter address `0x091e58d8` occurs once in APP, at
pointer slot `0x091e157c` used by the `mfd` handler. The exact source-table base
`0x0a1709e0` occurs in ten literal slots: nine within source-aware retrieval
and one within the setter. No exact table-base literal appears in another APP
function.

This inventory proves the direct literal-based users in this exact image. It
does not exclude an address assembled at runtime, reached through an
unrecognized alias, or written by code outside APP.

## Consequences for custom instruments

The recovered paths form two distinct data-source routes into compiled HMI
content:

```text
fixed CAN registration -> decoder -> current data --+
                                                    +-> source-aware retrieval -> compiled gauge or graph
runtime input-value table --------------------------+
```

A producer that implements the scalar publication contract can feed arbitrary
final 32-bit values into the 17 scalar consumers. The two packed-pair consumers
need a stronger publication mechanism. This establishes a practical software
seam for reusing existing visuals.

`mfd-parameter-config.md` defines one declarative
CAN extraction and result-conversion source for three candidate implementations:
an external gateway, a narrow decoder rebind, and an in-APP descriptor producer.
Only the third candidate depends on recurring publication through this source
table.

The seam does not register or decode a new CAN identifier. An arbitrary CAN
signal still requires a separate bridge, a reused decoder and current-data
path, or a CAN-manager patch. It also does not define a new content ID, gauge,
graph, page, or resource. Adding a genuinely new instrument remains a separate
HMI and resource task.

The lowest-complexity candidate architecture is therefore:

1. Decode a chosen custom CAN frame in a controlled producer.
2. Convert its signal into the exact final encoding expected by an existing
   content slot.
3. Publish that value with the value-first, mode-last scalar protocol.
4. Reuse the compiled scene, gauge, limits, and rendering behavior.

`app-mfd-parameter-hooks.md` binds this protocol and the direct HMI reader call
sites to the exact APP. `app-mfd-parameter-module.md` instantiates it for the
17 scalar targets. The implementation is not an installed patch or runtime
hardware proof.

## Unresolved work

- Establish a read-only console transport and determine whether the `mfd`
  command is reachable in the production build.
- Determine source-table lifetime, reset behavior, and persistence boundaries.
- Recover final encodings and dummy behavior for content slots outside the
  verified `0x59a` and `0x2d5` paths.
- Recover semantic names and final output contracts for unresolved external
  IDs 26 through 32.
- Validate compiler ordering and atomic aligned 32-bit access for the scalar
  publication protocol on the target SH-4 environment. The external-gateway
  candidate does not depend on that internal boundary.
- Trace layout selection, saved palette state, duplicate-content handling, and
  the exact scene-to-resource bindings.
- Compile and test the declarative parameter plan against the external-gateway,
  decoder-rebind, and in-APP producer candidates. Change the fixed APP
  subscription set only after the selected candidate's task, capacity, and
  timing boundaries are understood.
- Recover the resource and event contracts required for a genuinely new gauge
  or page.

No CAN frame was transmitted, and no application, configuration, storage
medium, or target hardware was modified while producing this result.
