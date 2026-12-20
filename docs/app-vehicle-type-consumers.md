# APP.BIN VehicleType consumers

## Evidence identity

This analysis applies only to `X2J/APP/APP.BIN` with SHA-256
`b5c3613aa2a06a81a447097b11d0b39af3c20291c1b471f34e9c23b9732504a6`.
The application is mapped as little-endian SH-4 code at `0x08002000`.

Generate the machine-readable report with:

```sh
python3 tools/app_vehicle_type_consumers.py \
  work/hdd1-root/X2J/APP/APP.BIN \
  --manifest refs/mk4050gac-hdd1-manifest.json \
  --output refs/app-vehicle-type-consumers-evidence.json
```

The verifier rejects a different APP hash, a changed direct-reference
inventory, changed call instructions, changed comparison constants, changed
diagnostic markers, or changed reviewed code regions.

## Search method and boundary

`Vehicle type` is the two-byte `SYS_CNF` item with data ID 1. Effective reads
use `SYS_CNF_autoSelRead` at `0x082c5330`, which prefers a valid
`ConfigTable` value and otherwise uses the required `DefaultTable` value.

The verifier scans aligned 16-bit words in `[0x08002000, 0x09800000)` for
SH-4 PC-relative `mov.l` instructions whose resolved literal is
`0x082c5330`. It finds 115 raw loads. Of those loads, 114 have a lexical
`jsr` through the same register within the next 16 instructions.

The unmatched load at `0x08a83f54` is not code. The four bytes at that address
are the little-endian literal `0x082cdbbc`, the address of `SYS_InfoRead`, and
instruction `0x08a83efe` loads that literal. Decoding the first half of those
literal bytes as an instruction happens to resolve another literal containing
`0x082c5330`. The verifier records and rejects changes to this false positive.

The 115-load inventory identifies references to the read API, not 115 reads of
data ID 1. Data-flow review separates nine calls with a fixed data ID of 1,
one conditionally derived data ID 1 call, generic callers whose data ID is an
argument, and reviewed calls fixed to other data IDs.

This inventory is exhaustive only for direct PC-relative loads of the API
address in the declared range. Aliases, computed targets, table-dispatched
calls, and targets copied from another register remain outside that guarantee.

## Fixed VehicleType read set

The nine call sites below load data ID 1 and width 2 before calling the verified
auto-select API target.

| Call | Subsystem | Static use | Effect of `0x5245` |
|---:|---|---|---|
| `0x08211586` | APP root configuration | Returns the value used by the secondary entry | Enables the four verified MFD startup gates; with `HevType == 0`, also enables the EMS path |
| `0x083615e2` | IOM sensor pulse filter | Builds a filter-enable flag from navigation family, D-OP, HEV, and vehicle type | Disables the pulse filter for navigation family 3 and non-HEV configuration |
| `0x0881603c` | Audio availability | Combines vehicle type with output-information data ID 31 | Follows the ordinary path because the special model is `0x5344` |
| `0x08a8421e` | Navigation UI eligibility | Returns true only for non-HEV `0x5245` | Enables a reusable GT-R eligibility result |
| `0x08c6c716` | Vehicle/CAN compatibility | Rejects `0x6142`, then requires CAN generation 0 | Avoids the model rejection but remains dependent on CAN generation |
| `0x08c7fd9e` | Configuration diagnostics | Prints the value with five other configuration fields | Displays `0x5245`; no behavior gate is present |
| `0x08d7c3f8` | HMI self-check/consult serialization | Emits two bytes in high-byte, low-byte order | Emits `52 45` |
| `0x0923e228` | ITS Dsss car information | Selects a special CAN mode only for `0x1143` | Selects ordinary mode 0 |
| `0x092534c0` | ITS Isa car information | Selects a special CAN mode only for `0x1143` | Selects ordinary mode 0 |

The root getter and its four startup consumers remain the primary activation
path. The other eight reads show that changing VehicleType is not isolated to
MFD task creation.

## IOM sensor pulse-filter side effect

Function `0x08361584` starts its filter flag at 1 and reads these values:

| Input | API | Data ID | Width |
|---|---|---:|---:|
| `DopType` | `SYS_CNF_autoSelRead` | 22 | 1 |
| `HevType` | `SYS_CNF_autoSelRead` | 20 | 1 |
| `VehicleType` | `SYS_CNF_autoSelRead` | 1 | 2 |
| `NaviType_Const` | `SYS_InfoRead` | `0x3e` | Structured result |

For successfully read inputs, the compiled decision is:

| Navigation family | Additional condition | Filter flag |
|---:|---|---:|
| Outside 1..3 | Any | 0 |
| 1 or 2 | `DopType == 0` | 0 |
| 1 or 2 | `DopType != 0` | 1 |
| 3 | `HevType == 1` | 0 |
| 3 | `HevType != 1` and VehicleType is `0x5245`, `0x5231`, or `0x5232` | 0 |
| 3 | `HevType != 1` and any other VehicleType | 1 |

The code loads `0x5245` directly, subtracts `0x14` to derive `0x5231`, and
adds 1 to derive `0x5232`. Function `0x0836171c` applies the pulse filter only
when the flag is 1. Function `0x08361840` arms its timer under the same
condition. With a premium navigation family 3 and a non-HEV configuration,
setting VehicleType to `0x5245` therefore bypasses both operations.

The compiled strings identify this path as `IOM_Sns_filterInit` and
`IOM_Sns_filterPls`. The physical pulse source, expected electrical behavior,
and V36-versus-R35 reason for the bypass are not yet proven.

## Reusable GT-R eligibility predicate

Function `0x08a841f0` implements this successful-read predicate:

```text
HevType == 0 and VehicleType == 0x5245
```

The function has exactly two direct PC-relative callers in the reviewed code
range:

- `0x08b01990` evaluates the predicate during navigation UI initialization and
  stores the result at `0x0a01cadc`;
- `0x08ee4950` applies the predicate while filtering a list record whose kind
  value is 7.

The stored result has four later direct references at `0x08b01fc8`,
`0x08b021be`, `0x08b0250c`, and `0x08b0257c`. Their control flow selects
navigation text-input buttons, route-reference controls, a 4-row or 5-row
input mapping, and one of two output-resource lists. None of the reviewed
consumer ranges directly references the main MFD sheet global.

The separate [main MFD entry analysis](app-mfd-entry.md) identifies the second
predicate caller at `0x08ee4950` as an INFO-menu record filter. Kind 7 is bound
to an EMS/EcoScore navigation resource family, not to
`MFD_ID_SHEET_MULTI_METER`.

This predicate is independent of the four startup comparisons. A partially
patched configuration or control flow could therefore create MFD tasks while
still selecting non-GT-R UI resources, or select GT-R resources without a
complete MFD startup path.

## Other model and CAN-generation exceptions

The remaining behavioral readers compare VehicleType against constants other
than `0x5245`:

- The audio availability function compares against `0x5344` twice and requires
  output-information value 2 for those special branches. The nearby compiled
  availability names include SRS and FADER. `0x5245` does not select either
  model exception.
- Function `0x08c6c704` returns false for `0x6142`. Other successfully read
  vehicle types call availability case 14, which reads CAN-generation data ID
  2 and returns true only when its byte is zero. A VehicleType read failure
  returns true; a CAN-generation read failure on the non-`0x6142` path returns
  false. Its two direct callers are `0x08c72d9c` and `0x08c75156`.
- Both ITS configuration checks compare against `0x1143`. Equality sends 1 to
  the subsystem CAN-generation setter; inequality sends 0. `0x5245` follows
  the zero path in both Dsss and Isa.

These branches do not block the known MFD startup path. They do show that the
effective combination of VehicleType and CAN generation influences unrelated
subsystems and must be included in a software-equivalent activation test.

## Conditional and generic readers

Function `0x08c3b214`, called once from `PRB_Main_initRoot`, first reads CAN
presence data ID 25 and CAN generation data ID 2. Only when the successfully
read CAN-generation byte equals 1 does it copy that value into the data-ID
argument and call `SYS_CNF_autoSelRead` again. That derived call therefore
reads data ID 1 with width 2 and compares it against `0x1143`. The exact public
meaning of the resulting PRB internal mode is not recovered. `0x5245` does not
select the `0x1143` exception.

The following paths can receive data ID 1 but are not independent fixed
VehicleType consumers:

- six configuration-console calls at `0x082c6a0a`, `0x082c6a50`,
  `0x082c6a98`, `0x082c6ae6`, `0x082c6b30`, and `0x082c6b82`;
- one-byte and two-byte descriptor wrappers at `0x0831f640` and `0x0831f6c4`;
- generic pass-through thunk `0x08c6c474`;
- record-driven calls at `0x08c7dec2` and `0x08c7e50e`, whose possible data-ID
  sets are not yet closed.

The target loaded at `0x08d80248` is reused for fixed data IDs 35, 3, 31, 4,
5, 32, and 33 in the reviewed function. It does not make a data ID 1 call.

## Activation safety consequence

`0x5245` has three independently verified roles relevant to activation:

1. It enables MFD task creation and root initialization.
2. Together with `HevType == 0`, it enables EMS initialization and the reusable
   GT-R predicate used by navigation UI variants and the EMS/EcoScore INFO item.
3. For navigation family 3 with `HevType != 1`, it disables the IOM sensor
   pulse-filter path and timer.

A VehicleType write cannot be treated as a single-feature switch. Before any
write, a read-only baseline must capture both VehicleType tables, the effective
VehicleType, full `NaviType_Const`, `DopType`, `HevType`, CAN presence, CAN
generation, and output-information values. A software-equivalent harness must
then cover startup, the sensor filter, the reusable GT-R predicate, and the
other-model exceptions before a duplicate-media hardware test.

No console command, configuration write, CAN operation, storage-media write,
or target-hardware operation was performed during this analysis.
