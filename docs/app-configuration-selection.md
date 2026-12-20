# APP.BIN configuration selection

## Evidence identity

This analysis applies only to `X2J/APP/APP.BIN` with SHA-256
`b5c3613aa2a06a81a447097b11d0b39af3c20291c1b471f34e9c23b9732504a6`
and to the five CNFTBL files identified by the verified HDD1 manifest. The
application is mapped as little-endian SH-4 code at `0x08002000`.

Generate the machine-readable report with:

```sh
python3 tools/app_config_selection.py work/hdd1-root/X2J/APP/APP.BIN \
  --hdd1-root work/hdd1-root \
  --manifest refs/mk4050gac-hdd1-manifest.json \
  --output refs/app-config-selection-evidence.json
```

The verifier rejects a different APP or CNFTBL hash, a changed file header,
changed selector instructions or paths, changed loader constants, changed
table metadata, or changed console read paths.

## Two distinct configuration values

`NaviType_Const` and `Vehicle type` are separate values with separate sources
and roles:

| Value | Source | Static role |
|---|---|---|
| `NaviType_Const` | `SYS_InfoRead` data ID `0x3e` | Selects a normal `CONF08_*.BIN` family |
| `Vehicle type` | `SYS_CNF_autoSelRead` data ID `1` | Controls the verified `0x5245` MFD startup gates |

The root getter at `0x08211534` returns only the low three bits of
`NaviType_Const`. The CNFTBL selector at `0x08d7e99e` reads the full 32-bit
value from output offset 4. It uses bits 0..2 for the family and bits 3..4 for
the W2DIN variant. The two values must not be treated as aliases.

## Normal CNFTBL selection

The selector masks `NaviType_Const` with `0x07` and accepts family values 0
through 3. Its four-byte signed branch table at `0x08d7e9dc` resolves to
`0x08d7e9e0`, `0x08d7e9ec`, `0x08d7ea0e`, and `0x08d7ea1a`.

| Condition | Selected file | Verified SHA-256 |
|---|---|---|
| `(value & 0x07) == 0` | `CONF08_N2DIN.BIN` | `e37aa2f4dee28316870873fb36da2fb9c9b42c05ac99c02815ddfb059f64fa2c` |
| `(value & 0x07) == 1` and `(value & 0x18) == 0x10` | `CONF08_W2DINM.BIN` | `ca291494f055b9f14f0b09d955c5517cee9b4d9120d3727a982c23721a4de4c8` |
| `(value & 0x07) == 1` and `(value & 0x18) != 0x10` | `CONF08_W2DIND.BIN` | `ae186223e4024af5674ff9b573b61e3a4a24c99ea20f99eb7d5d398c2611318f` |
| `(value & 0x07) == 2` | `CONF08_M3H.BIN` | `11766cae3f3711cb0e9114b438740435aca63e821df7af24ba67e1250374e5a4` |
| `(value & 0x07) == 3` | `CONF08_PREMIUM.BIN` | `075c6b2cc50980cfe5118b18848618380a7616b797dfede1ab125650f892f74a` |

All five files are exactly 2,000 bytes and occur in the verified HDD1
manifest. The embedded header of `CONF08_PREMIUM.BIN` is spelled
`CONF08_PREIMUM_6`. Family values 4 through 7 are rejected.

The selected relative path is assembled with `%s%s%s%c`, `/dev1/`, and `X2J`.
For example, the M3H path becomes
`/dev1/X2J/CNFTBL/CONF08_M3H.BIN`.

## Factory override

The selector reads a 32-bit configuration-side value at `0x0a06826c` and a
mode byte at `0x0a068270`. When the side is 1, the mode is 2, and the family is
valid, the normal path is replaced with `/CNFTBL/FAC_DEBUG.BIN`.

The self-check command implementation establishes these state pairs:

| Self-check argument | Mode | Side | Embedded description |
|---:|---:|---:|---|
| 1 | 1 | 0 | `DEFAULT CONFIG:(read CONF08_xxx.BIN)` |
| 2 | 2 | 1 | `FACTORY CONFIG:(read FAC_DEBUG.BIN)` |

`FAC_DEBUG.BIN` is absent from the exact HDD1 manifest and verified extraction.
The self-check paths write runtime state and invoke the loader. They are not
read-only diagnostic commands and were not executed.

## Validation, transform, and table loading

The selected file is opened with argument `0x0309`, read with an exact size of
`0x07d0` (2,000) bytes, validated by `0x08d7ee04`, and transformed by
`0x08d7ee30` into an allocated `0x07b6`-byte (1,974-byte) `SYS_CNF` buffer.
Function `0x082c5824` then loads that buffer into the table selected by the
runtime side value.

Generate and check the machine-readable transform and decoded-file report with:

```sh
python3 tools/cnftbl_decoder.py \
  --output refs/cnftbl-transform-evidence.json \
  --check refs/cnftbl-transform-evidence.json
```

### Checksum validation (`0x08d7ee04`)

`0x08d7ee04` calls `0x082c5a74 -> 0x082bccf8 -> 0x082bcd14 -> 0x082bcdec` with
`(buf + 0x10, 0x07bc, *(u32_le*)(buf + 0x07cc))`:

1. `0x082bcdec` accumulates a 32-bit little-endian end-around-carry word sum
   over the first 494 words (`0x010..0x7c7`, 1,976 bytes).
2. `0x082bcd14` adds the 495th word (`0x7c8..0x7cb`) modulo `2^32` without a
   final end-around carry and compares the result against the stored little-endian
   32-bit checksum at `0x7cc..0x7cf`.

All five manifest-verified HDD1 `CONF08_*.BIN` files validate against this
exact two-step checksum.

### `0x07d0 -> 0x07b6` transform (`0x08d7ee30`)

`0x08d7ee30` uses VxWorks `bcopy(src, dst, len)` at `0x092e16c0` to unpack all
38 `SYS_CNF` items (`DataId 0..37`, whose embedded Xanavi item and block names
reside in `APP.BIN` at `0x09625b60..0x09626100`):

- Packed file items `0..26` map from `0x010..0x02c` into `SYS_CNF` offsets
  `0x000..0x01f`, leaving 1-byte alignment pads at `0x001`, `0x01b`, and `0x01d`.
- A 10-byte reserved file gap at `[0x02d, 0x037)` is skipped (all zero in all
  five HDD1 files).
- Packed file items `27..37` map contiguously from `0x037..0x7cb` into
  `SYS_CNF` offsets `0x020..0x7b4`. Every destination offset and size matches
  the 38-record `SYS_CNF` metadata table at `0x09624fb0`.
- When `0x082c031c()` returns non-1 (`*(u8*)0x09f7480c != 0x18`, non-factory
  mode), `0x08d7ee30` mirrors seven items from the transformed buffer into the
  staged `ConfigTable` pointer `*0x0e7462b8`: `DataId` `35` (`Parameter of EQ`),
  `3` (`destination`), `31` (`Output information`), `4` (`Steering SW`),
  `5` (`Steering`), `32` (`Antenna information`), and `33`
  (`Antenna information2`).

### Decoded HDD1 `CONF08_*.BIN` defaults

Decoding all five HDD1 files (`refs/cnftbl-transform-evidence.json`) shows:

- All five files set `DataId 1` (`Vehicle type`) to `0xffff` (unset), `DataId 0`
  (`Vehicle-body shape`) to `0xff`, `DataId 2` (`CAN generation`) to `0x01`,
  `DataId 3` (`destination`) to `0x00` (JP), `DataId 20` (`HEV`) to `0x00`, and
  `DataId 37` (`Parts number`) to five zero bytes. `DefaultTable` loaded from
  HDD1 never supplies a concrete model code such as `0x5245`; the effective
  vehicle type comes from `ConfigTable`.
- `CONF08_N2DIN.BIN` and `CONF08_W2DIND.BIN` carry byte-identical 1,984-byte
  payloads and checksums (`0x7638a651`), differing only in their 16-byte ASCII
  headers.
- `CONF08_M3H.BIN` and `CONF08_PREMIUM.BIN` differ in a single payload byte at
  file offset `0x017` (`DataId 6`, `Air conditioner`: `0x00` vs `0x02`) and the
  corresponding checksum word (`0x365ceead` vs `0x385ceead`).
- Twelve of the 38 items vary across the five trims (`DataId` `4, 5, 6, 8, 9,
  22, 25, 26, 31, 32, 35, 36`): dealer-option trims (`N2DIN`, `W2DIND`) set
  `Judgment for D-OP = 0x00`, `CAN With or Without = 0x00`, and carry a
  288-byte non-zero EQ parameter block (`DataId 35`), whereas manufacturer-option
  trims (`M3H`, `PREMIUM`, `W2DINM`) set `Judgment for D-OP = 0x01`,
  `CAN With or Without = 0x01`, `AUX kind = 0x0002`, and zeroed EQ defaults.
- `DataId 30` (`Parameter of lens`, 400 bytes) is identical across all five
  files, and `DataId 36` (`Parameter of hands free`, 550 bytes) stores a
  2-byte little-endian compressed length followed by a standard `78 9c` zlib
  stream that decompresses to 556 bytes with zero-padded trailing bytes (two
  distinct profiles: `M3H`/`PREMIUM` vs `N2DIN`/`W2DIND`/`W2DINM`).

The shared metadata begins at `0x09624fb0` and contains 38 records of 12 bytes
for data IDs 0 through 37. The validity marker is `CMPL`. For data ID 1, the
metadata declares a two-byte value at these runtime addresses:

| Table | Table ID | Marker | Vehicle type value |
|---|---:|---:|---:|
| `DefaultTable` | 0 | `0x0a680168` | `0x0a68018a` |
| `ConfigTable` | 1 | `0x0a680944` | `0x0a680966` |

## Effective configuration precedence

`SYS_CNF_autoSelRead` at `0x082c5330` implements this order:

1. Validate the request against the shared metadata.
2. Require a valid and available `DefaultTable`.
3. Prefer a valid and available `ConfigTable`.
4. Fall back to `DefaultTable` when `ConfigTable` is unavailable or its read
   fails.

The output is cleared when the required `DefaultTable` is unavailable. A
failed `DefaultTable` read is also followed by a clear. Consequently, the
effective vehicle type is `ConfigTable` data ID 1 when that table is valid and
readable, otherwise `DefaultTable` data ID 1.

## Read-only console baseline

The `sys` group-2 handler and embedded help expose these statically verified
read candidates:

| Command | Intended observation |
|---|---|
| `sys 2 1 0 1` | `DefaultTable` vehicle type |
| `sys 2 1 1 1` | `ConfigTable` vehicle type |
| `sys 2 3 0` | All `DefaultTable` items |
| `sys 2 3 1` | All `ConfigTable` items |
| `sys 2 4 1` | Effective vehicle type selected by `SYS_CNF_autoSelRead` |
| `sys 2 6` | All effective auto-selected items |

The scalar effective read calls `SYS_CNF_autoSelRead` and prints
`Read Item = %x`. These commands are static candidates only. Console access,
output formatting, table validity, and values have not been observed on the
owned unit.

## Activation and rollback boundary

The normal write candidate `sys 2 9 1 1 0x5245` targets `ConfigTable` data ID
1. It is not a safe hardware procedure until all of the following conditions
are satisfied:

- capture the complete outputs of both table reads and both effective reads;
- preserve the original `ConfigTable` vehicle-type value exactly;
- establish whether the write is volatile or persistent and which reset or
  power transition applies it;
- verify that writing the captured original value restores the same effective
  value and table state;
- prepare hash-verified duplicate media and a documented recovery path.

No console command, configuration write, storage-media write, or hardware
operation was performed during this analysis.
