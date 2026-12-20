# APP MFD fixed RAM reservation

## Result

The exact X2J92044 APP has a hash-bound 4096-byte runtime-state reservation at
`[0x0eccd510, 0x0ecce510)`. The reservation is formed by advancing the fixed
kernel memory-pool start by `0x1000` in all three exact APP locations that hold
the original value.

The selected interval has direct stock write evidence. The original kernel
initialization fills an 8000-byte interrupt-stack interval beginning at
`0x0eccd510`, so the complete reservation lies inside memory already addressed
and written by the stock APP. Advancing the pool start moves that stack and the
main system partition together. The reservation is then owned by neither.

This establishes fixed data placement for the descriptor producer and the
persistent stage-1 core. The separately verified stage-0 fixture consumes the
final 1408-byte region. Neither fixture is approved for target deployment.
Live worst-case partition headroom remains a target measurement.

## Exact identity

The input is `X2J/APP/APP.BIN` with SHA-256
`b5c3613aa2a06a81a447097b11d0b39af3c20291c1b471f34e9c23b9732504a6`.
The verifier binds ten code regions and 27 literals covering the primary
initializer, kernel setup, byte fill, root task, main-partition handoff, and
the allocator frontend.

The primary initializer calls `0x0936a100` with this exact six-argument shape:

| Position | Location | Recovered role | Value |
|---:|---|---|---:|
| 1 | `R4` | Root task entry | `0x092a4ec0` |
| 2 | `R5` | Root memory size | `0x00001f40` |
| 3 | `R6` | Memory-pool start | `0x0eccd510` |
| 4 | `R7` | Memory-pool end | `0x14f7c000` |
| 5 | Stack `+0x00` | Interrupt-stack size | `0x00001f40` |
| 6 | Stack `+0x04` | Lockout level | `0x0000000d` |

The exact `tRootTask` string, stack fill, root-task creation, root-memory
handoff, and partition initialization support these semantic names. They are a
control-flow reconstruction, not recovered debug symbols.

## Ownership and capacity proof

The word `0x0eccd510` occurs exactly three times:

| APP location | Role boundary |
|---:|---|
| File offset `0x24`, mapped `0x08002024` | Primary image-header field |
| File offset `0x2d8`, mapped `0x080022d8` | Duplicated image-header field |
| Mapped `0x09f65148` | Value loaded as kernel memory-pool start |

The two header fields are kept equal to the runtime literal. Their external
loader implementation is outside APP.BIN, so their exact loader-side name
remains unproved.

Function `0x0936a100` rounds the pool start and interrupt-stack size to four
bytes, fills `[pool_start, pool_start + int_stack_size)`, and passes the
post-stack start plus the remaining size into the root task. The root task
forwards those two incoming values unchanged through `0x093417a0` to
`0x09342020`. That function initializes partition control `0x0cb5ccd4`.
`OSM_Malloc` at `0x08209608` ultimately uses the same partition control.

The pre-segment-normalization arithmetic is:

| Property | Stock | With reservation | Delta |
|---|---:|---:|---:|
| Kernel pool start | `0x0eccd510` | `0x0ecce510` | `+0x1000` |
| Interrupt stack end | `0x0eccf450` | `0x0ecd0450` | `+0x1000` |
| Nominal partition end | `0x14f7a0c0` | `0x14f7a0c0` | `0` |
| Nominal partition size | `0x062aac70` | `0x062a9c70` | `-0x1000` |

The kernel normalizes address-segment bits before the root handoff. That
prevents assigning the displayed absolute partition interval as a universal
physical address. The `0x1000` start shift and size reduction are invariant.

The reservation is smaller than the stock interrupt stack:

```text
stock write interval  [0x0eccd510, 0x0eccf450)  8000 bytes
reserved interval     [0x0eccd510, 0x0ecce510)  4096 bytes
```

This proves mapped write access and fixed ownership after the boundary shift.
It does not prove live peak allocator headroom under every navigation and media
workload.

## Fixed data layout

Every region is four-byte aligned. Canonical MFDP records stay in the active
descriptor slot and are consumed in place, so no second parsed-table copy is
required.

| Region | Address interval | Size | Purpose |
|---|---|---:|---|
| Control | `[0x0eccd510, 0x0eccd610)` | 256 | Loader, generation, registration, reload, and diagnostics |
| Descriptor slot 0 | `[0x0eccd610, 0x0eccd8d8)` | 712 | Up to 708 bytes plus oversize sentinel and alignment |
| Descriptor slot 1 | `[0x0eccd8d8, 0x0eccdba0)` | 712 | Up to 708 bytes plus oversize sentinel and alignment |
| Frame mailboxes | `[0x0eccdba0, 0x0eccde48)` | 680 | 17 double-buffer mailboxes at 40 bytes each |
| Shadow state | `[0x0eccde48, 0x0eccdf14)` | 204 | 17 value, last-valid-tick, and status records |
| Registration handles | `[0x0eccdf14, 0x0eccdf58)` | 68 | 17 32-bit CAN manager handles |
| Registration request | `[0x0eccdf58, 0x0eccdf80)` | 40 | One exact CAN registration request |
| Callback snapshot | `[0x0eccdf80, 0x0eccdf90)` | 16 | One aligned worker copy |
| Stage-1 core slot | `[0x0eccdf90, 0x0ecce510)` | 1408 | Fixed MFD1 container; maximum accepted file size 1407 with one in-buffer oversize sentinel |

Each 40-byte mailbox contains two 16-byte frame snapshots and aligned
published and consumed generation words. Each 16-byte snapshot can hold eight
payload bytes, a 32-bit tick, DLC, status, and padding. Each 12-byte shadow
record holds the published value word, last-valid tick, and status flags.

Stage 0 assigns control offset `0x00` to the `MFD1` marker and offset `0x0c` to
the exact stage-1 entry `0x0eccdf9c`. Descriptor generation, dynamic-module
publication, callback quiescence, and diagnostic fields remain available in
the rest of the 256-byte control area. Stage 1 must assign those offsets before
its implementation is accepted.

## Reservation fixture

The separate fixture changes only the three boundary words and the trailing
APP checksum:

| Address | Expected bytes | Modified bytes |
|---:|---|---|
| `0x08002024` | `10 d5 cc 0e` | `10 e5 cc 0e` |
| `0x080022d8` | `10 d5 cc 0e` | `10 e5 cc 0e` |
| `0x09f65148` | `10 d5 cc 0e` | `10 e5 cc 0e` |
| `0x0a1cf3d0` | `09 71 60 74` | `09 41 60 74` |

The resulting full-image SHA-256 is
`7eeba586335c402d6969698a77292cc346a5ba21c0963d01a981476bed630f40`.
The stored checksum word is `0x74604109`, the complete validation result is
zero, and only four bytes differ from the stock image. The generated image is
an ignored local work product and is not a deployable patch by itself.

Generate the evidence and optional local fixture with:

```sh
python3 tools/app_mfd_ram_layout.py \
  work/hdd1-root/X2J/APP/APP.BIN \
  --manifest refs/mk4050gac-hdd1-manifest.json \
  --patched-output work/app-mfd-ram-layout/APP.BIN \
  --output refs/app-mfd-ram-layout-evidence.json
```

Run the focused tests with:

```sh
python3 -m unittest tests.test_app_mfd_ram_layout -v
```

## Implementation boundary

The stage-0 and stage-1 fixtures use the complete fixed layout. Stage 1 assigns
the control and service tables, stable callback, retained handles, and
worker-owned dynamic-module transition. The remaining offline work is:

1. Prove execution from the fixed reserved RAM interval.
2. Verify shared-word ordering, callback serialization, and the blocked-event
   receive snapshot on the target execution model.
3. Measure system-partition headroom, stack use, callback time, worker time,
   and CAN registration occupancy on the target configuration.
4. Execute and verify the exact dynamic MFDP decoder and scalar publisher on a
   target-equivalent stand. Its QEMU instruction and branch coverage is
   complete.
5. Validate boot and rollback on duplicate media before any head-unit test.
