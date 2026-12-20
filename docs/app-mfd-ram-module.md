# APP RAM module bootstrap

## Result

The exact X2J92044 APP has a complete nondeployable stage-0 fixture for a
two-level USB development path. The fixture occupies 382 of the 384 bytes in
the only audited long SH-4 NOP interval. It preserves three stock calls,
reserves the verified 4 KiB RAM interval, rejects USB loading before MFD
initialization, reads a compact stage-1 container from `/x/MFD1`, validates
it, synchronizes the caches, calls its fixed entry once, and only then
publishes that entry to the native 20 ms MFD worker.

The separately verified stage-1 fixture implements the persistent loader,
stable CAN callback, registration lifecycle, and dynamic-module replacement
protocol described in `app-mfd-stage1.md`. The exact stage-0 and stage-1 blobs
and the separately checked parameter module have complete Ghidra p-code
instruction and conditional-outcome coverage as described in
`app-mfd-execution.md`. Independent QEMU single-step execution also covers all
158 stage-0, 601 stage-1, and 2053 MFM1 reviewed instruction addresses and both
outcomes of every conditional branch. The selected RAM interval and allocated
module memory have no target execution proof. The fixtures must not be
installed on hardware.

## Why the loader has two levels

The exact APP contains one aligned run of at least 128 repeated SH-4 NOP bytes:

```text
0x082d9680..0x082d9800  384 bytes
```

No second long NOP interval exists. Zero-filled ranges near this address are
not accepted as executable placement: raw inspection found valid code that the
current Ghidra function model did not own. Absence of a recognized function or
reference is therefore insufficient for those ranges.

The selected structure is:

```text
patched APP stage 0, 382 bytes
  -> fixed stage 1, at most 1407 bytes, persistent for one boot
     -> replaceable dynamic development module in OSM_Malloc memory
```

Stage 0 remains limited to stock-call preservation, bounded file input,
container validation, cache synchronization, and event dispatch. Persistent
stage 1 can hold stable CAN callback addresses while it replaces larger
dynamic modules without rewriting APP or its own code.

## Exact stage-0 identity

The input APP SHA-256 is
`b5c3613aa2a06a81a447097b11d0b39af3c20291c1b471f34e9c23b9732504a6`.

| Artifact | SHA-256 |
|---|---|
| `patches/app-mfd-ram-module-stage0.s` | `0324c98f38df6bcb1e3d5ec06019d2f90cf9dfbd83fd03ba202c5716681c9de3` |
| 384-byte Ghidra output | `49b5e08f983bb7a191b53411f8d533da00b9b0ea5566ade3e971d5bb88d8818c` |
| Complete local APP fixture | `3f087087e173c9beaeada267e126a15c2b2553a20191a262af9b617d70691d9d` |

Ghidra 12.1.2 assembled and round-trip decoded 158 instructions and 66 data
bytes. The declared source writes 382 bytes and leaves the final two bytes as
one stock NOP instruction.

The complete APP fixture changes 369 byte positions because some emitted
bytes equal their original NOP bytes. Its trailing checksum validation value
is zero. The image is a generated local work product under `work/`; it is not a
release or hardware-test image.

## Hook contracts

| Role | Stock literal | Wrapper | Contract |
|---|---:|---:|---|
| Descriptor initialization | `0x09200ff0` | `0x082d97ac` | Clear ready, ABI, and entry; write the marker; publish ready last; tail-call stock `HDLMFD_VcanInit` |
| USB warning publication | `0x089d9acc` | `0x082d9680` | Call the stock writer for every selector, require selector `3` and MFD-ready state, call a newly validated stage 1 before publication, preserve the stock result |
| Descriptor worker | `0x09201198` | `0x082d96a8` | Call the stock update first, require the exact marker and entry, call stage 1 with event `0`, preserve the stock result |

The descriptor initializer clears control offset `0x08` before changing the
control block. It clears the future ABI word at `0x04` and the stage-1 entry
at `0x0c`, writes the exact `MFD1` marker, and publishes ready value `1` at
`0x08` last. The USB wrapper requires that value before opening `/x/MFD1`.
A USB-ready event that precedes MFD initialization therefore performs no file
input and cannot be invalidated by a later initialization wrapper.

For a newly loaded MFD1 image, the USB wrapper calls entry `0x0eccdf9c` at
instruction `0x082d978c` and stores it to control offset `0x0c` only after the
call returns, at instruction `0x082d9790`. The worker cannot observe the entry
during stage-1 initialization. A later selector-3 event calls the already
published entry without overwriting the fixed buffer.

## Fixed stage-1 slot

The verified RAM reservation is
`[0x0eccd510,0x0ecce510)`. Stage 0 uses the final region:

```text
stage-1 buffer  0x0eccdf90..0x0ecce510  1408 bytes
entry address   0x0eccdf9c
control block   0x0eccd510
```

The loader permits at most 1407 file bytes. Byte 1408 is an in-buffer oversize
sentinel: a read that occupies it is rejected, so no probe can write beyond
the reservation.

## MFD1 container

The path is `/x/MFD1`. The little-endian container is:

| Offset | Size | Field | Rule |
|---:|---:|---|---|
| `0x00` | 4 | Magic | ASCII `MFD1` |
| `0x04` | 4 | Total size | Exact file size, 14 through 1407 |
| `0x08` | 4 | Payload CRC-32 | Stock CRC-32 over `[0x0c,total_size)` |
| `0x0c` | variable | Payload and entry | At least one 16-bit SH-4 instruction |

The payload is position-independent. Its only exported entry receives:

```text
r4 = 0  native MFD worker tick
r4 = 1  USB ready event
r5 = 0x0eccd510 control-block pointer
```

Stage 0 ignores the stage-1 return value. Once published, the fixed stage-1
buffer is not overwritten during the same boot. Later selector-3 events call
the existing entry with event `1`.

## Bounded load behavior

The USB wrapper runs after the stock selector-3 writer, which is the recovered
successful USB Manager publication seam. The loader:

1. Opens `/x/MFD1` through `0x0933f560` with flags and mode zero.
2. Repeats `read` through partial results and EOF without exceeding 1408 bytes.
3. Closes every successful open and rejects a nonzero close result.
4. Requires the bounded size, magic, exact declared size, and payload CRC-32.
5. Rechecks slot-3 USB eligibility through `0x08f42cbc` after the read.
6. Calls `0x092e2e40(payload, payload_size)` and requires success.
7. Calls the exact fixed entry with USB event `1` after all validation
   succeeds.
8. Publishes the entry to the worker only after that first call returns.

Open, negative read, oversize, close, header, CRC-32, USB recheck, and cache
failures leave the entry unpublished. The fixture has no retries in the 20 ms
worker and performs no filesystem access there.

## Cache and allocator evidence

The cache dispatch initializer at `0x092e1fc0` assigns:

```text
table +0x10 = 0x092e2560
table +0x14 = 0x092e2ac0
table +0x1c = 0x092e2e40
```

The combined `0x092e2e40(address,length)` function calls slot `+0x10` with
selector `1`, then slot `+0x14` with selector `0`. A stock graphics caller
labels the corresponding public wrappers as cache flush and cache invalidate.
A separate stock function writes a word to a computed RAM address, flushes
four bytes, and calls the combined `+0x1c` operation.

This establishes the cache-maintenance primitive required after loading code.
It does not establish target execution permission for the selected fixed RAM.

`OSM_Malloc` at `0x08209608` and `OSM_Free` at `0x082096bc` are bound to the
same system partition documented by the RAM-layout evidence. Stage 0 does not
use them. Persistent stage 1 is intended to own two dynamically allocated
module generations, publish a pending candidate from USB Manager context, and
retire an old allocation only after worker and callback quiescence.

## Reproduction

Assemble the exact stage-0 blob:

```sh
tools/ghidra/headless-analyze.sh work/ghidra-projects v36mfd-app \
  -process APP.BIN -noanalysis \
  -scriptPath tools/ghidra \
  -postScript AssembleSh4.java \
    patches/app-mfd-ram-module-stage0.s \
    work/ghidra-exports/ram-module/app-mfd-ram-module-stage0-publish-after-init.bin \
    082d9680 082d9800 0900 \
    work/ghidra-exports/ram-module/app-mfd-ram-module-stage0-publish-after-init.lst
```

Regenerate the evidence and ignored APP fixture:

```sh
python3 tools/app_mfd_ram_module.py \
  work/hdd1-root/X2J/APP/APP.BIN \
  --manifest refs/mk4050gac-hdd1-manifest.json \
  --stage0-source patches/app-mfd-ram-module-stage0.s \
  --stage0-blob work/ghidra-exports/ram-module/app-mfd-ram-module-stage0-publish-after-init.bin \
  --patched-output work/app-mfd-ram-module-publish-after-init/APP.BIN \
  --output refs/app-mfd-ram-module-evidence.json
```

Run focused host verification:

```sh
uv run pytest \
  tests/test_app_mfd_ram_layout.py \
  tests/test_app_mfd_ram_module.py \
  tests/test_app_mfd_stage1.py -v
```

The host tests bind the only long NOP interval, exact stage-0 source and bytes,
three hooks, fixed RAM addresses, first-call publication order, MFD1 container
round trips and corruption rejection, complete APP fixture hash, stage-1 ABI,
and dynamic-module replacement model. Executable coverage runs under QEMU
SH7751R via `make test-full`.

## Next implementation boundary

The fixed stage-1 core and its MFM1 reload protocol are defined, assembled, and
executed through every declared instruction and conditional outcome in Ghidra
p-code and QEMU SH7751R. The remaining boundary is:

1. Prove fixed-RAM instruction execution, cache behavior, shared-word
   atomicity, callback serialization, and stack preservation.
2. Measure live CAN Manager capacity, heap headroom, callback duration, worker
   duration, and repeated-reload behavior.
3. Execute the exact MFM1 parameter module and prove allocated-RAM cache,
   ordering, numeric, and timing behavior.
4. Validate boot and rollback on duplicate media before any head-unit test.
