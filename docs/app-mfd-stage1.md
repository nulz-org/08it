# APP MFD persistent stage 1

## Result

The exact X2J92044 APP has a complete, assembled, nondeployable SH-4
stage-1 fixture for the two-level native USB development path. Stage 0 reads
the fixed `/x/MFD1` container into reserved RAM and calls stage 1 once before
publishing its entry to the 20 ms MFD worker. Stage 1 then provides:

- one versioned control and service ABI;
- bounded loading and validation of `/x/MFDM`;
- a stable CAN Manager callback address;
- one retained registration per immutable standard CAN ID;
- worker-owned module activation and retirement;
- callback blocking and in-flight accounting around a module replacement.

The 1394-byte payload fits in the 1395-byte stage-0 payload limit. Its source,
assembled bytes, embedded service table, path, callback address, `tas.b`
initialization instruction, CRC-32, and complete MFD1 container identity are
checked by `tools/app_mfd_stage1.py`. A Ghidra p-code harness executes all 601
declared instructions and both outcomes of all 79 conditional branches across
68 scenarios. An independent QEMU SH7751R run executes the same 68 scenarios,
visits the same 601 reviewed instruction addresses, and observes both outcomes
of all 79 branches through architectural single-step execution.

The separately checked parameter module supplies the concrete MFM1 MFDP
consumer and bounded console MFDP and MFM1 adoption events. Its 224-scenario
Ghidra report covers all 2053 instruction addresses and both outcomes of all
258 conditional branches. The independent parameter-module QEMU report covers
the same current code and all events 6 through 9.

The fixed payload has only one byte below the MFD1 limit, so the modeled CDC
code-reload path does not extend stage 1. The active MFM1 owns and validates one
temporary allocation, prepares the candidate from the current fixed MFDP, and
publishes it through this unchanged worker protocol while holding
`callback_inflight` as an active-code lifetime lease. That model is documented
in `app-mfd-module-console-adoption.md`;
the implemented events are part of parameter-module evidence and leave the
exact stage-1 bytes unchanged.

This is not a hardware-ready patch. The p-code harness uses deterministic ABI
hooks for unchanged APP services and synthetic MFM1 entries. Executability of
the fixed RAM interval, live CAN Manager capacity, shared-word ordering,
target stack use, timing, and heap headroom remain unproved. No physical
medium or head unit was modified.

## Exact identity

The target APP SHA-256 is
`b5c3613aa2a06a81a447097b11d0b39af3c20291c1b471f34e9c23b9732504a6`.

| Artifact | Size | SHA-256 |
|---|---:|---|
| `patches/app-mfd-stage1.s` | source | `7d8bf71b0743729dcf99f0c4f76c4664a43ee0bd30784128ccf536094fdd2338` |
| Ghidra stage-1 payload | 1394 bytes | `b2c68d2d77b2d5ada6e8ffe51381e0debd3bf921d97eae48ba08a666a1fb8ed7` |
| Generated MFD1 container | 1406 bytes | `0f95ef0331c4acefd0737d125ab8204b2a472dd651ec64685254b0a7b1b9aace` |

The payload CRC-32 is `0xe609c636`. Ghidra 12.1.2 assembled and round-trip
decoded 601 instructions and 182 declared data bytes. The declared source uses
1384 bytes and fills the remaining 10 bytes with SH-4 `nop` instructions.

Stage 1 is bound to the publication-ordered stage-0 fixture:

| Artifact | SHA-256 |
|---|---|
| `patches/app-mfd-ram-module-stage0.s` | `0324c98f38df6bcb1e3d5ec06019d2f90cf9dfbd83fd03ba202c5716681c9de3` |
| 384-byte stage-0 blob | `49b5e08f983bb7a191b53411f8d533da00b9b0ea5566ade3e971d5bb88d8818c` |
| Complete local APP fixture | `3f087087e173c9beaeada267e126a15c2b2553a20191a262af9b617d70691d9d` |

## Delivery chain and initialization

The development chain is:

```text
patched APP stage 0
  -> /x/MFD1 fixed stage-1 container
     -> /x/MFDM replaceable dynamic module
```

Stage 0 loads the whole MFD1 container at `0x0eccdf90`. The 12-byte container
header ends at the fixed entry `0x0eccdf9c`. The stage-1 payload ends at
`0x0ecce50e`, two bytes before the reserved interval ends.

The first USB-ready call uses:

```text
r4 = 1
r5 = 0x0eccd510
```

Stage 0 invokes this entry after validation and cache synchronization but
before storing the entry at control offset `0x0c`. This ordering prevents the
20 ms worker from entering stage 1 while its one-time initialization is still
running. If a later caller observes initialization in progress, stage 1
returns without touching the loader or worker state.

The low byte at control offset `0x04` is acquired with `tas.b`. The winning
caller clears the runtime portion of the fixed reservation, copies the MFS1
service table, and publishes ABI version `0x00010000` last. Stage 0 clears the
whole ABI word during each native MFD initialization.

After publication, stage 0 dispatches:

```text
r4 = 0  native 20 ms MFD worker event
r4 = 1  native USB-ready event
r5 = 0x0eccd510 control block
```

## Fixed runtime layout

The stage-1 implementation uses the previously verified 4 KiB reservation:

| Range | Size | Owner |
|---|---:|---|
| `0x0eccd510..0x0eccd610` | 256 | control block and copied service table |
| `0x0eccd610..0x0eccd8d8` | 712 | descriptor slot 0 |
| `0x0eccd8d8..0x0eccdba0` | 712 | descriptor slot 1 |
| `0x0eccdba0..0x0eccde48` | 680 | 17 frame mailboxes |
| `0x0eccde48..0x0eccdf14` | 204 | 17 private shadow records |
| `0x0eccdf14..0x0eccdf58` | 68 | 17 retained CAN handles |
| `0x0eccdf58..0x0eccdf80` | 40 | CAN registration request |
| `0x0eccdf80..0x0eccdf90` | 16 | blocked-callback receive snapshot |
| `0x0eccdf90..0x0ecce510` | 1408 | MFD1 container and fixed stage 1 |

The 256-byte control block contains the MFD-ready and stage-1 publication
words, active and pending module pointers, callback interlock words, generation
words, the copied 96-byte service table, 17 registered IDs, and registration
state. Diagnostic fields that do not fit the target v1 implementation are
reserved zero. The host model records corresponding failure and transition
counters, but those counters are not claimed as target behavior.

## MFS1 service ABI

The copied service table begins at control offset `0x50`, has magic `MFS1`,
version `0x00010000`, and size `0x60`. Its ABI descriptor CRC-32 is
`0x67425613`.

It exposes exact target pointers for:

- `OSM_Malloc` and `OSM_Free`;
- `open`, `read`, and `close`;
- stock CRC-32 and combined cache synchronization;
- the native USB eligibility check;
- CAN registration, start, read, and clear;
- the raw 10 ms counter;
- the HMI source table and fixed stage-1 runtime arrays;
- the stable stage-1 CAN callback.

The CAN registration function consumes the 40-byte request by value on the
caller's stack. Stage 1 copies all ten request words to its outgoing stack
area before calling `0x08b3e600`. A returned handle is stored before
`MGR_CAN_Start` is called. If start fails, the handle is retained and the next
worker event retries start without allocating another manager record.

The dynamic module event ABI is:

```text
r4 = event
r5 = module base
r6 = MFS1 service table
r7 = control block
return 0 for success
```

Events are `0` prepare in USB context, `1` activate in worker context, `2`
periodic worker processing, and `3` deactivate in worker context.

The dynamic CAN callback receives the original manager arguments in `r4` to
`r7`, plus:

```text
r0 = active module base
r1 = MFS1 service table
r2 = control block
```

## MFM1 dynamic module

The fixed path is `/x/MFDM`. Stage 1 allocates 65536 bytes and accepts at most
65535 file bytes. The last allocation byte is an oversize sentinel, so the
reader does not need unresolved filesystem metadata and cannot probe beyond
the allocation.

The reader copies each requested count from argument register `r6` to
callee-saved `r13` before calling the stock service. The post-call bound check
uses `r13`; it remains valid even when the callee changes caller-saved
registers. The executable harness deliberately changes `r1` through `r7` on
every hooked return and tests a read result larger than the requested count.

The little-endian 64-byte header is:

| Offset | Size | Field |
|---:|---:|---|
| `0x00` | 4 | ASCII magic `MFM1` |
| `0x04` | 2 | format version `1` |
| `0x06` | 2 | header size `0x40` |
| `0x08` | 4 | exact total file size |
| `0x0c` | 4 | CRC-32 over all bytes after the header |
| `0x10` | 4 | required service version `0x00010000` |
| `0x14` | 4 | required service ABI CRC-32 `0x67425613` |
| `0x18` | 4 | flags, canonical zero |
| `0x1c` | 4 | event entry offset from module base |
| `0x20` | 4 | callback entry offset, or zero without CAN IDs |
| `0x24` | 4 | CAN table offset, canonical `0x40` |
| `0x28` | 4 | CAN table CRC-32 |
| `0x2c` | 2 | CAN ID count, at most 17 |
| `0x2e` | 2 | reserved zero |
| `0x30` | 4 | module build ID |
| `0x34` | 12 | reserved zero |

The CAN table contains sorted, unique, little-endian 11-bit identifiers. Its
end is padded with at most one zero word to a four-byte code boundary. Both
entries must identify complete aligned SH-4 instructions within the code
area. A module with CAN IDs must provide a callback. A module without IDs must
set the callback offset to zero.

The first prepared candidate adopted by the worker locks its exact CAN ID set
for the rest of the boot. Later candidates may change code and descriptor
semantics but must declare the same set. This avoids an unverified unregister
operation and prevents repeated consumption of manager records during reload.

## Loading and replacement protocol

USB context performs only candidate preparation:

1. Reject the event while another candidate is pending.
2. Recheck native USB eligibility.
3. Allocate one 65536-byte buffer.
4. Open `/x/MFDM`, read through partial results and EOF, and reject the
   oversize sentinel.
5. Close the file and reject a nonzero close result.
6. Recheck USB eligibility after file input.
7. Validate every fixed header field, both CRC-32 values, padding, CAN IDs,
   immutable-ID compatibility, and entry bounds.
8. Synchronize caches for the complete file.
9. Call event `0` and require success.
10. Store pending metadata and publish the pending base pointer last.

Open, read, close, media-state, allocation, header, CRC, layout, cache, and
prepare failures free the candidate and preserve the active module.

The MFD worker owns state transition:

1. Set the callback-blocked word.
2. Defer while an old callback is in flight.
3. Lock and register the initial CAN set, retaining every handle.
4. Call event `1` on the candidate.
5. Call event `3` on the previous module, if present.
6. Publish active metadata and then the active base pointer.
7. Clear the pending base, unblock callbacks, and free the old allocation.
8. Call event `2` on the active module.

An activation failure frees the candidate and leaves the previous active
module unchanged. A previous-module deactivation failure invokes candidate
deactivation, rejects the candidate, and keeps the previous module. A CAN
registration or start failure leaves the initial candidate pending and retries
from the retained progress on the next worker event.

## Callback lifetime protocol

The stable callback maps the manager CAN ID to the immutable ID table and its
retained handle. With callbacks enabled, it:

1. Requires a published active module and callback entry.
2. Increments the in-flight count.
3. Rechecks the blocked word.
4. Calls the active dynamic callback only when the second check remains clear.
5. Decrements the in-flight count on every acquired path.

The worker publishes `blocked` before testing the in-flight count. A callback
that races between its first check and increment observes the second check and
does not enter code that the worker may retire. The old allocation is freed
only after the worker has observed zero in-flight callbacks.

When callbacks are blocked, receive event `0x0100` is drained through the
retained handle with the stock CAN read and clear functions. No dynamic code
is entered. Serialization of simultaneous manager callbacks and the shared
drain snapshot remains a target verification requirement.

## Reproduction

Assemble the exact stage-1 payload:

```sh
tools/ghidra/headless-analyze.sh work/ghidra-projects v36mfd-app \
  -process APP.BIN -noanalysis \
  -scriptPath tools/ghidra \
  -postScript AssembleSh4.java \
    patches/app-mfd-stage1.s \
    work/ghidra-exports/stage1/app-mfd-stage1-v5.bin \
    0eccdf9c 0ecce50e 0900 \
    work/ghidra-exports/stage1/app-mfd-stage1-v5.lst
```

Verify the source and payload, regenerate the checked evidence, and create an
ignored MFD1 work product:

```sh
python3 tools/app_mfd_stage1.py \
  --stage1-source patches/app-mfd-stage1.s \
  --stage1-blob work/ghidra-exports/stage1/app-mfd-stage1-v5.bin \
  --stage1-container-output work/app-mfd-stage1-v5/MFD1 \
  --output refs/app-mfd-stage1-evidence.json
```

Build and parse MFM1 inputs with `build_dynamic_module` and
`parse_dynamic_module` from `tools.app_mfd_stage1`. These functions enforce
the same canonical header, CRC, CAN, padding, and entry contracts as the target
fixture.

Run focused verification:

```sh
uv run pytest \
  tests/test_app_mfd_ram_module.py \
  tests/test_app_mfd_stage1.py \
  tests/test_qemu_sh4_execution.py -v
```

The tests bind the exact source, checked binary evidence, and QEMU execution
verification. They reject structural and CRC mutations, enforce the size and CAN
limits, model partial registration and start retry, exercise prepare,
activate, deactivate, and reload failures, and prove that an old host
allocation is not freed with a callback lease in flight.

## Next implementation boundary

Before hardware use:

1. Prove instruction execution and cache behavior in the fixed RAM interval.
2. Verify target stack preservation, shared-word atomicity and ordering, callback
   serialization, and the shared receive snapshot.
3. Measure live CAN Manager occupancy, lower-driver occupancy, heap headroom,
   stack use, USB duration, callback duration, and 20 ms worker duration.
4. Execute the exact position-independent parameter module described in
   `app-mfd-parameter-module.md` at the measured 17-frame and 17-descriptor
   limits on the target-equivalent stand. QEMU instruction and branch coverage
   is complete for the exact module.
5. Validate boot, failure rollback, and recovery on duplicate media before any
   target-vehicle test.
