# APP MFD independent QEMU SH-4 execution

## Result

The exact stage-0, stage-1, and example MFM1 artifacts execute in QEMU 10.2.0
with the `sh7751r` CPU independently of Ghidra's SuperH p-code semantics. The
runner uses the QEMU GDB remote protocol to load exact bytes, seed registers,
stop at a controlled return sentinel, and verify memory and register results.

The checked report is
`refs/app-mfd-qemu-execution-evidence.json`. It records 318 passing scenarios:
one core smoke case, all 19 stage-0 scenarios, all 68 stage-1 scenarios, all 224
MFM1 scenarios from the Ghidra matrices, and six additional integrated paths
including one complete illustrative `0x666` callback-to-HMI pipeline. Scenario
parity is complete for all three exact SH-4 artifacts. QEMU single-step tracing
also provides complete independent instruction-address and conditional-outcome
coverage. Target-hardware proof remains absent.

The report binds the current 5120-byte MFM1 implementation, including console
events 6 through 9. Its native QEMU matrix has exact scenario parity with the
current Ghidra p-code matrix. This independent software coverage does not
establish target cache, scheduler, interrupt, heap, USB CDC, or CAN behavior.

## Flat execution machine

The installed `qemu-system-sh4` exposes only the `r2d` and `none` machines.
The `r2d` map cannot hold every exact APP address. The runner therefore uses:

```text
machine:  none
cpu:      sh7751r
memory:   512 MiB flat RAM at 0x00000000..0x1fffffff
```

This range includes the APP code addresses, fixed reservation, fixed stage-1
entry, and a representative allocated MFM1 base. QEMU does not model the 08IT
memory controller, cache configuration, scheduler, interrupts, CAN hardware,
or USB stack in this machine.

## Exact inputs

| Artifact | Load address | Size | SHA-256 |
|---|---:|---:|---|
| Stage 0 | `0x082d9680` | 384 | `49b5e08f983bb7a191b53411f8d533da00b9b0ea5566ade3e971d5bb88d8818c` |
| Stage 1 | `0x0eccdf9c` | 1394 | `b2c68d2d77b2d5ada6e8ffe51381e0debd3bf921d97eae48ba08a666a1fb8ed7` |
| Example MFM1 | `0x10000000` | 5188 | `0bf602c63214afa3baa0c2cffc629010a4ba76095fe5fa530e3cb162014ad504` |
| Exact MFM1 code | `0x10000044` | 5120 | `956f15d3a1d97a7ead27b04aa0884ca1bbebae6ff1bf4952fddc7f3cb686f5a9` |
| Example MFDP | selected fixed slot | 160 | `2ce286c15da6c9994923ac110e7d8227cfded0f57ff708eb169b6e2380236382` |

| Coverage listing | Lines | Size | SHA-256 |
|---|---:|---:|---|
| Stage 0 | 174 | 10439 | `74c49ddddc7dfb2cd0787db8deeb743bdef47f8163f72180f1117d958fc86096` |
| Stage 1 | 646 | 39039 | `bad51dcda1ecfd130bb4931bcf7ccb8220a092fa048480e5aa6e96c9523995ae` |
| MFM1 code | 2122 | 130554 | `f03fb85001ebfdd701cb702bc150f68703e7065274af34f47b15316bdfaa1fac` |

The MFM1 event and callback entries execute at container-relative addresses
`0x10000044` and `0x100001f8`. The ignored work products are required only to
regenerate the tracked report.

## Independent instruction trace

While each matrix is active, the runner replaces GDB continue with SH-4
single-step requests. It records the PC before every instruction. QEMU stops at
the delay slot and then at the selected target for delayed branches, so the
runner records the slot as an executed instruction and resolves the branch
outcome only after that slot executes.

The instruction universe comes from the reviewed assembler listing for each
exact artifact. The runner verifies the listing size, line count, SHA-256, each
instruction address, and every two-byte instruction encoding against the exact
blob before QEMU starts. Data directives are excluded. A code address absent
from the listing fails the run if QEMU executes it.

| Target | Listing instructions | Conditional branches | Observed outcomes | QEMU instruction steps |
|---|---:|---:|---:|---:|
| Stage 0 | 158 / 158 | 17 / 17 | 34 / 34 | 1,293 |
| Stage 1 | 601 / 601 | 79 / 79 | 158 / 158 | 12,853 |
| MFM1 | 2,056 / 2,056 | 258 / 258 | 516 / 516 | 72,783 |

The report contains every visited address, a canonical address-set SHA-256,
and for every conditional branch its opcode, target, fallthrough, delay-slot
flag, and observed `not-taken` and `taken` outcomes. Tracing is active only for
the artifact under its matching scenario matrix, so the stage-1 return stub in
a stage-0 case and synthetic MFM1 entries in stage-1 cases cannot contaminate
another target's coverage.

## Stage-0 scenario parity

The QEMU runner executes the same 19 named stage-0 contracts as
`EmulateMfdStage0.java`:

| Contract group | Scenario IDs |
|---|---|
| Descriptor publication | `descriptor-init-publishes-ready-last` |
| Early USB gates | `usb-non-selector`, `usb-invalid-marker`, `usb-before-mfd-init` |
| File-service failures | `usb-open-failure`, `usb-negative-read`, `usb-oversize-sentinel`, `usb-close-failure` |
| Container validation | `usb-short-file`, `usb-bad-magic`, `usb-declared-size-mismatch`, `usb-crc-mismatch` |
| Post-read gates | `usb-ineligible-after-read`, `usb-cache-failure` |
| Load and reuse | `usb-success-partial-reads`, `usb-existing-stage1` |
| Native worker dispatch | `worker-invalid-marker`, `worker-invalid-entry`, `worker-success` |

Each case verifies the exact control state and ABI call sequence, the preserved
stock result and callee-saved registers, and guarded stack boundaries. Temporary
breakpoints at the stock initializer and loaded stage-1 entry verify that the
ready descriptor is complete before the stock tail call and that the first
stage-1 invocation precedes entry publication.

Flat report IDs use `stage0:<Ghidra ID>`, `stage1:<Ghidra ID>`, and
`mfm1:<Ghidra ID>` because the matrices share names such as
`usb-open-failure`. The `ghidra_scenario` field retains the exact unprefixed
harness ID.

## Stage-1 initialization and transport parity

The first 14 stage-1 Ghidra scenarios execute independently:

| Contract group | Scenario IDs |
|---|---|
| Initialization and ready state | `initialize-winner-and-invalid-event`, `initialize-observer-busy`, `initialize-observer-completed`, `ready-invalid-event` |
| Idle worker | `worker-idle` |
| Early USB gates | `usb-pending-busy`, `usb-ineligible-before-allocation`, `usb-allocation-failure` |
| File transport | `usb-open-failure`, `usb-negative-read`, `usb-read-exceeds-request`, `usb-oversize-sentinel`, `usb-close-failure`, `usb-ineligible-after-read` |

These cases verify runtime clearing, ready-last ABI publication, the observer's
second-load boundary, exact file arguments and request counts, rejection of a
service result larger than the requested read, the 65536-byte sentinel, and
one exact `free` of every allocated rejected candidate.

## Stage-1 structural validation parity

The next 27 stage-1 Ghidra scenarios execute independently:

| Contract group | Scenario IDs |
|---|---|
| Fixed header and bounds | `validate-short`, `validate-magic`, `validate-version-header`, `validate-total-size`, `validate-service-version`, `validate-service-crc`, `validate-flags`, `validate-can-offset`, `validate-reserved`, `validate-count-reserved`, `validate-count-limit`, `validate-code-area` |
| CRC-32 fields | `validate-payload-crc`, `validate-can-crc` |
| Immutable CAN set | `validate-locked-count`, `validate-standard-id`, `validate-id-order`, `validate-locked-id` |
| Padding and executable entries | `validate-padding`, `validate-event-odd`, `validate-event-before-code`, `validate-event-beyond-code`, `validate-callback-missing`, `validate-callback-odd`, `validate-callback-before-code`, `validate-callback-beyond-code`, `validate-no-id-callback` |

Each case uses the same synthetic MFM1 bytes and mutation as
`EmulateMfdStage1.java`. The runner verifies the complete USB transport call
prefix, zero CRC calls for the first 12 failures, one CRC call for the payload
CRC failure, and two CRC calls for every later rejection. It also verifies one
exact `free`, no pending publication, no candidate event execution, preserved
locked CAN state, caller-saved register clobbering, callee-saved register
preservation, and guarded stack boundaries.

## Stage-1 commit, worker, and callback parity

The final 27 stage-1 Ghidra scenarios execute independently:

| Contract group | Scenario IDs |
|---|---|
| USB commit | `usb-cache-failure`, `usb-prepare-failure`, `usb-publish-candidate`, `usb-publish-no-can-candidate`, `usb-publish-one-can-candidate`, `usb-locked-can-set` |
| Worker registration | `worker-defers-inflight`, `worker-initial-registration-and-activation`, `worker-zero-id-activation`, `worker-existing-complete-registration`, `worker-register-failure`, `worker-start-failure-retains-handle`, `worker-start-retry-with-retained-handle` |
| Worker replacement | `worker-activation-failure`, `worker-replacement-success`, `worker-deactivation-failure`, `worker-active-only` |
| Callback | `callback-empty-set`, `callback-id-not-found`, `callback-missing-handle`, `callback-blocked-non-receive`, `callback-blocked-receive-drain`, `callback-no-active-drain`, `callback-dynamic-dispatch`, `callback-block-race-drain`, `callback-active-disappears`, `callback-entry-disappears` |

The USB cases verify cache arguments, dynamic prepare ABI, pending-generation
publication, locked-set preservation, and exact allocation retirement. Worker
cases verify the complete 40-byte registration request, handle persistence
before start, retry without duplicate registration, callback blocking,
activation and deactivation failures, active-base and generation publication,
old-allocation retirement, and active work dispatch. Callback cases verify ID
lookup, handle selection, blocked receive draining, lease release, dynamic ABI
argument preservation, and lifecycle mutations at exact instruction addresses
`0x0ecce4a2`, `0x0ecce4a8`, and `0x0ecce4aa`.

The exact stage-1 blob executes in QEMU. The small synthetic MFM1 event and
callback entries used by the stage-1 matrix remain deterministic dynamic hooks,
matching the Ghidra harness boundary. The complete exact-code MFM1 matrix is
executed separately as native SH-4 instructions.

## MFM1 scenario parity

The runner executes all 224 scenarios from
`EmulateMfdParameterModule.java` through the exact 5120-byte code at
`0x10000044`. Each scenario uses the same one- or two-ID synthetic MFM1 header,
MFDP construction, control state, service table, descriptor slots, mailboxes,
shadow records, handles, HMI state, and fault boundary as the Ghidra harness.
Only the synthetic header and scenario data vary; executable bytes and immutable
module data remain hash-bound and are checked after every run.

| Contract group | Count | Verified behavior |
|---|---:|---|
| Event lifecycle | 9 | unknown-event rejection, prepared activation, worker ownership, initialization failure, and route-safe deactivation |
| Console MFDP adoption | 20 | exact active identity, inactive-slot query, fifth stack argument, complete candidate validation, and pending-last publication |
| Console MFM1 replacement | 76 | active-owned allocation, exact candidate validation, cache synchronization, prepare-from-memory event 9, code-lifetime lease, race rejection, ownership transfer, cancellation, and cleanup |
| Pending worker switch | 3 | pre-initialized and initialized adoption plus injected route-disable failure |
| MFDP transport | 11 | state gate, USB checks, bounded 128-byte reads, 709-byte sentinel, close result, partial reads, slot selection, and maximum-size injection |
| MFDP validation | 67 | header, total size, CRC, APP hash, immutable CAN binding, frame spans, target ownership, scalar geometry, flags, timeout conversion, finite binary32 data, and complete numeric publication domain |
| Callback | 11 | generation and event filters, frame lookup, missing handles, pre-initialization drain, read bounds, payload/tick/DLC publication, and alternating mailbox slots |
| Worker | 27 | initialization, stable snapshot, generation race, sub-byte and signed/unsigned decoding, endianness, runtime numeric bounds, invalid policies, timeout policies, and tick-wrap guard |

The callback alternate-slot scenario seeds generation 1 before execution and
verifies generation 2 in slot 0. Fault scenarios stop at exact MFM1 instruction
addresses to inject the otherwise unreachable initialization result,
route-disable result, validator maximum, and mailbox-generation race. Service hooks deliberately clobber
caller-saved `r1..r7`. The MFM1 scenarios seed the same FPSCR value used by the
Ghidra harness; QEMU retains the privileged bare-machine SR bits required to
execute without an operating-system exception handler.

## Additional selected scenarios

| Scenario | Independent result |
|---|---|
| `core_smoke` | Executes little-endian `mov #42,r0; rts; nop`, including the delay slot and `PR` return |
| `stage1_prepare_exact_module` | Loads exact MFM1 and MFDP inputs, validates both formats, converts timeouts, and publishes one pending generation |
| `stage1_activate_exact_module` | Registers exact CAN ID `0x666`, starts its handle, activates MFM1, and initializes runtime state |
| `parameter_frame_pipeline` | Delivers payload `00 64 78`, publishes coolant 50 to content 3, and publishes torque 60 to content 11 |
| `module_unknown_event` | Executes the position-independent event entry, returns `-1`, and preserves declared registers |
| `module_callback_generation_filter` | Executes the position-independent callback entry and rejects a noncanonical generation before manager access |
| `module_activate_prepared` | Accepts an injected prepared-state magic, publishes activation, and clears runtime initialization |

The stage-0 stock initializer is represented by the real six-byte SH-4 return
stub `2ae00b000900`. The successful USB case uses a valid MFD1 containing the real
six-byte return-zero stub `00e00b000900`. QEMU executes both stubs instead of
replacing those calls in the host. File, CRC, cache, allocator, CAN, and timer
boundaries use deterministic GDB ABI hooks that deliberately replace
caller-saved `r1..r7` values. The separate module activation case injects only the
prepared-state magic; the exact prepare path is exercised by
`stage1_prepare_exact_module`.

The runner verifies `r8..r15`, `PR`, and relevant special registers according
to each public ABI. It also checks exact control words, MFS1 fields, the
40-byte CAN registration request, pending and active generations, retained
handle, module state, callback lease, timeout conversion, and final HMI mode
and value words.

## Reproduction

```sh
python3 tools/qemu_sh4_execution.py \
  --stage0 \
    work/ghidra-exports/ram-module/app-mfd-ram-module-stage0-repro.bin \
  --stage0-listing \
    work/ghidra-exports/ram-module/app-mfd-ram-module-stage0-repro.lst \
  --stage1 work/ghidra-exports/stage1/app-mfd-stage1-v5.bin \
  --stage1-listing work/ghidra-exports/stage1/app-mfd-stage1-v5.lst \
  --module work/parameter-module/MFDM-v4 \
  --module-listing \
    work/ghidra-exports/parameter-module/app-mfd-parameter-module-code-v4-r1.lst \
  --mfdp configs/mfd-parameters.example.app.bin \
  --report refs/app-mfd-qemu-execution-evidence.json
```

Run the checked-report and live QEMU tests:

```sh
uv run pytest tests/test_qemu_sh4_execution.py -v
```

The runner rejects any input whose size or SHA-256 differs from the reviewed
artifacts. The report binds the runner source hash and the exact QEMU version.

## Remaining boundary

All three Ghidra scenario matrices have independent QEMU parity and complete
independent QEMU instruction-address and conditional-outcome coverage.

QEMU parity still cannot establish target cache behavior, executable-memory
attributes, aligned-word atomicity, interrupt ordering, callback serialization,
live resource capacity, timing, or vehicle behavior. Those properties require
a target-equivalent stand or duplicate-media hardware validation with a
documented rollback path.
