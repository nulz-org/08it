# APP MFD parameter integration boundary

## Evidence boundary

This document defines the verified lifecycle seams and synchronization design
for a descriptor-driven MFD parameter producer in the exact
`X2J/APP/APP.BIN` input with SHA-256
`b5c3613aa2a06a81a447097b11d0b39af3c20291c1b471f34e9c23b9732504a6`.
The application is mapped at `0x08002000`.

`tools/app_mfd_parameter_hooks.py` binds the reviewed functions, literal loads,
timer conversion, callback commit sequence, and HMI scalar path to exact bytes:

```sh
python3 tools/app_mfd_parameter_hooks.py \
  work/hdd1-root/X2J/APP/APP.BIN \
  --manifest refs/mk4050gac-hdd1-manifest.json \
  --output refs/app-mfd-parameter-hooks-evidence.json
```

The report identifies the lifecycle seams, behavior-preserving no-op baseline,
and software-equivalent protocol. The separate RAM-module report binds the
selected stage-0 wrappers. The replaceable MFM1 implementation is specified in
`app-mfd-parameter-module.md`. None of these artifacts defines a deployable
patch.

## Existing lifecycle

`HDLMFD_Task` at `0x09200c1c` calls `_HDLMFD_Init(1)` and then blocks on its
message queue. `_HDLMFD_Init` calls `HDLMFD_VcanInit` through the literal at
`0x09200ff0` and later calls the timer setup at `0x09201040`.

The timer setup is equivalent to:

```text
SYS_Timer_setMsg(20, 2, *0x0cbfed44, 1)
```

The first argument is converted by `SYS_Timer_setMsg` with
`floor(milliseconds / 10)`. The exact `20` ms period therefore becomes two raw
ticks. Task dispatch record `0x09f03a68` maps message ID `0x00a0` to handler
`0x092010b4`. Subtype `1` at message offset `0x0a` executes this call chain:

```text
0x092010b4
  -> 0x09201178
     -> 0x09201da0
        -> 0x092016a0
           -> 0x09201db8
```

The final function is the existing 20 ms current-data update that drains the
twelve compiled MFD CAN rings. A descriptor worker can share this queue and
periodic task context. It does not need another operating-system task or an
independent timer.

## Literal hooks and wrapper fixtures

Two existing PC-relative literal loads provide bounded candidate seams:

| Role | Call load | Literal | Original target | No-op baseline | Stage 0 |
|---|---:|---:|---:|---:|---:|
| Initialization | `0x09200f88` | `0x09200ff0` | `0x09208148` | `0x082d9680` | `0x082d97ac` |
| 20 ms worker | `0x0920117c` | `0x09201198` | `0x09201da0` | `0x082d9700` | `0x082d96a8` |

The stage-0 initialization wrapper contract is:

1. Clear the published stage-1 entry and write the fixed `MFD1` marker.
2. Preserve the original call ABI by tail-calling `HDLMFD_VcanInit`.
3. Leave native MFD registrations and rings unchanged.

The stage-0 worker wrapper contract is:

1. Preserve the original call ABI and execute `0x09201da0` first.
2. Require the exact control marker and fixed stage-1 entry.
3. Call stage 1 with event `0` and the fixed control-block pointer.
4. Preserve the native return value.

Both addresses are assembled in the audited NOP region
`0x082d9680, 0x082d9800)`. The no-op baseline establishes isolated call
preservation. The selected 382-byte stage 0 adds an MFD-initialization guard,
the fixed MFD1 reader and
dispatch while preserving all three stock calls. Private RAM is assigned by
the separate 4 KiB layout at `[0x0eccd510,0x0ecce510)`, including the fixed
1408-byte stage-1 slot. The Stage-0 fixture is documented in
[`app-mfd-ram-module.md`](app-mfd-ram-module.md).

## Verified timebase

The native MFD callback calls `0x09370340` and stores its returned 32-bit word
with every accepted ring entry. `SYS_Timer_setMsg` calls the same getter before
adding its converted interval. Its conversion establishes a raw tick of 10 ms.

Descriptor timeouts remain authored in milliseconds. The target adapter uses:

```text
timeout_ticks = ceil(timeout_ms / 10)
elapsed_ticks = (now_tick - sample_tick) & 0xffffffff
expired       = elapsed_ticks >= timeout_ticks
```

Rounding upward prevents expiration before the authored boundary. The schema
maximum of 600,000 ms becomes 60,000 ticks, well below the `2^31` modular
ambiguity boundary. The host model retains millisecond inputs for semantic
tests and separately tests the exact tick conversion and 32-bit wrap behavior.

## Callback and mailbox boundary

The manager invokes a client callback synchronously. The existing MFD callback
performs these operations on a receive event:

1. Read at most eight bytes through `MGR_CAN_Read`.
2. Copy the payload into the selected native ring slot.
3. Store DLC.
4. Read and store the raw 10 ms tick.
5. Commit the writer index.
6. Clear the manager receive state.

The existing callback recognizes only the twelve compiled MFD identifiers. A
descriptor producer therefore needs a separate callback with the same bounded
data-ownership rule and no descriptor evaluation in callback context.

Each configured CAN ID uses a single-producer, single-consumer double buffer:

```text
callback:
  next = published_generation + 1
  slot = next & 1
  write slot.payload, slot.dlc, slot.tick
  publish next generation last

worker:
  first = published_generation
  if first == consumed_generation: empty
  copy slot[first & 1]
  second = published_generation
  if first != second: reject the copy
  otherwise consume first
```

The second generation read rejects a copy interrupted by a newer callback,
including reuse of the same slot after two publications. Replacing an
unconsumed generation increments an overrun counter. The latest complete frame
wins; event history is intentionally not retained.

The protocol requires one callback producer, one task consumer, ordered
commit-last stores, and atomic aligned 32-bit generation access. An exact target
implementation must express those requirements to the compiler and verify them
on the SH-4 execution environment. The comparison also assumes fewer than
`2^32` publications during one worker copy; a complete generation wrap in that
interval is ambiguous.

## Scalar HMI publication

The HMI source table contains 33 records at `0x0a1709e0`, with 12-byte stride:

| Offset | Field |
|---:|---|
| `0x00` | Mode |
| `0x04` | `value0` |
| `0x08` | `value1` |

All mode and `value0` fields are four-byte aligned. A scalar Input Value reader
loads mode first and, only when mode equals `2`, loads one aligned 32-bit
`value0`. Direct callers of HMI retrieval exist outside `HDLMFD_Task`, so task
context alone does not serialize producer and reader access.

The compiled setter at `0x091e58d8` writes mode before either value. It is not a
safe recurring-producer interface and is not used by this design. A scalar
publisher instead uses:

```text
enable or update:
  store value0
  store mode = 2 last

disable route:
  store mode = 0
  retain the last complete value0
```

With atomic aligned 32-bit loads and stores, the reader can observe the previous
route, the previous complete word, or the new complete word. Initial enable
cannot expose Input Value mode with an uninitialized word. Route disable can
return either the last complete input word or the native route during a
concurrent read.

The host model exhaustively enumerates these reader/writer interleavings. The
publisher owns each configured scalar slot exclusively while active. Concurrent
debug-console source changes are outside the contract.

Only the 17 verified scalar consumers are eligible. Vehicle speed and gear use
independently stored `value0` and `value1` halves and remain excluded because a
reader could observe a mixed pair.

## Remaining target requirements

The integration boundary establishes the task lifecycle, two literal seams,
their no-op baseline and selected stage-0 wrappers, raw timebase, callback
ownership rule, mailbox protocol, and scalar publication protocol. The fixed
stage 1 additionally establishes the service ABI, stable callback, retained
registrations, and dynamic-module transition. A functional parameter module
implements MFDP loading, grouped decoding, mailbox publication, timeout
handling, and scalar publication. The remaining requirements are:

1. Measure live manager-handle and lower-driver occupancy in the activated
   target configuration.
2. Verify aligned 32-bit atomicity and ordering for every shared target word.
3. Bound maximum callback and 20 ms worker execution time for 17 descriptors.
4. Prove fixed and allocated RAM execution, cache behavior, callback
   serialization, failure rollback, and recovery before hardware use.

## Verification

```sh
uv run pytest \
  tests/test_app_mfd_parameter_hooks.py \
  tests/test_app_mfd_ram_module.py \
  tests/test_app_mfd_stage1.py -v
```

The static tests check region and literal bindings. The host and checked
Ghidra reports cover interrupted mailbox copies, latest-value overruns, tick
conversion and wrap, scalar enable, recurring update, route disable, field
alignment, every module instruction address, and every conditional outcome.
