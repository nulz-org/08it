# APP console RAM transport

## Result

`tools/app_console_ram_transport.py` generates a deterministic, bounded input
transcript for the recovered `xanavi>` commands `m` and `call`. It does not
open a serial device, send data, invoke an adoption entry, or modify target
hardware.

The generator turns an exact local payload into:

- one ASCII input transcript;
- one JSON manifest with payload SHA-256 and CRC-32;
- an exact destination interval and caller-declared allowed interval;
- aligned 4-byte stores with 1-byte leading and trailing stores;
- a stock CRC-32 verification call;
- an optional stock combined cache-sync call for executable bytes.

The generator independently replays its own output and requires the replayed
memory map to contain exactly the payload interval, without missing, duplicate,
or out-of-range writes. Generated transcripts and manifests are local work
products and belong under ignored `work/`.

## Bound target

The command ABI is specific to the exact `X2J/APP/APP.BIN` with SHA-256
`b5c3613aa2a06a81a447097b11d0b39af3c20291c1b471f34e9c23b9732504a6`.
The complete command table has SHA-256
`d9ecc788014256e1adb45ff53babd7c66586282b768e93c9b4c0a69a4816fb30`.
The generated manifest records both identities and these recovered stock
functions:

| Function | Address | Transcript role |
|---|---:|---|
| CRC-32 | `0x0905d4e0` | Verify the complete staged interval with seed zero |
| Combined cache sync | `0x092e2e40` | Synchronize executable bytes after CRC verification |

The tool does not infer that an address is allocated or unused. Its required
`--allowed-start` and `--allowed-end` arguments encode a decision made from a
separate exact RAM-layout and lifetime proof. Supplying an incorrect allowed
interval remains unsafe.

## Transcript encoding

The stock `m` handler aligns its start address down to its access width. The
generator therefore uses this partition:

```text
unaligned leading bytes: width 1
aligned body:            width 4
remaining 1..3 bytes:    width 1
```

Each 4-byte input value is the little-endian target word represented as eight
hexadecimal digits. Each byte input is represented as two hexadecimal digits.
The line `q` deliberately fails the handler's `%x%1s` input parser and leaves
interactive memory mode. It is consumed by `m`; it is not dispatched as a new
shell command.

For an aligned eight-byte synthetic payload `01 02 03 04 05 06 07 08`, the
logical input is:

```text
m 0x10000000,4
04030201
08070605
q
call 0x0905d4e0,0,0x10000000,0x00000008
```

`0x10000000` is a host-test address in this example, not an approved target
allocation. The manifest records the exact signed and unsigned CRC-32 result
and the expected stock output string:

```text
value = <signed-crc32>, = 0x<unsigned-crc32>
```

With `--executable`, the transcript appends this call only after the CRC call:

```text
call 0x092e2e40,<destination>,<payload-size>
```

No command transfers control to the staged bytes.

## Generation

The following is a syntax example. The three address values must come from a
separately verified staging allocation and must not be copied from the
synthetic example above:

```sh
python3 tools/app_console_ram_transport.py /path/to/exact-payload.bin \
  --destination 0x10000000 \
  --allowed-start 0x10000000 \
  --allowed-end 0x10001000 \
  --transcript work/exact-payload.xanavi.txt \
  --manifest work/exact-payload.xanavi.json
```

Use `--executable` only for an artifact whose allocation, format, and later
entry contract are independently verified. Existing output is rejected unless
`--force` is explicit. The input file cannot also be either output path.

Run the focused host verification with:

```sh
python3 -m unittest tests.test_app_console_ram_transport -v
```

## Runtime protocol boundary

The transcript is logical input, not a timing-qualified serial stream. The USB
CDC TTY buffer size, echo behavior, prompt timing, and sustained transfer rate
have not been measured on hardware. A future sender must wait for the
corresponding prompt before each line and compare the returned CRC-32 before
performing any later action. Raw bulk paste or unpaced streaming is not a
verified protocol.

The generic transcript deliberately omits a call that adopts, publishes, or
executes the payload. Exact MFM1 events 4 and 5 provide the bounded MFDP
adoption entry with these properties:

1. accept only one fixed staging interval and a bounded size;
2. validate the complete MFM1 or MFDP container again on target;
3. verify expected format, target APP identity, and internal CRC;
4. synchronize executable bytes before any indirect branch;
5. publish only through the existing owner and pending-generation protocol;
6. preserve the active module or descriptor generation on every failure;
7. reject overlap with control words, active code, stacks, and allocations.

Direct console writes to `active_generation`, `pending_generation`, active
module pointers, callback pointers, or allocator metadata are outside the
design.

## Remaining evidence

- MFDP staging is assigned to the 712-byte slot opposite the active descriptor
  slot. Exact MFM1 event 4 returns that address; event 5 validates and queues
  the worker-owned switch. The MFM1 replacement model assigns one 65536-byte
  candidate to the active module and transfers it through unchanged stage 1;
  events 6 through 9 are assembled with complete Ghidra p-code coverage.
- The exact bounded MFDP entry has complete current-code Ghidra p-code coverage.
  Independent QEMU coverage has exact parity with all 224 current MFM1
  scenarios. It has not run through the target CDC console.
- The transport-independent response state machine parses exact `d`, `m`, and
  `call` responses, tolerates arbitrary byte fragmentation, verifies active
  immutable MFM1 bytes, and completes both fixed-slot directions in synthetic
  replay. It contains no serial-device backend.
- The separate MFM1 response state machine obtains an event-6 allocation,
  verifies every bounded write and whole-file CRC, invokes event 7, polls stock
  active identity without calling retired code, reauthenticates the active
  candidate, and cancels a corrupt pre-transfer candidate through event 8. It
  contains no serial-device backend.
- A normal mass-storage load followed by marker-selected CDC in the same boot
  is not verified on hardware.
- CDC enumeration, prompt pacing, CRC-output capture, disconnect behavior, and
  rollback remain hardware tests on duplicate media.
- The generated transcript itself is not an authorization to write target RAM.

The static command evidence is documented in
[`app-console-evidence.md`](app-console-evidence.md). The file-based bootstrap
and worker-owned publication boundary are documented in
`app-mfd-usb-loader.md`. The inactive-slot state model
is documented in
`app-mfd-console-adoption.md`.
The checked response state machine is documented in
`app-console-response-session.md`.
The MFM1 replacement ownership model is documented in
`app-mfd-module-console-adoption.md`.
