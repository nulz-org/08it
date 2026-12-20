# APP.BIN MFD CAN registration and manager ABI

## Evidence boundary

This document describes static behavior in the exact `X2J/APP/APP.BIN` input
with SHA-256
`b5c3613aa2a06a81a447097b11d0b39af3c20291c1b471f34e9c23b9732504a6`.
The application is mapped at `0x08002000`.

`tools/app_mfd_can_manager.py` verifies 18 reviewed code regions, selected
SH-4 call targets and capacity constants, the complete direct reference
inventory for the manager allocation count, and the built-in CAN diagnostic
help. It also models the exact SCPU registration command:

```sh
python3 tools/app_mfd_can_manager.py work/hdd1-root/X2J/APP/APP.BIN \
  --manifest refs/mk4050gac-hdd1-manifest.json \
  --output refs/app-mfd-can-manager-evidence.json
```

The output is byte-identified static evidence. It does not prove live table
occupancy, the physical bus behind the virtual CAN transport, or signal
availability in a vehicle.

## MFD registration request

`HDLMFD_VcanInit` calls the helper at `0x092082f4` once for each of the 12
compiled MFD identifiers. The helper constructs the following 40-byte request
for the manager registration function at `0x08b3e600`:

| Offset | Size | Field | MFD value |
|---:|---:|---|---|
| `0x00` | 4 | Callback | `0x09207548` |
| `0x04` | 4 | CAN generation | `1` |
| `0x08` | 4 | Receive CAN ID | Per subscription |
| `0x0c` | 4 | Receive buffer elements | `1` |
| `0x10` | 4 | Transmit CAN ID | `-1` |
| `0x14` | 4 | `NoticeType` | `0x30` or `0x31` |
| `0x18` | 8 | Difference mask | Eight `0xff` bytes |
| `0x20` | 4 | Notice cycle | `0` |
| `0x24` | 4 | Manager status-event gate | `0x31` |

The manager copies the receive ID, buffer size, transmit ID, `NoticeType`,
difference mask, and cycle into the lower driver control block. It forces the
lower receive-diagnosis field to `0x31`, independently of the manager
status-event gate in the request.

The lower DCB initializer at `0x082fe664` defaults to receive ID `-1`, four
receive-buffer elements, transmit ID `-1`, `NoticeType 0x30`, an all-ones
difference mask, zero cycle, and receive diagnosis `0x30`.

## Notice semantics

The compiled CAN diagnostic help names all three accepted `NoticeType` values:

| Value | Compiled name | Semantics |
|---:|---|---|
| `0x30` | `Eveytime` | Deliver every received frame |
| `0x31` | `Difference` | Deliver when bytes selected by the mask differ |
| `0x32` | `Cycle` | Deliver using the configured cycle value |

The misspelling `Eveytime` is retained only as a byte-level diagnostic
identifier. The lower validator at `0x08858fa4` accepts exactly `0x30` through
`0x32`.

The compiled MFD set uses every-frame delivery for `0x280` and `0x580` and
difference delivery for the other ten identifiers. It contains no cycle
subscription. Every-frame delivery is the conservative choice for a custom
producer whose timeout freshness must be refreshed by repeated identical
payloads. Difference delivery can suppress those refresh events.

## Generation and transport route

The selector at `0x082fe630` maps generation `0` to the HCAN2 creator and
generation `1` to the GDIC SCPU virtual CAN creator at `0x08856f40`. The MFD
helper always requests generation `1`.

Generation is not a physical-channel selector in this request. The HCAN2 path
uses a separate physical-channel argument fixed to zero, while the generation
1 request exposes no corresponding parameter. The physical bus and gateway
topology behind the SCPU virtual CAN transport therefore remain unproven.

## Manager records and capacity

The manager owns 64 records at `0x0c1d2498`, each 32 bytes:

| Offset | Field |
|---:|---|
| `0x00` | Callback |
| `0x04` | Driver object |
| `0x08` | File descriptor |
| `0x0c` | CAN generation |
| `0x10` | Receive CAN ID |
| `0x14` | Transmit CAN ID |
| `0x18` | Manager status-event gate |
| `0x1c` | Diagnostic trace flag |

Initialization clears the table and writes `1` to the allocation count at
`0x0a01ead4`, reserving record index zero. Both reviewed registration variants
allocate the current count and then increment it. Start, read, and callback
dispatch accept operational handles `1..63`.

The exact APP contains three direct literals for the allocation-count address:
initialization at `0x08b3e59c`, normal registration at `0x08b3e7e0`, and
diagnostic registration at `0x08b3e9ec`. No direct decrement is present in
that verified inventory. Indirect cleanup is not excluded, and the static
limit does not prove free runtime handles in a selected vehicle configuration.

The lower SCPU implementation has 64 distinct receive-ID groups and ten
subscriber slots per identical receive ID. Receive-buffer element counts
`1..20` are accepted; an invalid count is replaced with four. These dimensions
are lower-driver limits, not proof that all entries are free at runtime.

## Callback and data ownership

The manager event dispatcher at `0x08b3ecc4` invokes a client callback with:

```text
(can_generation, can_id, event, status_or_driver_parameter)
```

The verified event values are `0x0100` for receive, `0x0200` for send, and
`0x0400` for status. Status delivery additionally requires the manager record
gate to equal `0x31`. Manager reads copy at most eight bytes.

The MFD callback at `0x09207548` requires generation `1` and recognizes exactly
the 12 compiled MFD IDs. An unknown ID is logged and rejected before any
payload read. On a receive event, the callback reads through the manager,
copies payload, length, and timestamp into the selected hard-coded ring, and
clears the manager receive buffer. The existing 20 ms update path later drains
those rings and invokes their fixed getters.

The callback therefore owns a synchronous copy boundary, not a general decoder
hook. Appending a registration call with the existing callback does not add a
usable identifier: the callback switch, ring state, and consumer path must
also be extended, or the registration must use a separate callback.

## Identifier width

The manager and lower DCB retain a 32-bit receive-ID field, but the SCPU command
serializer at `0x0885a560` emits only two ID bytes in big-endian order. Its
receive-registration packet is:

```text
byte 0       command 0x41
byte 1       NoticeType
byte 2       receive diagnosis
byte 3       transport flag
byte 4       cycle for NoticeType 0x32, otherwise zero
bytes 5..6   low 16 bits of receive ID, big-endian
bytes 7..14  difference mask for NoticeType 0x31 only
```

The packet is seven bytes for every-frame and cycle registrations and 15 bytes
for difference registrations. Standard 11-bit identifiers are representable.
In `VCAN_SUB.BIN` v19 (`0x000137c4`), the Sub-CPU writes `C0MIDH_m = id_u16 << 2`
against exact `0x1fffffff` masks while RX ISR `0x00013194` masks received IDs
with `& 0x7ff`: values `0x800..0x1fff` overflow reserved bits and `>= 0x2000`
toggle `IDE = 1` (extended mode). Sub-CPU firmware also restricts safe hardware
RX buffers to **31 slots** (`MB0..MB30`, shared with `IOM_AC` HVAC RX `0x43`)
with an off-by-one `<= 31` RAM/TX-buffer corruption bug at `0x0001370e`; see
[`subcpu-vcan-contracts.md`](subcpu-vcan-contracts.md). A 29-bit extended
identifier is truncated to its low 16 bits, so the recovered APP path cannot
support extended IDs safely.

## Consequences for configurable parameters

A fixed decoder rebind can reuse an existing registration, ring, getter, and
current-data field when its payload geometry is compatible. A genuinely new
standard ID needs either the complete fixed callback/ring/consumer extension
or a separate callback.

A compact in-APP descriptor producer can use one manager registration per
unique standard ID, copy each received payload into private state, and decode
all configured fields for that ID together. The checked-in descriptor compiler
and host model implement this bounded data and state contract without patching
APP. Its target-side constraints are:

- reject extended IDs;
- use `NoticeType 0x30` when timeout freshness depends on frame arrival;
- verify live manager-handle and lower-driver capacity before allocation;
- keep the callback bounded and copy data before the driver buffer is cleared;
- publish decoded scalar values with the verified value-first, mode-last HMI
  protocol.

`app-mfd-parameter-backend.md` defines the fixed-size records, binary32 numeric
contract, double-buffer complete-frame mailbox, per-descriptor DLC handling,
freshness rules, and timeout state. `app-mfd-parameter-hooks.md` binds the
initialization and 20 ms worker literals, raw 10 ms tick source, mailbox commit
protocol, and scalar HMI publication order to the exact APP. These constraints
establish a feasible registration and execution seam but do not assign wrapper
storage, prove live capacity or execution budget, or implement runtime
descriptor loading.

## Interpretation limits

- All conclusions are static and apply to one exact APP hash.
- Generation `1` proves the GDIC SCPU virtual CAN route, not its physical bus.
- Table dimensions do not prove free runtime capacity.
- The callback chain proves synchronous data ownership but does not name the
  operating-system task for every driver event.
- No CAN frame was transmitted and no firmware, configuration, storage medium,
  or target hardware was modified.
