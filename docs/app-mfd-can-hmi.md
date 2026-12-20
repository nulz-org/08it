# APP-only MFD CAN HMI encodings

## Evidence boundary

This document follows the two APP-static-only MFD frames, `0x59a` and `0x2d5`,
from their receive decoders through `HDLMFD_Getval` and the source-aware HMI
retrieval path. It applies only to `X2J/APP/APP.BIN` with SHA-256
`b5c3613aa2a06a81a447097b11d0b39af3c20291c1b471f34e9c23b9732504a6`,
mapped at `0x08002000`.

`tools/app_mfd_can_hmi.py` reruns the exact CAN and HMI-source verifiers,
checks the relevant conversion and packing regions, verifies the V-CAN Getval
request sites, checks unit-resource pointers and conversion constants, and
emits deterministic JSON:

```sh
python3 tools/app_mfd_can_hmi.py work/hdd1-root/X2J/APP/APP.BIN \
  --manifest refs/mk4050gac-hdd1-manifest.json \
  --output refs/app-mfd-can-hmi-evidence.json
```

`B0` denotes the first CAN payload byte. `trunc` means conversion toward zero.
The HMI result is the integer returned to the downstream content renderer. It
is not, by itself, proof of the final text formatting, axis label, clipping, or
pixel output.

No console command was executed and no CAN frame was captured or transmitted.

## Frame `0x59a`

The compiled diagnostic name is `VcanInfoGet_METER_MFData1`. The getter accepts
seven bytes and references bytes through `B6`.

| Signal | Raw field | Accepted raw values | Getval value | HMI result |
|---|---|---|---|---|
| Engine oil temperature | `B0` | `0..255` | `B0 - 50` | `trunc(B0 - 50)`, range `-50..205` |
| Engine oil pressure | `B1` | `0..255` | `p = B1 * 0.003847 - 0.098` | pressure-mode conversion of `p`, then `trunc` |
| Transmission oil pressure | `B2[7:2]` | `0..63` | `raw * 0.1` | round half away from zero after multiplication by `1000`, range `0..6300` |
| Transmission oil temperature | `B3` | `0..255` | `B3 - 40` | `trunc(B3 - 40)`, range `-40..215` |
| Display speed | `(B5 << 8) | B6` | `0..65534`; `65535` rejected | `raw * 0.01` | `trunc(value * 100)`, stored in packed bits `0..17` |

The temperature identity helper leaves the Getval value unchanged before
integer conversion. The `ENG OIL TEMP` and `TM OIL TEMP` resource names support
the degrees-Celsius interpretation, but the resource catalog is not a runtime
locale trace.

The transmission-pressure arithmetic is exact. Interpreting each raw step as
`0.1 MPa` is supported by the compiled scale, the nearby `MPa` resource, and a
plausible range, but remains unconfirmed at the native sender.

The speed path produces a centi-unit integer in bits `0..17`. The `km/h`
resource supports `0.01 km/h` per raw step for the reviewed destination.
Traceable native sender evidence remains necessary to prove the producer and
destination-specific presentation.

## Frame `0x2d5`

The compiled diagnostic name is `VcanInfoGet_CLST_MFFastData1`. The getter
accepts seven bytes and references bytes through `B6`.

| Signal | Raw field | Accepted raw values | Getval value | HMI result |
|---|---|---|---|---|
| Boost pressure | `B0` | `0..254`; `255` rejected | `B0` | pressure-mode conversion of `B0 - 101`, division by `10`, then `trunc` |
| Range indication | `B2[5:1]` | `0..13`, `16..29`; `14`, `15`, `30`, `31` rejected | integer code | display code in bits `22..27`, group flag in bit `28` |
| Shift refused | `B2[0]` | `0..1` | boolean | bit `29` of the packed gear result |
| Front torque distribution | `B3` | `0..200`; `201..255` rejected | `B3 * 0.5` | `trunc(B3 * 0.5)`, range `0..100` |
| Fuel gauge | `((B4 & 0x03) << 8) | B5` | `0..760`; `761..1023` rejected | `raw * 0.1` | `trunc(raw * 0.1)`, range `0..76`, in bits `16..30` of fuel remainder |
| Engine coolant temperature | `B6` | `0..254`; `255` rejected | `B6 - 40` | `trunc(B6 - 40)`, range `-40..214` |

The `FR.TORQUE` and `%` resources, diagnostic name, bounded input, and `0.5`
conversion support front torque distribution in percent. The coolant offset
and temperature path support degrees Celsius.

The boost zero point at raw `101` and the `x100kPa` resource constrain the
interpretation, but do not prove the transmitter scale. Raw `255` is an
explicit invalid value in `HDLMFD_Getval`.

The fuel result is numerically compatible with tenths of a liter and has a
compiled maximum of `76` whole units. That physical unit is not proven without
a traceable native sender definition or an existing correlated capture
artifact.

## Pressure result modes

The pressure selector exposes four compiled names. The debug help identifies
them under `p1=28` with one-based values `1..4`; the runtime override stores
the corresponding zero-based code. Its initial value is sentinel `99`, so the
configuration-selected mode remains active until an override is set.

Let `p = B1 * 0.003847 - 0.098` for engine oil pressure and
`q = B0 - 101` for boost.

| Internal mode | Compiled name | Engine oil pressure result | Boost result |
|---:|---|---|---|
| 0 | `PSI` | `trunc(p * 1000 / 6.895)` | `trunc(q * 100 / 6.895)` |
| 1 | `KPA` | `trunc(p * 1000)` | `trunc(q * 100)` |
| 2 | `BAR` | `trunc(p * 1000)` | `trunc(q * 100)` |
| 3 | `KGF` | `trunc(p * 100000 / 98.0665)` | `trunc(q * 10000 / 98.0665)` |

The exact float64 constants are `6.895` and `98.0665`. `KPA` and `BAR` share
the same numeric helper branch, so their visible distinction must occur
downstream. The resource catalog contains `MPa`, `x100kPa`, and two raw
`kgf/cm2` labels whose final byte uses the source character set's superscript
encoding. These strings constrain the intended units but do not establish the
selected label for every widget and locale.

The formulas above describe integer HMI encodings. They must not be treated as
already formatted pressure readings when supplying a source override.

## Packed gear result

The V-CAN gear path combines three consumed Getval requests:

| Packed field | Source |
|---|---|
| Bits `0..17` | request 12, display speed from `0x59a`, multiplied by `100` before packing |
| Bits `22..27` | request 51, range code from `0x2d5` after the mapping below |
| Bit `28` | range-group flag for raw codes `24..29` |
| Bit `29` | request 52, shift-refused flag from `0x2d5` |

Bits not listed here are not assigned a physical meaning by this analysis.
The path also calls requests 13, 2, and 20, but their returned values are
overwritten or ignored before the packed result is returned.

| Raw range code | Display code | Bit 28 |
|---|---:|---:|
| 1, 2, 3 | 7, 8, 9 respectively | 0 |
| 8 through 13 | 1 through 6 respectively | 0 |
| 16 through 21 | 1 through 6 respectively | 0 |
| 24 through 29 | 1 through 6 respectively | 1 |
| 0, 4 through 7, 22, 23 | no display code assigned | 0 |
| 14, 15, 30, 31 | rejected before packing | not applicable |

This mapping is byte-identified static evidence. Assigning `P`, `R`, `N`,
automatic gears, manual gears, or mode labels to the raw groups requires a
traceable native source definition or existing capture artifact correlated
with selector state.

## Three-frame fuel remainder result

Fuel remainder is not supplied by `0x2d5` alone. The V-CAN path constructs one
32-bit result from three frames:

| Packed field | Frame and request | Conversion |
|---|---|---|
| Bits `0..15` | `0x2de`, request 58 | raw distance-to-empty tenths converted to whole distance units |
| Bits `16..30` | `0x2d5`, request 25 | `trunc(raw * 0.1)` fuel value |
| Bit `31` | `0x5c5`, request 57 | low-fuel boolean |

The distance selector returns code `0x20` for one configuration value and code
`0x10` for the other. The compiled conversions are:

```text
mode 0x20: trunc(raw_tenths / 10)
mode 0x10: trunc(trunc(raw_tenths / 1.609344) / 10)
```

The `1.609344` constant identifies the second path as kilometer-to-mile
conversion. Request 58 deliberately returns the unscaled current-data word;
request 26 is the separate floating-point `raw * 0.1` interface. The adjacent
dummy-data branch calls requests 25 and 26, while the V-CAN branch calls 25,
58, and 57.

## Resource and dummy-data constraints

The verified display-resource catalog co-locates these labels:

- `ENG OIL TEMP`, `ENG OIL PRES`, `TM OIL TEMP`, and `TM OIL PRES`;
- `BOOST`, `SPEED`, `FUEL/RANGE`, `FUEL`, and `FR.TORQUE`;
- `km/h`, `x100kPa`, `MPa`, `%`, and `kgf/cm2`.

The compiled dummy tables provide the following bounded cycles:

| Content | Entries | Minimum | Maximum |
|---|---:|---:|---:|
| Engine coolant temperature | 33 | 50 | 130 |
| Boost pressure | 51 | -100 | 150 |
| Engine oil temperature | 33 | 70 | 150 |
| Engine oil pressure | 81 | 0 | 800 |
| Shared pressure or ratio table | 41 | 0 | 100 |

Dummy values enter dedicated dummy branches and are not proof that a V-CAN raw
field uses the same encoding.

## Consequences for custom instruments

The source override accepts final HMI result values, not arbitrary CAN payload
bytes. Existing content can therefore be reused by a controlled producer that:

1. receives or computes a custom signal;
2. converts it to the exact result encoding documented for the selected slot;
3. supplies that result through the existing source record;
4. leaves the compiled content, layout, and renderer in place.

Scalar temperature, pressure, boost, torque, and coolant slots accept one
32-bit result. The fuel slot can accept the already packed three-part word.
The speed and gear input-value paths use their documented pair packing.

This seam does not subscribe to a new CAN identifier. A new identifier still
requires an external bridge, reuse of a compiled registration and decoder, or
a verified CAN-manager patch. A genuinely new instrument also requires HMI
content, formatting, layout, and resource work beyond this source override.

## Remaining evidence

APP static analysis proves extraction, validation, arithmetic, request flow,
packing, and the available resource strings. It does not prove:

- the native transmitting ECU for `0x59a` or `0x2d5`;
- frame periods, counters, checksums, reserved bits, or timeout behavior at the
  producer;
- the physical scale of the boost sender or fuel sender;
- physical labels for every range code;
- presence of either APP-only frame on the owned V36 bus;
- final locale-specific text formatting, axis clipping, or warning behavior.

Physical access to an R35 is not a project dependency. The next discriminating
evidence is a passive, timestamped recording of the owned V36 bus to determine
whether both frames are present and to establish the target baseline. Native
producer identity, periods, physical scales, range labels, validity, and
reserved fields require traceable source definitions, compatible firmware, or
existing capture artifacts with recorded provenance and hashes. The verified
HMI result encodings can then drive software-equivalent vectors and a
controlled source-override producer without native R35 traffic.

No application, configuration, storage medium, or target hardware was modified
while producing this result.
