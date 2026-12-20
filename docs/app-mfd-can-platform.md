# MFD CAN platform cross-evidence

## Evidence boundary

This document cross-checks the 12 exact APP MFD subscriptions against four
independent inputs:

| Input | Evidence class | SHA-256 |
|---|---|---|
| `X2J/APP/APP.BIN` | Exact 08IT application | `b5c3613aa2a06a81a447097b11d0b39af3c20291c1b471f34e9c23b9732504a6` |
| `1JK08A-20260726-stock.bin` | Exact owned V36 ECM ROM | `ab60f18793fb121e4f55f626246117a6c69d9a900c0307ab1f4fc5f6ac718b23` |
| `can_signals.csv` | Official 2007 G35 Sedan ESM signal matrix | `4abe5fb6427af163fa5e431a356e8a408156667d53c6ef9b23e529db1eb9b063` |
| Z34 frame and binding tables | Homologous community evidence | `a2e934b3b92f9e093139e253daaac4912052eeec8de5f1083d6e1341b80f229e`, `bc40e4c55bd137db653ab1296e63cb1b8c8f9fb792af3c66d75616f7ed23e71e` |

The reviewed exact JK08A CAN specification has SHA-256
`09c70b90dd3bbecb081a450638603beb46dcb669a00f16ff09c9123d510829f4`.
It binds the narrow serializer claims below to the ECM ROM.

`tools/app_mfd_can_platform.py` verifies every input hash, reruns the exact APP
CAN verifier, decodes and checks all 30 V36 ECM mailbox records, selects the
official signal rows, checks the homologous observed set and selected payload
bindings, and emits deterministic JSON:

```sh
python3 tools/app_mfd_can_platform.py \
  work/hdd1-root/X2J/APP/APP.BIN \
  --manifest refs/mk4050gac-hdd1-manifest.json \
  --v36-ecm-rom /path/to/1JK08A-20260726-stock.bin \
  --v36-can-spec /path/to/JK08A.can.md \
  --v36-signal-matrix /path/to/can_signals.csv \
  --z34-frames /path/to/can_frames.csv \
  --z34-bindings /path/to/can_bindings.csv \
  --output refs/app-mfd-can-platform-evidence.json
```

An ECM TX record proves configured source capability. An ECM RX record proves
configured input capability only. Neither one is a vehicle capture.

## Frame coverage

| CAN ID | APP role | Exact V36 ECM relation | Homologous Z34 observation | Current evidence class |
|---:|---|---|---|---|
| `0x180` | ECM torque control | TX, DLC 8 | observed, DLC 8 | exact V36 ECM transmit configuration |
| `0x2de` | meter message 1 | none | observed, DLC 8 | homologous observation only |
| `0x280` | cluster basic information 1 | RX, DLC 8 | observed, DLC 8 | exact V36 ECM receive configuration |
| `0x292` | vehicle dynamics 02 | none | observed, DLC 8 | homologous observation only |
| `0x355` | cluster basic information 2 | none | observed, DLC 7 | homologous observation only |
| `0x551` | ECM general status | TX, DLC 8 | observed, DLC 8 | exact V36 ECM transmit configuration |
| `0x580` | ECM to ITM | TX, DLC 3 | observed, DLC 8 | exact V36 ECM transmit configuration with platform DLC difference |
| `0x59a` | meter multifunction data 1 | none | absent | APP-static only |
| `0x002` | steering angle output | none | observed, DLC 5 | homologous observation only |
| `0x2d5` | cluster multifunction fast data 1 | none | absent | APP-static only |
| `0x354` | brake general data | RX, DLC 8 | observed, DLC 8 | exact V36 ECM receive configuration |
| `0x5c5` | cluster general status | RX, DLC 8 | observed, DLC 8 | exact V36 ECM receive configuration |

All six exact V36 ECM mailbox DLC values cover every byte referenced by the
corresponding APP decoder. The Z34 `0x580` observation uses DLC 8 while exact
JK08A transmits DLC 3. The matching identifier is therefore not sufficient to
assume an identical payload contract across platforms.

The coverage partitions the 12 frames into:

- 3 exact V36 ECM transmit configurations;
- 3 exact V36 ECM receive configurations;
- 4 homologous Z34 observations without an exact V36 ECM mailbox;
- 2 APP-static-only frames.

The ECM mailbox table does not enumerate every frame on the V36 bus. Absence
from that table only means that the ECM neither sends nor receives the frame
through one of its statically configured mailboxes.

## Exact V36 ECM payload cross-checks

The exact JK08A serializer analysis provides these narrow comparisons:

| CAN ID | APP field | Exact V36 ECM result | Comparison |
|---:|---|---|---|
| `0x180` | `EngineRPM` | bytes 0..1, big-endian, `RPM = raw / 8` | exact geometry and conversion match |
| `0x180` | `RawSensor` | byte 5 plus byte 6 bits 7..6 from `0xffff279c`, limited to 1000 | exact geometry match; accelerator meaning remains inferred |
| `0x551` | `EngineCoolantTemp` | byte 0; positive codes use `code - 40 deg C` | exact geometry and conversion match |
| `0x551` | `RequestedSpeed` | byte 4 is forced to zero in exact JK08A | field exists in APP but carries no value from this ECM version |
| `0x551` | `ASCD` | byte 5 bits 6..4 from `0xffff40d0 & 7` | exact geometry match |
| `0x580` | decoder input | exact TX identifier, DLC 3, and cadence only | payload meaning remains unresolved here |

The code-proven relative cadence is `Tcan` for `0x180` and `10*Tcan` for
`0x551` and `0x580`, where `Tcan = 204800 / Pphi` seconds. A board-clock
candidate of `Pphi = 20 MHz` gives `Tcan = 10.24 ms`, but absolute periods
remain unverified until a physical timestamp capture is available.

## Official V36 signal roles

The official 2007 G35 Sedan ESM independently establishes that the following
semantic signals exist on the primary V36 CAN network:

| Official signal | Transmitter | Recorded receivers | Candidate APP field |
|---|---|---|---|
| Engine speed | ECM | 4WD, ABS, AFS, ICC, M&A, RAS, TCM | `0x180 EngineRPM` |
| Accelerator pedal position | ECM | 4WD, ABS, ICC, TCM | `0x180 RawSensor` |
| Engine coolant temperature | ECM | M&A | `0x551 EngineCoolantTemp`, `0x2d5 EngineCoolantTemp` |
| Fuel consumption monitor | ECM | M&A | `0x580 FuelConsumptionFine` |
| Vehicle speed | ABS | 4WD, BCM, ICC, M&A, RAS | `0x280 VehicleSpeed_CLUSTER_cpy` |
| Side G sensor | ABS | TCM | `0x292 TRANS_ACC_02` |
| Brake pressure control | ABS | ICC | `0x292 PSS_02` |
| Steering angle sensor | STRG | ABS, AFS, RAS | `0x002 SteeringAngle` |
| Current gear position, shift position | TCM | ABS, AFS, ICC, M&A | `0x2d5 ATCVT_RangeIndication` |
| ABS operation | ABS | ICC, TCM | `0x354 ABSinRegulation` |
| VDC operation | ABS, ICC | ABS, ICC | `0x354 ESPStateLamp` |
| Distance to empty | M&A | none listed | `0x2de DistanceToEmpty` |
| Fuel level low warning | M&A | none listed | `0x5c5 FuelLow_84` |
| Fuel level sensor | M&A | ECM | `0x280 FuelGauge`, `0x2d5 FuelGauge` |

These associations use name and role convergence. The official matrix exposes
no CAN ID, DLC, period, scale, or bit position, so it cannot prove any payload
binding by itself.

## Homologous payload matches

The Z34 data supplies an independent but lower-confidence payload cross-check:

| CAN ID | Signal | Relationship to APP decoder |
|---:|---|---|
| `0x180` | engine speed | same byte geometry and `0.125 rpm/bit` conversion |
| `0x280` | vehicle speed | same byte geometry and `0.01 km/h/bit` conversion |
| `0x002` | steering angle | same little-endian signed geometry and `0.1 degree/bit` conversion |
| `0x551` | coolant temperature | same byte and `raw - 40 deg C` conversion |
| `0x551` | cruise set point | same byte and unit scale, but exact JK08A forces the field to zero |
| `0x180` | throttle pedal | overlaps APP byte 5, but Z34 uses 8 bits and a different conversion while APP uses 10 bits |

This raises confidence in the four exact geometry matches. It does not promote
them to direct V36 or R35 observations.

## Current unit status

The combined evidence resolves or strengthens only a subset of the 44 fields:

- engine speed is exact V36 evidence in rpm;
- ECM coolant temperature is exact V36 evidence in degrees Celsius;
- vehicle speed in km/h and steering angle in degrees have exact APP geometry
  plus homologous Z34 unit evidence;
- accelerator-pedal meaning is supported by the APP current-data field, the
  official V36 signal inventory, and homologous data, but still needs live
  correlation for the exact ten-bit V36 source;
- longitudinal and transverse acceleration in g, oil and transmission
  temperatures in degrees Celsius, and front torque ratio in percent remain
  APP semantic inferences rather than vehicle observations;
- APP HMI arithmetic fixes the result encodings for engine oil pressure,
  transmission oil pressure, boost, display speed, torque distribution, fuel,
  coolant, and gear fields carried by `0x59a` and `0x2d5`;
- pressure-mode constants and display resources constrain the intended units,
  but boost and fuel sender scales, physical range labels, fine fuel
  consumption, yaw rate, distance totalizer, reserved enum values, checksum
  rules, and destination-dependent presentation remain unresolved.

## Evidence priorities

1. Record the owned V36 bus to determine whether `0x59a` and `0x2d5` are
   present and establish the target baseline. They are the only MFD
   subscriptions not present in either the exact V36 ECM mailbox table or the
   homologous Z34 observation.
2. Obtain a traceable native source definition, compatible firmware, or
   existing timestamped capture artifact to resolve sender identity, period,
   physical scale, and range labels without requiring physical R35 access.
3. Confirm `0x002`, `0x292`, `0x2de`, and `0x355` on the owned V36. Their
   presence is currently supported only by homologous observation plus APP or
   official signal semantics.
4. Record all six ECM-related identifiers to establish actual target-vehicle
   presence, periods, jitter, loss behavior, and payload correlations.

No CAN frame was captured or transmitted, and no application, configuration,
storage medium, or target hardware was modified while producing this result.
