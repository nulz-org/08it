# APP.BIN console and MFD evidence

## Evidence identity

This analysis applies only to `X2J/APP/APP.BIN` with SHA-256
`b5c3613aa2a06a81a447097b11d0b39af3c20291c1b471f34e9c23b9732504a6`.
It tests claims from the archived Drive2 posts against the exact HDD1
application. The posts remain secondary sources; the observations in this
document come directly from the byte-identified application unless stated
otherwise.

Generate the machine-readable report with:

```sh
python3 tools/app_console_evidence.py work/hdd1-root/X2J/APP/APP.BIN \
  --manifest refs/mk4050gac-hdd1-manifest.json \
  --output refs/app-bin-console-evidence.json
```

The verifier rejects a different input hash, changed strings, a changed full
command table, changed handler code, or a changed `0x4244` label path.

## Console and configuration strings

The exact application contains both a plain and a newline-prefixed `xanavi>`
prompt. It also contains the configuration help represented in the archived
console transcript:

| Observation | File offset |
|---|---:|
| `SYS Config table dbg.` | `0x0161e90c` |
| `1 = SYS_CNF_read` help line | `0x016233b8` |
| `2 = SYS_CNF_tblRead` help line | `0x01623478` |
| `3 = SYS_CNF_allRead` help line | `0x01623530` |
| `4 = SYS_CNF_autoSelRead` help line | `0x016235d4` |
| `5 = SYS_CNF_autoSelTblRead` help line | `0x01623690` |
| `6 = SYS_CNF_autoSelAllRead` help line | `0x0162375c` |
| `7 = SYS_CNF_write` help line | `0x01623808` |
| `8 = SYS_CNF_allWrite` help line | `0x0162390c` |
| `9 = SYS_CNF_write` help line | `0x016239c8` |
| `FACTORY CONFIGURATION TABLE DATA` | `0x016c67e8` |
| `Vehicle type = 0x%04X (` | `0x016c6980` |

The binary contains `xrcnf` and no ASCII occurrence of `xncnf`. For this exact
build, `xrcnf` is therefore the supported spelling in the command registry;
the `xncnf 2` text in the post is not supported by the application bytes.

## Command registry and parser

The complete common registry begins at mapped address `0x09f4fe48`, file
offset `0x01f4de48`. It contains 254 executable records followed by the `btm`
terminator with a zero handler at file offset `0x01f4e638`. Each 8-byte record
contains a mapped pointer to a NUL-terminated command name and a mapped handler
address. The complete 2040-byte table, including the terminator, has SHA-256
`d9ecc788014256e1adb45ff53babd7c66586282b768e93c9b4c0a69a4816fb30`.
The generated report records every command, index, name pointer, handler, and
file offset.

Selected entries establish both application diagnostics and low-level system
commands:

| Index | Command | Registry offset | Handler address | Role |
|---:|---|---:|---:|---|
| 0 | `i` | `0x01f4de48` | `0x0820c598` | Task summary wrapper |
| 21 | `b` | `0x01f4def0` | `0x0934ac00` | System debugger command |
| 29 | `l` | `0x01f4df30` | `0x0934be80` | System debugger command |
| 36 | `m` | `0x01f4df68` | `0x0820c5cc` | Interactive memory write |
| 37 | `d` | `0x01f4df70` | `0x0820c75c` | Memory display |
| 69 | `call` | `0x01f4e070` | `0x082bfde8` | Indirect function call |
| 70 | `fcopy` | `0x01f4e078` | `0x082d492c` | Disabled boot stub |
| 128 | `sys` | `0x01f4e248` | `0x082c0100` | System configuration |
| 161 | `usbrb` | `0x01f4e350` | `0x084ef8c0` | USB mode and reboot |
| 215 | `xrcnf` | `0x01f4e500` | `0x084f7ea8` | Xross configuration |
| 231 | `mfd` | `0x01f4e580` | `0x091e1028` | MFD diagnostics |
| 241 | `mgrcan` | `0x01f4e5d0` | `0x08b3ef14` | CAN Manager diagnostics |
| 242 | `candiag` | `0x01f4e5d8` | `0x08326410` | CAN diagnostics |
| 243 | `mgrvcan` | `0x01f4e5e0` | `0x0831fc18` | Virtual CAN diagnostics |

The shell reads at most 80 bytes for one line, trims surrounding spaces, and
ignores an empty line or a line beginning with `#`. Command lookup uses
case-sensitive `strcmp`, so `mfd` and `xrcnf` are the exact registered forms.
The ordinary numeric path accepts up to 12 values separated by whitespace or
commas. Decimal is the default. An exact `0x` prefix selects hexadecimal input
with digits `0-9`, `a-f`, or `A-F`. Signed input is not accepted. Missing
arguments are filled with zero before the dispatcher calls the handler with
all 12 words.

## Direct memory and call primitives

`call` treats its first parsed value as an unchecked function address. It
passes the next ten values to that function, ignores parser value 12, and
prints the return value with `value = %d, = 0x%x`. It does not validate that
the target points to executable code.

The target receives the first four values after the function address in
`r4` through `r7`. It receives the remaining six at target stack offsets
`0x00` through `0x14`. A target entry can therefore accept a fifth value at
its incoming `@r15`; after saving 11 words, that value is at stack offset
`0x2c`. This mapping is bound to the complete 76-byte `call` handler.

`m` accepts a start address and access width. Widths 1, 2, and 4 bytes are
supported; another nonzero width becomes 1. Zero reuses the command's retained
state. The handler aligns the address down to the selected width and enters an
interactive loop. Each line is parsed with `%x%1s`: exactly one hexadecimal
conversion writes one value and advances the address, a blank line advances
without a write, and an invalid line exits the mode. The handler performs no
address bounds check and no cache synchronization.

`d` accepts a start address, item count, and width. It uses the same widths,
alignment rule, and retained state, then displays the requested memory. It
also performs no address bounds check.

These three registered commands form a stock text-to-RAM control plane:
bytes can be written with `m`, inspected with `d`, checked by calling the
already recovered CRC-32 routine, synchronized with the recovered cache
routine, and passed to a project-defined checked entry with `call`. This is a
static capability, not a safe loader protocol. The stock shell provides no
target-range policy, artifact framing, checksum enforcement, allocation
ownership, atomic publication, or rollback. The exact `fcopy` handler only prints
`no support.[for boot]` and returns zero, so it does not provide filesystem
delivery in this build.

## Stock USB CDC console

The stock marker `/x/UsbDebugStart.ivanaX` selects an interactive USB CDC
console, not a file loader. USB Manager handler `0x089d9920` checks the marker
before publishing normal USB recognition. On the present branch it calls
`0x084ef81c` with argument 2, creates a binary semaphore, and waits with
timeout `-1`. The handler does not reach its normal recognition-success
publication on that branch.

The debug start chain is exact:

1. `0x084ef81c` initializes the custom-chip USB function driver through
   `0x084ece70`.
2. `0x084f065c` creates `tCdcEvtChk` at `0x084f0584` and `tCdcSigWatch` at
   `0x084f04f4`.
3. `0x084f0864` installs a TTY driver, creates `/tyCo/usb`, opens it as
   `open("/tyCo/usb", 2, 0)`, and calls `0x084f0778` with mask `0x0f`.
4. `0x084f0778` assigns the USB descriptor to process-global descriptors 0,
   1, and 2 and to the log sink. The resulting transport is the existing
   application console with its `xanavi>` prompt and command registry.

This is a static transport binding. USB enumeration by a development host and
an interactive hardware session have not been verified.

The `usbrb` registry entry provides the stock exit from this diagnostic mode:

| Argument | Compiled label | Action |
|---:|---|---|
| 0 | `Reboot(MapRenew)` | Call restart adapter `0x082caeb0` with argument 2 |
| 1 | `Reboot(BeatJam)` | Call restart adapter `0x082caeb0` with argument 1 |
| 2 | `Start of USB Debug` | Call `0x084ef81c` with argument 2 |
| 9 | `USB LSI Reg Show` | Invoke the USB driver register display callback |
| 10 | `USB Log Start` | Enable the USB log flag |

The restart adapter first calls mode preparation at `0x082bdd5c`. When it
returns 0 and its argument is 1 through 3, the adapter invokes the verified
full-system reboot requester at `0x082be0e4`.

Both CDC worker loops recognize event `0xff` as termination, but the reviewed
APP path has no direct write that clears debug state `0x09f83e40`, no release
of the USB Manager's local infinite wait, and no transition that resumes `/x`
mass-storage recognition. CDC link connect and disconnect handling therefore
does not establish a USB role switch back to host mode. A full system reboot
is the verified exit path.

For development, the stock CDC path is useful for diagnostics, controlled
reboot, and unchecked RAM staging through `m`, `d`, and `call`. It cannot be
combined with file reads from `/x` in the reviewed marker session. Normal USB
mass storage remains the stock filesystem source for MFD1, MFDM, and MFDP.
CDC can become a rapid incremental transport only after a project-defined
entry validates a bounded RAM candidate, verifies its checksum and ownership,
synchronizes executable bytes, and publishes it atomically.

The application also contains the NUL-terminated names `HDLMFD_Task` and
`HDLMFD_File` at offsets `0x013a4b74` and `0x013a4b80`. These names and the
registered handler establish that MFD code is present in `X2J92044`. They do
not establish which runtime gates make its pages available.

## Static MFD metrics and CAN getter names

The exact application contains the source marker
`/SI/08/X2J9/SOFT/APP0044/HMI/MFD/SRC/mnu_mfd_com.c` and resource identifiers
for the multi-meter, MFD self-check, and MFD NISMO mode sheets. These are
static code and resource names, not proof that each sheet is selectable on the
owned unit.

A contiguous debug-name table lists IDs 3 through 24:

| ID | Identifier |
|---:|---|
| 3 | `HMI_MFD_ID_EG_COOLANT_TEMP` |
| 4 | `HMI_MFD_ID_EG_OIL_TEMP` |
| 5 | `HMI_MFD_ID_EG_OIL_PRESSURE` |
| 6 | `HMI_MFD_ID_TM_OIL_PRESSURE` |
| 7 | `HMI_MFD_ID_TM_OIL_TEMP` |
| 8 | `HMI_MFD_ID_BOOST_PRESSURE` |
| 9 | `HMI_MFD_ID_VEHICLE_SPEED` |
| 10 | `HMI_MFD_ID_AP_OSF_GAUGE` |
| 11 | `HMI_MFD_ID_TORQUE_DISTRIBUTION_RATIO` |
| 12 | `HMI_MFD_ID_FUEL_REMAINDER` |
| 13 | `HMI_MFD_ID_FUEL_DISTANCE_TO_EMPTY` |
| 14 | `HMI_MFD_ID_FUEL_CONSUMPTION` |
| 15 | `HMI_MFD_ID_FUEL_EFFICIENCY` |
| 16 | `HMI_MFD_ID_VEHICLE_GRAVITY_ABSOLUTE` |
| 17 | `HMI_MFD_ID_VEHICLE_GRAVITY_ACCEL` |
| 18 | `HMI_MFD_ID_VEHICLE_GRAVITY_BRAKE` |
| 19 | `HMI_MFD_ID_VEHICLE_GRAVITY_LATERAL` |
| 20 | `HMI_MFD_ID_GEAR_POSITION` |
| 21 | `HMI_MFD_ID_STEERING_ANGLE` |
| 22 | `HMI_MFD_ID_BRAKE_FLUID_PRESSURE` |
| 23 | `HMI_MFD_ID_SMART_GRAPH` |
| 24 | `HMI_MFD_ID_GPS_CLOCK` |

A second table also names `HMI_MFD_ID_INVISIBLE`, `HMI_MFD_ID_NONE`, and
`HMI_MFD_ID_CIRCUIT_MODE`. The generated report records every occurrence and
its mapped address.

The contiguous table is debug help for the `mfd p1=5` source selector, not an
authoritative runtime enum. The independently verified palette path uses gear
ID 21 and steering ID 22, while this table prints 20 and 21. The complete
source and runtime-ID contract is recorded in
[`app-mfd-hmi-sources.md`](app-mfd-hmi-sources.md).

The same MFD string region contains paired `ELSE` and `LOSS` error contexts
for these getter names:

| Getter name |
|---|
| `VcanInfoGet_TrqCtrl_RN1` |
| `VcanInfoGet_METMSG1` |
| `VcanInfoGet_BscInfo1` |
| `VcanInfoGet_VclDynam02` |
| `VcanInfoGet_BscInfo2` |
| `VcanInfoGet_ECM_GenStat` |
| `VcanInfoGet_ECM_to_ITM` |
| `VcanInfoGet_METER_MFData1` |
| `VcanInfoGet_LWSOUT` |
| `VcanInfoGet_CLST_MFFastData1` |
| `VcanInfoGet_Brake_GenData` |
| `VcanInfoGet_CLST_GenStat` |

This directly identifies CAN-access interfaces referenced by MFD code. It does
not yet pair individual metrics with getters or establish CAN identifiers,
payload layouts, bit positions, scaling, update rates, or availability on the
V36 network.

## Static `0x4244` label path

The vehicle-type formatter contains a byte-verifiable equality path:

1. SH-4 `mov.w @(disp,pc),r1` at address `0x084f846e` loads the 16-bit constant
   at `0x084f863a`, which is `0x4244`.
2. `cmp/eq r1,r9` tests the current value. The equal path reaches the
   unconditional branch at `0x084f8476`.
3. That branch targets `0x084f862e`.
4. The target loads an absolute string pointer through literal address
   `0x084f8690` and calls its formatter.
5. The pointer resolves to address `0x096c89e4`, file offset `0x016c69e4`,
   containing `P42D,E42D`.

This statically confirms the post's association between `0x4244` and the
Murano labels `P42D,E42D` for the exact application. The nearby label table
also contains `D52E` at file offset `0x016c6a04`.

No equivalent formatter trace from `0x5245` to `D52E` has been established.
String proximity alone is insufficient to assign that display label. The
independent control-flow analysis in
[`app-mfd-activation.md`](app-mfd-activation.md) establishes a different and
more important relationship: vehicle type `0x5245` enables creation of both
MFD tasks.

## Secondary-source hardware images

The archived connector image visibly labels connector 3 pins 1 through 4 as
`TEST_B1`, `IT-PC`, `TEST_B2`, and `PC-IT`. A second excerpt labels connector 8
pin 7 as `ACC`, pin 19 as `BAT`, and pin 20 as `GND`. The archived level-shifter
diagram shows a BC549 NPN stage with a 1 kOhm base resistor and a 10 kOhm pull-up
to 12 V, producing an inverted collector output.

These images do not identify the complete source manual or prove applicability
to the owned hardware revision. They also do not independently establish the
reported 3.3 V and inverted 12 V signaling. No hardware connection should be
made from these excerpts alone.

## Interpretation limits and next target

- The USB descriptor binding statically reaches the common application
  console, but host enumeration and an interactive hardware session remain
  unverified.
- The complete common registry contains direct RAM write, display, and
  arbitrary-call commands, but no checked binary or filesystem transfer
  protocol for project artifacts.
- The direct memory commands have no target validation, framing checksum,
  flow control, or automatic cache synchronization. No hardware session has
  verified their transport behavior.
- Metric and getter names do not establish their individual data dependency or
  the runtime availability of a value.
- The verified HDD1 active-file manifest contains no `BOT.BIN`. Its location
  and relationship to the post remain unknown.
- The exact `0x5245` task gate and console write path are verified separately
  in `app-mfd-activation.md`; electrical behavior and host-side CDC
  enumeration remain outside the static evidence.
- The byte-exact host transcript and CRC-32 verification are implemented in
  `app_console_ram_transport.py` and documented in
  [`app-console-ram-transport.md`](app-console-ram-transport.md). The exact
  response formats, fragmented-byte framer, active-MFM1 fingerprint, fixed-slot
  selection, event-5 commit, and bounded worker polling are implemented in
  `app_console_response_session.py` and documented in
  `app-console-response-session.md`. The
  serial-device adapter and target CDC measurements remain absent. The modeled
  MFM1 path assigns candidate ownership to the active module and transfers it
  through unchanged stage 1, but its events 6 through 9 remain unassembled.
  MFD metric work remains the metric-to-CAN getter binding and frame semantics.
