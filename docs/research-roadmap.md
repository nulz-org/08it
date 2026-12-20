# Research roadmap

## Evidence stages

Every result advances through four distinct evidence stages:

1. Byte-identified static observation tied to an exact input hash.
2. Control-flow and data-flow interpretation with explicit limits.
3. Executable verification on a disposable image or software-equivalent
   harness.
4. Controlled hardware validation on duplicate media with a rollback path.

A later stage does not erase the record of the earlier evidence boundary.

## Current priority

Work proceeds in this order:

1. Recover and validate native update delivery without direct HDD access.
2. Acquire and classify later and English-language firmware packages.
3. Complete delivery and patch integration for arbitrary MFD parameters.

Activation, remaining CAN semantics, and Nismo runtime validation retain their
recorded evidence and open questions but are not the immediate analysis front.

## 1. GT-R MFD activation

Four direct `0x5245` startup gates are statically verified for `X2J92044`.
They create the two MFD tasks, conditionally create `EMS_mgr`, and call the MFD
and EMS root initializers. `NaviType_Const` selection of all five normal CNFTBL
files, the factory override, and the effective `ConfigTable` to `DefaultTable`
precedence are also verified.

A direct-reference inventory classifies nine fixed VehicleType reads and one
conditional PRB read. It verifies a reusable non-HEV `0x5245` eligibility
predicate. Its stored result selects navigation text-input and route-selection
variants, while its second caller filters INFO record kind 7. That INFO record
is bound to an EMS/EcoScore navigation resource family, not to the main MFD
sheet. The inventory also establishes that `0x5245` disables the IOM sensor
pulse filter and timer for navigation family 3 with non-HEV configuration.
Reviewed independent model exceptions compare against `0x5344`, `0x6142`, or
`0x1143`.

The compiled console candidate `mfd 2 0` logs `FUNCTION` hard-button ID
`0x105c` and places it in a kind-1 message. The main UI dispatcher routes that
event to a selector which first attempts an unresolved navigation override and
otherwise resolves module `0x35` with `MFD_ID_SHEET_MULTI_METER`. An internal
HMI action logs the same ID as `aLONGTOUCH` and sends a kind-5 notification
which does not enter the main selector. The two loaded addresses are diagnostic
format strings, not event objects.

The remaining activation work is:

- close the two unresolved record-driven data-ID sets and any alias or
  table-dispatched calls outside the direct-reference guarantee;
- trace MFD initialization failures and required subsystem dependencies;
- establish a read-only console session and capture both tables, effective
  values, full `NaviType_Const`, D-OP, HEV, CAN presence, CAN generation, and
  output-information values with the verified command candidates;
- prove a restore command and persistence boundary before any write;
- verify page availability, pulse-filter behavior, all independent model
  exceptions, and failure behavior in a software harness before hardware use.

The navigation override, resolver return, and physical identity of internal
action 9 are contingent diagnostics only if the confirmed `0x5245` procedure
makes MFD available but the normal control does not open the sheet. They are
not additional activation gates.

## 2. Complete MFD CAN semantics

The exact application registers 12 MFD-facing standard CAN identifiers. Static
decoder recovery records 44 signal fields, of which 29 write current-data
fields and 20 have direct numeric `HDLMFD_Getval` requests. The verified
contract includes registration type, ring buffer, getter, byte and bit layout,
signedness, compiled scaling and offset, payload guard, and receive return
codes. Three getters accept missing tail bytes that decode as zero.

An exact V36 ECM ROM cross-check partitions six of those identifiers into
configured TX `0x180`, `0x551`, `0x580` and configured RX `0x280`, `0x354`,
`0x5c5`. Homologous Z34 observations add `0x002`, `0x292`, `0x2de`, and
`0x355`. Only `0x59a` and `0x2d5` remain APP-static-only. Exact JK08A
serializer evidence matches APP engine-speed and coolant conversions and ASCD
geometry. The official V36 ESM matrix supplies corresponding signal names and
ECU roles but no CAN identifiers or payload layouts.

The complete APP path for `0x59a` and `0x2d5` binds all eleven decoded fields
to their accepted ranges and final HMI arithmetic. Four pressure modes, the
exact range-code groups, speed and gear packing, and the three-frame fuel
remainder word are verified. Fuel remainder combines `0x2d5` fuel, `0x2de`
distance to empty, and the `0x5c5` low-fuel flag. Unit resources constrain the
interpretation, but the boost and fuel sender scales and physical range labels
remain outside APP-only proof.

The registration layer is also recovered. `NoticeType 0x30` means every-frame
delivery, `0x31` means difference delivery, and `0x32` means cycle delivery.
The MFD set uses every-frame delivery for `0x280` and `0x580` and difference
delivery for the other ten IDs. All 12 requests select CAN generation `1`,
which routes through GDIC SCPU virtual CAN rather than choosing a physical bus.
The manager exposes operational handles `1..63`; the lower driver contains 64
receive-ID groups and ten subscribers per identical ID. Live occupancy and the
physical bus behind SCPU virtual CAN remain unresolved.

The SCPU registration command carries only the low 16 bits of the receive ID.
`VCAN_SUB.BIN` v19 static analysis ([`subcpu-vcan-contracts.md`](subcpu-vcan-contracts.md))
closes the Sub-CPU hardware contract: a single 500 kbps `AFCAN0` channel at
`32 MHz` over `230.4 kbps` `UARTA0` (`/SUBCPU`), two-stage `1000 ms` / `2000 ms`
command `0x64` timeouts (`0x33`/`0x34`/`0x35`), `2000 ms` Bus-Off confirmation
(`0x63`), unmasked `C0MIDH = id << 2` (standard 11-bit `0x000..0x7ff` only;
`0x800..0xffff` corrupt reserved/`IDE` bits), no per-ID RX unregister, and a
**31-slot safe RX message-buffer ceiling** (`MB0..MB30`, off-by-one `<= 31`
bug overwriting TX `MB31` and `rx_count` RAM at `0x0001370e`). Combined with
`IOM_AC` HVAC RX (`0x54a..0x54e`), non-HEV V36 with `0x5245` has **`10..12`
safe brand-new unique CAN RX IDs** available. Target X2J Sub-CPU version and
live occupancy remain hardware-verified.

Physical MFD entry and software-side V36 hardware contracts
([`app-mfd-entry-v36-contracts.md`](app-mfd-entry-v36-contracts.md)) close the
center-switch table audit (only Tables 7, 9, and 11 emit `0x105c` at key `0x3f`;
zero `0x105c` in all 8 non-center tables), alternate Voice Menu entry
(`0x08f3da8c`, category `0x12`), `switch 1/2/3/8` console remap/override and
secret key combos, `HUP` override (`0x0a067bc8`) and 30-predicate `HDM`
interrupt matrix, exhaustive 88-literal `SYS_CNF_autoSelRead` audit (`DataId 10`
zero MFD callers), fixed `BRK` polarity (`0x0831a970` + Renault-only CAN
fallback), camera (`SYS_INF_NAVT_SCAMERA`, `PMGR_CAMERA_DEV`, video-mux), and
`DataId 31` audio/amp contracts.

The remaining analysis completes each signal contract with runtime and vehicle
evidence.

Each signal record must contain:

- MFD metric ID and all consuming functions;
- CAN getter and internal message structure;
- bus or channel, arbitration ID, frame type, and payload length;
- byte and bit location, byte order, signedness, scaling, offset, and unit;
- update period, timeout, loss handling, validity conditions, and fallback;
- source ECU and availability on both R35 and V36;
- direct evidence addresses, input hashes, and unresolved assumptions.

Static results are compared with timestamped captures from the owned V36 only
after the electrical interface and capture procedure are independently
verified. R35-side claims use traceable source definitions, compatible
firmware, or existing capture artifacts with recorded provenance and hashes;
physical R35 access is not a project dependency.

## 3. Custom instruments and arbitrary CAN inputs

The exact application contains a 33-record HMI source table. The verified
source selector supports V-CAN, dummy-data, and direct input-value modes for
compiled content slots. Nineteen records have verified consumers: 17 return a
supplied 32-bit result, while speed and gear use a packed pair. External IDs
26 through 33 add no additional input-value consumer. This is a practical seam
for reusing existing visuals, but it neither registers an arbitrary CAN ID nor
defines a new gauge.

Final HMI encodings are verified for the ten content paths fed by `0x59a` and
`0x2d5`, including the composite gear and fuel results. A controlled
software-equivalent producer decodes configurable scalar fields into private
shadow state. The compiled setter publishes mode before value0 and value1 and
is not used by the producer. A scalar-only value-first, mode-last publisher is
modeled over all atomic-word reader/writer interleavings. Packed speed and gear
remain excluded. New CAN decoding and new visual content remain independent
changes.

A strict declarative authoring format separates frame selection, bit
extraction, final HMI conversion, validity, timeout handling, and content
binding. Its neutral projection can feed three independent implementation
candidates:

1. An external gateway that emits verified native MFD-facing frames.
2. A narrow APP decoder rebind or fixed new registration.
3. A compact in-APP descriptor producer that publishes through the Input Value
   seam.

The authoring INI is not a proven APP runtime file. The in-APP design compiles
it offline into a canonical header, one fixed-size record per unique frame, and
one fixed-size descriptor per scalar target. The artifact binds the source and
target APP hashes and remains an uninstalled runtime ABI. The implemented MFM1
module loads it from `/x/V36MFD/mfd-parameters.app.bin` and fails closed on
transport, structure, APP binding, CAN-set, or numeric validation errors. Only
the third candidate requires installed recurring source-table publication.

The manager ABI makes the third candidate concrete: allocate one generation-1
registration per unique standard ID, use a separate bounded callback to copy a
payload into a generation-committed double buffer, decode all fields for that
ID together, and choose every-frame delivery when arrival-based freshness is
required. The existing `HDLMFD_Task` timer supplies a verified 20 ms worker
context. The same raw counter used by the native callback has 10 ms units.
Hash-bound literals for initialization at `0x09200ff0` and the worker at
`0x09201198` have both a behavior-preserving no-op baseline and selected
stage-0 wrappers at `0x082d97ac` and `0x082d96a8`. A third wrapper at
`0x082d9680` covers USB recognition. The complete 382-byte stage 0 validates
and dispatches a persistent MFD1 core from fixed RAM. Stage 1 provides the
stable loader, service table, registrations, callback interlock, and
replacement lifecycle. The separate 5120-byte MFM1 parameter module loads and
validates MFDP, copies CAN frames, decodes grouped scalar descriptors, applies
invalid and timeout policies, publishes HMI values, and supports bounded
inactive-slot MFDP adoption through console events 4 and 5.

The host model and exact Ghidra p-code execution verify per-field DLC handling, invalid policies,
unchanged-frame freshness, timeout and tick wrap, interrupted mailbox copies,
latest-value overruns, scalar HMI publication, and the 17-target capacity
boundary. The current 5120-byte parameter module also implements events 6
through 9 for active-module-owned MFM1 replacement through unchanged stage 1.
Its Ghidra and independent QEMU reports cover all 2053 instruction addresses
and both outcomes of all 258 conditional branches. Adding a helper call with
the existing MFD callback is not sufficient
because that callback accepts only the compiled 12 IDs. Live handle occupancy,
live worst-case system-partition headroom after the fixed 4096-byte reservation,
stage-1 and dynamic-module code, compiler ordering, aligned 32-bit atomicity,
execution budget, fixed-RAM execution, and installed instruction tests remain
required proofs.

Extensibility is evaluated in increasing order of modification risk:

1. Feed a verified final encoding into an existing content slot.
2. Rebind an existing unused or unavailable metric to another decoded signal.
3. Add a decoder for a new CAN ID while reusing an existing metric and gauge.
4. Add a metric ID, history storage, formatting, limits, and gauge binding.
5. Add a new gauge or page with its own resources and selection behavior.

For each level, the analysis must identify table capacity, enum bounds, message
contracts, resource lookup rules, persistence format, and every modified call
path. No binary patch is eligible for hardware use without exact original
bytes, output hashes, automated negative tests, and boundary coverage.

## 4. Nismo functionality

The compiled control is bound to a sheet, button, text resource, render
callback, toggle callback, and answer handler. Software event `0x1137` opens it
only on translated scene `8`, directly named by a diagnostic as the Gear
Position page. Debug path `mfd 2 6` emits that event.

Nismo mode at `0x0a171c44` and `LapLogSw` at `0x0a171c40` are distinct
zero-initialized states. Message `0x119e` saves both fields, the restore path
writes both through verified setters, and Nismo OFF forces `LapLogSw` to zero.
The only main Nismo-state consumer outside UI and persistence enables
`MFD_ID_BUTTON_FOOTER_MENU_BTN` on translated scene `10`, identified with high
confidence as Time Logger. The footer menu is wired to the `LapLogSw` toggle.
The invoked framework operations are independently identified as the
`Activity` and `AutoSleepMode` setters.

Message `0x1195` is `LAP_START`. `data[1]` requests optional detailed logging
when `LapLogSw` is enabled and the HMI readiness status is clear. The HDLMFD
handler applies an additional `0x05f0` mask before entering the detailed
initializer. Ordinary lap timing is independent. Ordinary files use
`/USER/MFD/TIME`; detailed files use `/MFD/TLOG` and a comma-separated record
format.

The remaining Nismo work is:

- verify visibility, USB/HDD media transitions, persistence, reset, and rollback
  in a software-equivalent harness and then a controlled bench test (the static
  contracts for all 22 status bits of `0x0920ee48`, the exact `0x05f0` mask and
  `0x091e6e38` reducer, `OBJ_DriveInfo` `RecogSts`/`ObstSts`/`MediaType`
  `8 = USB`, Time Logger UI bindings `0x1fd4`/`0x2048..0x204a`/`0x2171`/
  `0x2179..0x217b`, isolated `/MFD/TLOG` write-error recovery on `IOM_Stg`
  `devNo = 7` `/x`, and 124-byte `/USER/MFD/MTR/MTRINFO.dat` persistence are
  verified in [`app-mfd-nismo-laplog-contracts.md`](app-mfd-nismo-laplog-contracts.md)).

## 5. Update without direct HDD access

The normal delivery channel is established. Official Infiniti bulletin
`ITB12-054b` applies to navigation-equipped V36 variants and loads boot,
program, and language data from the in-dash DVD drive. The disc ejects
automatically, may be requested for a second pass, and the navigation system
restarts after completion.

The exact installed APP contains `SYS_prgrd`, `PLD_Mgr`, and `PLD_Exe` task
records. Two reviewed probes require `/ZZPROG/X2J/ZZATTRIB.DAT` and
`/ZZPROG/X2J/APP`. The state machine names APP, DSP, language, boot, skin,
splash, configuration, and peripheral stages. Active, backup, and temporary
names plus `LOADING.DAT` establish staged update machinery.

The exact main, `FLASH`, and `NAVI` mode tables recover all six component
schedules. Ordinary PLD mode `0` expands to before-processing, skin, BOT,
splash, APP through configuration, after-processing, and language. Cross-family
mode `2` uses the same component set but places APP through configuration before
skin, BOT, and splash. Modes `1`, `3`, `4`, and `5` select reduced
ECU/peripheral, BOT/splash plus ECU/peripheral, ECU with ECU-after, and
splash-only schedules. Sixteen hash-bound state tables classify all component
handlers. The shared APP/DSP/XTP source probe makes APP mandatory in full modes
`0` and `2`, while absent DSP and XTP take a journaled `SKIP` path. Absent skin,
BOT, splash, ECU, audio, equalizer, radio, display, DTV, sub-CPU,
configuration, and language sources also take result-8 `SKIP` paths in every
mode that selects them. Splash-only mode `5` instead converts result `8` to
`ERROR`. ECU maps a distinct no-medium failure to result `1` and terminates all
five ECU-bearing modes. `LOAD_MODE`, `BEFORE`, `ECU_AFTER`, and `AFTER` are
non-source control machines.

Two exact European program discs establish the outer package format. Both are
runtime-readable ISO 9660 filesystems without an El Torito boot record. Their
root `MMAIN001.DAT` is accepted by the installed APP's exact `XANAVI` user-field
validator. The installed APP contains two metadata readers, a ten-selector
field decoder, and fixed reads of `0x195` and `0x380` bytes.

Normal versus magic loading is recovered as a later BOT-family decision. The
selector reads exactly three bytes at offset `0x110dc` from the installed flash
BOT and candidate BOT. Equal family bytes select mode 0; different family bytes
select mode 2 and the preparation handler at `0x082dba04`. That handler uses
the candidate BOT family buffer to request the family root followed by APP,
DSP, and XTP directories through storage selector 1. An X2E candidate yields
`/X2E`, `/X2E/APP`, `/X2E/DSP`, and `/X2E/XTP`. All six acquired BOT images
carry their `X1E`, `X2E`, or `X3E` directory family at that exact offset. The
handler ignores all four directory-creation results and performs no direct
payload transfer. This mechanism does not replace the earlier `/ZZPROG/X2J`
directory selection and is not the documented APP release comparison.

The exact APP, DSP, and XTP source bridge keeps those domains separate. The
ordinary operator request supplies DVD object 6, `/ZZPROG/X2J`, and the
selected APP directory record. APP copies the selected record path verbatim;
DSP and XTP enumerate the first ordinary file below the matching X2J wrapper
directory. The shared copy handler writes through storage selector 1 to the
candidate-family `*.TMP` path. For an X2E BOT the three destinations are
`/X2E/APP/APP.TMP`, `/X2E/DSP/DSP.TMP`, and `/X2E/XTP/XTP.TMP`.

The mode-2 FLASH bridge is exact for SKIN, BOT, and SPLASH. SKIN recursively
copies `/ZZPROG/X2J/SKIN` to candidate `SKIN_TMP` and promotes it to candidate
`SKIN`. BOT resolves the first ordinary file below `/ZZPROG/X2J/BOT`, copies
it to candidate `BOT/BOT.BIN`, validates it, and enters the BOT state machine.
SPLASH deliberately differs: selector `0x20` builds an installed-family
`SKIN/SPLASH/TYPE<n>` directory on storage selector 1 and resolves its first
ordinary file. The same cross-family pass therefore stages candidate SKIN and
BOT data while reading SPLASH from the installed-family tree.

The post-restart startup consumer is exact and family-bound. The owned APP and
all six acquired European APP images contain byte-identical reviewed code for
the early dispatcher, BOOT payload loader, BOOT directory scanner, SPLASH
loader, and `PUD_PromUSBLoader` handler. Each image compiles
`/dev1/{running_app_family}/BOT/` and
`/dev1/{running_app_family}/SKIN/SPLASH/`. Once a candidate-family APP executes
with boot mode 1, system execution mode 2, and the runtime predicate set to 1,
it consumes the candidate BOT and SPLASH staging.

Only one of those conditions follows from the restart itself. Execution mode 2
comes from a link-time address probe inside the mode resolver. The runtime
predicate reads a persistent SRAM system-block byte at offset `0xcc` or a
backup region word at `0xa8001000`, and no reachable code in the exact APP
image writes them. Boot mode has a single external origin, so automatic entry
after a package restart is rejected and no second package pass is established.

The boot-mode module is shared object code. The owned APP and all six acquired
BOT images link the byte-identical getter, setter, and register decoder at
address delta `0x082a0e48`, and the byte-identical system initializer at delta
`0x082a0b58`. The initializer calls the decoder first. The decoder reads 16-bit
register `0xb80f0022` once per start, inverts it, keeps mask `0x38`, and maps
the eight selector values to modes 1 to 8; mode 1 requires selector `0x00`.
Each program latches the result in its own word behind its own one-shot guard:
APP at `0x09f74810`, loader at `0x13c2250c`. No acquired loader image contains
an aligned word equal to any APP boot-mode address. The APP setter has no
reference, and the loader setter has exactly one: debug console command 20,
`SYS Run dummy message(for boot).`, which writes the loader-private word. The
loader consumes its own mode for source selection, resolving `/x/{family}/SKIN`
for mode 5 and `/dev1/{family}/SKIN` otherwise, and no reviewed loader path
tests mode 1.

The loader writes both predicate locations. All six acquired BOT images contain
the predicate reader, predicate writer, backup-region registrar, backup-region
lookup, and SRAM system-block binder as bytes identical to their APP
counterparts at a single address delta of `0x082a0d14`. BOT calls the writer
with the set value at `0x00031d04` after the SKIN stage and at `0x00031db8`
after the BOT copy inside USB component loader `0x00031bc4`, and with the clear
value at `0x000329a6` on reset path `0x00032994`. It also stamps the `v114`
SRAM system block and registers the backup window `0xa8001000` to `0xa800107f`.

Those three sites are the complete reference set. Each acquired loader holds the
writer address in exactly two aligned words, resolves them through exactly three
32-bit pool loads into `r1`, follows every load with an indirect call, and
contains no direct branch within SH-4 displacement reach. Both set-value sites
belong to USB component staging, so no acquired European loader sets the
predicate outside that path. The open part is the target: no `X2J` BOT image is
acquired.

The APP and DSP checksum is executable and verified. It accumulates
little-endian 32-bit words with end-around carry, excludes the final word, and
accepts when the final stored word makes an ordinary 32-bit sum of zero. Both
complete installed files satisfy the contract.

Both package attribute handlers require at least 8 callback bytes. Every
acquired family uses an exact eight-byte all-zero `ZZATTRIB.DAT`, so the
minimum callback size is the complete sample file and its first word is zero.
The primary handler stores that word; the alternate handler stores `0x3030`.
The primary handler belongs to normal state 3. The alternate handler belongs
only to state 20 `SAFE_FILE_READING`, reads no payload field, and synthesizes
`0x3030` as a recovery-route marker. After a nonempty primary APP scan, values
0 and 1 sort records by descending `ver_text`; other values preserve scan
order. Bytes 2..7 are not read by either callback and remain opaque zero bytes
for package construction.

All six family branches carry byte-identical peripheral payloads: sub-CPU
version `19`, DVD mechanism version `000243`, and Bluetooth firmware `E0450`.
The checked analyzer validates exact whole-file and segment hashes, the common
one-segment geometry for sub-CPU and DVD mechanism, the BTFW two-record table,
zero-only gaps, and the trailing big-endian checksums. The reviewed BTFW APP
reader requires two records, probes the two compiled names, and selects the
motor record's little-endian source offset and size. These observations bind
the package format, not X2J target compatibility.

DVD_MEC and BTFW execute outside the eight PLD peripheral descriptors. Two
exact background records select path IDs `0x1c` and `0x1d`; their common
producer sends package message `0x006d` with mode `0`. MGR_BT initialization
directly registers its runtime control as record `1`. The exact registration
caller for DVD record `0` is not identified, but its record role, producer,
receiver, and complete downstream state path are exact.

IOM translates the DVD package message to raw event `0x100c`, state-1 event
`12`, enters state `32`, and opens the DVD_MEC source after mechanism status
`D002`. A successful write dispatch enters state `35`; mechanism status `D008`
then selects event `14`, arms the shared completion flag, and reaches
`SYS_Load_endEcu(0, 0)`. MGR_BT translates package message `0x006d` to internal
message `0x04c7`, event `22`, when its branch predicate is nonzero. Predicate
zero skips a standard-mode update and reports success. The predicate's
physical meaning and live result remain unresolved.

The APP scan reads `0x1c0` bytes from candidate file offset `0x100` and
populates at most 20 records of `0x94` bytes. Each record contains full path
`fpass`, APP family `cond1` from file offset `0x110`, APP release `ver_text`
from file offset `0x160`, and the final checksum word `sum`. All six exact APP
images reproduce their independently parsed values through this projection.
Records are sorted by `ver_text` in descending byte order. The loader compares
the selected release with installed `X2J92044` in state
`LOADING_START_WAIT`, but all three reviewed HMI consumers reject only an
invalid comparison. Candidate-newer, installed-newer, and equal results all
remain selectable, so the documented same-or-higher rule is enforced by the
operator. The APP, DSP, and XTP updater executes an exact eight-step file
sequence: candidate is checksum-validated in temporary storage, promoted
through backup to active, the previous active is removed from temporary, and
active is copied back to backup. Normal completion leaves two candidate copies
and no previous-release rollback copy. The 92-byte `/LOADING.DAT` schema stores
family and component status words but no per-rename checkpoint. All six
acquired European BOT images use byte-identical APP selection and normalization
code with priority `APP.BIN`, `APP.TMP`, then `APP.BAK`. Applying this rule to
the eight staging steps places the candidate commit point after handler 4;
earlier interruptions select and normalize the installed APP, while later
interruptions select and normalize the candidate.

The owned APP completion path is conditional. `PLD_Mgr` sends HMI event `0x68`;
HMI acknowledges through `SYS_Load` message `0x007d/1`, and a 5,000 ms
`0x00a0/0x14` timer reaches the same branch if the acknowledgement is absent.
Modes 2 through 4 request reboot only at selected component index 0. Modes 6
through 10 enter `UPLOAD_COMP_WAIT`, where `0x007d/6` requests reboot. The
request writes `BOOT` to `0xb5ffff84` and sends type `0x0064` to `SYS_ctrl`.
SYS_ctrl high-state 4 maps low-state 3, event 6 to `0x082cc124`. Its direct
fallback and group-3 acknowledgement and timeout branches converge on
finalizer `0x082ca880`, reset wrapper `0x0820bd1c`, and low-level call target
`0xa0000030`. The P2 target resolves to physical BOT offset `0x30`.

All six European BOT images contain the same marker consumer and a
byte-identical restart vector at file offset `0x30`. The vector transfers the
same offset into the conditional A018 image and the A001 image. Their internal
reset wrapper and primitive at `0x32b98` form a separate path and are not the
target of the APP call.

The ordinary operator route starts in SYS_Load state 1 with mode `1`, accepts
DVD media event `0x07d0/1` with payload value `2`, and selects source object
`6`. HMI action `4` advances the candidate through backup and preprocessing to
the state-12 `0x00c8` request. `PLD_Mgr` maps SYS_Load mode `1` to internal load
mode `0`. The separate `0x00a5` recovery classifier writes SYS_Load mode `0`
only for its `/LOADING.DAT` recovery result. Normal mode `1` remains in state 14
after successful load and uses event 1 as its separate completion edge. With
DVD source object `6`, media payload `0x20` calls `IOM_Dsp_ejectDisc`, and
payload `0x10` calls the common reboot requester. The result handler also
requests eject directly for synthetic SAFE recovery marker `0x3030` and DVD
source object 6. The all-zero European attributes remain on the normal callback
path and do not produce this marker. Target `X2J` BOT behavior at offset `0x30`,
the exact X2J eject notification sequence, package descriptor contents, and
target-selection fields remain unresolved.

`pldck` maps DVD to internal object 6 and legacy CF to object 5, but operation
ID 1 is limited to BOOT comparison. The PLD object resolver maps objects 6, 5,
and 1 to DataVol slots 0, 1, and 2. Native USB is a separate DataVol slot 3,
requested by both `USB_MgrObj_init` and the independent MUM media map. The USB
mass-storage stack also names `USB2_mscd`, `catFsUsbMount2`, and
`catFsUsbVolumeMount`. Its application-facing namespace is `/x`; the separate
`/usb` string is a lower-level mount-table device-name prefix. USB Manager
publishes recognition status `2` after a successful scan, `1` on scan failure,
and `0x10` on removal. A stock consumer accepts status bit `2` and media type
`8` or `9`.

Stock function `0x089da0a8` constructs and checks
`/x/UsbDebugStart.ivanaX` with `stat` before normal recognition publication.
The present branch starts a dedicated debug mode, creates a binary semaphore,
and waits with timeout `-1`. The debug chain creates a USB CDC TTY at
`/tyCo/usb`, redirects global standard descriptors and logging to it, and
therefore binds the common `xanavi>` registry to the USB transport. Command
`usbrb` provides a conditional path to the verified full-system reboot
requester. The reviewed APP has no return from this function mode to `/x`
recognition without reboot, so CDC is a separate session from filesystem
input.

The complete common registry contains 254 executable commands and is
hash-bound through its `btm` terminator. Registered commands `m`, `d`, and
`call` provide unchecked sequential RAM write, memory display, and indirect
function call primitives. The parser accepts up to 12 numeric words; `call`
passes ten of them to its target. The `fcopy` entry is only a disabled boot
stub. CDC can therefore carry generated RAM transcripts and invoke a bounded
project entry, but it is not itself a safe loader. It lacks target policy,
artifact framing, checksum enforcement, allocation ownership, atomic
publication, and automatic executable cache synchronization.

The normal source classifier recognizes only objects 1 and 6, and all 14
reviewed source-state transitions select 1, 6, or sentinel 7. The PLD object
resolver has no USB slot-3 entry. The recovered stock full-package state
machine therefore has no USB source. The owned target has no user-accessible
CF slot, and legacy object 5 is not treated as an alias for USB.

The startup routine named `PUD_PromUSBLoader` consumes the running-family BOT
and SPLASH staging trees, logs HDD-to-FLASH programming, deletes the BOOT
staging tree, and does not load `APP.BIN`. USB terminology in its compiled name
does not establish direct external USB access. No stock nonpersistent APP
reload path is recovered.

DVD therefore remains the release, recovery, and one-time bootstrap channel.
Frequent code and parameter iteration uses a two-level bootstrap instead of
reinstalling APP. Stage 0 reads `/x/MFD1` from native USB slot 3 into a fixed
1408-byte buffer, rejects byte 1408 as an oversize sentinel, validates size and
CRC-32, rechecks media state, performs cache synchronization, and publishes a
persistent stage-1 entry after its first initialization call. The 1394-byte
stage 1 is assembled and hash-bound. It validates and replaces larger MFM1
dynamic modules, retains stable CAN callbacks and handles, and performs
replacement from the MFD worker after callback quiescence. The exact parameter
module loads `/x/V36MFD/mfd-parameters.app.bin` through the existing 709-byte
MFDP sentinel contract. Its exact 5120-byte code has complete Ghidra p-code
address and conditional-outcome coverage. Independent QEMU evidence has exact
current-code scenario parity and complete instruction-address and branch-
outcome coverage. The same code
can query the inactive fixed slot, validate a console-staged MFDP, and commit
it only from the 20 ms worker.

The exact open, read, and close ABI, a stock zero-result EOF loop, the stock
incremental CRC-32 ABI, and the shared USB Manager warning-writer seam are
hash-bound. The stage-0 source, assembled bytes, three hooks, fixed RAM
reservation, candidate output, and checksum are exact. The MFDP host model
covers failure fallback, media removal, ready-edge retry, pending-generation
staging, and worker-owned activation. A separate persistent PLD transport
experiment requires object-5 slot redirection from 1 to 3, source-classifier
acceptance, and a controlled state transition.

The selected rapid-development direction is a response-paced CDC RAM session,
not a second filesystem path. `app_console_ram_transport.py` implements the
generic exact little-endian transcript and replay. The MFDP-specific
`app_console_response_session.py` parses exact fragmented responses, verifies
the active immutable MFM1 bytes, obtains the inactive slot through event 4,
confirms every interactive write prompt, checks stock CRC-32, commits event 5,
and polls the worker-owned switch. It performs no serial I/O. Direct writes to
control publication words are not part of the design.

The MFDP-specific state model assigns staging to the 712-byte slot opposite
the active descriptor. Exact module events 4 and 5 preserve the active table
until a worker-owned switch. The contract is documented in
`app-mfd-console-adoption.md`, and the complete
offline host session is documented in
`app-console-response-session.md`.

The separate MFM1 code-reload model keeps fixed stage 1 unchanged because its
payload has one byte of headroom. The active MFM1 owns one 65536-byte candidate,
prepares it from the current fixed MFDP, and transfers it through the existing
stage-1 pending protocol while holding `callback_inflight` as an active-code
lifetime lease. The model covers worker interleaving, interrupted return,
cancellation, deactivation cleanup, and stage-1 activation failures. Events 6
through 9 and event-3 cleanup are assembled with complete Ghidra p-code
and independent QEMU coverage. The contract is documented in
`app-mfd-module-console-adoption.md`.
The response-paced offline driver implements event-6 allocation, bounded
writes, target CRC verification, event 7, stock control-identity polling,
post-switch candidate authentication, and event-8 cancellation without direct
control writes. It is documented in
`app-console-module-response-session.md`.

The next update work is:

- obtain or read the target `X2J` BOT and an exact X2J update package, then
  verify the BOT vector, mode-1 DVD notification sequence, dedicated DVD and
  BTFW payload identities, unit gates, and version policies;
- preserve the exact all-zero `ZZATTRIB.DAT` baseline and retain `0x3030` as a
  separate synthetic SAFE recovery marker;
- retain the checked source-absence matrix, control-only component
  classification, exact peripheral path and container validation, and ECU
  no-medium failure. Bind the remaining component unit gates and version
  policies to an exact `X2J` package before constructing a candidate;
- resolve the DVD background record-0 registration caller and the physical
  meaning of the MGR_BT package predicate only when target execution or harness
  construction depends on them;
- retain complete QEMU scenario, instruction-address, and conditional-outcome
  coverage for all three artifacts, then prove fixed and allocated RAM target
  execution;
- verify shared-word ordering, callback serialization, live manager capacity,
  heap headroom, and timing budgets;
- measure real CDC enumeration, echo, line endings, prompt latency, interleaved
  output, and disconnect behavior; then add a serial-device adapter around the
  checked response state machine and preserve a duplicate-media transcript;
- preserve both checked response-paced state machines while measuring real CDC
  behavior and adding a separately reviewed serial adapter. Fixed stage 1
  remains unchanged, and the stage-1 registration set remains immutable for
  one boot;
- verify whether a normal mass-storage load can be followed by marker-selected
  CDC in the same boot without changing active module lifetime;
- evaluate a patched object-5-to-USB package entry as a separate persistent
  transport.

No update package is executed and no physical medium is written until the
exact target operation is separately approved.

## 6. Firmware inventory and English localization

The compatibility matrix starts with exact owned `X2J92044`. Official Nissan
documentation supplies North American English control versions `X1U62025` and
`X2U22025`. Official Infiniti documentation identifies the later
`NTB12-070/ITB12-054` V36 reprogramming disc but does not print its resulting
program version.

Secondary reports add `X1UC2003`, unknown-source `X1UC2007`, European
`X1E72002`, `X2EC2001`, `X3E52005`, and `X3E82004`, Russian `XRU32008`, and a
Japanese `X2J92042` to `X2J92044` timeline. Two local European images provide
exact `X1EG2001`, `X1EH2001`, `X2EC2001`, `X2ED2001`, `X3E52005`, and
`X3E82004` APP bytes and complete package inventories. Their upstream chain of
custody remains unverified. The current HERE page says the 2010 G Coupe map
update is discontinued, but that does not prove that every service
reprogramming disc is unavailable.

The installed APP asks specifically for the `X2J` package family, which neither
exact European image contains. Its language handler compares eight bytes and
treats `*` in APP pattern `00000.**` as a wildcard. Installed `LANGVER.DAT`
value `00000.23` and European value `00000.54` both pass. This check does not
establish cross-destination compatibility or English completeness.

The separate BOT selector contains a cross-family magic mode, but it is reached
only after package selection. A constructed `X2J` package could therefore
present a different BOT family to this comparison. The resulting mode-2
component order is exact: full `NAVI` programming precedes `FLASH`. Its exact
preparation handler creates the candidate-family root plus APP, DSP, and XTP
directories. The outer package gate remains X2J. APP, DSP, XTP, SKIN, BOT, and
same-pass SPLASH source routing is exact. Candidate destinations use the
candidate family, while same-pass SPLASH selection uses the installed family.
The candidate APP has an exact conditional startup consumer for its staged BOT
and SPLASH trees. Its entry predicate is written by loader code on the USB
staging path. Target loader behavior, component compatibility,
directory-failure behavior, and target-X2J rollback must still be resolved
before treating that path as a safe conversion mechanism.

The exact European language trees are byte-identical and contain nine regional
voice directories. Their APPs contain direct language-selection and English
unit strings absent from the Japanese APP. The European DSP is byte-identical
to the owned DSP. These results concentrate localization work on APP, BOT,
skin, family selection, and resource integration rather than DSP replacement.

Localization analysis separates language resources from executable and model
configuration changes. A newer version or an English resource set is not
assumed compatible from filenames or version strings alone.

The localization decision tree keeps three candidates separate: an X2J-based
English resource and UI port, a European APP transplant that preserves X2J
BOOT and configuration plus the byte-identical DSP, and a complete European
family conversion. The X2J-based port is primary. The APP transplant remains
an offline compatibility experiment, and the complete conversion requires the
full package and rollback model before hardware evaluation.

The next firmware work is:

- locate exact `X2J`, `X1U`, or `X2U` update bytes with traceable provenance
  (the `X2J92044` vs European `X2ED2001`/`X2EC2001` resource, `SKIN/` RCL,
  embedded `FDL Font`, `0x08adce70` word-wrap codec gate, `11` regional metric
  unit slots, and Option B OS-task/source/tuner hardware diffs are closed
  statically in [`app-localization-comparison.md`](app-localization-comparison.md)
  and [`app-localization-bot-contracts.md`](app-localization-bot-contracts.md));
- identify which candidate is the latest verified member of each hardware and
  destination family rather than comparing version strings globally;
- bench-verify the statically verified pure-data Option A localization patch
  and its disjoint `stage-0` + `4 KiB` RAM reservation composite
  ([`app-localization-option-a-patch.md`](app-localization-option-a-patch.md):
  `5,332` verified slots, `11` preserved regional metric units, `287` excluded
  misaligned VR NULL-index slots, `242` word-boundary `\r` pre-wrapped
  multi-line slots, zero code patches, `530,708` B minimum span separation
  from `stage-0`) on duplicate media.

## Tooling boundary

Ghidra headless analysis is used for SH-4 function recovery, decompilation, and
focused control-flow inspection. The durable conclusions remain independently
checked by hash-bound Python verifiers.

A separate project-scoped Memgraph projection is reproducible from the exact
APP and BOT identities, deterministic Ghidra program/function/call/xref exports,
and compact reviewed sources under `defs/` (locked in
`defs/projection-locks.toml`). The projection covers MFD availability gates,
all 12 CAN registrations and 44 decoded signals, 22 HMI/Getval metrics, 31-slot
HMI and Input Value safety contracts, SCPU `0x64` CAN loss, exhaustive
`MGR_CAN` occupancy, 9-block `OSM_prom` persistence, `VehicleType` tails,
complete Nismo/LapLog status word and `MTRINFO.dat`/`TLOG` contracts, UI
localization, embedded `FDL Font` metrics, word-wrap codec gate, compile-time
tuner band limits, `BOT0001` 4-region dual-bank + `OPNG` flasher, `/LOADING.DAT`
lifecycle, PLD component 9 `ECU_PROG` staging, `CNFTBL`/`SYS_CNF`, SRAM layout,
update tasks, peripheral updates, restart handoff, SH-4 cache coherence,
SCIF-ISR `MGR_CAN` callback execution, `ZZATTRIB.DAT` exhaustion, the
`x2e-bot-x2ed0001` service console, and `BOT0001` APP-loader integrity.

The graph is a query index rather than a semantic authority. Reviewed claims
remain in CSV/TOML or narrow specifications and retain exact site, region,
report-pointer, dependency, and confidence provenance. Complete execution
matrices remain verification artifacts and are not expanded into graph nodes.
