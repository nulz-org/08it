# Native update path without HDD access

## Result

The 08IT platform has a supported program-update path through the in-dash
optical drive. Direct HDD access is not required to deliver a native update.
The installed `X2J92044` application contains the corresponding disc-metadata
reader, package probe, program-loader tasks, staged file names, progress
journal, checksum routine, and separate language stage. Two exact European
program discs confirm the outer ISO and component layout used by this path.

This result identifies a delivery mechanism, not an installable modified
package. The acquired discs omit the `X2J` family selected by the owned unit.
Target-X2J BOT behavior, exact package construction rules, and
cross-destination compatibility must be resolved before creating any disc.

## Evidence identity

The local analysis is bound to `X2J/APP/APP.BIN` with SHA-256
`b5c3613aa2a06a81a447097b11d0b39af3c20291c1b471f34e9c23b9732504a6`.
The deterministic verifier also checks the installed APP and DSP backups and
`LANGVER.DAT` against the HDD1 manifest:

```sh
python3 tools/app_update_path.py work/hdd1-root/X2J/APP/APP.BIN \
  --manifest refs/mk4050gac-hdd1-manifest.json \
  --output refs/app-update-path-evidence.json
```

The verifier checks 282 exact SH-4 regions, three task records, 21 package
metadata literals, ten program-disc literals, 70 transport literals, 25
DriveInfo literals, three USB state tables, two DVD DriveInfo tables, 14
package-device transition call sites, 30 dedicated peripheral-update literals,
the language dispatch slot, package paths, loader states, staging names,
completion and restart handoff, version bytes, and the executable checksum
model. It does not execute an update or
write media.

## Official optical-update procedure

Infiniti bulletin
[`ITB12-054b`](https://static.nhtsa.gov/odi/tsbs/2016/SB-10091569-2280.pdf)
applies to navigation-equipped 2010-2013 V36, CV36, and HV36 vehicles. It
directs a technician to insert the `NTB12-070/ITB12-054` reprogramming DVD into
the in-dash drive. The documented first pass explicitly shows boot data,
program data, and language data stages. The DVD ejects automatically, may be
requested a second time, and the navigation system restarts at completion.

Nissan bulletin
[`NTB11-073`](https://static.nhtsa.gov/odi/tsbs/2013/SB-10040508-8156.pdf)
documents the same automatic program-loading, eject, and restart behavior for
another 08IT-era North American set. It names resulting program versions
`X2U22025` and `X1U62025`. These versions are useful control samples but do not
authorize either branch for the owned Japanese unit.

The official procedures establish DVD as a normal full-program delivery
channel. They do not expose the on-disc package format or permit a regional
conversion.

## Exact program-disc samples

Two hash-identified samples fill that format gap:

| ISO | SHA-256 | Families and APP versions |
|---|---|---|
| `Nissan_Loading.iso` | `a9e9e283fcffc32d8a304744833e9d81faacc189d2f2c18e0a6839b7bee279f4` | `X1E/X1EH2001`, `X2E/X2ED2001`, `X3E/X3E82004` |
| `X2EC2001.ISO` | `f3ed2fc8bf6f29c637b381547c0db432556f2175c34a37318ab57c4aef5cfca1` | `X1E/X1EG2001`, `X2E/X2EC2001`, `X3E/X3E52005` |

Both are ISO 9660 filesystems with `MMAIN001.DAT` and `ZZPROG` at the root.
Neither has an El Torito boot record. The running head-unit application reads
the files; the optical medium is not an independently bootable environment.

The installed APP has two readers for `/MMAIN001.DAT`. Both open it with mode
`6`; one reads `0x195` bytes and the other reads `0x380` bytes. The shared
decoder exposes user, maker, system, format, data version, parts, disc mode,
address type, disc version, and raw volume-data-address fields. The validator
requires the user field to equal `XANAVI` exactly.

The samples carry the same recognized 4,096-byte metadata file. Its key values
are `XANAVI`, `XIC-NAVI01-01`, `FORMAT VERSION X05-00-00`, and `PROGRAM CD-ROM.
V00-02-22`. This establishes disc recognition before family selection; it does
not make a foreign family acceptable.

The complete inventory and cross-image comparison are documented in
[`firmware-package-analysis.md`](firmware-package-analysis.md) and recorded in
[`firmware-package-evidence.json`](../refs/firmware-package-evidence.json).

## Compiled package selection

Two reviewed package probes require both of these paths:

```text
/ZZPROG/X2J/ZZATTRIB.DAT
/ZZPROG/X2J/APP
```

The broader compiled roots `/ZZPROG` and `/ZZPROG/X2J` are also present. The
running Japanese application therefore selects the `X2J` family before it can
inspect an application payload. An English `X1U`, `X2U`, or `X1E` directory is
not a direct substitute for the directory requested by this loader.

This directory selection and the later BOT-family comparison are separate.
The loader can recognize a different BOT family after a package has already
passed through the selected `X2J` branch. That capability does not make the
unmodified European discs selectable because they still omit `ZZPROG/X2J`.

## Removable-media and BOOT paths

The registered `pldck` command maps command device 1 to internal object 6 and
labels it DVD. Command device 2 maps to internal object 5 and labels it CF.
The only accepted operation ID is 1, described by the compiled help as
`compare BOOT area`. Its list and selected-program handlers enumerate or
compare BOOT candidates. They do not enter the full-package state machine.

The PLD resolver at `0x082e2444` obtains all three objects from the common
DataVol getter at `0x083a467c`. That getter bounds the slot number to `0..3`
and reaches the runtime object table at `0x0a884b78` through lookup routine
`0x083a4ca0`.

| Internal object | DataVol slot | Established meaning |
|---:|---:|---|
| 6 | 0 | DVD |
| 5 | 1 | Legacy CF |
| 1 | 2 | HDD |

USB uses the fourth DataVol entry and is distinct from legacy CF:

| Consumer | DataVol slot | Direct identifying evidence |
|---|---:|---|
| PLD object 5 | 1 | Selector instruction at `0x082e2472` is `mov #1,r9` (`0xe901`) |
| MUM DVD object | 0 | DVD error path immediately follows its slot-0 request |
| MUM USB object | 3 | USB error path immediately follows its slot-3 request |
| MUM HDD object | 2 | HDD error path immediately follows its slot-2 request |
| USB manager | 3 | `USB_MgrObj_init` requests slot 3 before its named failure path |

The USB manager initializes through `0x089d9280` and obtains its DataVol object
through `0x089d98cc`. The low-level mass-storage mount routine at `0x084e9580`
uses the compiled task and entry names `USB2_mscd`, `catFsUsbMount2`, and
`catFsUsbVolumeMount`. Its worker at `0x084e9bd4` creates the block device,
checks media, scans supported FAT partitions, mounts a volume, and tracks
`INITIAL`, `MEDIUM_CHECK`, `MOUNTED`, `MOUNT_FAIL`, and `DELETE_WAIT` states.
The MUM call site that names USB belongs to navigation map update; it
establishes the common media-slot mapping but not program package acceptance.
No navigation map content is inspected.

The normal package-source state is stored at `0x0a6825ec`. Its classifier at
`0x082d2458` recognizes object 6 directly and conditionally classifies object
1. Object 5 returns the unrecognized result. Fourteen reviewed transition call
sites select only objects 1, 6, and the probe-rejected sentinel 7. No reviewed
transition selects object 5.

Stock `X2J92044` has no PLD object mapped to USB slot 3 and exposes no recovered
USB full-package transition. The package probe itself rejects only object 7,
but the object resolver, source classifier, and state transitions prevent USB
from reaching that probe as a normal source. The owned target has no
user-accessible CF slot; legacy object 5 is not an alias for its USB port.

The narrowest candidate for adapting the persistent PLD installer has three
required parts:

1. Redirect object 5 at `0x082e2472` from `mov #1,r9` (`0xe901`) to
   `mov #3,r9` (`0xe903`) so it resolves the native USB DataVol object.
2. Make the package-source classifier accept object 5 with the intended source
   class.
3. Add a controlled transition that selects object 5 under an explicit update
   condition.

The instruction substitution is a candidate seam, not a usable binary patch.
It has no output image, runtime test, state-machine proof, or hardware approval.
Changing the state word or the DataVol selector alone is insufficient.

The other apparent removable-media candidate is a startup routine compiled
with the name `PUD_PromUSBLoader`. Its entry is gated by boot mode 1, system
execution mode 2, and a persistent runtime predicate equal to 1 that no
reachable code in the exact APP image writes and that the acquired European
loaders write during USB component staging. In the owned X2J APP the routine
opens these paths:

```text
/dev1/X2J/BOT/
/dev1/X2J/SKIN/SPLASH/
```

The BOOT loader accepts at most `0x400000` bytes, logs `HDD to FLASH`, performs
a persistent FLASH operation, and calls `deltree` on the opened BOOT staging
directory after the scan. The function also reports erase, program-write, and
completion-record write failures. It does not open, load, or execute
`APP.BIN`.

All six acquired European APP images contain the same five reviewed code
regions byte-for-byte at relocated addresses. Their source strings substitute
the matching compiled family:

```text
/dev1/{running_app_family}/BOT/
/dev1/{running_app_family}/SKIN/SPLASH/
```

This establishes a candidate-family consumer after a European APP begins
execution. The restart path does not make all three entry conditions true:
boot mode 1 comes only from the external mode register at APP start.

The compiled function name and one comparison message use USB terminology,
but the input at this stage is a `/dev1` staging tree in the running APP's
family namespace. Static evidence does not establish direct access to an
external USB medium. This path is a persistent BOOT and splash installer, not
an APP hot-load mechanism.

## Native USB bootstrap contract

The application-facing USB namespace is `/x`. Two independent paths establish
this name:

- `0x084e3ae8` passes a compiled `/x` string to the logical filesystem attach
  routine after the low-level mass-storage worker mounts a volume;
- USB Manager constructs and inspects `/x/CIC`, `/x/USERDATA`, and
  `/x/userdata` paths.

The low-level mount table separately uses `/usb` as a device-name prefix. That
prefix is an implementation detail of the mount layer, not the root that an APP
file loader should hardcode.

DataVol slot 3 is a DriveInfo state object, not a file handle. The bootstrap
readiness sequence is:

1. Call the object getter at `0x083a467c` for slot 3. It returns `0` on success,
   `-1` when the slot object is unavailable, and `-2` for an invalid output
   pointer or slot number.
2. Read recognition status through `0x083a4964` and media type through
   `0x083a4880`. Both reject a null output or unavailable object with `-2`.
3. Require canonical recognition status `2` and media type `8` or `9`. An
   independent stock consumer at `0x08f42cbc` uses the compatible predicate
   `(status & 2) != 0` and accepts only types `8..9`.
4. Only after this gate, access files through the `/x` namespace.

The USB Manager's verified transition tables and callers publish these states:

| Event | Recognition status | Media type | Warning |
|---|---:|---:|---:|
| Successful recognition | `2` | `8` in the normal insert path | `0` |
| Directory or media scan failure | `1` | Unchanged by this failure branch | `2` |
| Removal | `0x10` | `0x0b` | `0` |

Physical insertion alone is therefore insufficient. A file read must wait for
the post-mount recognition state, and a removal or status change during the
read invalidates the complete candidate generation.

Stock APP also contains a direct file-probe precedent. Function `0x089da0a8`
constructs `/x/UsbDebugStart.ivanaX` with `%s/%s` and calls the filesystem
`stat` primitive at `0x0933b0c0`. The insertion handler checks this marker
before normal media recognition. If present, it starts a dedicated USB debug
mode with argument `2`, creates a binary semaphore, and waits with timeout
`-1` instead of publishing the normal recognition-success sequence in that
handler.

The debug mode is a USB CDC console. It initializes the custom-chip USB
function driver, creates `tCdcEvtChk` and `tCdcSigWatch`, installs
`/tyCo/usb`, opens it with flags 2, and redirects process-global stdin,
stdout, stderr, and logging to that descriptor. The common `xanavi>` command
registry is therefore statically bound to the USB TTY. Registered command
`usbrb` options 0 and 1 conditionally reach the verified full-system reboot
requester at `0x082be0e4`.

The complete common registry has 254 executable commands. It includes
interactive memory writer `m`, memory display `d`, and unchecked indirect
function caller `call`. The ordinary parser supplies up to 12 decimal or
`0x`-prefixed values and fills missing arguments with zero. `m` writes
sequential 1-, 2-, or 4-byte values from hexadecimal input, while `call`
passes up to ten arguments to an arbitrary address. Neither command validates
its target, and `m` does not synchronize caches. The registered `fcopy`
handler is a disabled boot stub that only prints `no support.[for boot]`.
These commands provide a stock RAM control plane, not a checked binary or
filesystem transfer protocol.

The reviewed APP path does not clear the USB debug state, release the USB
Manager's infinite marker wait, or resume `/x` recognition. CDC and USB
mass-storage access are separate sessions, with reboot as the verified exit
from CDC. The marker must not be reused as a project payload or reload signal.
The exact transport, command, and lifecycle evidence is recorded in
[`app-console-evidence.md`](app-console-evidence.md).

The selected first-level payload is:

```text
/x/MFD1
```

This is a project-defined persistent-core container, not a stock 08IT format.
Its 12-byte header carries `MFD1`, exact total size, and payload CRC-32. The
stage-0 reader owns 1408 fixed bytes, accepts at most 1407 file bytes, and uses
the last byte as an in-buffer oversize sentinel. The exact APP wrappers provide
`open(path, flags, mode)` at
`0x0933f560`, `read(descriptor, buffer, count)` at `0x0933fa40`, and
`close(descriptor)` at `0x0933f940`. A stock DSP reader independently uses
`open(path, 0, 0)` for read access. Stage 0 does not depend on the unresolved
target `stat` structure.

Persistent stage 1 loads the replaceable executable container:

```text
/x/MFDM
```

The project-defined MFM1 format carries position-independent SH-4 code, event
and callback entries, a required MFS1 ABI identity, and an immutable sorted CAN
ID set. Stage 1 reads it into a 65536-byte allocation, uses the last byte as an
oversize sentinel, validates its header and CRC-32 values, synchronizes caches,
and replaces it only from the MFD worker after callback quiescence.

The exact parameter module consumes the declarative payload:

```text
/x/V36MFD/mfd-parameters.app.bin
```

This is the bounded `MFDP` descriptor format version 1. Its maximum size at
the 17-frame and 17-descriptor limit is 708 bytes; its module reader uses byte
709 as an oversize sentinel inside the fixed 712-byte descriptor slot.

Stock line reader `0x0933d1c0` calls the same read wrapper one byte at a time.
It treats `-1` as an error, `1` as one byte, and `0` as termination. Zero-result
EOF is therefore a direct APP observation rather than a host-model assumption.

USB Manager insertion handler `0x089d9920` publishes recognition status `2`
and then calls the warning writer through literal `0x089d9acc` with selector
`3`. The same literal is called with selector `0` on recognition failure. A
Ghidra-assembled stage-0 fixture places a wrapper at `0x082d9680`. It calls the
original writer in both cases, preserves its result, and invokes the bounded
MFD1 loader only for selector `3`. The loader validates size, magic, CRC-32,
and post-read USB eligibility, calls the combined cache synchronization
primitive, and publishes the fixed stage-1 entry last. File access remains in
this filesystem-capable USB Manager context and outside the 20 ms MFD worker.

The host-equivalent model reads one complete candidate into inactive storage,
validates magic, format version, total size, counts, reserved fields, target APP
SHA-256, and table CRC-32, rereads media status, checks registration
compatibility, and stages the validated inactive slot by committing
`pending_generation` last. Missing,
oversized, short, malformed, stale, or CRC-failing input preserves the compiled
default table. Retry occurs only after a fresh ready observation or an explicit
reload request.

Publication uses a two-phase handoff. USB Manager writes the inactive slot and
commits `pending_generation` last. It cannot stage a second candidate while
that value is pending. The 20 ms MFD worker adopts the pending generation only
between descriptor-processing iterations, then uses the selected active slot
for the complete next iteration. USB file I/O remains outside the MFD task.

The active CAN ID set is not hot-swappable in the current model. The verified
manager allocation count only increases and no release path is established, so
an in-session candidate must retain the registered unique ID set. Scaling,
extraction, validity, timeout, policy, and scalar target changes remain
reloadable within that set.

The exact 5120-byte MFM1 implementation performs this bounded input,
validation, callback mailbox publication, grouped scalar decoding, timeout
handling, and value-first HMI publication. Events 4 and 5 additionally expose
the inactive fixed MFDP slot to the stock CDC console, validate the exact fifth
stack argument as candidate size, and publish pending metadata for a
worker-owned switch. Events 6 through 9 implement active-module-owned MFM1
allocation, complete candidate validation, runtime MFDP inheritance,
code-lifetime lease, transfer, and cancellation through unchanged stage 1.
Complete Ghidra p-code address and conditional-outcome coverage is checked for
the current code. Independent QEMU SH7751R execution has exact parity with all
224 current MFM1 scenarios and covers all 2053 instruction addresses and both
outcomes of all 258 conditional branches. Target-equivalent execution remains
required.

`app-mfd-usb-loader.md` records the exact ABI, hook
contract, state model, and tests. The behavior-preserving no-op baseline is
recorded in `app-mfd-bootstrap-patch.md`. The
selected 382-byte stage-0 source, assembly, fixed 4 KiB layout, MFD1 reader,
combined APP fixture, and checksum are recorded in
[`app-mfd-ram-module.md`](app-mfd-ram-module.md). Persistent stage 1, the
MFM1 parameter module, and their Ghidra p-code reports are documented in
[`app-mfd-stage1.md`](app-mfd-stage1.md),
`app-mfd-parameter-module.md`, and
`app-mfd-execution.md`. The explicit descriptor reload
transport is assigned to a generated CDC RAM transcript plus a bounded project
adoption entry. The deterministic host generator and replay verifier are
implemented. MFDP staging is assigned to the slot opposite the active fixed
descriptor. Exact MFM1 events 4 and 5 return that slot, repeat complete MFDP
validation, and publish a pending worker-owned switch. Current-code Ghidra
p-code covers every decoded MFM1 instruction and both outcomes of every
conditional branch. Independent QEMU coverage has exact current-code parity.
Real CDC prompt pacing and target execution remain unverified. The
transport-independent response state machine parses the exact
stock replies, verifies the immutable active MFM1 bytes, stages the inactive
MFDP slot, commits event 5, and polls the worker-owned switch in synthetic
replay. It contains no serial-device backend. MFM1 events 6 through 9 implement
the active-module-owned allocation, authenticated runtime-MFDP prepare entry,
return-lifetime lease, transfer, and cancellation with complete Ghidra p-code
coverage. A separate response-paced state machine implements event-6
allocation, bounded writes, whole-file CRC verification, event 7, stock
control-identity polling, post-switch candidate authentication, and event-8
cancellation. Current-code QEMU coverage is complete. The host-side
format and safety boundary are documented in
[`app-console-ram-transport.md`](app-console-ram-transport.md) and
`app-console-response-session.md`. The MFM1
session is documented in
`app-console-module-response-session.md`.
The inactive-slot event contract is documented in
`app-mfd-console-adoption.md`.
The MFM1 ownership model is documented in
`app-mfd-module-console-adoption.md`.

## Development transport strategy

The verified stock transports have distinct roles:

| Path | Stock scope | Persistence | Development role |
|---|---|---|---|
| DVD object 6 | Full staged package and APP component | Persistent, restart-oriented | Release, recovery, and one-time bootstrap |
| Legacy CF object 5 through `pldck` | BOOT comparison on DataVol slot 1 | No install established | Diagnostics |
| Native USB DataVol slot 3 | Mounted mass storage, `/x` namespace, stock file probe, and map-update access | No APP install established | Input for a custom bootstrap |
| Stock USB CDC marker | Common `xanavi>` console through `/tyCo/usb`, including `m`, `d`, `call`, and `usbrb` | RAM state until reboot; no filesystem persistence | Diagnostics, unchecked RAM staging, checked project entry invocation, and controlled reboot |
| USB through stock PLD loader | No PLD object, classifier case, or transition | Not available in stock APP | Unavailable |
| Object-5-to-USB PLD adaptation | Three candidate code changes | Persistent, restart-oriented | Experimental installer after full verification |
| `PUD_PromUSBLoader` path | Staged BOOT and splash to FLASH | Persistent, staging directory deleted | Unsuitable for APP iteration |
| Checked nonpersistent descriptor reload | Stock RAM primitives plus exact MFM1 events 4 and 5 with complete Ghidra and QEMU coverage | None | Offline response-paced core implemented; requires measured CDC behavior, a serial-device adapter, and duplicate-media target validation |
| Checked nonpersistent MFM1 reload | Active-MFM1-owned 65536-byte candidate, prepare from current MFDP, unchanged stage-1 worker, active-code lifetime lease, and complete Ghidra and QEMU coverage | None | Offline response-paced replacement and cancellation core implemented; requires measured CDC behavior, a serial-device adapter, and duplicate-media target validation |

The target development architecture separates release delivery from iteration:

1. Use one verified X2J DVD package to install or recover a minimal bootstrap.
2. Let stage 0 load the bounded persistent core at `/x/MFD1` after canonical
   slot-3 readiness.
3. Make persistent stage 1 validate and replace a larger dynamic development
   module. The active parameter module then loads and validates
   `/x/V36MFD/mfd-parameters.app.bin`.
4. Use stage-1 USB mass-storage ready events for complete file-based reloads.
   This remains the simple path for MFD1, MFDM, and MFDP files.
5. Use the separate bounded RAM adoption entry for CDC development sessions.
   `app_console_ram_transport.py` generates and replays generic exact `m`
   input. `app_console_response_session.py` performs the complete MFDP-specific
   response-paced query, active-module fingerprint, bounded write, stock CRC-32
   check, event-5 commit, and worker-switch poll. Neither tool performs serial
   I/O. The target entry repeats complete MFDP validation and publishes only
   through the same worker-owned handoff as the file loader.
6. Use the separate MFM1 response state machine for event-6 allocation,
   bounded writes, whole-file CRC verification, event-7 transfer, stock
   control-identity polling, active-candidate authentication, and pre-transfer
   event-8 cancellation. It never calls the original MFM1 after event 7
   succeeds because the worker may have freed that allocation.
7. Treat a mass-storage-to-CDC change within one boot as a hardware experiment.
   Static code proves that the modes are separate and that CDC exits through
   reboot; it does not yet prove host enumeration, session ordering, or active
   module lifetime across USB removal and marker reinsertion.
8. Evaluate object-5-to-USB PLD adaptation separately. It provides a persistent
   package channel only after all three required changes, package verification,
   restart behavior, and rollback are covered by the offline harness.
9. Keep code-bearing APP changes hash-bound and deliver them through the DVD
   recovery path or a completely verified persistent USB package path.
10. Keep CDC RAM transcripts hash-bound and generated from exact artifacts.
   Do not use unchecked manual addresses or direct publication writes.

The first bootstrap still needs the native DVD path unless another stock entry
is recovered. Subsequent parameter work should not require a new optical disc
for each edit.

## Partial package metadata contract

The two package-entry handlers compare callback paths with
`/ZZPROG/X2J/ZZATTRIB.DAT`. Both reject an attribute callback shorter than 8
bytes. Every family in both exact discs has an eight-byte `ZZATTRIB.DAT`
containing four zero little-endian 16-bit words. The sample file therefore
matches the callback's minimum length exactly. The primary handler reads the
first word from payload offset 0, zero-extends it, and stores it in a 32-bit field at
`0x0a6825f0`. This primary callback is event 5 in normal state 3
`FILE_READING`. The alternate callback is event 5 in state 20
`SAFE_FILE_READING`; it ignores the payload's first word and stores constant
`0x3030` instead.

The alternate state is selected by the `/LOADING.DAT` recovery route. Recovery
class 1 writes SYS_Load mode 0 and enters state 16. Voice-stop acknowledgement
or timeout advances to state 17, acknowledgement or timeout there advances to
state 18, and backup completion selects state 19 when no source is present.
State 19 accepts DVD media payload 2, selects source object 6, and enters state
20. If DVD source 6 is already selected, backup completion maps mode 0 directly
to state 20. Six exact SAFE state tables and eight exact handler regions bind
this route.

`0x3030` is therefore a synthetic SAFE recovery marker rather than content
observed in `ZZATTRIB.DAT`. After a nonempty primary APP directory scan, first
word values `0` and `1` call the exact sorter at `0x082d1c94`. It passes the
20-record table, current record count, `0x94`-byte stride, and comparator
`0x082d1866` to the library sort routine. The comparator reverses its operands
and compares `ver_text`, producing descending unsigned bytewise release order.
Every other 16-bit first-word value preserves callback enumeration order.

The primary callback reads only payload bytes `0..1`. The SAFE callback checks
the eight-byte minimum but reads no payload field. Bytes `2..7` are therefore
opaque reserved package bytes in the exact SYS_Load path, not three active
loader fields. Both acquired revisions contain zeros there. A derived package
must preserve those zeros; an exact nonzero sample is still required before
assigning vendor domain labels.

Non-attribute callbacks with at least `0x1c0` bytes are summarized in a fixed
table at `0x0a682618`. The table has 20 records of `0x94` bytes each:

| Record offset | Source | Observed contract |
|---:|---|---|
| `0x00` | Callback path pointer | Path input is limited to 63 characters |
| `0x40` | Callback buffer `+0x10` | Copy helper limit is 15 bytes |
| `0x50` | Callback buffer `+0x60` | Copy helper limit is 63 bytes |
| `0x90` | Unresolved | Four-byte tail has no recovered meaning |

The reviewed helpers count records until the first empty path, allocate the
first empty record, reject an overlength path, and delete an entry by
compacting the records that follow it. This establishes the loader's bounded
APP-directory index. It does not identify the two copied fields, the final
four bytes, or the meanings of the four zero attribute words.

## Loader tasks and stages

The exact application registers these task records:

| Task | Entry address | Role boundary |
|---|---:|---|
| `SYS_prgrd` | `0x082dc908` | Program-update message loop |
| `PLD_Mgr` | `0x082d9800` | Loader manager loop |
| `PLD_Exe` | `0x082eaa58` | Loader execution loop |

The manager names states for initialization, load-mode selection, loading,
before processing, flash, skin, boot, splash, navigation, APP, DSP, XTP, ECU
components, configuration, language, after processing, and completion. The
language state points to handler `0x082e04fc` through the verified slot at
`0x0962b108`.

The manager uses three table-driven levels: a main sequence and nested `FLASH`
and `NAVI` sequences. Each mode-directory record contains a sequence pointer
and byte size. Each sequence entry contains a state ID and an event-handler
table pointer. Expanding both nested levels gives the exact schedules:

| PLD mode | Main sequence | Fully expanded component states |
|---:|---|---|
| `0` | `BEFORE`, `FLASH`, `NAVI`, `AFTER`, `LANG` | before, skin, BOT, splash, APP, DSP, XTP, ECU, audio, equalizer, HD radio, XM radio, display, DTV program, DTV data, sub-CPU, ECU-after, configuration, after, language |
| `1` | `NAVI` | ECU through ECU-after |
| `2` | `BEFORE`, `NAVI`, `FLASH`, `AFTER`, `LANG` | before, APP through configuration, skin, BOT, splash, after, language |
| `3` | `FLASH`, `NAVI` | BOT, splash, ECU through ECU-after |
| `4` | `NAVI` | ECU, ECU-after |
| `5` | `FLASH` | splash-only |

The ordinary operator route reaches PLD mode `0`. A different BOT family
changes it to mode `2`. Modes `0` and `2` contain the same 20 expanded component
states, but mode `2` programs the complete `NAVI` group before skin, BOT, and
splash. The other modes do not provide a full APP installation schedule.

The component state tables and source probes distinguish source absence from
media and validation errors:

| Component | Selected modes | Result when source is absent | Loader action |
|---|---|---:|---|
| Skin | `0`, `2` | `8` | `SKIP` and continue |
| BOT | `0`, `2`, `3` | `8` | `SKIP` and continue |
| Splash | `0`, `2`, `3` | `8` | `SKIP` and continue |
| Splash-only | `5` | `8` | `ERROR` and terminate |
| APP | `0`, `2` | `1` | `ERROR` and terminate |
| DSP | `0`, `2` | `8` | `SKIP` and continue |
| XTP | `0`, `2` | `8` | `SKIP` and continue |
| ECU | `0`, `1`, `2`, `3`, `4` | `8` for an ordinary source open failure | `SKIP` and continue |
| Audio | `0`, `1`, `2`, `3` | `8` | `SKIP` and continue |
| Equalizer | `0`, `1`, `2`, `3` | `8` | `SKIP` and continue |
| HD radio | `0`, `1`, `2`, `3` | `8` | `SKIP` and continue |
| XM radio | `0`, `1`, `2`, `3` | `8` | `SKIP` and continue |
| Display | `0`, `1`, `2`, `3` | `8` | `SKIP` and continue |
| DTV program | `0`, `1`, `2`, `3` | `8` | `SKIP` and continue |
| DTV data | `0`, `1`, `2`, `3` | `8` | `SKIP` and continue |
| Sub-CPU | `0`, `1`, `2`, `3` | `8` | `SKIP` and continue |
| Configuration | `0`, `2` | `8` | `SKIP` and continue |
| Language | `0`, `2` | `8` | `SKIP` and continue |

APP is the only required package source in full modes `0` and `2`. This is an
absence policy, not a compatibility rule. In particular, skipping an empty
configuration source retains the installed configuration and does not prove
that a foreign APP can consume it. The ECU source handler has a separate
failure branch: a no-medium result becomes component result `1`, so all five
ECU-bearing modes terminate instead of skipping. `LOAD_MODE`, `BEFORE`,
`ECU_AFTER`, and `AFTER` are hash-bound control state machines without package
source probes.

### Peripheral descriptor and payload contract

The owned APP constructs peripheral source paths from its installed family
token and exact selectors. For the owned image, the resulting logical paths
are:

| Component | Selector | Logical source path | Descriptor selector byte | Version policy before upload |
|---|---:|---|---:|---|
| Audio program | `0x13` | `/X2J/ECU_UP/AUDIO/PROG` | `0x01` | Matching six-character hexadecimal unit version skips upload |
| Equalizer | `0x14` | `/X2J/ECU_UP/AUDIO/EQU` | `0x02` | No equality branch in the shared entry handshake |
| HD radio | `0x15` | `/X2J/ECU_UP/AUDIO/HDRADIO` | `0x05` | No equality branch in the shared entry handshake |
| XM radio | `0x16` | `/X2J/ECU_UP/AUDIO/XMRADIO` | `0x06` | Matching six-character hexadecimal unit version skips upload |
| Display | `0x17` | `/X2J/ECU_UP/DISP` | `0x00` | Matching first two source and unit-version bytes skip upload |
| DTV program | `0x19` | `/X2J/ECU_UP/DTV/PROG` | `0x01` | No pre-upload source-versus-unit version comparison |
| DTV data | `0x1a` | `/X2J/ECU_UP/DTV/DATA` | `0x03` | No pre-upload source-versus-unit version comparison |
| Sub-CPU | `0x1b` | `/X2J/ECU_UP/SUB_CPU` | `0x00` | Matching first two source and unit-version bytes skip upload |

Selectors `0x11`, `0x12`, and `0x18` construct the ECU, audio, and DTV roots;
selectors `0x1c` and `0x1d` construct the DVD mechanism and Bluetooth firmware
paths for separate subsystem loaders described below. They do not extend the
eight PLD peripheral descriptor components. The path builder uses a 256-byte
descriptor path buffer. Manual backend
enumeration ignores only `.` and `..` and accepts a directory and entry name
only when their byte lengths plus four are at most 304. The alternate backend
delegates operation class 7 to the storage abstraction.

Audio stages require an audio connection. Display requires connection query
`(3, 0) == 1` and a UnitID from query `(3, 1)` whose high nibble is `0x5`. DTV
requires its connection state. Sub-CPU additionally requires configuration
selector `0x19` byte value `1` and connection query `(1, 0) == 1`.

The audio, display, DTV, and sub-CPU descriptor constructors share a verified
container contract. The first eight bytes supply the captured identity or
version prefix. A little-endian segment count at file offset `0x40` must be in
the range 1 through 128. The segment table starts at `0x50`; each 32-byte
record supplies a little-endian source offset and size in its first eight
bytes. The declared payload size is the sum of all segment sizes, and every
segment must remain within the file before its final four bytes. The stored
final word is big-endian. Validation reads the preceding region as big-endian
32-bit words, applies end-around carry after every addition, and accepts only
when adding the stored word wraps to zero.

These are source acceptance and upload-entry boundaries, not proof that an
arbitrary structurally valid file is safe for a peripheral. The paths are
logical paths generated by the X2J APP. The acquired European samples reside
under `ZZPROG/X2E`, so their on-disc paths must not be relabeled by inference.

The checked ISO analyzer applies these structural checks to the exact
peripheral files in all six European family branches. `SUB_CPU` version `19`
and DVD mechanism version `000243` each contain one segment that exactly covers
the declared payload area. Bluetooth firmware `E0450` uses a separate
two-record format: the APP reader requires record count `2`, probes names at
file offsets `0x60` and `0xb0`, and selects the motor record's little-endian
source offset and size. The sub, motor, and padding ranges account for every
byte before the trailing checksum. Each of the three complete files is
byte-identical across both discs and all three destination branches, and all
three checksums validate. Exact sizes, hashes, record fields, and segment
metadata are recorded in
[`firmware-package-evidence.json`](../refs/firmware-package-evidence.json).

The populated payloads do not establish X2J unit compatibility. The audio,
display, and DTV directories in these samples are empty and are recorded as
such rather than treated as implicit payloads.

### Dedicated DVD mechanism and Bluetooth update owners

DVD mechanism and Bluetooth firmware updates reuse the family-bound source
path builder but do not execute through the PLD peripheral descriptor states.
The exact PLD descriptor list remains component IDs `10..17`: audio program,
equalizer, HD radio, XM radio, display, DTV program, DTV data, and sub-CPU.
Two separate subsystem state machines own the remaining source paths:

| Component | Dedicated owner | Package start | Main executor | `SYS_Load_endEcu` component selector |
|---|---|---|---|---:|
| DVD mechanism | IOM mechanism state machine | `0x006d` -> raw `0x100c` -> state `1`, event `12` | `IOM_MecUpdate_startUpdate` and `IOM_MecUpdate_writeFirm` | `0` |
| Bluetooth firmware | MGR_BT state machine | `0x006d` -> internal `0x04c7`, event `22` | `mgr_bt_cmn_uf_start` and its update practice | `1` |

The shared router at `0x082d11d4` maps dedicated request selector `9` to path
selector `0x1c` and `/X2J/ECU_UP/DVD_MEC`. Request selector `10` maps to path
selector `0x1d` and `/X2J/ECU_UP/BTFW`. The DVD source opener calls selector
`9`; both BTFW record readers call selector `10` in standard update mode.

The background package initializer at `0x082e6af4` defines two records with a
stride of `0x110`. Two exact four-word templates at `0x09f74abc` and
`0x09f74acc` both contain `(0, 0x1c, 0, 0x1d)`: record `0` selects DVD_MEC and
record `1` selects BTFW. The producer at `0x082e6b80` prepares the selected
source and sends message type `0x006d` with zero payload words at offsets
`0x0c..0x18` and mode `0` at offset `0x1c`. Runtime controls are installed
through public wrapper `0x082d105c` and record writer `0x082dda28`. MGR_BT
initialization at `0x091d6dc4` directly registers its control as record `1`.
The exact caller that registers the DVD control as record `0` is not identified;
the record, producer, IOM receiver, and downstream transitions are exact.

The IOM dispatcher uses a 34-event matrix at `0x096ad684` and a handler pool at
`0x09f7f2e0`. Five exact entries bind the reviewed DVD package path:

| State | Event index | Pool index | Handler | Role |
|---:|---:|---:|---|---|
| `1` | `12` | `0x0a` | `0x08482800` | Accept package message `0x006d`, prepare the mechanism, and enter state `32` |
| `32` | `3` | `0x2d` | `0x084854d0` | Validate the start message and open the DVD_MEC source |
| `34` | `13` | `0x2e` | `0x084855d8` | Prepare a 12-byte transfer descriptor and invoke the firmware writer when its length is positive |
| `35` | `14` | `0x0b` | `0x08482870` | Arm normal completion after mechanism status `D008` |
| `35` | `19` | `0x30` | `0x084857c0` | Retry mechanism access and report failure after retry exhaustion |

The IOM message selector recognizes package message `0x006d` and dispatches raw
event `0x100c`, which becomes event index `12`. Handler `0x08482800` sets the
update-active flag, runs mechanism preparation, and writes state `32` through
the exact state setter at `0x08481bbc`. Incoming mechanism message type
`0x04d3` with status `D002` maps to raw event `0x1003`, event index `3`, and
the unique state-32 source opener. That handler requires a zero word at message
offset `0x10` and a zero global byte at `0x0d3aa448` before calling
`IOM_MecUpdate_startUpdate` at `0x0848b74c`.

The write handler calls `IOM_MecUpdate_writeFirm` at `0x0848bafc` and enters
state `35` after a successful dispatch. Mechanism status `D008` in message
`0x04d3` maps to raw event `0x100e`, event index `14`, and handler
`0x08482870` in that state. The handler arms shared completion flag
`0x0d3aa43c`; the normal consumer reports success as `(0, 0)` before clearing
it. Retry exhaustion after three attempts reports `(1, 0)`. Pool index `0x0b`
is shared with ordinary state-1 event `14`, but the update-specific route is
exact because the successful writer selects state `35` before `D008` arrives.

The MGR_BT broker at `0x091ddb54` recognizes the same package message `0x006d`.
When predicate `0x091d6ce8` is nonzero, internal builder `0x091ddcd4` sends
message type `0x04c7` with event `22`, preserves the original mode field, and
routes the zero dispatch class to the MGR_BT dispatcher at `0x091dabc0`. That
dispatcher masks the word at message offset `0x0a` to 12 bits and indexes a
seven-status by 28-event table at `0x09ef61f4`. Status rows `0` and `1` both map
event `22` to firmware start handler `0x091da92c`. When the predicate is zero,
standard mode skips the update and reports success for component selector `1`;
debug mode `-1` does not report completion. The predicate's physical meaning
and live result remain unresolved.

A message value of `-1` at offset `0x1c` selects debug mode and calls the
orchestrator without reporting completion to SYS_Load. Other values select
standard mode, call the orchestrator with argument `1`, and report completion
for component selector `1`.

The Bluetooth orchestrator at `0x09112ee0` prepares the serial transport and
invokes the update practice at `0x091129c8`. The practice performs negotiation,
sub-firmware transfer, baud-rate change, block metadata transfer, motor
firmware transfer, checksum verification, transport restoration, and reset.
The sub and motor readers require two BTFW records at file offset `0x40`, probe
record names at offsets `0x60` and `0xb0`, and use record bases `0x50` and
`0xa0`.

Both dedicated owners converge on `SYS_Load_endEcu` at `0x082d1078`. It sends
message type `0x00dc` to `PLD_Exe`, copies the component selector unchanged,
maps a zero first argument to result `0`, and maps any nonzero first argument
to result `-1`. This is a completion bridge back into the program loader, not
evidence that PLD owns either update protocol.

The compiled storage vocabulary includes:

| Component | Active | Backup | Temporary |
|---|---|---|---|
| APP | `APP.BIN` | `APP.BAK` | `APP.TMP` |
| DSP | `DSP.BIN` | `DSP.BAK` | `DSP.TMP` |
| XTP | `XTP.BIN` | `XTP.BAK` | `XTP.TMP` |
| Language | `LANG` | Not named | `LANG_TMP` |
| Skin | `SKIN` | Not named | `SKIN_TMP` |

`PLD_TMP` provides another staging root and `LOADING.DAT` is the progress
journal. The owned HDD contains byte-identical APP and DSP active and backup
pairs. The exact APP, DSP, and XTP file dispatcher starts at handler index zero
and executes the same eight operations for component IDs 6, 7, and 8:

| Handler index | Operation | Dispatcher error behavior |
|---:|---|---|
| 0 | Create the component directory, then remove `*.BAK` | File-operation result is not propagated |
| 1 | Copy the candidate to `*.TMP`, validate its checksum, and remove an invalid temporary file | Copy or checksum failure stops the dispatcher |
| 2 | Rename `*.TMP` to `*.BAK` | Rename result is not propagated |
| 3 | Rename the installed `*.BIN` to `*.TMP` | Rename result is not propagated |
| 4 | Rename candidate `*.BAK` to active `*.BIN` | Rename result is not propagated |
| 5 | Remove old-version `*.TMP` | Remove result is not propagated |
| 6 | Copy active candidate `*.BIN` to `*.TMP` | Copy result is not propagated |
| 7 | Rename candidate `*.TMP` to `*.BAK` | Rename result is not propagated |

Normal completion therefore leaves `*.BIN` and `*.BAK` as copies of the new
candidate. The previous release is retained only transiently as `*.TMP`
between handler indices 3 and 5. `*.BAK` is not a durable previous-release
rollback copy after a successful update.

The shared APP, DSP, and XTP state machine distinguishes an absent candidate
before entering that eight-operation dispatcher:

| Component | Result | Journal action in modes `0` and `2` | Sequence action |
|---|---:|---|---|
| APP | `1` | `ERROR` | terminate |
| DSP | `8` | `SKIP` | continue |
| XTP | `8` | `SKIP` | continue |

APP is mandatory whenever the full `NAVI` sequence is selected. DSP and XTP
are optional at this source-probe boundary. Separate state tables establish the
same result-8 skip policy for every other package-bearing NAVI component.

The successful interruption model has one state with no active filename. Once
handler index 3 has completed, candidate is `*.BAK` and the installed version
is `*.TMP`; handler index 4 has not yet created `*.BIN`.

All six acquired European BOT images contain byte-identical reviewed APP
selection and normalization code. Before APP execution, the selector probes
`APP.BIN`, `APP.TMP`, and `APP.BAK` in that order. A selected image is rewritten
into both `APP.BIN` and `APP.BAK`, and `APP.TMP` is removed. Applying this rule
to every interruption point gives one exact commit boundary:

- through four completed handlers, the installed APP is selected and
  normalized, including the no-`APP.BIN` state where `APP.TMP` is selected;
- after handler 4 promotes candidate `APP.BAK` to `APP.BIN`, the candidate APP
  is selected and normalized;
- normal completion selects the candidate APP.

The owned `X2J90012` NOR Flash Bank 0 dump (`work/x2j-bot-x2j90012-bank0.bin`,
SHA-256 `3cdc4c6eff3fb6d47d495dbb1aa0f60ce9fd751f65f50d0a1d7008f7aee9e195`)
contains byte-identical APP selection and normalization code at constant delta
`-0x3bc` (`0x00031be0..0x00032570`), establishing this commit boundary directly
on the owned unit.

`/LOADING.DAT` is exactly 92 bytes. It stores four-byte installed and candidate
family slots at offsets `0x00` and `0x04`; three family bytes are copied into
each slot. The remaining words are component-level states:

| Offset | Field | Component ID |
|---:|---|---:|
| `0x08` | load mode | 0 |
| `0x0c` | before processing | 1 |
| `0x10` | APP | 6 |
| `0x14` | skin | 2 |
| `0x18` | BOOT | 3 |
| `0x1c` | splash | 4 or 5 |
| `0x20` | DSP | 7 |
| `0x24` | language | 21 |
| `0x28` | XTP | 8 |
| `0x2c..0x58` | ECU, audio, equalizer, radios, display, DTV/data, sub-CPU, configuration, and after-processing stages | 9 through 20 |

The compiled state values are `0` INIT, `1` LOAD, `2` OK, `3` ERROR, and `4`
SKIP. The APP, DSP, and XTP handler chain does not write a per-rename index to
the journal. Component status is written only around the complete component
operation, so `LOADING.DAT` alone cannot distinguish the eight interruption
points. Across all of `X2J92044 APP.BIN`, exactly six functions touch
`/LOADING.DAT` (`selector 0x59`), covering creation (`0x082db2e0`), CU-version
and component-status writes (`0x082db350`/`0x082db470`), console dump
(`0x082db634`), post-restart startup probe (`0x082c8cb4 -> 0x082d2534` msg
`0x00a5`), and conditional unlink (`0x082db310`, called solely by `0x082de458`
on OK or non-mode-5 skip and skipped on fatal errors to arm next-boot
recovery). Component `9` (`ECU_PROG`, `0x082da438`) recursively stages
`/<family>/ECU_UP` with no separate proprietary ECU binary container format,
while component `18` (`ECU_AFTER`, `0x082da6f8`) awaits background
`DVD_MEC`/`BTFW` completion and deletes staged `/ECU_UP`, and component `20`
(`AFTER_PROC`, `0x082dae54 -> 0x082e0be4`) deletes the superseded `old_cu`
family tree under `/dev1`; full static proofs are recorded in
[`app-localization-bot-contracts.md`](app-localization-bot-contracts.md).

## Operator program-disc start and load modes

The ordinary operator path begins in SYS_Load state 1,
`DSYS_LOAD_FNCSTS_NORMAL`. Entry handler `0x082d2344` writes SYS_Load mode `1`
and source sentinel `7`. Message `0x07d0`, subtype `1`, maps to event index `1`.
Handler `0x082d239c` accepts payload word `2` at message offset `0x1c`, requires
the media validator to return `1`, selects source object `6` (DVD), and enters
state 3, `FILE_READING`.

The successful candidate path is exact:

1. State 3 probes `/ZZPROG/X2J/ZZATTRIB.DAT` and `/ZZPROG/X2J/APP`, then
   projects the candidate records.
2. State 4 reads their program checksums.
3. State 5 waits for the voice-stop acknowledgement or its timeout and enters
   state 7, `LOADING_START_WAIT`.
4. State 7 publishes HMI event `0x69`. HMI handler `0x090c25a0` treats action
   `4` as confirmation and calls `SYS_Load_readyComp` at `0x082d0f7c`.
5. The wrapper sends `0x007d/0`, event index `6`. A nonzero candidate count
   advances to state 8, which requests backup through type `0x008c`.
6. Response type `0x008e`, event index `9`, advances to state 11. This state
   sends type `0x00a8` to up to four registered tasks and waits 10,000 ms for
   acknowledgements. Complete acknowledgement or timeout enters state 12.
7. State 12 constructs type `0x00c8` for `PLD_Mgr`. Message offsets `0x0c`,
   `0x10`, `0x14`, `0x18`, and `0x1c` carry SYS_Load mode, source object,
   source-path pointer, selected candidate record, and a four-byte auxiliary
   selector.

On this route the message values are SYS_Load mode `1`, source object `6`, and
path `/ZZPROG/X2J`. Handler `0x082de8d0` maps SYS_Load modes `0` and `1` to
internal PLD load mode `0`; modes `2`, `3`, `4`, and `11` map to `1`, `3`, `4`,
and `5`, while all other values map to `6`.

SYS_Load mode `0` belongs to a separate recovery path. State 2 asks the system
classifier through type `0x00a5`. The classifier tests `/LOADING.DAT`,
`/X2J/ECU_UP/DVD_MEC`, `/X2J/BOT/BOT.BIN`, and `/X2J/ECU_UP`. Result `1`
causes handler `0x082d2534` to write mode `0` and enter state 16,
`SAFE_VOICE_STOP_WAIT`. The mode-0 recovery transition is not the ordinary
operator DVD entry.

The exact image contains only three literal-pool references to the SYS_Load
mode setter: the common source initializer, the normal-state mode-1 write, and
the recovery mode-0 write. The normal success route reaches the state-12 mode
getter without invoking either recovery writer. Hash-bound state tables,
handlers, literals, and complete word-occurrence lists are recorded in
[`app-update-path-evidence.json`](../refs/app-update-path-evidence.json).

## Completion and restart handoff

The owned `X2J92044` APP contains a conditional completion-to-restart chain:

1. `PLD_Mgr` handler `0x082de23c` maps the loader result to values 0 through 3
   and sends HMI event `0x68`.
2. HMI handler `0x090c267c` renders that result and calls
   `SYS_Load_readyCompRestart` at `0x082d0f94`.
3. The wrapper sends message `0x007d`, subtype `1`. The `SYS_Load` event mapper
   converts it to event index 7.
4. State 14, `DSYS_LOAD_FNCSTS_LOADING_COMP`, starts a 5,000 ms timer on entry.
   Timer message `0x00a0`, subtype `0x14`, maps to event index 16.
5. The acknowledgement and timeout handlers are byte-identical. Both cancel
   the timer and apply the same load-mode decision.

The recovered decision is:

| Load mode | Additional condition | Action after acknowledgement or timeout |
|---:|---|---|
| 2, 3, 4 | Selected component index is 0 | Request system reboot |
| 2, 3, 4 | Selected component index is nonzero | Stay in the completion state |
| 6 through 10 | None | Enter state 15, `UPLOAD_COMP_WAIT` |
| 0, 1, 5 | None | Stay in the completion state |
| 11 through 13 | Normal result path | Notify the requester and enter `NORMAL` before this branch |

State 15 notifies its requester and waits for message `0x007d`, subtype `6`,
which maps to event index 13 and requests system reboot unconditionally. State
13, `LOADING_MEDIA_EJECT`, handles a missing and reinserted selected medium; it
is not the normal completion restart trigger.

Mode `1` uses a separate media-event edge in completion state 14. The state
table maps message `0x07d0`, subtype `1`, to event 1 and handler `0x082d3788`.
That handler first requires current source object `6`, the selected DVD. It
then applies these payload actions from message offset `0x1c`:

| Payload | Exact action |
|---:|---|
| `0x10` (`NODISC`) | Call system reboot requester `0x082be0e4` |
| `0x20` (`LOADINGWAY`) | Call `IOM_Dsp_ejectDisc` at `0x0848b1fc` |
| Other | Stay in completion state |

SYS_Load initializer `0x082d067c` registers DriveInfo types 0 and 1 for
change-status, data-value, and obstacle events. The compiled DriveInfo type
diagnostic identifies them as DVD and legacy CF respectively; type 3 is USB,
so the second subscription is not a USB alias. Change-status registration uses
mask `0x36`, which selects `RECOGCOMP` (`0x02`), `EJECTWAY` (`0x04`),
`NODISC` (`0x10`), and `LOADINGWAY` (`0x20`).

The DVD mechanism writer at `0x0847f500` translates its internal indices
through the exact table
`0, 1, 2, 4, 8, 0x10, 0x20, 0x40, 0x80, 0`. Handler `0x084800a4` publishes
index 5, therefore `NODISC`; handlers `0x084803f0` and `0x08480444` publish
index 6, therefore `LOADINGWAY`. These independent producer and consumer
paths remove the semantic ambiguity from the two completion payloads.

`IOM_Dsp_ejectDisc` sends command type `0x04da`, subtype `0x1008`, to control
object `0x0cbfecc4`. SYS_Load therefore owns the ordinary mode-1 restart when
the DVD object-change event reaches state 14 with `NODISC`; `LOADINGWAY`
requests disc eject first. It does not depend on the mode-2-through-4
acknowledgement branch.

The loading-result handler has another eject edge before state 14. It calls
`IOM_Dsp_ejectDisc` only when load mode is outside `11..13`, source object is
`6`, and the stored attribute field equals `0x3030`. The SAFE state-20 callback
is the recovered source of that synthetic marker. Normal state 3 stores the
package's first word instead, so the all-zero European files do not activate
this branch. The static APP establishes the event names, producers, and
conditional actions. It does not establish the runtime delay or guarantee
that the owned X2J mechanism emits `LOADINGWAY` followed by `NODISC` for every
update disc.

The reboot request at `0x082be0e4` writes ASCII word `BOOT` (`0x544f4f42`) to
`0xb5ffff84`, constructs message type `0x0064`, and sends it to `SYS_ctrl` with
a 5,000 ms timeout. Message mapper `0x082ca21e` assigns event index 6. The
three-level dispatcher selects high-state 4, low-state 3, event 6 from the
exact handler tables and reaches `0x082cc124`. That handler validates its
caller, requires shutdown groups 1 and 2 to be idle, releases mask
`0x00300000`, requests shutdown group 3 with argument 1, sets an 80,000-tick
deadline when a request is sent, and requests low-state 4.

The terminal branches are exact:

- if no group-3 request is sent, `0x082cc124` calls finalizer `0x082ca880`
  directly;
- a group-3 acknowledgement maps to low-state-4 event 4 at `0x082cb870`;
- its timeout maps to low-state-4 event 5 at `0x082cb9a4`;
- both terminal handlers use `0x082ca0f4` to release mask `0x00400000` and
  request low-state 2;
- transition dispatcher `0x082ca400` saves prior low-state 4 and calls the
  low-state-2 entry handler `0x082cbd98` as synthetic event 0;
- `0x082cbd98` tests the saved state, recognizes value 4, and calls the same
  finalizer.

The `0x0064` send-failure branch also releases all holds, delays with argument
30, and calls reset wrapper `0x0820bd1c`, matching the finalizer sequence. The
wrapper invokes low-level reset function `0x080037a0` with argument 0. That
function prepares low-level state and calls `0xa0000030` with argument
`0x0a`. Masking the SH-4 P2 alias gives physical address `0x00000030`.

All six acquired European BOT images contain an identical marker consumer at
`0x0001da28`. It reads the same address and word, clears the marker after use,
and maps a baseline loading mode of 1 to mode 4 when the marker matches. The
same six images contain a byte-identical 148-byte restart vector beginning at
file offset `0x30`. The vector initializes the status register and low-level
state, conditionally calls `0xa0180030` when the marker at `0xa0181000` matches
`0x434d504c`, and then calls `0xa0010030`.

Their reset-wrapper code and internal reset primitive at `0x00032b98` are also
identical, but that primitive is a separate BOT-internal path ending at
`0xa0000000`. It is not the target of the owned APP call. Two package revisions
relocate only version-local loading state and diagnostic literal pools.

The owned APP producer, all six European BOT controls, and the owned `X2J90012`
Bank 0 dump agree on the exact persistent handoff marker, byte-identical
148-byte restart vector at `0x00000030` (sector 0 CRC-32 `0xc46fdf90`), and
internal reset path. The APP control-flow edge through SYS_ctrl is closed to
physical BOT offset `0x30`. The ordinary operator optical route is SYS_Load
mode `1` and PLD mode `0`; state-14 DVD media payload `0x10` supplies its exact
reboot edge. An exact X2J optical package remains unacquired for runtime DVD
eject notification timing.

## File checksum

The loader checksum is reproducible:

1. Read the selected region as little-endian 32-bit words.
2. Exclude the final 32-bit word from accumulation.
3. Add all preceding words with end-around carry.
4. Accept when ordinary 32-bit addition of the accumulated value and the final
   stored word equals zero.

The complete installed files satisfy this contract:

| File | Prefix end-around sum | Stored final word | Result |
|---|---:|---:|---|
| `APP.BIN` | `0x8b9f8ef7` | `0x74607109` | zero |
| `DSP.BIN` | `0xe69c4033` | `0x1963bfcd` | zero |

This makes deterministic checksum regeneration possible for a byte-modified
payload. It is not an acceptance bypass. The loader can still reject a package
through `ZZATTRIB.DAT`, family selection, version checks, component metadata,
or hardware and configuration constraints.

## Language compatibility rule

The installed APP stores the 8-byte language pattern `00000.**` at file offset
`0x340`. Installed `X2J/LANG/LANGVER.DAT` contains `00000.23`.

The handler compares all eight positions. An asterisk in the APP pattern is a
wildcard; each other position must match the new `LANGVER.DAT` byte exactly.
The installed pair therefore passes. Any value with prefix `00000.` also passes
this narrow comparison, regardless of its final two bytes.

Both exact European discs carry `LANGVER.DAT` value `00000.54`, which passes
this narrow rule. Their shared voice tree exposes `DT`, `FR`, `GE`, `IT`, `PR`,
`RU`, `SP`, `UK`, and `USR`, while the installed HDD contains only `JP`.
European APP images also contain direct language-selection and English unit
strings absent from the Japanese APP. A compatible language version therefore
does not make the language directory a complete English conversion; APP,
resources, configuration, and destination behavior remain separate.

## APP candidate projection and release decision

The APP directory scan requests `0x1c0` bytes starting at candidate file
offset `0x100`. Each `0x94`-byte record contains the full path at `0x00`, APP
family `cond1` from file offset `0x110` at record offset `0x40`, APP release
`ver_text` from file offset `0x160` at record offset `0x50`, and the final
32-bit checksum word `sum` at record offset `0x90`. The six exact European APP
files reproduce their independently parsed family, release, and checksum
values through this projection.

After the exact all-zero `ZZATTRIB.DAT` value is accepted, the records are
sorted by `ver_text` in descending order. The release wrapper compares the
selected candidate with installed `X2J92044` only in SYS_Load state
`LOADING_START_WAIT`. It uses unsigned lexicographic byte order over at most 64
positions, with `*` in either string acting as a positional wildcard. The
wrapper maps candidate-newer, installed-newer, and equal to `0`, `1`, and `2`.

All three reviewed Program Loading HMI consumers test only whether the wrapper
returned `-1`. They accept `0`, `1`, and `2` without a release-class branch.
The documented instruction to skip loading when the installed release is the
same or higher is therefore an operator rule, not an automatic rejection gate
in the reviewed path. The result does not weaken the separate `/ZZPROG/X2J`
and BOT-family decisions.

## European conversion candidates

An unmodified European disc cannot convert the owned unit. Both exact discs
provide `X1E`, `X2E`, and `X3E` package trees, while the running loader probes
only `X2J`. Renaming a directory is also insufficient. The owned APP contains
83 compiled family-path occurrences; the European revisions contain 229 or
236 under their own family roots. All six European `CNFTBL` package
directories are empty even though their APP refers to family-specific
configuration paths. Package descriptors, APP identity, BOOT behavior,
configuration, resources, and hardware assumptions therefore remain
independent acceptance and runtime boundaries.

Three conversion candidates remain technically distinct:

1. Preserve the X2J APP, BOOT, configuration tables, and hardware behavior;
   port only the verified English-capable language, voice, resource, and UI
   differences. This has the smallest hardware-compatibility surface.
2. Place a selected European APP under a constructed X2J package while
   preserving X2J BOOT, configuration tables, and the byte-identical DSP. This
   has an exact offline rebase projection for both X2E candidates. The
   projection enumerates 243 changes in `X2ED2001` or 250 in `X2EC2001`,
   including seven header, build, and runtime identity prefixes. It changes
   only same-width family data strings, recomputes the APP checksum, and
   verifies that no X2E runtime or identity token remains. Three
   identity-publishing functions have byte-identical X2E and X2J code, while
   the owned X2J APP has five additional family-bearing identifiers. The
   projection emits no patched image. Empty European `CNFTBL` trees and
   unverified subsystem coverage, configuration, resources, and executable ABI
   keep this candidate outside hardware testing.
3. Convert the complete software family to a European branch, including APP,
   BOOT, skin, language, and family identity. Mode 2 provides an exact intended
   path for creating candidate-family APP, DSP, XTP, SKIN, and BOT data after
   an X2J package entry succeeds. Exact source routing is recovered for these
   components and for the same-pass SPLASH source. The SPLASH path deliberately
   remains installed-family-relative in that pass. Every acquired European APP
   has an exact family-bound startup consumer for candidate BOT and SPLASH
   staging. Automatic satisfaction of its three entry conditions, component
   compatibility, failure handling, and rollback still require proof before
   hardware evaluation.

Candidate 1 is the primary localization path. Candidate 2 remains an offline
comparison and emulation target. Candidate 3 is retained as a research branch,
not a near-term hardware operation. All three can use the same release
transport once a valid X2J package constructor exists; none changes the need
for a separate fast development loop.

## Normal and magic loading modes

The reviewed selector at `0x082ddf5c` compares BOT family identifiers, not APP
release numbers. It reads exactly three bytes from offset `0x110dc` in both the
installed and candidate BOT images. The installed bytes come from one of two
flash-bank addresses, `0xa00110dc` or `0xa01810dc`; the candidate bytes are read
from the selected BOT file. Both buffers are initialized to `X2J` before those
reads.

| Comparison | Stored mode | Behavior |
|---|---:|---|
| Installed family equals candidate family | `0` | Log `Normal loading Mode` |
| Installed family differs from candidate family | `2` | Log `Magic loading Mode` and call the additional handler at `0x082dba04` |

The family pair is also written through selectors 1 and 2 of the 92-byte
`/LOADING.DAT` record by `0x082db350`. The mode-2 schedule is exact and places
the full `NAVI` group before `FLASH`.

The mode-2 preparation handler at `0x082dba04` is also exact. It invokes the
shared path builder and directory-creation wrapper four times in this order:

| Path selector | Path template | X2E candidate example |
|---:|---|---|
| `0x50` | `/{candidate_bot_family}` | `/X2E` |
| `0x0c` | `/{candidate_bot_family}/APP` | `/X2E/APP` |
| `0x0d` | `/{candidate_bot_family}/DSP` | `/X2E/DSP` |
| `0x0e` | `/{candidate_bot_family}/XTP` | `/X2E/XTP` |

Each directory request uses storage selector 1. The shared builder at
`0x082dcd78` obtains the three-character prefix through `0x082de190`, which
returns the candidate BOT family buffer at `0x0a683ad0`. These four selectors
therefore use the candidate family. Other selectors can use the installed BOT
family through `0x082de180`; the SPLASH selector described below does so. The
preparation handler ignores all four directory-creation results and does not
directly copy, rename, remove, write, or flash a payload. A directory failure
does not change the already selected mode 2.

The source-to-destination bridge after that preparation is exact. SYS_Load
passes source object `6`, outer root `/ZZPROG/X2J`, and the selected APP
directory record to initializer `0x082de8d0`. The initializer constructs a
16-byte descriptor at `0x0a683abc`:

| Offset | Field |
|---:|---|
| `0x00` | Source object from SYS_Load message offset `0x10` |
| `0x04` | Resolved component source-path pointer |
| `0x08` | Pointer to an allocated 2 MiB work buffer |
| `0x0c` | Work-buffer size `0x00200000` |

It separately copies the outer root to `0x0a68399c` and the path at offset zero
of the selected `0x94`-byte APP record to `0x0a683a1c`. The three nine-entry
event tables for APP, DSP, and XTP are byte-identical and all enter handler
`0x082de528`. That handler maps PLD states 10, 11, and 12 to component IDs 6,
7, and 8, resolves the source path, stores it at descriptor offset `0x04`, and
sends message `0x00cc` with the descriptor to `PLD_Exe`.

The resulting source and temporary destination rules are:

| Component | X2J wrapper source | Destination selector | X2E candidate example |
|---|---|---:|---|
| APP | Selected directory-record path copied verbatim, normally `ZZPROG/X2J/APP/<selected APP file>` | `0x02` | `/X2E/APP/APP.TMP` |
| DSP | First ordinary file enumerated below `/ZZPROG/X2J/DSP` | `0x05` | `/X2E/DSP/DSP.TMP` |
| XTP | First ordinary file enumerated below `/ZZPROG/X2J/XTP` | `0x08` | `/X2E/XTP/XTP.TMP` |

Copy handler `0x082e0028` passes descriptor offsets `0x00` and `0x04` as the
source object and path, uses storage selector `1` with the candidate-family
temporary path as the destination, supplies descriptor offsets `0x08` and
`0x0c` as its work area, and validates the copied checksum. The subsequent
eight-step rename sequence promotes that temporary file.

The remaining mode-2 FLASH bridge is also exact for SKIN, BOT, and SPLASH.
Their nine-entry PLD event tables all enter the same handler at `0x082de528`.
The SKIN and BOT tables are byte-identical. SPLASH retains a distinct third
handler at `0x082deaa8`, so the three tables are not interchangeable. The
common entry maps states 5, 6, and 7 to component IDs 2, 3, and 4 before
resolving their source paths and sending message `0x00cc` to `PLD_Exe`.

| Component | Current-pass source | Storage destination or consumer |
|---|---|---|
| SKIN | Directory tree `/ZZPROG/X2J/SKIN` from the SYS_Load source object | Recursively copy to `/{candidate_bot_family}/SKIN_TMP`, then replace `/{candidate_bot_family}/SKIN`; X2E example `/X2E/SKIN` |
| BOT | First ordinary file below `/ZZPROG/X2J/BOT` from the SYS_Load source object | Copy to `/{candidate_bot_family}/BOT/BOT.BIN`, validate the container checksum, then enter the BOT state machine; X2E example `/X2E/BOT/BOT.BIN` |
| SPLASH | First ordinary file below `/{installed_bot_family}/SKIN/SPLASH/TYPE<n>` on storage selector 1 | Read into the shared work buffer, then enter the SPLASH state machine |

The SKIN path is a directory transaction rather than the APP/DSP/XTP file
transaction. Handler `0x082e29a4` removes any stale candidate SKIN tree through
the `SKIN_TMP` name. Handler `0x082e2ab0` recursively copies the wrapper tree to
`SKIN_TMP` and replaces the active `SKIN` directory only after the copy returns
success. The BOT path similarly normalizes an arbitrary wrapper filename such
as the acquired `BOT0001` or `BOT0002` into the fixed candidate-family name
`BOT.BIN` before validation.

SPLASH has a different family rule. Source builder `0x082dc948` invokes path
selector `0x20`, which uses the installed-family buffer at `0x0a683ad4`, adds
the configured `TYPE<n>` directory, and resolves its first ordinary file on
storage selector 1. Loader `0x082e7050` reads that HDD file directly. During a
cross-family pass, SKIN and BOT therefore target the candidate family while
SPLASH still comes from the installed-family tree.

The post-restart consumer is independently exact. The owned APP dispatches
`PUD_PromUSBLoader` at `0x082d71b0` from `0x082d5d04`. It scans
`/dev1/X2J/BOT/` and passes `/dev1/X2J/SKIN/SPLASH/` to its splash loader. All
six acquired European APPs contain the same dispatcher, BOOT loader, directory
scanner, splash loader, and top-level handler bytes at relocated addresses and
compile the corresponding `X1E`, `X2E`, or `X3E` paths. Once a candidate-family
APP is running and boot mode is 1, system execution mode is 2, and the runtime
predicate is 1, this stage consumes the candidate-family BOT and SPLASH trees
created by mode 2. Of those conditions the restart establishes only execution
mode 2, which the resolver at `0x082d54d4` selects from a link-time address
probe. Boot mode 1 comes from external register bits alone, so a package restart
never enters this stage by itself and no second package pass is established.

Boot mode has one external origin in both programs. The owned APP and all six
acquired BOT images link the same boot-mode module at address delta
`0x082a0e48` and the same system initializer at delta `0x082a0b58`. Each
initializer calls its decoder first, and each decoder reads 16-bit register
`0xb80f0022` once, inverts it, keeps mask `0x38`, and maps the eight selector
values to modes 1 to 8. Mode 1 requires selector `0x00`, so register bits 3 to 5
must read as 1. The APP stores the result at `0x09f74810` behind one-shot guard
`0x09f74820`; the loader stores its own copy at `0x13c2250c` behind guard
`0x13c2251c`. No acquired loader image contains an aligned word equal to any APP
boot-mode address. The APP setter `0x082c01d8` has no reference, and the loader
setter `0x0001f390` has exactly one: debug command table entry `0x000291b8`,
described as `SYS Run dummy message(for boot).`, whose command 20 writes 1 to
the loader-private word. The loader consumes its own boot mode on two verified paths: skin source
selector `0x000307d8` (`0x0003041c` in `X2J90012`) resolves `/x/{family}/SKIN`
for mode `5` and `/dev1/{family}/SKIN` otherwise, and cold-boot USB dispatcher
`0x00026db8` (`0x00026828` in `X2J90012`) explicitly tests **both**
`boot_mode == 1` (`Normal mode!!` -> `0x000329cc(0)` / `0x00032610(0)`) and
`boot_mode == 5` (`Console mode!!` -> `0x000329cc(1)` / `0x00032610(1)`)
whenever `USB2_mgr` mounts a FAT USB volume at `/x`.

On production units (`boot_mode == 1`, strap `0xb80f0022` selector `0x00`),
`usb_loading_orchestrator` (`0x00031e98` EU / `0x00031adc` X2J) scans the eight
ROM-table directories `/x/<FAMILY>/{APP,DSP,LANG,XTP,BOT,ECU_UP,SKIN,CNFTBL}/`
(`0x00145e40` in `X2ED0001`, `0x00145d40` in `X2EC0001`, `0x00147054` in
`X2J90012`). When a regular file is present under `/x/<FAMILY>/APP/` (selected
by `0x00031360` / `0x00030fa4`, skipping only `.` and `..`), the loader runs
`foreign_family_cleanup` (`0x00030ecc` EU / `0x00030b10` X2J) before
`usb_component_loader` and before checking `APP0001` size or EAC, recursively
deleting every visible subdirectory (`S_IFDIR`) under `/dev1/` whose name
differs from `<FAMILY>` (without filtering by family-name format). It then
deletes and recreates `/dev1/<FAMILY>/APP` before reading the file into
`0x08002000` (size limit `0x03ffe000`), verifying the 32-bit LE
end-around-carry checksum via `0x0001c1a0(0x08002004, size - 4, 0) == 0`
(`0x0001c158` in `X2J90012`), and writing both `APP.BIN` and `APP.BAK` via
`APP.TMP`. When `BOT/` and `SKIN/` are omitted from the USB drive, NOR Flash
is untouched and the loader halts in `0x00031e4c(0)` (`0x00031a90(0)` in
`X2J90012`, blinking `0x5555` every `1000 ms`) until the USB drive is removed
and IGN is cycled. Key operational constraints: every visible `/dev1/`
subdirectory other than `<FAMILY>` is deleted and `/dev1/<FAMILY>/APP` is
wiped without backup before `APP0001` is validated, `BOT/` and `SKIN/` must be
omitted, and hidden macOS `._*` AppleDouble files must be absent from
`/x/<FAMILY>/APP/`.

The predicate itself is loader-owned. All six acquired BOT images carry the
byte-identical writer at `0x0001d164` together with the predicate reader, the
backup-region registrar and lookup, and the SRAM system-block binder, all at a
single address delta of `0x082a0d14` from their APP counterparts. USB component
loader `0x00031bc4` requests the set value after the SKIN stage and after the
BOT copy, and reset path `0x00032994` requests the clear value.

Those three sites are the complete reference set. Each acquired loader image
holds the writer address in exactly two naturally aligned words, `0x00031e20`
and `0x000329c4`; exactly three 32-bit pool loads resolve to them, at
`0x00031d02`, `0x00031db6`, and `0x000329a4`, each loading `r1` and each
followed by `jsr @r1`; and no direct `bra` or `bsr` lies within SH-4
displacement reach of the writer. Both set-value sites belong to USB component
staging, so no acquired European loader sets the predicate outside that path.
The scan does not cover an address computed at runtime from smaller immediates.
The owned `X2J90012` Bank 0 dump confirms byte-identical predicate persistence
and USB staging code at constant deltas `-0x48` and `-0x3bc`.

An X2E BOT can therefore be carried by an accepted X2J wrapper without adding
`/ZZPROG/X2E` to the disc. The outer source namespace and inner destination
namespace are deliberately independent in stock code. This proves the
transfer mechanism only. It does not establish compatibility of a European
APP, BOT, configuration tree, language resources, or peripheral payloads with
the owned unit.

The six acquired BOT images confirm that offset `0x110dc` starts with the
three-byte directory family:

| Disc | BOT version | Compared family |
|---|---|---|
| `NISSAN_LOADING` | `X1EH0001` | `X1E` |
| `NISSAN_LOADING` | `X2ED0001` | `X2E` |
| `NISSAN_LOADING` | `X3E80002` | `X3E` |
| `X2EC2001` | `X1EG0001` | `X1E` |
| `X2EC2001` | `X2EC0001` | `X2E` |
| `X2EC2001` | `X3E50002` | `X3E` |

Magic mode is therefore a compiled cross-family BOT preparation path with an
explicit candidate-family storage tree. The outer package entry remains
`/ZZPROG/X2J`; candidate APP, DSP, XTP, SKIN, and BOT destinations use the
candidate BOT family only after that entry succeeds. The same-pass SPLASH
source remains installed-family-relative. The candidate-family APP provides a
conditional startup consumer for the staged BOT and SPLASH trees. This mode
does not compare the documented five-byte software release suffix, disable
file checksums, verify component compatibility, prove the startup predicates,
or establish that a complete European conversion is safe. A constructed X2J
package containing a different-family BOT selects this path only after all
earlier package gates accept it.

## Cold-boot FAT32 USB packaging and rollback

`tools/build_firmware.py` and `Makefile` support packaging and verifying
dedicated cold-boot BOT FAT32 USB trees separately from the runtime PLD
`work/out/usb-update/` tree:

```sh
# Build APP0001 + cold-boot install and stock rollback trees
make build-bot-usb APP=work/backups/APP_<crc32>.bin BLOBS=sh4-blobs.zip

# Verify a prepared tree or mounted FAT32 USB drive offline
make verify-bot-usb USB=/Volumes/08IT_USB

# Stage bot-usb-install/ onto a mounted FAT32 drive with readback SHA-256 check
make write-bot-usb USB=/Volumes/08IT_USB

# Stage the stock rollback tree instead
make write-bot-usb USB=/Volumes/08IT_USB BOT_USB_TREE=work/out/bot-usb-rollback
```

- `build-bot-usb` emits `work/out/bot-usb-install/<FAMILY>/APP/APP0001` (with
  the default-on `0x5245` MFD startup gate patch; pass `--no-mfd-gate-patch`
  to opt out) and `work/out/bot-usb-rollback/<FAMILY>/APP/APP0001` (exact stock
  `APP.BIN`) plus `.sha256.json` receipts stored outside the USB directory
  trees.
- Preflight validation enforces `APP.BIN` size bounds `[0x80, 0x03ffe000]`
  (4-byte aligned), header/section contract, valid 32-bit LE end-around-carry
  checksum, exact 3-byte ASCII family match (`0x110`), absence of `BOT/` and
  `SKIN/` (and all non-`APP` BOT components), absence of runtime PLD files
  (`MMAIN001.DAT`, `ZZPROG/`), and absence of hidden/AppleDouble (`._*`) files
  inside `<FAMILY>/APP/`.
- `write-bot-usb` writes the binary through a temporary staging file with
  `fsync` and SHA-256 readback before replacing `<FAMILY>/APP/APP0001`, prunes
  macOS `._*` / `.DS_Store` inside `<FAMILY>/APP/` and `<FAMILY>/` as well as
  root `._<FAMILY>`, and verifies full readback SHA-256.
- Installation procedure: safely eject the FAT32 USB drive, insert it into the
  08IT USB port with IGN OFF, and power IGN ON. `BOT` renders no progress UI
  and its post-install halt loop (`0x00031a90` in `X2J90012`) toggles only
  internal debug-board LED register `0xb8020000`. The boot splash times out to
  a black screen after ~1 minute independently of HDD1 writes, and a USB
  activity LED stops after `APP0001` is read into RAM while `APP.BIN` and
  `APP.BAK` are still being written sequentially to HDD1. Wait at least 3-5
  minutes from IGN ON, then turn IGN OFF, remove the USB drive, and cycle IGN
  ON to boot the newly written `APP.BIN`.
- Hardware verification (owned X2J bench): both cold-boot install (patched
  `X2J92044` with default MFD gate bypass, `CRC-32 = 0xd6f5055e`) and
  cold-boot rollback (stock `X2J92044`, `CRC-32 = 0x18dfee39`) replaced both
  `/dev1/X2J/APP/APP.BIN` and `/dev1/X2J/APP/APP.BAK` byte-identically while
  leaving `/dev1/X2J/{CNFTBL,DSP,LANG,SKIN}` intact and all 60 static 64 KiB
  NOR Flash sectors (`0xa0000000..0xa037ffff` and `0xa03c0000..0xa03fffff`,
  including `X2J90012` BOT Banks 0-1 and factory NOR PROM `xrcnf` at
  `0xa03f0000`) byte-identical to pre-test baseline. Only runtime A/B
  SRAM-backup NOR sectors `0xa0380000..0xa03bffff` (`CMPL`/`OPEN` `X2J02-00`)
  rotated normally across IGN cycles in `APP`.

## Next acceptance gate

The disc inventory and stock transport selection are recovered far enough to
separate release delivery from development iteration. Analysis remains
read-only and proceeds in this order:

1. Obtain an exact target loader and establish whether it writes the
   `PUD_PromUSBLoader` predicate outside USB staging. Both remaining startup
   conditions are settled on the acquired evidence: boot mode 1 has one
   external origin and no acquired loader references an application boot-mode
   address, and the predicate writer's complete reference set in every acquired
   loader is two USB staging commits plus one reset-path clear.
2. Owned `X2J90012` NOR Flash Bank 0 is dumped and verified across all 24
   64 KiB sectors, confirming the restart vector, APP fallback recovery, and
   cold-boot `boot_mode == 1` USB-to-HDD loader directly on the owned unit.
   An exact X2J optical update package remains unacquired for runtime DVD eject
   notification timing.
3. Preserve the exact all-zero `ZZATTRIB.DAT` baseline. Treat bytes `2..7` as
   opaque and `0x3030` separately as a verified synthetic SAFE marker. Require
   APP in every full mode-0 or mode-2 package and permit absent optional
   components only through their verified result-8 `SKIP` paths. Reject the
   ECU no-medium branch as result-1 failure rather than source absence.
4. Define an exact X2J package verifier and constructor. Preserve the checked
   logical peripheral paths, common segment and BTFW record geometry, trailing
   checksums, bounded enumeration, source-absence policy, and interruption
   model. Bind component unit gates and version policies to exact X2J bytes.
   Reject malformed, foreign-family, wrong-version, and interrupted candidates
   before producing any concrete image.
5. Define the English X2J component set and evaluate the preserved-X2J and
   European-APP candidates against the same harness.
6. Prove fixed-RAM and allocated-RAM execution, cache synchronization, and
   publication ordering on a target-equivalent stand. Independent QEMU
   instruction and branch-outcome coverage is complete.
7. Select an explicit reload request transport and recover a safe lifecycle for
   changed CAN ID registrations. USB removal and reinsertion remains the
   initial ready-edge reload trigger.
8. Evaluate the object-5-to-USB adaptation as a separate persistent transport.

No ISO should be burned and no target should be updated until this gate is
complete and an exact hardware operation is separately approved.
