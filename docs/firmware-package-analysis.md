# Exact European program-disc analysis

## Result

Two locally supplied artifacts provide exact, hash-identified examples of the
08IT optical program-update format. They contain two distinct ISO 9660 program
discs with three destination families each: `X1E`, `X2E`, and `X3E`.

Neither disc contains `X2J`. The installed `X2J92044` application probes its
own `/ZZPROG/X2J` branch before inspecting payloads, so neither exact disc is a
direct update for the owned Japanese unit. The images remain useful as format,
component, English-resource, and cross-version controls.

No image was executed or written to optical or removable media.

## Artifact identities

| Artifact | Size | SHA-256 | MD5 |
|---|---:|---|---|
| `Nissan_Loading.iso` | 2,308,833,280 | `a9e9e283fcffc32d8a304744833e9d81faacc189d2f2c18e0a6839b7bee279f4` | `5a5a0517e8557a577ec09bebaccdf518` |
| `Update X3E52005.zip` | 1,812,847,645 | `89a72218c4bd257af9cc4e82884cc22af14a14e3c9da5f6ecd169e9c65432fd7` | `593cfd366a24528ea5236beef1a633c9` |
| ZIP member `Update/X2EC2001.ISO` | 2,318,858,240 | `f3ed2fc8bf6f29c637b381547c0db432556f2175c34a37318ab57c4aef5cfca1` | `672ed831cd5f6bb7beb5159bb76ec408` |
| ZIP member `Update/Hitachi-activation-.pdf` | 4,941,116 | `a21e71a2c2a91a4bffca1de92bc6fe563a3190c11f82902861571d1eb292144f` | `2d2d8ff3d389170e01408ea4e10ca9bc` |

The ZIP contains one ISO, one PDF, and one MD5 file. Its embedded MD5 value is
`672ed831cd5f6bb7beb5159bb76ec408` and matches the ISO member. The separately
analyzed ISO copy matches that member by SHA-256. These identities establish
the local bytes, not their upstream chain of custody.

## Optical-disc structure

Both images are runtime-readable ISO 9660 filesystems with Joliet supplementary
descriptors. Neither contains an El Torito boot record. The head unit therefore
does not boot from these discs; the running application opens and interprets
their files.

| Property | `NISSAN_LOADING` | `X2EC2001` |
|---|---:|---:|
| ISO files | 364 | 364 |
| ISO directories | 220 | 220 |
| Declared ISO size | 2,308,823,040 | 2,318,858,240 |
| Bytes after declared volume | 10,240 zero bytes | 0 |
| Top-level files | `MMAIN001.DAT`, `ZZPROG` | `MMAIN001.DAT`, `ZZPROG` |
| Package families | `X1E`, `X2E`, `X3E` | `X1E`, `X2E`, `X3E` |

Each family has the same component skeleton:

```text
ZZPROG/<family>/
  APP/
  BOT/
  CNFTBL/
  DSP/
  ECU_UP/
  LANG/
  SKIN/
  ZZATTRIB.DAT
```

`CNFTBL` is empty in every branch. The populated ECU subtree contains only
`BTFW`, `DVD_MEC`, and `SUB_CPU` payloads. Empty component directories are
retained as part of the package skeleton.

## Disc metadata recognition

Both discs carry the same 4,096-byte `MMAIN001.DAT`, with SHA-256
`2aba17a0c741651995754129463872c0ad6095c1a058d5f782d39b7c71fd54ae`.
Its decoded fields are:

| Selector | Field | Offset | Value |
|---:|---|---:|---|
| 0 | User | `0x000` | `XANAVI` |
| 1 | Maker | `0x040` | `XANAVI` |
| 2 | System | `0x080` | `XIC-NAVI01-01` |
| 3 | Format | `0x0a0` | `FORMAT VERSION X05-00-00` |
| 4 | Data version | `0x0e0` | `DATA VERSION 99/01/24/01` |
| 5 | Parts | `0x120` | `PROGRAM CD-ROM. V00-02-22` |
| 6 | Disc mode | `0x160`, bits 13..15 | `0` |
| 7 | Address type | `0x160`, bits 10..12 | `0` |
| 8 | Disc version | `0x162` | `V**.**.**` |
| 9 | Raw volume-data address | `0x180` | `ffff0000000000000000` |

The exact installed APP contains two readers for `/MMAIN001.DAT`. They open it
with mode `6` and read `0x195` or `0x380` bytes into the same internal buffer.
The shared decoder exposes the ten selectors above. Validator `0x08453388`
extracts selector 0 and accepts an exact `XANAVI` string match. Hash-bound
regions and literal pointers are recorded in
[`app-update-path-evidence.json`](../refs/app-update-path-evidence.json).

This proves recognition of the metadata prefix. It does not bypass the later
family and component checks.

## Exact family versions

| Disc | Family | APP version | APP file | Build date | BOT version |
|---|---|---|---|---|---|
| `NISSAN_LOADING` | `X1E` | `X1EH2001` | `APP0001` | 2014-08-20 | `X1EH0001` |
| `NISSAN_LOADING` | `X2E` | `X2ED2001` | `APP0001` | 2014-08-20 | `X2ED0001` |
| `NISSAN_LOADING` | `X3E` | `X3E82004` | `APP0004` | 2014-05-29 | `X3E80002` |
| `X2EC2001` | `X1E` | `X1EG2001` | `APP0001` | 2014-08-20 | `X1EG0001` |
| `X2EC2001` | `X2E` | `X2EC2001` | `APP0001` | 2014-08-20 | `X2EC0001` |
| `X2EC2001` | `X3E` | `X3E52005` | `APP0005` | 2014-05-29 | `X3E50002` |

The installed loader's normal-versus-magic selector reads exactly three bytes
at BOT file offset `0x110dc`. In every acquired BOT image, those bytes equal
the directory family `X1E`, `X2E`, or `X3E` and form the prefix of the complete
BOT version shown above. The checked package report records this offset, width,
and value for all six files.

The APP selector compares those candidate bytes with the same three-byte field
from the installed flash BOT. An equal family selects normal mode `0`; a
different family selects magic mode `2` and an additional preparation handler.
The exact handler requests the candidate-family root followed by APP, DSP, and
XTP directories through storage selector 1. Its common path builder obtains
the prefix from the candidate BOT family buffer, so an X2E candidate yields
`/X2E`, `/X2E/APP`, `/X2E/DSP`, and `/X2E/XTP`. This is a family-transition
mechanism, not the documented same-or-higher APP version comparison. It also
runs after the separate package-directory gate, so neither unmodified European
disc can reach it through the required `X2J` path. The four directory results
are ignored and the handler itself performs no payload transfer.

The ZIP name highlights `X3E52005`, while its ISO volume is named `X2EC2001`.
The ISO is a three-family set, so neither external filename alone describes
its complete payload.

Every APP and DSP file passes the recovered trailing-word checksum contract.
All six APP headers declare language pattern `00000.**`.

## APP directory records and release ordering

The installed loader reads `0x1c0` bytes from APP file offset `0x100` for each
file below `/ZZPROG/X2J/APP`. The callback projects that window into a
`0x94`-byte record:

| Record offset | Field | APP source | Meaning |
|---:|---|---:|---|
| `0x00` | `fpass` | directory callback | complete candidate path |
| `0x40` | `cond1` | `0x110` | APP family text |
| `0x50` | `ver_text` | `0x160` | APP release text |
| `0x90` | `sum` | final four file bytes | stored trailing checksum word |

The six exact APP files produce the expected `X1E`, `X2E`, or `X3E` `cond1`
value and the six release strings listed above. The package analyzer records
all four projected values for every exact APP. The all-zero `ZZATTRIB.DAT`
value selects the observed post-scan sort. The loader sorts records by
`ver_text` in descending bytewise order.

Selector `0x03d9` compares the selected candidate `ver_text` with installed
release `X2J92044` while SYS_Load is in `LOADING_START_WAIT`. Comparator
`0x082d1810` examines at most 64 unsigned bytes lexicographically, stops when
both operands reach NUL, and treats `*` in either operand as a positional
wildcard. Its wrapper returns:

| Relationship | Result |
|---|---:|
| Candidate newer | `0` |
| Installed newer | `1` |
| Equal or wildcard-equivalent | `2` |
| Invalid state, selector, or record | `-1` |

The three reviewed Program Loading HMI consumers at `0x090c2030`,
`0x090c217c`, and `0x090c23a0` reject only `-1`. They do not branch on results
`0`, `1`, or `2`. The executable therefore exposes and classifies release
ordering but does not automatically reject an equal or older candidate in the
reviewed HMI path. The booklet's same-or-higher check is an operator decision.
Within a valid same-family package, comparing the complete release strings is
equivalent to comparing their differing suffixes. It is not a substitute for
the separate X2J directory and family gates.

## APP family-bound filesystem paths

APP family identity is not confined to the header field at file offset
`0x110`. The analyzer inventories every NUL-terminated absolute path rooted at
`/dev1/<family>`, `/ZZPROG/<family>`, or `/<family>` and binds each occurrence
to its file offset.

| APP set | Occurrences | Unique paths | `/dev1` | installed runtime | `/ZZPROG` |
|---|---:|---:|---:|---:|---:|
| Owned `X2J92044` | 83 | 46 | 11 | 69 | 3 |
| `X1EH2001`, `X2ED2001`, `X3E82004` | 229 each | 81 each | 11 | 215 | 3 |
| `X1EG2001`, `X2EC2001`, `X3E52005` | 236 each | 88 each | 11 | 222 | 3 |

After replacing the three-byte family token with a placeholder, all 46 unique
owned paths occur in every European APP. The first European revision adds 35
unique normalized paths and the second adds 42, primarily for its broader
language set. Each APP set covers `APP`, `BOT`, `CNFTBL`, `DSP`, `ECU_UP`,
`LANG`, `PLD_TMP`, `SKIN`, `XTP`, and `ZZATTRIB.DAT` roots.

All six European `CNFTBL` package directories contain zero files. At the same
time, every European APP contains family-bound configuration paths such as
`/dev1/X2E/CNFTBL` and `/X2E/CNFTBL`. The exact discs are update media for a
preexisting matching-family installation; they do not carry the configuration
needed to construct a complete European filesystem on the owned X2J unit.

Changing the APP header family alone leaves all compiled paths unchanged. A
European APP under an X2J package therefore still requires either a verified
rebase of every relevant family path or a complete parallel European family
tree, including compatible configuration. The path-set relationship does not
establish executable, hardware-manager, configuration, or resource ABI
compatibility.

The analyzer produces a non-emitting, exact in-memory projection for both X2E
candidates. It replaces the header family, all family-bound POSIX and
backslash paths, three standalone runtime family tokens, and seven family
prefixes in header, build, and runtime identity strings. It then recomputes the
trailing APP checksum and verifies that no source-family runtime or identity
token remains:

| APP | Family-token patches | Checksum bytes | Projected SHA-256 |
|---|---:|---|---|
| `X2ED2001` | 243 | `fecbdbac` | `a62c8948819b86dcbcb30cd29585190729f3e2d27fb94aec833b29b39f9cfcf1` |
| `X2EC2001` | 250 | `3955d7cc` | `c40912b4bad6c80eaa305c74ed16ef705ef01146fd4597a778b7b2965d6d33b6` |

Four of the seven identity replacements belong to the APP header: both release
copies, the build identifier, and the composite identifier. The remaining
three feed runtime consumers. Two consumers copy all eight release bytes into
subsystem state; the third copies the first four bytes into an iAP accessory
information response. Their 92-, 108-, and 44-byte functions are respectively
byte-identical in both exact X2E revisions and the owned X2J APP. This binds the
edits to published software identity rather than a hardware-selection branch.

The owned APP has twelve family-bearing identifiers, five more than either
X2E APP. Exact pointer and consumer verification classifies the additional set:

| Identifier offset | Value | Consumer role |
|---:|---|---|
| `0x013a2abc` | `X2J02-00SRAM` | The first eight bytes version two persistent SRAM slots. Bytes 0..5 select the major reset route on mismatch, while bytes 6..7 select the minor migration route. |
| `0x013a4074` | `X2J02-00` | The address is emitted as `ver_t` by an SRAM directory diagnostic formatter. No direct comparison or branch consumes the bytes. |
| `0x01e97f30` | `X2J92044` | MUM copies the release into its workspace before formatting it and requesting `SYSTEM_AREA` metadata. |
| `0x01ef105c` | `X2J1` | A Bluetooth SRAM loader selects legacy `0x5b`-byte to current `0x77`-byte record conversion when the NUL-terminated tag differs. |
| `0x01ef2810` | `X2J1` | Bluetooth GAP initialization compares four tag bytes and restores the header plus default field `0010` when they differ. |

These five consumers do not select APP family, vehicle hardware, or executable
ABI. The SRAM and Bluetooth values are nevertheless persistent-data migration
contracts that a transplanted APP must preserve or deliberately reset. Each
projection preserves 459 source or diagnostic path occurrences as European
build provenance. Every replacement is a same-width data-string edit; no
executable instruction is changed and no patched image is emitted. The missing
X2J-compatible `CNFTBL` content and hardware-manager, resource, subsystem, and
executable ABI compatibility remain required acceptance gates.

## Package metadata and shared components

Every family on both discs has an eight-byte `ZZATTRIB.DAT` containing:

```text
00 00 00 00 00 00 00 00
```

The file size exactly matches the installed loader's minimum callback length.
The normal callback reads only the first little-endian word. Values `0` and
`1` invoke the exact record sorter over APP release text in descending
unsigned bytewise order; every other 16-bit value preserves callback
enumeration order. Both exact discs therefore request sorted candidate order.
Bytes `2..7` are not read by either normal or SAFE SYS_Load callback. They
remain opaque reserved package bytes and must stay zero in any derived
candidate unless an exact package proves another value.

Normal state 3 stores the first word through the primary callback. The
alternate callback is selected only by state 20 `SAFE_FILE_READING` on the
`/LOADING.DAT` recovery route. It ignores the payload word and stores synthetic
marker `0x3030`; this value is not package metadata. The loading-result handler
uses the marker, together with DVD source object 6, to request direct disc
eject during recovery.

Within either ISO, the DSP, ECU, language, skin, and `ZZATTRIB.DAT` trees are
byte-identical across `X1E`, `X2E`, and `X3E`. Between the two ISOs, 340 of 363
common files are byte-identical. Differences are limited to:

- the `X1E` and `X2E` APP payloads;
- all three BOT payloads;
- six `SKIN/IMAGE` cluster files per family;
- the `X3E` APP filename and payload, `APP0004` versus `APP0005`.

Both discs use the same DSP payload, SHA-256
`bef34bed04802992fb2350735fc3d66d426b0cf4b45b080cc7b84b1485456223`.
The owned `X2J92044` DSP has the same hash. This establishes DSP identity only;
it does not establish APP or package compatibility.

## BOT application recovery and restart handoff

All six acquired BOT images contain byte-identical reviewed APP recovery code.
Before transferring control to APP, it probes `APP.BIN`, `APP.TMP`, and
`APP.BAK` in priority order. After loading a valid candidate, it normalizes the
directory so that `APP.BIN` and `APP.BAK` both contain the selected image and
`APP.TMP` is absent.

Combining that selector with the exact eight-step APP staging sequence gives a
deterministic interruption projection. Through four completed handlers, the
installed APP is selected; the state with four completed handlers has no
`APP.BIN`, so the selector uses installed `APP.TMP`. Handler 4 is the commit
point because it promotes the candidate to `APP.BIN`. At and after five
completed handlers, the candidate APP is selected. The hardware-dumped owned
`X2J90012` NOR Flash Bank 0 image (`work/x2j-bot-x2j90012-bank0.bin`,
`1,572,864` bytes, SHA-256
`3cdc4c6eff3fb6d47d495dbb1aa0f60ce9fd751f65f50d0a1d7008f7aee9e195`, 24/24
64 KiB sectors verified against hardware CRC-32) contains byte-identical APP
recovery code at constant delta `-0x3bc` (`0x00031be0..0x00032570`), confirming
this selection model directly for the owned unit.

The owned X2J APP writes `BOOT` (`0x544f4f42`) to address `0xb5ffff84` before
sending reboot request type `0x0064` to `SYS_ctrl`. Every acquired BOT contains
the same marker consumer at `0x0001da28`, reads the same address and word, and
clears the marker after use. A matching marker changes baseline loading mode 1
to mode 4.

The owned APP SYS_ctrl path is exact through its terminal call. High-state 4,
low-state 3, event 6 selects handler `0x082cc124`. Its no-recipient fallback and
its group-3 acknowledgement and timeout paths converge on finalizer
`0x082ca880`, reset wrapper `0x0820bd1c`, and low-level function `0x080037a0`.
The low-level function calls P2 address `0xa0000030`, which resolves to physical
address and BOT file offset `0x30`.

All six BOT images contain the same 148-byte restart vector at that offset. It
initializes low-level state, conditionally calls `0xa0180030`, and then calls
`0xa0010030`. Their reset-wrapper executable code and internal reset primitive
at `0x00032b98` are also identical, but this is a separate BOT path ending at
`0xa0000000`, not the target of the APP call.

The two disc revisions relocate one loading-mode state address and three reset
diagnostic string pointers. The restart vector, marker consumer, wrapper code,
primitive, and their significant call targets remain byte-identical. This
distinction is recorded as two version-local variants in the generated
evidence.

The ordinary operator program-disc route is bound independently in the owned
APP. SYS_Load state 1 writes mode `1`, accepts DVD media event `0x07d0/1` with
payload value `2`, selects source object `6`, and traverses candidate reading,
checksum reading, operator confirmation, backup, and preprocessing. State 12
sends type `0x00c8` with mode `1` to `PLD_Mgr`; handler `0x082de8d0` maps that
value to internal PLD mode `0`. The `0x00a5` classifier that writes SYS_Load
mode `0` is a separate `/LOADING.DAT` recovery path.

Completion state 14 maps `0x07d0/1` to handler `0x082d3788`. With source object
`6`, `LOADINGWAY` payload `0x20` calls `IOM_Dsp_ejectDisc` and `NODISC`
payload `0x10` calls the common reboot requester. SYS_Load subscribes the DVD
DriveInfo object with change mask `0x36`; the canonical object diagnostic and
the DVD mechanism's exact publisher table independently bind these two names
and values. Concrete DVD producers publish `NODISC` through writer index 5 and
`LOADINGWAY` through index 6. The loading-result handler has a separate direct
eject branch that requires the synthetic SAFE recovery marker `0x3030` and DVD
source object 6. The all-zero European `ZZATTRIB.DAT` files are consumed by the
normal callback and do not select that marker-producing route. No exact X2J
package is available to establish runtime notification timing or guarantee the
two-event order for every update disc.

The shared marker proves an exact persistent APP-to-BOT data handoff. The APP
power-state control flow and the common BOT vector offset prove the transfer to
physical address `0x30`, and the owned `X2J90012` Bank 0 dump confirms the
byte-identical 148-byte restart vector at `0x00000030` (sector 0 CRC-32
`0xc46fdf90`), marker consumer at `0x0001d9e0`, reset wrapper at `0x00026064`,
and internal reset primitive at `0x000327dc`. Normal SYS_Load mode `1` does not
enter the mode-2-through-4 acknowledgement branch, but its state-14 DVD media
payload `0x10` supplies an exact reboot edge.

### Candidate-family startup flash consumer

The owned APP and all six acquired European APP executables contain the same
five reviewed startup-flash regions byte-for-byte. The code is relocated
between APP revisions while its control flow and region hashes remain exact:

| Role | X2J address | `X1EH` / `X2ED` / `X3E8` address | `X1EG` / `X2EC` / `X3E5` address | Size | SHA-256 |
|---|---:|---:|---:|---:|---|
| Early boot-stage dispatch | `0x082d5d04` | `0x081e6ff8` | `0x081e6c9c` | 168 | `3264cffee569f2a58be168d691bd1b62a4e6c6545c57ad52d02a499c68185660` |
| BOOT payload HDD-to-FLASH loader | `0x082d6b7e` | `0x081e7e72` | `0x081e7b16` | 244 | `691c6320ce9403add0da48a91285b5ec0e982c09084a1c64229c5e7f02cd1c50` |
| BOOT staging directory scanner | `0x082d6d04` | `0x081e7ff8` | `0x081e7c9c` | 222 | `7f94b1b8e07744fdc14323f6c8145ded3c23022797e2553cbd703a6d859d3c95` |
| SPLASH loader | `0x082d70d8` | `0x081e83cc` | `0x081e8070` | 180 | `948e001c004a3f20b95dce3f18cd34579ec020beb784d4a1d5f9282f20636f70` |
| `PUD_PromUSBLoader` handler | `0x082d71b0` | `0x081e84a4` | `0x081e8148` | 242 | `cbbd072324786dca20992aa0589870439765e07f0b5853ddcfa64903aa635467` |

The X2J image binds the handler to `/dev1/X2J/BOT/` and
`/dev1/X2J/SKIN/SPLASH/`. Each European image substitutes its own compiled
`X1E`, `X2E`, or `X3E` family in both paths. Every acquired APP and paired BOT
therefore agrees on the family that names the startup staging tree.

The early dispatcher returns immediately unless the decoded boot mode equals 1
and calls the handler only while the system execution mode is nonzero. The
handler additionally requires system execution mode 2 and a persistent runtime
predicate equal to 1. It scans the BOOT directory, accepts a payload of
at most `0x400000` bytes, programs persistent FLASH, removes the BOOT staging
tree after an opened-directory scan, and passes the family-bound SPLASH path to
the SPLASH loader. It does not load or execute `APP.BIN`.

Mode 2 writes candidate BOT to `/{candidate_bot_family}/BOT/BOT.BIN` and copies
the complete SKIN tree to `/{candidate_bot_family}/SKIN`. Once the matching
candidate-family APP is running and all three entry conditions pass, its exact
startup handler consumes those candidate-family BOOT and SPLASH trees. This
identifies the missing consumer after restart.

The three conditions have separate origins. The resolver at `0x082d54d4`
masks its own link address with `0x1f000000` and selects execution mode 2 when
the result matches `0x08000000`, so every restart of these images establishes
that condition. The decoder at `0x082c0208` latches boot mode once from bits 3
to 5 of the external 16-bit register `0xb80f0022`. The predicate at
`0x082bde2c` accepts a persistent SRAM system-block byte at offset `0xcc` or a
backup region word at `0xa8001000`. Its only compiled writer at `0x082bde78`
has no literal pool word and no branch within SH-4 displacement reach in the
exact image, and the same holds for the boot-mode setter at `0x082c01d8`. An
ordinary package restart therefore does not enter the stage on its own, and no
second package pass is established.

The loader owns that predicate. All six acquired BOT images contain the same
five persistence routines as the APP images at a single address delta of
`0x082a0d14`: predicate reader `0x0001d118`, predicate writer `0x0001d164`,
backup-region registrar `0x0001d1cc`, backup-region lookup `0x0001d238`, and
SRAM system-block binder `0x0001d2a0`. Their bytes are identical, so both
programs link the same compiled object. Inside BOT the writer is reachable. USB
component loader `0x00031bc4` stages `/dev1/{family}/APP`, `DSP`, `LANG`,
`ECU_UP`, `SKIN`, `CNFTBL`, `XTP`, and `BOT`, and requests the set value at
`0x00031d04` after the SKIN stage and at `0x00031db8` after the BOT copy. Reset
path `0x00032994` requests the clear value at `0x000329a6`. Orchestrator
`0x00031e98` reads the same predicate through wrapper `0x000317b4` and reports
`Now launching Boot loader.` when it reads 1 or when the SKIN status field
behind `0x00030e20` is nonzero.

BOT also creates the storage that carries the flag. Initializer `0x0001cd78`
stamps the `v114` signature, binder `0x0001d2a0` requests resource 72 with 224
bytes and validates that signature before calling the registrar, and the
registrar assigns nine twelve-byte backup records inside the uncached window
`0xa8001000` to `0xa800107f`. The predicate byte occupies system-block offset
`0xcc`. The separate four-byte run-mode field at offset `0xd4` accepts 0 to 3
and is not part of this gate.

Both disc revisions relocate the system-block pointer, its signature string,
two block aliases, and three helper addresses. All reviewed code bytes, field
offsets, call sites, and staging strings stay identical across all six images.
The generated evidence records this as two version-local variants.

Those three call sites are the complete reference set of the writer. Each
acquired loader image holds the writer address in exactly two naturally aligned
words, `0x00031e20` and `0x000329c4`. Exactly three 32-bit pool loads resolve to
those words, at `0x00031d02`, `0x00031db6`, and `0x000329a4`, each loading `r1`
and each followed by `jsr @r1`. No direct `bra` or `bsr` lies within SH-4
displacement reach of the writer. The scan covers aligned pool words, their
loads, and direct branches; it does not cover an address computed at runtime
from smaller immediates.

The reference set separates the two request values. Both set-value call sites
belong to the USB component loader, and the only remaining site is the
reset-path clear, so no acquired European loader sets the predicate outside USB
component staging.

The writers observed here match across all six acquired European `X1E`, `X2E`,
and `X3E` loaders and the owned `X2J90012` NOR Flash Bank 0 dump (at delta
`-0x48` for the persistence module `0x0001cd30..0x0001d258` and delta `-0x3bc`
for `0x000313f8`, `0x00031808`, `0x00031adc`, `0x000325d8`). All reviewed
staging paths run on the loader cold-boot USB staging path; persistent SRAM
contents on the owned unit are only set when `SKIN/` or `BOT/` is staged.

Boot mode has a single external origin. The owned APP and all six acquired BOT
images link the same compiled boot-mode module at address delta `0x082a0e48`
and the same system initializer at delta `0x082a0b58`: getter `0x0001f37c`,
setter `0x0001f390`, decoder `0x0001f3c0`, and initializer `0x0001c2f4`. Each
initializer calls its decoder first. Each decoder reads 16-bit register
`0xb80f0022` once, inverts it, keeps mask `0x38`, and maps the eight selector
values to modes 1 to 8 with the secondary code map `0x10`, `0x11`, `0x2a`,
`0x28`, `0x18`, `0x13`, `0x2c`, `0x28`. Mode 1 requires selector `0x00`, so
register bits 3 to 5 must read as 1.

Each program keeps the decoded value in its own word. The APP uses `0x09f74810`
with one-shot guard `0x09f74820`, selector byte `0x09f7480c`, and code byte
`0x09f7480d`. The loader uses `0x13c2250c`, `0x13c2251c`, `0x13c22508`, and
`0x13c22509`. No acquired BOT image contains an aligned word equal to any APP
boot-mode address. The APP setter has no reference at all. The loader setter has
exactly one: entry `0x000291b8` of the loader debug command table, described as
`SYS Run dummy message(for boot).`. Its command 20 writes 1 to the
loader-private word, prints
`test bit normal set & Send[SYS_STA_RUN_NORMAL] -> Prog`, and sends a run-state
message.

The loader consumes its own boot mode on two verified paths:

- Skin source selector `0x000307d8` (`0x0003041c` in `X2J90012`) compares mode
  against `5` at `0x00030836` and resolves `/x/{family}/SKIN` for mode `5` and
  `/dev1/{family}/SKIN` otherwise.
- Cold-boot USB dispatcher `0x00026db8` (`0x00026828` in `X2J90012`) explicitly
  tests **both** `boot_mode == 1` (`cmp/eq #0x1, r0` at `0x00026dee` EU /
  `0x0002685e` X2J) and `boot_mode == 5` (`cmp/eq #0x5, r0` at `0x00026df2` EU /
  `0x00026862` X2J) whenever `USB2_mgr` reports a mounted FAT USB volume at `/x`
  (`0x000bf9c4` EU / `0x000c00a8` X2J).

### Cold-boot `boot_mode == 1` USB-to-HDD loader (EU controls and `X2J90012`)

All six European `BOT` images and the owned `X2J90012` NOR Flash Bank 0 dump
contain byte-identical executable code across all 15 reviewed cold-boot USB
loader regions (recorded in `refs/firmware-package-evidence.json` under
`cold_boot_usb_loader`):

1. `USB2_mgr` (`0x000bf8e8` in `X2ED0001`, `0x000bf7f0` in `X2EC0001`,
   `0x000bffcc` in `X2J90012`) mounts a FAT12/FAT16/FAT32 USB mass-storage
   volume at `/x` unconditionally on every cold boot.
2. When `usb_ready_check` (`0x000bf9c4` / `0x000bf8cc` / `0x000c00a8`) returns
   `1` and `getBootMode()` (`0x0001f37c` EU / `0x0001f468` X2J) returns `1`
   (production strap `0xb80f0022` selector `0x00`), `usb_boot_dispatch`
   (`0x00026db8` EU / `0x00026828` X2J) calls `usb_normal_mode_entry(0)`
   (`0x000329cc` EU / `0x00032610` X2J, `" Normal mode!!\n"`) ->
   `usb_loading_orchestrator` (`0x00031e98` EU / `0x00031adc` X2J).
3. `usb_dir_scanner` (`0x000315ec` EU / `0x00031230` X2J) probes eight
   directories from the ROM pointer table (`0x00145e40` in `X1EH`/`X2ED`/`X3E8`,
   `0x00145d40` in `X1EG`/`X2EC`/`X3E5`, `0x00147054` in `X2J90012`):
   `/x/<FAMILY>/{APP,DSP,LANG,XTP,BOT,ECU_UP,SKIN,CNFTBL}/`.
   Single-file components (`APP`, `DSP`, `XTP`, `BOT`) use
   `usb_first_regular_file` (`0x00031360` EU / `0x00030fa4` X2J), which skips
   only `.` and `..` and selects the first regular file regardless of filename.
4. If any directory contains a payload, `usb_loading_orchestrator` calls
   `foreign_family_cleanup` (`0x00030ecc` EU / `0x00030b10` X2J) **before**
   `usb_component_loader` (`0x00031bc4` EU / `0x00031808` X2J) and before any
   `APP0001` size or EAC validation. `foreign_family_cleanup` skips only `.`
   and `..` and recursively deletes every visible subdirectory (`S_IFDIR`)
   under `/dev1/` whose name differs from `<FAMILY>` without filtering by
   3-character family-name format.
5. For `APP`, `usb_component_loader` deletes `/dev1/<FAMILY>/APP` (`deltree`),
   recreates it, and invokes `usb_app_loader_wrapper` (`0x0003195c` EU /
   `0x000315a0` X2J) -> `usb_binary_installer` (`0x000317d0` EU / `0x00031414`
   X2J). The installer reads the file into `0x08002000` (bounded to
   `0x03ffe000` bytes by `usb_read_file_bounded`), validates the 32-bit LE
   end-around-carry checksum via `0x0001c1a0(0x08002004, size - 4, 0) == 0`
   (`0x0001c158` in `X2J90012`), and writes both `/dev1/<FAMILY>/APP/APP.BIN`
   and `/dev1/<FAMILY>/APP/APP.BAK` sequentially through `APP.TMP`.
6. When neither `SKIN/` nor `BOT/` is present on USB, the persistent startup
   predicate stays clear and `usb_loading_orchestrator` enters the intentional
   infinite halt loop `usb_halt_loop(0)` (`0x00031e4c` EU / `0x00031a90` X2J,
   toggling internal development-board LED register `0xb8020000` with mask
   `0x5555` on success or `0xaaaa` on error every `1000 ms`) without updating
   the LCD or launching `APP.BIN`. Because the boot splash times out to a
   black screen after ~1 minute independently of `usb_binary_installer` HDD1
   writes, production-enclosure installations require a timed wait (3-5
   minutes from IGN ON) before turning IGN OFF, removing the USB drive, and
   cycling IGN ON to boot the newly written `APP.BIN`.

Hardware validation on the owned `X2J` bench confirms both directions of this
path: cold-boot install (`CRC-32 = 0xd6f5055e`) and cold-boot rollback to
stock `X2J92044` (`CRC-32 = 0x18dfee39`) each wrote identical `APP.BIN` and
`APP.BAK` images to `/dev1/X2J/APP/`, preserved `/dev1/X2J/{CNFTBL,DSP,LANG,SKIN}`,
and left all 60 static 64 KiB NOR Flash sectors (`0xa0000000..0xa037ffff` and
`0xa03c0000..0xa03fffff`) byte-identical to baseline; only runtime A/B
SRAM-backup sectors `0xa0380000..0xa03bffff` (`CMPL`/`OPEN` `X2J02-00`)
rotated across normal `APP` IGN cycles.

Safety constraints of this native cold-boot USB path:

- `foreign_family_cleanup` runs before `usb_component_loader` and before
  checking `APP0001` size or EAC, recursively deleting every visible
  subdirectory (`S_IFDIR`) under `/dev1/` whose name differs from `<FAMILY>`
  (not limited to 3-character family names).
- `deltree` wipes `/dev1/<FAMILY>/APP` (`APP.BIN` and `APP.BAK`) before
  reading or EAC-checking the USB file, so this path cannot back up an unknown
  stock `APP.BIN`.
- `BOT/` and `SKIN/` directories must be omitted so NOR Flash is never modified
  and `PUD_PromUSBLoader` is never armed.
- `usb_first_regular_file` skips only `.` and `..`; macOS Finder AppleDouble
  files (`._*`) written into `/x/<FAMILY>/APP/` will be selected first and fail
  checksum validation unless excluded.

Boot mode 1 in the running APP is still established only by external register
`0xb80f0022` at APP start; no package pass or ordinary restart triggers
`PUD_PromUSBLoader` unless the persistent startup predicate is also set by
`SKIN/` or `BOT/` USB staging.

The PLD component schedule is also exact. Ordinary internal mode `0` expands
`BEFORE`, `FLASH`, `NAVI`, `AFTER`, and `LANG` into 20 component states from
before-processing through language. The full `NAVI` group contains APP, DSP,
XTP, ECU and peripheral stages, and configuration. Cross-family mode `2`
contains the same state set but runs the full `NAVI` group before skin, BOT, and
splash. This ordering makes a foreign APP active before the subsequent FLASH
group completes, so mode `2` is not a conservative BOOT-first conversion path.

Sixteen component state tables classify all 22 PLD component handlers. The 18
package-bearing components have source-absence policies; `LOAD_MODE`, `BEFORE`,
`ECU_AFTER`, and `AFTER` are control machines without package-source probes.
APP is mandatory in full modes `0` and `2`: an absent APP produces result `1`,
records `ERROR`, and terminates the nested sequence. Absent skin, BOT, splash,
DSP, XTP, ECU, audio, equalizer, radio, display, DTV, sub-CPU, configuration,
or language sources produce result `8`, record `SKIP`, and continue in every
mode that selects them. Splash-only mode `5` converts result `8` to `ERROR`,
making that source mandatory. ECU additionally maps a no-medium failure to
result `1`, which terminates all five ECU-bearing modes.

The verified skip of an absent configuration payload explains why an update
disc can carry an empty `CNFTBL` directory for a preexisting installation. It
does not establish that the retained X2J configuration is compatible with a
European APP.

The peripheral source contract is exact at the owned APP boundary. Selectors
`0x13` through `0x17`, `0x19` through `0x1b` construct logical source paths for
audio program, equalizer, HD radio, XM radio, display, DTV program, DTV data,
and sub-CPU under `/X2J/ECU_UP`. The component constructors bind those paths to
unit connection gates, selector bytes, and the available pre-upload version
comparisons. The path iterator has a 256-byte descriptor path capacity and a
304-byte manual enumeration buffer with the rule `directory length + entry
length + 4 <= 304`.

Audio, display, DTV, and sub-CPU files use a common verified container family:
a little-endian segment count at offset `0x40` in the range 1 through 128, a
32-byte segment table beginning at `0x50`, and a trailing big-endian checksum
word. Each record begins with little-endian source offset and size fields. The
checksum accumulator reads big-endian 32-bit words and applies end-around carry
after every addition. A package verifier must establish this structure and
component-specific target compatibility independently. The acquired files are
stored under their exact `ZZPROG/X2E` tree; the `/X2J` paths above describe the
owned APP's logical lookup and do not make the samples X2J candidates.

The checked ISO analyzer validates all three populated peripheral payloads in
every family branch of both discs. The six instances of each component are
byte-identical:

| Component | Version | Size | Whole-file SHA-256 | Container result |
|---|---:|---:|---|---|
| `SUB_CPU/VCAN_SUB.BIN` | `19` | 61,556 | `c4f105c2e428750828ebd595579782102a112fe06745b58f37df87fc746edc04` | One segment at `0x70`, size `0xf000`, exact payload-area coverage |
| `DVD_MEC/DVDMEC00.BIN` | `000243` | 4,196,468 | `f3dd7b62f97963a3258857538763263e69468bb31a2cfd90e8764f83fd6f0288` | One segment at `0x70`, size `0x400800`, exact payload-area coverage |
| `BTFW/BT_E0450` | `E0450` | 949,076 | `4d04ef4d1cade1a618a99de4de619b949c880b05f584c56b53a4f58387822096` | Two `0x50`-byte records and two zero padding ranges |

The sub-CPU segment has SHA-256
`7133d4aa1dfcc26f4a32706f4326089caa43502e9b6d230d908b29498c804e3d`
and metadata fields `20120221` and `08IT_VCAhex`. The DVD mechanism segment
has SHA-256
`7610417f30434562f7bed08af9a715a720244ba1f5adc6b60afaf58d9b2dc787`
and metadata fields `121126` and `08S_FLASROM`. Both common containers exactly
cover the area between their tables and trailing checksums.

The BTFW reader seeks to file offset `0x40`, requires a record count of two,
probes names at `0x60` and `0xb0`, and reads the selected record's
little-endian source offset and size. The exact container supplies a 6,247-byte
`BTFW./sub` payload at `0xf0`, followed by a 942,572-byte `E0450./mot` payload
at `0x1960`. Their SHA-256 values are
`df2055a1ece469e0638debe58f59eade5a859c77fa26069add59b60382bdd87f`
and `389d95e9a514e527bcacef05e5f7ab0f6e880fff47f8f80b01cd5cf8ae28ac80`.
The only unclaimed ranges contain nine and four zero bytes. All three complete
files satisfy the recovered trailing big-endian checksum contract.

The exact bytes and container geometry do not establish compatibility with the
owned X2J hardware. The analyzer also records that the audio, display, and DTV
source directories are empty rather than treating them as implicit payloads.

## English and MFD relevance

The language tree is byte-identical between the two images and exposes voice
directories `DT`, `FR`, `GE`, `IT`, `PR`, `RU`, `SP`, `UK`, and `USR` with
`LANGVER.DAT` value `00000.54`. The installed X2J APP's wildcard pattern
accepts this value in its narrow version comparison.

The European APP images contain direct user-interface strings `Select
Language`, `English (km)`, and `English (mile)`. The installed Japanese APP
does not contain these three direct strings, and its installed voice tree has
only `JP`. English support therefore cannot be reduced to replacing the
`LANG` directory. At least APP resources and destination behavior are involved.

All six European APP images also contain these static markers:

- `HDLMFD_Task` and `HDLMFD_File`;
- `SFUNCTIONNSM`;
- `MFD_ID_SHEET_MFD_NISMO_MODE`;
- `MFD_ID_BUTTON_FOOTER_MENU_BTN`;
- `/USER/MFD/TIME` and `/MFD/TLOG`.

Their presence shows that the same broad MFD, Nismo, and lap-log vocabulary is
compiled into the European applications. It does not establish identical
control flow or runtime gates. The hash-bound X2J analysis remains the source
for behavior on the owned unit.

## Installation booklet

The PDF named `Hitachi-activation-.pdf` is actually `Navigation System Map
Update Installation Booklet`, document code `S0047-0229-010`, dated 2011-02-17.
Its software-update section describes this native sequence:

1. Start the vehicle and disable Bluetooth.
2. Restart after at least ten seconds.
3. Insert the Application Software disc.
4. Wait for the Program Loading screen.
5. Compare the last five version characters. The procedure skips loading when
   the installed version is the same or higher.
6. Select the displayed software version, then `Load`, then `Yes`.
7. Keep the ignition state unchanged while boot data and program data are
   rewritten.
8. Eject the disc when prompted and allow the unit to restart.

The later map-update portion is outside this project's scope. The booklet is
supporting procedure evidence, not proof that either supplied ISO targets the
owned unit.

## Delivery decision

The optical path is a viable delivery mechanism for a future patch, subject to
an exact `X2J` package and complete offline verification. The supplied discs
resolve the outer ISO layout, `MMAIN001.DAT`, the complete eight-byte
`ZZATTRIB.DAT` example, component naming, APP and BOT headers, checksums, and
English resource inventory.

The next acceptance gates are:

1. Owned `X2J90012` NOR Flash Bank 0 (`work/x2j-bot-x2j90012-bank0.bin`) is
   dumped and verified across all 24 64 KiB sectors; its early APP selector,
   restart vector, boot-mode decoder, startup predicate, and cold-boot USB
   loader are byte-identical to the six European controls. An exact `X2J`
   optical update package remains unacquired for DVD notification timing.
2. Preserve `ZZATTRIB.DAT` bytes `2..7` as zero and the first word as zero for
   deterministic newest-first APP ordering. A nonzero exact package is still
   needed to assign vendor domain labels, but the owned APP's complete read
   behavior no longer blocks a strict zero-attribute verifier. Treat `0x3030`
   as a separate synthetic SAFE recovery marker.
3. Obtain an exact `X2J` update package or construct an `X2J` package only after
   the validator and rollback model can reject every malformed candidate.
   Require APP for full modes `0` and `2`. Permit absent skin, BOT, splash, DSP,
   XTP, ECU, audio, equalizer, radio, display, DTV, sub-CPU, configuration, and
   language only through their verified result-8 `SKIP` paths. Reject the ECU
   result-1 no-medium branch. Preserve the checked exact peripheral path,
   segment-table, BTFW record, and trailing-checksum validations. Bind the
   remaining unit gates and version policies to an exact X2J candidate before
   accepting any peripheral payload.
4. Treat English conversion as a controlled X2J APP and resource adaptation,
   unless another exact X2J multilingual package proves a narrower path.

No candidate should be written to media or installed until those gates are
complete and the exact hardware operation is separately approved.

## Reproduction

The deterministic analyzer reads the ISO files directly, verifies every ZIP
member, hashes all in-scope program files, parses the exact headers, and
compares them with the manifest-bound owned installation:

```sh
python3 tools/firmware_package.py \
  work/size-heavy/Nissan_Loading.iso \
  "work/size-heavy/Update X3E52005.zip" \
  work/firmware-candidates/x2ec2001-container/X2EC2001.ISO \
  --owned-root work/hdd1-root \
  --manifest refs/mk4050gac-hdd1-manifest.json \
  --app-update-evidence refs/app-update-path-evidence.json \
  --owned-bot work/x2j-bot-x2j90012-bank0.bin \
  --owned-nor-crc-map work/x2j-nor-crc32-map.json \
  --output refs/firmware-package-evidence.json
```

The generated report contains hashes, extents, sizes, parsed metadata, static
marker positions, early APP recovery, the APP/BOT restart handoff, the
loader-side startup predicate with its complete writer reference set, the
shared boot-mode module and its external register origin, the verified
cold-boot `boot_mode == 1` USB-to-HDD loader chain across all six European BOTs
and owned `X2J90012` Bank 0, the candidate-family startup BOOT and SPLASH
consumer, exact cross-image relations, and compatibility boundaries. It
contains no proprietary payload bytes.
