# Firmware and English-language matrix

## Purpose and evidence classes

This matrix separates exact owned bytes, exact local candidate bytes, official
service documentation, and community reports. A version string is an index
key, not proof of binary identity, chronology across families, or
compatibility.

Exact candidate inventories are in
[`firmware-package-evidence.json`](../refs/firmware-package-evidence.json).
Candidate payloads remain under ignored local work paths and are not committed.

## Current matrix

| Family or version | Destination evidence | Source class | Binary status | Relevance |
|---|---|---|---|---|
| `X2J92044` | `X2J` package path, JP-only installed voice tree | Exact owned bytes | APP, DSP, LANG, and backups hash-identified | Ground truth |
| `X1EH2001` | European `X1E` branch | Exact local candidate | APP and complete package tree hash-identified | Newer local X1E sample by build suffix only |
| `X1EG2001` | European `X1E` branch | Exact local candidate | APP and complete package tree hash-identified | Alternate X1E sample |
| `X2ED2001` | European `X2E` branch | Exact local candidate | APP and complete package tree hash-identified | Closest local regional prefix to X2J, not a compatibility claim |
| `X2EC2001` | European `X2E` branch | Exact local candidate | APP and complete package tree hash-identified | Alternate X2E sample |
| `X3E82004` | European `X3E` branch | Exact local candidate | APP and complete package tree hash-identified | X3E control sample |
| `X3E52005` | European `X3E` branch | Exact local candidate | APP and complete package tree hash-identified | Alternate X3E control sample |
| `X1U62025` | North American service bulletin | Official primary | Version only | English 08IT control sample |
| `X2U22025` | North American service bulletin | Official primary | Version only | English 08IT control sample |
| `NTB12-070/ITB12-054` disc | North American Infiniti V36 and related models | Official primary | Disc identifier only; bulletin prints no target program version | Confirms V36 DVD delivery and boot/program/language stages |
| `X1UC2003` | North American English, attributed to dealer disc | Secondary report | No acquired bytes or verified digest | Candidate later V36 family member |
| `X1UC2007` | North American English, unknown shared ISO | Secondary report | No acquired bytes; poster reports MD5 `ec90e80ba03eb3afdc9ea83aa30c77c7` | Candidate later image requiring provenance recovery |
| `X1E72002` | European report | Secondary report | Not present in either exact local ISO | Missing European comparison member |
| `XRU32008` | Russian localization report | Commercial secondary source | No acquired bytes or verified digest | Localization comparison set, not an English candidate |

The exact European APP build dates are 2014-08-20 for `X1E` and `X2E`, and
2014-05-29 for `X3E`. The installed `X2J92044` build date is 2016-02-23.
Version suffixes are family-specific and must not be ordered globally.

The official 2011 Nissan bulletin names `X1U62025` and `X2U22025` after DVD
loading. The official 2016 Infiniti bulletin applies to V36 but does not print
the resulting version. Community reports associate its dealer disc with
`X1UC2003` and a later unknown-source image with `X1UC2007`; this relationship
remains unverified until both discs are byte-identified.

A Japanese owner report records a dealer transition from `X2J92042` to
`X2J92044` in November 2016. This corroborates the observed version timeline,
but the exact installed APP hash remains the authoritative project source.

## Exact European set

The two exact ISOs contain the same three-family layout and 364 files each:

| ISO volume | APP branches |
|---|---|
| `NISSAN_LOADING` | `X1EH2001`, `X2ED2001`, `X3E82004` |
| `X2EC2001` | `X1EG2001`, `X2EC2001`, `X3E52005` |

All branches carry `LANGVER.DAT` value `00000.54` and voice directories `DT`,
`FR`, `GE`, `IT`, `PR`, `RU`, `SP`, `UK`, and `USR`. The language trees are
byte-identical between the ISOs. The DSP, ECU, and splash payloads are also
byte-identical between them.

The populated peripheral subtree consists of `SUB_CPU` version `19`, DVD
mechanism version `000243`, and Bluetooth firmware `E0450`. Each complete file
is byte-identical across all six family branches and both ISOs. The checked
analyzer validates the two common one-segment containers, the two-record BTFW
container, and all three trailing checksums. Empty audio, display, and DTV
directories contain no implicit payloads.

The common DSP has SHA-256
`bef34bed04802992fb2350735fc3d66d426b0cf4b45b080cc7b84b1485456223`.
It is byte-identical to the owned X2J DSP. The shared DSP removes one possible
regional difference from these samples, but it does not make their APP, BOT,
skin, or family selection compatible.

The two ISOs differ in the X1E and X2E APP payloads, all three BOT payloads,
six `SKIN/IMAGE` clusters per family, and the X3E APP payload and sequence.
Those differences define the first exact comparison set for locating
destination, variant, and version decisions.

## English conversion boundary

The current loader asks for `/ZZPROG/X2J`, so a foreign directory is not a
drop-in update. Neither exact European ISO contains `X2J`.

The verified language check is narrower than destination compatibility:

```text
installed APP pattern: 00000.**
installed LANGVER.DAT: 00000.23
candidate LANGVER.DAT: 00000.54
rule: APP '*' accepts any byte; every other position must match
```

The candidate value passes this function. That result says nothing about the
family gate, APP resources, voice coverage, model configuration, or hardware.

The family is also compiled into the APP filesystem namespace. The owned APP
contains 83 exact family-path occurrences and 46 unique paths under
`/dev1/X2J`, `/ZZPROG/X2J`, and `/X2J`. The European revisions contain 229 or
236 occurrences and 81 or 88 unique paths under their own `X1E`, `X2E`, or
`X3E` roots. Editing only header offset `0x110` does not change those paths.

A later BOT-family comparison provides a distinct cross-family mode 2. Its
exact preparation handler creates the candidate-family root and APP, DSP, and
XTP directories; an X2E candidate therefore selects `/X2E`, `/X2E/APP`,
`/X2E/DSP`, and `/X2E/XTP`. The outer package entry remains `/ZZPROG/X2J`.

The later source-to-destination bridge is also exact. APP uses the selected
candidate-record path from the X2J wrapper. DSP and XTP enumerate the first
ordinary file below `/ZZPROG/X2J/DSP` and `/ZZPROG/X2J/XTP`. The shared copy
handler writes through storage selector 1 to `/X2E/APP/APP.TMP`,
`/X2E/DSP/DSP.TMP`, or `/X2E/XTP/XTP.TMP` when the candidate BOT family is
X2E. A stock cross-family package therefore needs an accepted X2J wrapper but
does not need a second `/ZZPROG/X2E` source tree. This routing does not prove
component or resource compatibility.

The same-pass SPLASH selector remains installed-family-relative, while SKIN
and BOT are staged under the candidate family. The post-restart consumer is
separate and exact: all six European APP images contain the same reviewed
startup-flash code as X2J and bind it to
`/dev1/{running_app_family}/BOT/` and
`/dev1/{running_app_family}/SKIN/SPLASH/`. A running X2E APP can therefore
consume the X2E BOT and SPLASH staging created by mode 2 when boot mode is 1,
system execution mode is 2, and the persistent runtime predicate is 1. The
restart establishes only execution mode 2; boot mode comes from external
register bits and the predicate comes from persistent locations that only
loader code writes. The code identity therefore proves this conditional handoff
but not automatic entry after restart or complete European compatibility.

Every exact European branch has an empty `CNFTBL` directory, while its APP
contains paths to a family-specific configuration root. These discs assume a
preexisting European installation and do not supply the missing configuration
for a full X2J-to-European conversion. A European APP experiment therefore
needs verified path rebasing or a complete compatible family tree in addition
to the APP payload.

An exact non-emitting rebase projection covers both X2E APP candidates.
`X2ED2001` requires 243 same-width family-token changes and projects to SHA-256
`a62c8948819b86dcbcb30cd29585190729f3e2d27fb94aec833b29b39f9cfcf1`;
`X2EC2001` requires 250 and projects to
`c40912b4bad6c80eaa305c74ed16ef705ef01146fd4597a778b7b2965d6d33b6`.
The projection validates the recomputed APP checksum and absence of residual
X2E runtime or identity tokens without writing an output file. Seven header,
build, and runtime identity prefixes are rebased; 459 source and diagnostic
paths retain European provenance. Three X2E identity-publishing consumer
functions are byte-identical to their X2J counterparts, but X2J has five
additional family-bearing identifiers. The projection does not establish
compatible X2J configuration, subsystem coverage, resources, or executable
ABI.

All six European APP images contain direct strings for `Select Language`,
`English (km)`, and `English (mile)`. The exact Japanese APP lacks those three
direct UI strings. The European voice tree contains nine regional directories,
while the installed tree contains only `JP`. These observations make a
language-directory-only conversion unlikely. The working hypothesis is a
controlled X2J APP and resource adaptation, unless an exact multilingual X2J
package proves a narrower path.

## MFD and Nismo relevance

Every exact European APP contains static markers for the MFD task, Nismo
special function, Nismo sheet, Time Logger footer menu, lap records, and
detailed logs. This is useful cross-family evidence that the feature vocabulary
was not confined to the Japanese build.

Static marker presence does not prove the same control flow, feature gate, or
configuration semantics. Behavioral claims for the owned unit remain bound to
the exact X2J control-flow reports. Cross-family APP analysis should focus on
the already known gate and resource paths rather than infer behavior from
strings alone.

## Source and provenance boundary

The local ISO and ZIP bytes are exact and hash-identified. The ZIP's embedded
MD5 matches its ISO member, and the separately analyzed copy matches that
member by SHA-256. Their upstream chain of custody is not independently
verified, so they remain secondary-source candidate bytes rather than official
release masters.

The current HERE page for the 2010 G Coupe says its map update is discontinued
and unavailable through the site or dealers. This statement concerns map
distribution, not the reprogramming DVD, so it does not establish the current
availability of all service software.

## Candidate acceptance rules

A candidate becomes hardware-testable only after all of the following are
recorded and verified:

- complete ISO size, SHA-256, source, acquisition date, and transport path;
- full `/ZZPROG` tree and component hashes;
- exact APP identifier, build timestamp, executable hash, and mapped hardware
  or destination selectors;
- DSP identity and checksum;
- language version, voice destinations, UI string and resource coverage;
- `MMAIN001.DAT`, `ZZATTRIB.DAT`, and component selection results;
- exact PLD mode schedule, mandatory APP presence, verified skip policies for
  skin, BOT, splash, DSP, XTP, ECU, audio, equalizer, radio, display, DTV,
  sub-CPU, configuration, and language, mandatory splash-only mode-5 source,
  and a rejected ECU no-medium result-1 branch;
- exact startup BOOT and SPLASH path binding plus an external way to establish
  boot mode 1 and a target loader that writes the persistent runtime predicate,
  since the restart itself establishes only system execution mode 2;
- exact peripheral logical-path selectors, bounded source enumeration, common
  segment-container geometry, trailing big-endian checksum, unit preconditions,
  and pre-upload version policy for every included peripheral payload;
- normal-loader decision against an offline model of the owned `X2J` state;
- staging, interruption, restart, rollback, and duplicate-media recovery tests.

The exact European images satisfy the identity and inventory portions only.
They must not be written to optical media or installed on the owned unit.

## Reviewed sources

- [Nissan NTB11-073 service campaign](https://static.nhtsa.gov/odi/tsbs/2013/SB-10040508-8156.pdf)
- [Infiniti ITB12-054b service bulletin](https://static.nhtsa.gov/odi/tsbs/2016/SB-10091569-2280.pdf)
- [MyG37 reprogramming-disc thread](https://www.myg37.com/forums/audio-video-and-electronics/301795-ntb12-070-itb12-054-reprogramming-disc.html)
- [MyG37 reprogramming-disc thread, page 2](https://www.myg37.com/forums/audio-video-and-electronics/301795-ntb12-070-itb12-054-reprogramming-disc-2.html)
- [Japanese X2J92044 update report](https://minkara.carview.co.jp/userid/913135/car/1275380/3992150/note.aspx)
- [Russian XRU32008 service report](https://jni-motors.ru/blog/obnovlenie-navigatsii-na-nissan-infiniti-s-gu-08it)
- [HERE 2010 G Coupe availability page](https://infiniti.navigation.com/product-list/Catalog/Catalog_G-Coupe_2010/en_US/InfinitiNA/USD)
