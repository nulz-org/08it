# Reproducible semantic graph

## Purpose

The semantic graph provides efficient relationship and reachability queries
without making a database the authority for firmware facts. Exact firmware
bytes and compact reviewed sources remain canonical. Memgraph is an idempotent
projection that may be deleted and rebuilt at any time.

## Data flow

```text
exact ignored firmware image + tracked identity registry
  -> deterministic Ghidra program, function, call, and xref exports
  -> complete offline identity, schema, foreign-key, and provenance preflight
  -> project-scoped Memgraph structural projection
  -> reviewed function, entity, relationship, claim, and evidence projection
  -> live inventory and projection-digest audit
```

No navigation, POI, CDDB, phone, music, travel-history, or other personal data
enters this path.

## Authority boundary

`defs/firmware-images.toml` binds a program label to its exact size, SHA-256,
runtime mapping, processor language, Ghidra program name, machine-local export,
and reviewed-source prefix. A Ghidra export is accepted only when its
`program.csv` executable SHA-256 and language identity match this registry.

Reviewed facts live in compact CSV files. A relationship row is a claim, not a
consequence inferred from graph shape. Structural `CALLS` and `REFERENCES`
edges remain semantic-free until a reviewed claim supplies a meaning.

The compact `defs/projection-locks.toml` records full-export counts and hashes
without committing the 1.5 million-row local export. Existing large JSON
reports retain exact execution and parser evidence. They are referenced by
exact report SHA-256 and JSON pointer where needed and are not used as the
query interface.

## Graph schema

| Node | Identity and role |
|---|---|
| `Program` | Exact firmware image and complete projection identity |
| `Func:SemanticNode` | Ghidra function structure with optional reviewed annotation |
| `Address` | Direct or literal-pool xref target |
| `Entity:SemanticNode` | Typed reviewed feature, configuration, CAN, MFD, state, path, or update concept |
| `Claim` | One reviewed semantic property or relationship assertion |
| `EvidenceAnchor` | Exact site, region, registered image, hash-bound report pointer, specification, or hardware record |

Structural relationships are `CONTAINS`, `CALLS`, and `REFERENCES`. Reviewed
domain relationships use the allowlisted types declared by the model, including
`READS`, `GATES`, `INITIALIZES`, `REGISTERS`, `ENABLES`, `SELECTS`, and
`PROCESSES`. Every reviewed relationship carries its claim ID.

Claims connect to their subject through `ASSERTS`, to an optional object through
`OBJECT`, and to evidence or dependent claims through `RESTS_ON`. Confidence is
computed during preflight from the weakest dependency and stored only as a
projection result.

## Current exact projections

Two programs have complete locked projections. The application projection
covers the installed X2J system application. The loader projection covers
`x2e-bot-x2ed0001`, the reviewed representative of the three European
containers that share the `loader-data-13a8e4` data layout.

| Layer | `x2j-app-x2j92044` | `x2e-bot-x2ed0001` |
|---|---:|---:|
| Ghidra functions | 51,917 | 5,975 |
| Resolved calls | 161,982 | 12,481 |
| Direct and literal-pool xrefs | 1,282,042 | 85,486 |
| Reviewed functions | 231 | 10 |
| Domain entities | 154 | 11 |
| Reviewed semantic relationships | 434 | 26 |
| Claims | 1,047 | 55 |

The application projection digest is
`f5f78a3c9c14e0a0c04025b9c81f068c8b7d4b944c3f30714f7e3c98971b4fd2`. The loader
projection digest is
`bfcfcdaa308864f832f0b315f7a90a9ca09762021943c95c715ae8de8557749b`.

The loader command registry reaches its handlers through data pointers rather
than call instructions, so its executable command entries are created from the
verified registry with `SeedFunctions.java` before the export.

## Migration policy

New semantic knowledge is written to a narrow reviewed source before graph
ingestion. Large JSON reports are not extended solely to support lookup. An
existing JSON field may remain the machine evidence for a reviewed row, but
the searchable identity and relationship belong in `defs/`.

Execution matrices stay outside the semantic graph because their individual
scenarios verify implementation coverage rather than describe firmware domain
relationships. Memgraph stores only reviewed summary claims that need graph
queries.

The current migration slice covers MFD availability, the UI string localization
and codec runtime stack (`0x08aea774`, `0x08aead84`, `0x08aeaf0c`, `0x08ae8b5c`),
embedded DynaComware `FDL Font` lookup/metrics (`0x080cbbd4`, `0x080cca98`,
`0x081ee970`, `0x081efb78`) and the HMI word-wrap codec gate (`0x08adce70`,
`0x08adcb00`, `0x08ade16c`), compile-time AM/FM tuner band validators
(`0x08808ae0`, `0x08808b06`, `0x0880b2c8`),
the complete `CNFTBL` selection, two-step checksum validation, 38-item
`0x07d0 -> 0x07b6` transform, and `SYS_CNF` `DefaultTable`/`ConfigTable` loading
and auto-select pipeline (`0x08d7e99e`..`0x08d7ee30`, `0x082c5a74`..`0x082bcdec`,
`0x082c5824`, `0x082c5330`), SRAM layout validation and minor/major reset
boundaries (`0x0820b190`..`0x0820b5a0`), HVAC `VehicleType` `0x6141`/`0x6142`
consumers (`0x08c7db70`, `0x08c7e1b8`, `0x08c76858`), `IOM_Stg` device
registration (`devNo 1..4`, `6`, `7 -> /x`) and detailed `TLOG` native USB
binding (`0x089daf2c`, `0x089db040`, `0x09218570`, `0x0921a6f4`), the `MGR_BT`
`NaviType_Const` predicate (`0x091d6ce8`), and startup DVD record-0
registration (`0x082dc8e8 -> 0x082dc7f4 -> 0x082dda28`), Nismo mode, all twelve
compiled MFD CAN registrations, all twelve `VcanInfoGet_*` decoders and 44
decoded `CanSignal` definitions, `HDLMFD_Update20ms`, `HDLMFD_Getval` numeric
and discrete switches, the source-aware HMI retrieval dispatcher
(`0x091e44b8`), 22 `MfdMetric` consumers (including the packed gear-position
and three-frame fuel-remainder composites and four-mode pressure converter),
downstream gauge scale/unit tables (`0x091f3c68`, `0x091f3d80`, `0x091f3e20`),
widget status flags (`0x091e6824`, `0x091e3158`, `0x091e38dc`), G-force
`float32*` pointer-slot renderers (`0x091f6e04`, `0x091f5bcc`), gear RCL
section-15 icon bindings (`0x091f574c`), and SCPU command `0x64` (`0x0885b62c`
-> `0x0885b764`) RX diagnostic status `0x33`/`0x34`/`0x35` plus `IGN OFF`
(`0x0920c378`) CAN loss handling, exhaustive `MGR_CAN` handle/SCPU occupancy,
the 9-block `OSM_prom` (`0xa0380000`) table and `SYS_CNF_write` NOR Flash
persistence chain, `VehicleType` label/EcoScore/speed-pulse tails, the complete
32-bit `HDLMFD` status word (`0x0920ee48`, `0x05f0` mask, `0x091e6e38` reducer,
GPS clock bit 15, `OBJ_DriveInfo` `RecogSts`/`ObstSts`/`MediaType` enums),
Time Logger USB banner and `0x11c5` error-popup string bindings (`0x1fd4`,
`0x2048..0x204a`, `0x2171`, `0x2179..0x217b`), isolated `TLOG` write-failure
handling (`0x09214488 -> 0x09215b64`), and HDD `/USER/MFD/MTR/MTRINFO.dat`
persistence for `0x119e`/`0x119f`,
the three update tasks plus `SYS_ctrl`, ten recovered PLD peripheral component
paths, three exact European peripheral payload identities, the cross-family
loading selector, the six standard SKIN, BOT, SPLASH, APP, DSP, and XTP
component routes, candidate-family SKIN and BOT destinations, the 4-region
dual-bank + `OPNG` `BOT0001` 3-phase NOR Flash committer (`0x082da2d8`,
`0x082df0ec`..`0x082df978`, table `0x0962d724`), the complete 6-consumer
`/LOADING.DAT` post-restart probe and conditional cleanup lifecycle
(`0x082c8cb4 -> 0x082d2534`, `0x082db2e0`..`0x082db470`, `0x082de302`,
`0x082de458`), PLD component 9 `ECU_PROG` tree staging (`0x082da438`,
`0x082e26b4`, `0x082e2794`), component 18 `ECU_AFTER` cleanup (`0x082da6f8`,
`0x082e6408`), and component 20 `AFTER_PROC` old-family deletion (`0x082e0be4`),
the same-pass installed-family SPLASH source, the dedicated DVD_MEC and BTFW package-trigger,
registration, dispatch, transfer, and completion owners, and the full update
completion restart chain (`PLD_Mgr` -> `SYS_Load` state 14 -> `IOM_Dsp_ejectDisc`
/ `SYS_requestSystemReboot` -> persistent `BOOT` marker `0xb5ffff84` ->
`SYS_ctrl` -> `SYS_powerFinalizer` -> `SYS_resetWrapper` -> `SYS_lowLevelReset`
-> SH-4 P2 `0xa0000030`). The loader slice covers the service console device
binding, the memory transport and its sticky state, the `0xa0380000` PROM
parameter area, the SCIF register base and peripheral clock, and the registry
records that bind console names to handlers.

## Reproduction

Generate the local structural export from the exact registered APP:

```sh
tools/ghidra/headless-analyze.sh work/ghidra-projects v36mfd-app \
  -process APP.BIN -noanalysis -readOnly \
  -scriptPath tools/ghidra \
  -postScript ExportGraph.java \
    work/ghidra-exports/graph/x2j-app-x2j92044 \
  -postScript ExportXrefs.java \
    work/ghidra-exports/graph/x2j-app-x2j92044
```

Generate the loader export from the exact registered BOT container:

```sh
tools/ghidra/headless-analyze.sh work/ghidra-projects v36mfd-bot-x2ed0001 \
  -process BOT0001 -noanalysis -readOnly \
  -scriptPath tools/ghidra \
  -postScript ExportGraph.java \
    work/ghidra-exports/graph/x2e-bot-x2ed0001 \
  -postScript ExportXrefs.java \
    work/ghidra-exports/graph/x2e-bot-x2ed0001
```

Run the complete non-mutating preflight for all locked programs:

```sh
make graph-preflight
```

Or validate a single program directly:

```sh
uv run python tools/memgraph/ingest.py x2j-app-x2j92044 --dry-run
uv run python tools/memgraph/ingest.py x2e-bot-x2ed0001 --dry-run
```

Inspect claim confidence, weakest dependency chains, and reverse impact
offline with `tools/memgraph/provenance.py`:

```sh
uv run python tools/memgraph/provenance.py summary x2j-app-x2j92044
```

Normal dry-run and live ingestion both require an exact projection-lock match.
`--dry-run --candidate` is the only unlocked mode and exists solely to inspect
an intentional source or export change before reviewing the lock update.

Live ingestion and query operation are documented beside the loader in
[`../tools/memgraph/README.md`](../tools/memgraph/README.md).
