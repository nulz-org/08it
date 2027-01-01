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

## Locked projections

Two programs carry locked projections in
[`../defs/projection-locks.toml`](../defs/projection-locks.toml), which is the
canonical source for exact row counts and projection digests (checked by
`make check`):

- `x2j-app-x2j92044` – installed X2J system application.
- `x2e-bot-x2ed0001` – reviewed representative of the three European loader
  containers sharing the `loader-data-13a8e4` data layout. Its command registry
  reaches handlers through data pointers rather than call instructions, so
  executable command entries are seeded with `SeedFunctions.java` before export.

## Migration policy

New semantic knowledge is written to a narrow reviewed source in
[`../defs/`](../defs/README.md) before graph ingestion. Large JSON reports are
not extended solely to support lookup. An existing JSON field may remain the
machine evidence for a reviewed row, but the searchable identity and
relationship belong in `defs/`.

Execution matrices stay outside the semantic graph because their individual
scenarios verify implementation coverage rather than describe firmware domain
relationships. Memgraph stores only reviewed summary claims that need graph
queries.

Active reviewed slices (application subsystems, MFD/CAN/HMI paths, update and
restart chains, and loader/USB boot integrity) are tracked directly in the CSV
sources under `defs/`.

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
