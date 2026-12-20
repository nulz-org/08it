# Memgraph projection

Memgraph is a reproducible query index over exact Ghidra structure and tracked
reviewed claims. It is not a handwritten authority. Complete ingestion replaces
the nodes and relationships owned by one program ID.

## Service

The project uses separate host ports so it can run beside the VQ graph:

| Service | Address |
|---|---|
| Bolt | `bolt://127.0.0.1:7688` |
| Lab | `http://127.0.0.1:3101` |
| Log stream | `127.0.0.1:7445` |

Start or stop the pinned `3.11.0` stack in Docker Desktop:

```sh
make graph-up
make graph-down
```

The underlying Compose command is:

```sh
docker --context desktop-linux compose \
  -f tools/memgraph/docker-compose.yml up -d
```

Persistent snapshots and WAL remain below ignored `tools/memgraph/data/`.

## Inputs

The fixed owner order is:

```text
firmware-images.toml and exact local image
  -> program.csv
  -> funcs.csv and calls.csv
  -> xrefs.csv
  -> reviewed functions, entities, and relationships
  -> Claim and EvidenceAnchor projection
  -> live inventory and digest audit
```

`ExportGraph.java` emits `program.csv`, `funcs.csv`, and `calls.csv`.
`ExportXrefs.java` emits direct data references and mapped SH-4 literal-pool
pointer candidates. `P` xrefs remain structural candidates and do not establish
semantics.

Two programs are projected: `x2j-app-x2j92044` for the installed system
application and `x2e-bot-x2ed0001` for the European loader. Each ingestion run
replaces exactly one program scope.

## Preflight

Run the complete validation for all locked programs without graph writes:

```sh
make graph-preflight
```

Or run one program directly:

```sh
uv run python tools/memgraph/ingest.py x2j-app-x2j92044 --dry-run
uv run python tools/memgraph/ingest.py x2e-bot-x2ed0001 --dry-run
```

Preflight verifies the local firmware SHA-256 and size, Ghidra program identity,
all export schemas and foreign keys, xref ordering, reviewed endpoints, exact
region hashes, referenced data-image hashes, report hashes and JSON pointers,
evidence dependencies, confidence, and the deterministic projection digest. It
also requires an exact matching entry in `defs/projection-locks.toml`.

An intentional source or export change may be inspected before updating the
lock without allowing graph writes:

```sh
uv run python tools/memgraph/ingest.py x2j-app-x2j92044 \
  --dry-run --candidate
```

`--candidate` is rejected for live ingestion.

## Live ingestion

Sync the locked Python environment with `uv`:

```sh
make setup
```

Then replace all locked program scopes and run the post-load audit:

```sh
make graph-sync
```

Or run a single program directly:

```sh
uv run python tools/memgraph/ingest.py x2j-app-x2j92044
uv run python tools/memgraph/ingest.py x2e-bot-x2ed0001
```

## Offline provenance diagnostics

Inspect claim confidence distribution, weakest dependency chains, and reverse
impact directly from preflighted canonical sources without mutating Memgraph:

```sh
uv run python tools/memgraph/provenance.py summary x2j-app-x2j92044
uv run python tools/memgraph/provenance.py weakest x2j-app-x2j92044 rel/register-can-0x59a/semantics
uv run python tools/memgraph/provenance.py impact x2j-app-x2j92044 func/09208148/semantics
```

The loader creates indexes, structural nodes and edges, domain entities,
reviewed relationships, claims, and provenance anchors. The final audit checks
the exact function, call, xref, entity, relationship, and claim counts plus the
projection digest.

Direct edits in Lab are disposable. A durable finding must enter a tracked
reviewed source and pass preflight before re-ingestion.

## Queries

Repeatable read-only queries are stored in `queries.cypher`. They cover MFD
availability gates, compiled CAN registrations, Nismo state dependencies, PLD
component paths, dedicated DVD and Bluetooth update owners, exact European
peripheral payload identities, the cross-family loading selector, the distinct
candidate and installed family path sources, all six standard component
routes, claim provenance, and bounded call-graph reachability. The loader
queries cover the console device binding, the memory transport commands and
their sticky state, the PROM parameter area, and the SCIF settings path.

## Read-only MCP access

The project-scoped `mcp-memgraph` server connects to
`bolt://localhost:7688` over stdio and rejects mutating Cypher. Local MCP
client configuration lives in gitignored `.mcp.json`.

Schema discovery and ad hoc read-only queries may use MCP. A query needed for
repeatable review belongs in `queries.cypher`, and a durable conclusion still
requires a tracked canonical source and exact evidence anchor.

## Tests

The pure model tests require neither Memgraph nor proprietary firmware:

```sh
uv run pytest -q tests/test_memgraph_model.py tests/test_memgraph_provenance.py
```

They use a synthetic exact image and exports to check identity binding, region
hashes, registered data-image anchors, report hashes and pointers, semantic
foreign keys, claim dependencies, cycles, and deterministic projection
construction.
