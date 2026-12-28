# Memgraph projection

Memgraph is a reproducible query index over exact Ghidra structure and tracked
reviewed claims. It is not a handwritten authority. Complete ingestion replaces
the nodes and relationships owned by one program ID.

## Service

The project uses separate host ports so it can run beside the VQ graph:

| Service | Address | Startup |
|---|---|---|
| Bolt (`nulz08it-memgraph-mage`) | `bolt://127.0.0.1:7688` | On-demand or `make graph-up` |
| Lab (`nulz08it-memgraph-lab`) | `http://127.0.0.1:3101` | Opt-in (`--profile lab` / `make graph-lab-up`) |
| Log stream | `127.0.0.1:7445` | Alongside `memgraph` |

Both services use `restart: "no"` so containers stay off across Docker restarts
until needed, and `memgraph` defines `stop_grace_period: 60s` so exit snapshots
complete before Docker escalates to `SIGKILL`. The `lab` Web UI is gated behind
the Docker Compose `lab` profile and does not start with default `memgraph`
startup.

Start or stop the pinned `3.11.0` stack explicitly when desired:

```sh
make graph-up          # start nulz08it-memgraph-mage, wait for Bolt, arm idle auto-stop
make graph-lab-up      # start Memgraph + opt-in Lab Web UI without idle auto-stop
make graph-status      # inspect container state, Bolt readiness, idle age, watchdog
make graph-stop-idle   # stop Memgraph cleanly if idle timeout has elapsed
make graph-down        # stop and remove Memgraph and opt-in Lab containers
```

Because Memgraph Lab queries `memgraph:7687` directly without touching
`last-used.json`, `make graph-lab-up` passes `--no-watchdog` (and stops any
previously running watchdog) so browser sessions are not interrupted. Stop Lab
sessions explicitly with `make graph-down` or
`uv run python tools/memgraph/lifecycle.py stop --with-lab`. If idle auto-stop
triggers while `nulz08it-memgraph-lab` is running, both `memgraph` and `lab`
are stopped together so Lab is never left orphaned without a backend.

The underlying Compose commands are:

```sh
# Memgraph MAGE only (default)
docker --context desktop-linux compose \
  -f tools/memgraph/docker-compose.yml up -d memgraph

# Memgraph MAGE + opt-in Lab Web UI
docker --context desktop-linux compose \
  -f tools/memgraph/docker-compose.yml --profile lab up -d

# Stop and remove both services
docker --context desktop-linux compose \
  -f tools/memgraph/docker-compose.yml --profile lab down
```

Persistent snapshots, WAL, and lifecycle state (`last-used.json`, advisory lock
files, watchdog metadata) remain below ignored `tools/memgraph/data/`.

## On-demand startup and idle auto-stop

`tools/memgraph/lifecycle.py` provides on-demand startup, Bolt handshake
readiness checks on `127.0.0.1:7688`, last-used timestamp tracking, and
graceful idle auto-stop for `nulz08it-memgraph-mage`:

- **On-demand startup**: `tools/memgraph/loader.py` and `tools/memgraph/ingest.py`
  call `ensure_running()` automatically before live ingestion whenever `--bolt`
  targets the managed local endpoint (`127.0.0.1:7688` / `localhost:7688`).
  During live ingestion, `loader.py` holds a shared `activity.lock` lease and
  refreshes `last-used.json` before load, periodically across batches, and on
  completion (even with `--no-auto-start`) so long loads are never interrupted
  by idle auto-stop. Dry-run preflight (`--dry-run`) stays offline and never
  starts Docker. Pass `--no-auto-start` or set
  `NULZ08IT_MEMGRAPH_AUTO_START=0` to disable automatic container startup.
- **Idle auto-stop**: `ensure_running()` records a fresh `last_used` timestamp
  and reconciles the single detached watchdog (`tools/memgraph/lifecycle.py
  watch`): starting it when absent, restarting it when `--idle-timeout`
  changes, or stopping it when `--no-watchdog` or `--idle-timeout 0` is
  requested. When `nulz08it-memgraph-mage` stays unused with no active
  `activity.lock` lease for `NULZ08IT_MEMGRAPH_IDLE_TIMEOUT_SEC` seconds
  (default `2700`, 45 minutes), the watchdog stops `memgraph` cleanly with
  `docker compose stop -t 60` (including `lab` when `nulz08it-memgraph-lab` is
  running) so `--storage-snapshot-on-exit=true` persists the latest snapshot
  before container exit. Set `NULZ08IT_MEMGRAPH_IDLE_TIMEOUT_SEC=0` (or pass
  `--idle-timeout 0`) to disable idle auto-stop.
- **CLI subcommands**:

```sh
uv run python tools/memgraph/lifecycle.py up
uv run python tools/memgraph/lifecycle.py status
uv run python tools/memgraph/lifecycle.py touch --source manual
uv run python tools/memgraph/lifecycle.py stop-if-idle --idle-timeout 1800
uv run python tools/memgraph/lifecycle.py stop
```

Environment overrides:

| Variable | Default | Purpose |
|---|---|---|
| `NULZ08IT_MEMGRAPH_DOCKER_CONTEXT` | `DOCKER_CONTEXT` -> `desktop-linux` (macOS) / `default` | Docker context for Compose and `inspect` |
| `NULZ08IT_MEMGRAPH_IDLE_TIMEOUT_SEC` | `2700` (45 min) | Idle timeout before graceful stop (`0` disables) |
| `NULZ08IT_MEMGRAPH_READY_TIMEOUT_SEC` | `180` (3 min) | Maximum wait for Bolt handshake readiness after startup |
| `NULZ08IT_MEMGRAPH_AUTO_START` | `1` | Set `0`/`false`/`no`/`off` to disable auto-start |
| `NULZ08IT_MEMGRAPH_STATE_DIR` | `tools/memgraph/data/lifecycle` | Directory for `last-used.json`, locks, and watchdog metadata |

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

To avoid keeping `nulz08it-memgraph-mage` running across idle sessions, launch
`mcp-memgraph` through `tools/memgraph/mcp_launcher.py`. The proxy forwards
`initialize`, `ping`, and `tools/list` without starting Docker or extending the
idle timer, calls `ensure_running()` and refreshes `last-used.json` on
`tools/call` start and completion, and transparently re-initializes the child
`mcp-memgraph` process if Memgraph was restarted after an idle auto-stop or
external container restart:

```json
{
  "mcpServers": {
    "memgraph": {
      "type": "stdio",
      "command": "uv",
      "args": [
        "run",
        "python",
        "tools/memgraph/mcp_launcher.py"
      ],
      "env": {
        "MCP_TRANSPORT": "stdio",
        "MEMGRAPH_URL": "bolt://localhost:7688"
      }
    }
  }
}
```

Pass `--eager` to start Memgraph immediately on launcher startup, or
`--no-auto-start` to proxy without managing Docker.

Schema discovery and ad hoc read-only queries may use MCP. A query needed for
repeatable review belongs in `queries.cypher`, and a durable conclusion still
requires a tracked canonical source and exact evidence anchor.

## Tests

The pure model, provenance, and lifecycle tests require neither Memgraph nor
proprietary firmware:

```sh
uv run pytest -q tests/test_memgraph_model.py tests/test_memgraph_provenance.py tests/test_memgraph_lifecycle.py
```

They use a synthetic exact image and exports to check identity binding, region
hashes, registered data-image anchors, report hashes and pointers, semantic
foreign keys, claim dependencies, cycles, deterministic projection
construction, Compose configuration, on-demand startup, MCP stdio proxying, and
idle auto-stop behavior.
