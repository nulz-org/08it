# Nissan/Infiniti 08IT - agent rules

This repository reverse engineers, modifies, and verifies the Nissan/Infiniti
08IT navigation and display software stack (R35 GT-R MFD activation, custom
Layer 2 runtime, full English localization, USB CDC flashing, and research
tooling).

- If `AGENTS.local.md` exists in the repository root, read and apply it as
  machine-local rules alongside this file (re-read it after context compaction).

## Workspace boundary

- Repository artifacts are technical and machine-oriented. Write all
  repository documentation, annotations, comments, messages, and generated
  human-readable text in English.
- Reproducible parsers, manifests, hashes, structured evidence, patch
  definitions, tests, and verification tools belong in Git.
- Full disk images, extracted proprietary payloads, concrete modified images,
  local work products, and generated test output must not be committed.

## Scope

- The project covers the 08IT boot chain, system application, DSP and display
  resources, hardware and model configuration, MFD feature gates, relevant CAN
  inputs, patch construction, and verification.
- Navigation maps, POI and CDDB data, OpenMG music, phone data, travel history,
  and other personal data are out of scope.
- Do not read, extract, index, transform, or publish out-of-scope data unless
  the user explicitly expands the scope for a specific task.
- Access files from the user-data partition only when a narrowly identified
  non-personal system or model configuration is required for the MFD work.

## Evidence and safety

- Ground truth is the owned hardware and byte-identified source images.
- Graph structure is not firmware semantics. Memgraph is a reproducible derived
  query index over exact Ghidra structure and tracked reviewed claims.
- Durable semantic claims belong in tracked CSV, TOML, assembly, or narrow
  specifications. Direct graph edits are disposable and must not be used to
  preserve project knowledge.
- Preserve at least one hash-verified source image read-only. Perform all
  analysis and modification on disposable working copies.
- Record provenance, exact input hashes, partition offsets, file hashes, and
  extraction commands for every durable claim.
- Distinguish direct observations from inferences. A filename, string, or
  control-flow relationship is not sufficient proof of runtime behavior.
- Every binary patch must bind the exact input hash, expected original bytes,
  modified bytes, offsets, output hash, and an automated verification path.
- Changes to executable code must have executable or hardware-equivalent test
  coverage for all modified entries, branch outcomes, call paths, and relevant
  boundaries before hardware use.
- Do not write to the only source disk or image. Do not write to physical media
  or flash target hardware without explicit user confirmation for that exact
  operation.
- Validate boot behavior on duplicate media with a documented rollback path
  before testing in the target vehicle.
- Software verification complements static auditing and hardware validation;
  it does not replace either.

## Work approach

- Scope work as cohesive packages by user scenario or subsystem (for example:
  one update stage, one CAN signal group, one transport contract, or one
  platform upgrade), rather than repeating full review and documentation cycles
  for individual addresses or fields.
- Run affected tests immediately (`make test-changed` or targeted `uv run pytest`).
  Run `make verify` before closing an engineering track or qualifying binary
  patch changes, and run `make graph-preflight` whenever canonical `defs/` or
  projection locks change.
- Keep machine-owned facts (counts, versions, ports, SHA-256 digests) in their
  canonical TOML, CSV, or script owners; do not duplicate volatile repository-wide
  counts in handwritten prose.

## Gates and commits

- `make setup` installs the locked Python environment (`pyproject.toml` and
  `uv.lock`).
- `make check` runs parallel offline checks through `tools/run_checks.py`
  (Python bytecode compilation, tracked JSON/TOML syntax, `[tool.file_limits]`,
  `tools/single_source.py --check`, `ruff`, `ruff format --check`, strict `ty`,
  `deptry`, `vulture`, `actionlint`, `shellcheck`, and offline `tombi`).
  `make hooks-install` installs the local pre-commit hooks from
  `.pre-commit-config.yaml`.
- `make test` runs the fast pytest tier (`-m "not slow and not graph"`).
  `make test-changed` uses `tools/test-map.toml` and AST import narrowing to
  run only affected tests and falls back to `make test` for unmapped paths.
  `make test-full` runs all offline tests across `pytest-xdist` workers.
  `make verify` runs `make check` followed by `make test-full`.
- `make graph-preflight` validates all locked projections in
  `defs/projection-locks.toml` without graph writes; `make graph-sync` replaces
  and audits live Memgraph projections.
- Test hygiene:
  - Assert structural invariants, contracts, and exact affected entries; avoid
    hardcoding volatile repository-wide counts or prose wording outside
    generator/contract tests.
  - Do not duplicate `make check` or `run_checks.py` via `subprocess` inside
    pytest suites.
  - Keep fast tests within `fast_test_budget` in `pyproject.toml`; mark
    long-running integration checks with `@pytest.mark.slow` and live Memgraph
    tests with `@pytest.mark.graph`.
- Commit coherent single-subsystem changes locally on `master` without waiting
  (explain cross-subsystem exceptions in the body; leave unrelated/other-session
  changes unstaged). Use Conventional Commits (`type(scope): concise
  present-tense English description`, details in body after blank line; no `!`,
  `BREAKING CHANGE`, or agent/tool/model/session attribution).

## Issues

- Track unfixed problems and planned work as GitHub issues in `nulz-org/08it`
  (English). Search open issues first and extend matches instead of
  duplicating.
- State observed behavior, relevant paths, impact, proposed fix, and checkable
  acceptance criteria. Assign type (`Bug`/`Task`/`Feature`), `area:` and
  `priority:` labels, and attach as sub-issue of the track `epic` when one
  exists.
- Read open subsystem issues before changing a subsystem; update criteria and
  close resolved (or not-planned) issues with the resolving commit.

## Authorized project operations

- Local read-only analysis and extraction of in-scope files from working
  copies are allowed without separate confirmation.
- Local creation of manifests, patches, tests, and disposable output is
  allowed without separate confirmation.
- Tracked Memgraph loaders may replace project-owned graph nodes,
  relationships, indexes, and schema after their complete preflight passes.
  Ad hoc durable graph mutations are not allowed.
- `nulz-org/08it` issue management under the Issues section.
- Pushing reviewed local commits on `master` to `origin` (force push, history
  rewrites, and other remote branches/tags require confirmation).
- These permissions do not cover writes to physical media, hardware flashing,
  publication outside `origin/master`, messages, pull requests, deployment, or
  unrelated systems.

## Working conventions

- Read `README.md` and the narrow README beside the subsystem being changed.
- Preserve user changes and unrelated dirty worktree content.
- Treat generated manifests, projections, reports, and patched images as
  outputs. Edit their declared sources and regenerate them.
- Keep large or proprietary local artifacts under ignored `artifacts/` or
  `work/` directories.
- Use `tools/ghidra/decompile.sh` for cached read-only function decompilation
  and instruction listings instead of repeating ad hoc headless runs.
- Keep text declarative and current. Git retains history.
- `CLAUDE.md` is a symbolic link to this file and must remain one.

## Structured knowledge and semantic graph

- Register each analyzed executable or data image in
  `defs/firmware-images.toml` with its exact size and SHA-256 before adding
  semantic claims for it.
- Store reviewed functions, entities, and semantic relationships in compact
  tracked CSV or TOML sources under `defs/`. Large generated JSON or CSV
  reports may provide evidence, but they are outputs and must not become the
  canonical semantic lookup surface.
- Bind every durable relationship to a machine-verifiable evidence anchor.
  Use exact site or region hashes for binary evidence and exact report hashes
  plus JSON pointers for generated reports. Preserve the distinction between
  direct observations, structural candidates, inferences, and hardware
  observations.
- Generate Ghidra functions, calls, and xrefs deterministically from the exact
  registered image. Keep the full exports in ignored work storage; track only
  compact source definitions, projection locks, parsers, and tests.
- Treat Memgraph as a replaceable projection. Load it only through the tracked
  preflighted loader, never preserve knowledge through direct graph edits, and
  require the live node and relationship counts plus projection digest to
  match the tracked lock.
- Use the project-scoped read-only `mcp-memgraph` connection on
  `bolt://localhost:7688` for ad hoc graph discovery and queries. Keep
  repeatable review queries in `tools/memgraph/queries.cypher` and use
  `tools/memgraph/provenance.py` (`summary`, `weakest`, `impact`) for offline
  claim-dependency audits; do not treat an MCP result as durable evidence by
  itself.
- When the required domain is already represented in the projection, query
  Memgraph before scanning large generated reports. Verify any conclusion
  against the canonical definition and its evidence anchor before recording
  it as a durable claim.
- Cover registry, schema, loader, and evidence changes with tests for exact
  identity, broken provenance, unresolved endpoints, deterministic projection,
  and lock mismatch. An intentional projection change updates the canonical
  sources, tests, projection lock, relevant queries, and repository
  documentation together.
