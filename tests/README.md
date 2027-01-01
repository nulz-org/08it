# Test suite

This directory contains offline unit, contract, and QEMU SH7751R verification
tests covering firmware parsers, Layer 2 SH-4 modules, localization overlays,
multi-target address resolution, USB CDC serial tools, and the semantic graph.

## Running tests

```sh
make test          # fast offline tier (-m "not slow and not graph")
make test-changed  # AST-narrowed fast tests for modified files (tools/test-map.toml)
make test-full     # full offline suite across pytest-xdist workers
make verify        # make check + make test-full
```

Long-running integration and QEMU execution suites carry `@pytest.mark.slow`.
Tests requiring a live Memgraph instance carry `@pytest.mark.graph`. Fast tests
are bounded by `fast_test_timeout` and `fast_test_budget` in
[`../pyproject.toml`](../pyproject.toml) (enforced by
`tests/test_pytest_timeout_guard.py`).

## Suite coverage

- **Build, install, and multi-target resolution**: firmware assembly, USB/BOT
  installers, ABI validation, serial transport, and multi-target address
  resolution.
- **Layer 2 SH-4 runtime and plugins**: RAM layout, Stage-0/1 bootstrap,
  `MFDM-v6`, `MFD_UI`, `MFD_LOG`, `ECU_CTRL`, `MFD_MON`, on-device TOML
  compiler, persistent bundle composition, and `qemu-system-sh4` execution.
- **Bench and serial tooling**: USB CDC flasher/dumper, control panel,
  screenshot capture, demo GIF generation, CAN trace replay, and `xanavi>`
  console adapters.
- **CarPlay USB streamer (WIP)**: `CP08` protocol and SH-4 streamer module.
- **Localization and update path**: English overlays, voice/compact contracts,
  PLD/USB update routing, and firmware package parsers.
- **Static firmware, CAN, HMI, and platform contracts**: offline verification
  of recovered firmware evidence and platform invariants.
- **Repository platform, Ghidra, and Memgraph**: static checks, single-source
  invariants, test mapping/hygiene, release notes, and semantic-graph tooling.
