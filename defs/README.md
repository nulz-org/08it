# Canonical definitions and semantic sources

This directory contains the compact tracked definitions that anchor the 08IT
Layer 2 ABI, localization dictionaries, multi-target address maps, and the
reproducible Memgraph query index.

## Tracked tables and registries

| Source | Role |
|---|---|
| [`firmware-images.toml`](firmware-images.toml) | Exact image identity, ignored local path, runtime mapping, Ghidra identity, and reviewed-source prefix |
| [`mfd-abi.toml`](mfd-abi.toml) | Single source of truth for Layer 2 ABI v2.0 caves, code/data slots, static BSS regions, IPC tables, and headroom checks (`tools/single_source.py --check`) |
| [`option-a-x2ed-compact-slots.csv`](option-a-x2ed-compact-slots.csv) | Self-contained English UI string dictionary aligned to `X2J92044` active slots (Option A Compact baseline) |
| [`option-a-jdm-en-translations.csv`](option-a-jdm-en-translations.csv) | JDM-only and voice-recognition English translations extending Option A Compact to full English localization without an external EU firmware image |
| [`targets/`](targets/README.md) | Deterministic `APP.BIN` symbol and layout maps (`X2J92044` and six EU 2014 builds) plus the masked-opcode signature database (`targets/signatures.json`) |
| `<image>.functions.csv` | Reviewed function names, semantics, contracts, confidence, and evidence (`x2j-app-x2j92044`, `x2e-bot-x2ed0001`) |
| `<image>.entities.csv` | Typed domain entities such as features, CAN frames, screens, and update components |
| `<image>.relationships.csv` | Reviewed typed relationships between functions and domain entities |
| [`projection-locks.toml`](projection-locks.toml) | Compact identity and inventory lock for a complete machine-local Memgraph projection |

Full `funcs.csv`, `calls.csv`, and `xrefs.csv` exports are deterministic
machine-local outputs below ignored `work/`. They are structural inputs, not
semantic claims.

## Evidence grammar

Semantic CSV evidence columns contain semicolon-separated typed tokens:

| Token | Meaning |
|---|---|
| `site:<address>` | Exact mapped address in the registered image |
| `region:<address>+<size>@<sha256>` | Exact byte-region identity verified against the registered image |
| `image:<image-id>@<sha256>` | Exact registered executable or data image identity |
| `report:<path>@<sha256>#<json-pointer>` | Exact tracked structured report and existing field |
| `spec:<path>#<heading>` | Narrow tracked specification section |
| `claim:<claim-id>` | Dependency on another reviewed claim |
| `hardware:<record-id>` | Explicit silicon or target-hardware grounding |

`code` confidence requires a machine-grounded site, region, or dependency.
`silicon` confidence additionally requires a hardware anchor. Preflight
(`make graph-preflight`) rejects unknown paths, image and report hash
mismatches, missing JSON pointers, unresolved endpoints, region mismatches,
dependency cycles, and effective-confidence downgrades before any graph write.

## Registered firmware coverage

`firmware-images.toml` registers the owned `X2J92044` APP and DSP images, the
owned `X2J90012` NOR Flash Bank 0 BOT dump, all six analyzed European APP
executables (`X2ED2001`, `X3E82004`, `X1EH2001`, `X2EC2001`, `X3E52005`,
`X1EG2001`), all six European BOT loader containers, and reviewed peripheral
payloads by exact size and SHA-256. Complete structural exports and Memgraph
projection locks cover `x2j-app-x2j92044` and the representative European
loader `x2e-bot-x2ed0001`.
