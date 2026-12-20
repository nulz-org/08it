# Ghidra headless workspace

Ghidra is an exploratory SH-4 analysis layer. Machine-local projects and
exports belong under ignored `work/` paths. Reviewed claims must also be
expressed by a hash-bound verifier or another durable evidence record.

The current environment uses the Ghidra release pinned in
`tools/ghidra/headless-analyze.sh` (`12.1.4`), JDK 21 or newer, processor
language `SuperH4:LE:32:default`, and raw image base `0x08002000`. Set
`GHIDRA_HOME` and `GHIDRA_JAVA_HOME` to override the Homebrew defaults; the
wrapper ignores an inherited `JAVA_HOME` and refuses a mismatched Ghidra
release or JDK older than 21.

Create a local project from the exact verified APP image:

```sh
tools/ghidra/headless-analyze.sh work/ghidra-projects v36mfd-app \
  -import work/hdd1-root/X2J/APP/APP.BIN \
  -processor "SuperH4:LE:32:default" \
  -loader BinaryLoader -loader-baseAddr 0x08002000
```

The current verified entry set includes:

```text
0x08002500  primary APP entry
0x092a4dc0  primary initializer
0x092a4ec0  scheduled initialization task
0x08004ac0  secondary callback dispatcher
0x08211638  secondary APP entry
0x08211534  root_getNaviType_Const
0x08211578  root_getVehicleType
0x082115b8  root_getHevType
0x082115f8  root_getDopType
0x082099dc  task and message-queue wrapper
0x09200c1c  HDLMFD_Task entry
0x09216510  HDLMFD_File entry
0x0928904c  EMS_mgr entry
0x09200ecc  HDLMFD_RootInit
0x0928953c  EMS_Mgr_initByRoot
0x08d7e99e  NaviType_Const CNFTBL selector and loader
0x08d7ee04  CNFTBL validator
0x08d7ee30  CNFTBL transformer
0x082cdbbc  SYS_InfoRead implementation
0x082c65f8  SYS configuration command handler
0x082c6eb0  normal SYS_CNF_write command branch
0x082c5754  SYS_CNF_write implementation
0x082c5330  SYS_CNF_autoSelRead implementation
0x09200f58  _HDLMFD_Init
0x09201040  HDLMFD periodic timer setup
0x092010b4  HDLMFD timer-message handler
0x09201178  20 ms MFD update fanout
0x092016a0  native current-data update entry
0x09201da0  native current-data update wrapper
0x09201db8  20 ms MFD current-data update
0x092073bc  received-payload copy helper
0x09208148  HDLMFD_VcanInit
0x092082f4  MFD CAN registration helper
0x0920ed04  HDLMFD_Getval dispatcher
0x0920f8e0  HDLMFD_Getval numeric switch
0x08209608  OSM allocator candidate
0x082096bc  OSM free candidate
0x08f42cbc  stock USB media eligibility helper
0x0905d4e0  incremental CRC-32 implementation
0x0933d1c0  stock zero-result EOF consumer
0x082c39bc  SYS_Timer_setMsg implementation
0x09370340  raw 10 ms tick getter
0x091e1028  mfd console handler
0x091e0fa8  mfd console software-event helper
0x091e44b8  source-aware HMI content retrieval
0x091e58d8  HMI source-record setter
0x091e5904  HMI palette and scene setter
0x091ec3dc  internal HMI action event handler
0x091e22c4  Nismo footer-button runtime handler
0x091e68ac  lap and travel HMI event handler
0x091e84d4  HMI to HDLMFD message sender
0x091ef120  footer-menu sheet initializer
0x091ef210  LapLogSw toggle handler
0x0921078c  detailed LapLog initializer
0x09212670  LAP_START handler
0x09219f68  LapLog text serializer
0x08a8d5a8  main UI message and software-event dispatcher
0x090c740c  navigation override sheet selector
0x08ee3e10  INFO record-kind action dispatcher
0x08ee489c  INFO record eligibility filter
0x0928ed74  EcoScore hidden-sheet callback
0x0928ee78  EcoScore hidden-sheet callback variant
0x0928efd0  EcoScore full-info menu callback
0x0928f078  EcoScore full-info menu action callback
```

Register-indirect SH-4 calls often leave their literal-pool targets undefined
as functions. `SeedFunctions.java` creates only explicitly supplied function
entries in the local Ghidra database:

```sh
tools/ghidra/headless-analyze.sh work/ghidra-projects v36mfd-app \
  -process APP.BIN \
  -scriptPath tools/ghidra \
  -postScript SeedFunctions.java 0920493c 09204c20 09204e60
```

`DumpFunctions.java` exports complete instruction listings for defined entries
and annotates Ghidra references with readable file-backed literal values. Its
output remains disposable under `work/`:

```sh
tools/ghidra/headless-analyze.sh work/ghidra-projects v36mfd-app \
  -process APP.BIN \
  -scriptPath tools/ghidra \
  -postScript DumpFunctions.java work/ghidra-exports/mfd \
    0920493c 09204c20 09204e60
```

`FindReferences.java` reports direct Ghidra references to selected addresses
and names the function containing each source reference:

```sh
tools/ghidra/headless-analyze.sh work/ghidra-projects v36mfd-app \
  -process APP.BIN -noanalysis \
  -scriptPath tools/ghidra \
  -postScript FindReferences.java 091e58d8 091e5904
```

`DumpAddressRange.java` exports a bounded instruction range without requiring a
function definition. It is intended for switch cases and callback fragments
that the local function model does not own:

```sh
tools/ghidra/headless-analyze.sh work/ghidra-projects v36mfd-app \
  -process APP.BIN -noanalysis \
  -scriptPath tools/ghidra \
  -postScript DumpAddressRange.java work/ghidra-exports/mfd/case.txt \
    091e3864 091e38a6
```

`DecompileFunctions.java` exports focused C pseudocode for defined functions.
`ProgramSha256.java` records the imported executable SHA-256 of the program in
the same read-only session.

For repeatable on-demand inspection, use the cached wrapper `decompile.sh`
(backed by `tools/ghidra/decompile.py`). It resolves the registered image in
`defs/firmware-images.toml`, verifies the Ghidra program SHA-256 against the
registry, caches verified `decomp_<addr>.c` (and optional `-l`
`function_<addr>.txt`) outputs under ignored `work/ghidra-cache/<image-id>/`
with a file lock and input-hash key, and leaves the accepted cache untouched on
any failure:

```sh
tools/ghidra/decompile.sh -i x2j-app-x2j92044 -l 091e44b8 091e58d8
tools/ghidra/decompile.sh -i x2e-bot-x2ed0001 -l 000116c0
```

Direct script invocation remains available for exploratory output under `work/`:

```sh
tools/ghidra/headless-analyze.sh work/ghidra-projects v36mfd-app \
  -process APP.BIN -noanalysis -readOnly \
  -scriptPath tools/ghidra \
  -postScript DecompileFunctions.java work/ghidra-exports/mfd \
    091e44b8 091e58d8
```

`AuditPaddingRegion.java` checks every byte of a repeating-pattern interval and
rejects instructions, defined data, function bodies, or inbound references. The
bootstrap wrapper region uses the little-endian SH-4 NOP pattern `0900`:

```sh
tools/ghidra/headless-analyze.sh work/ghidra-projects v36mfd-app \
  -process APP.BIN -noanalysis \
  -scriptPath tools/ghidra \
  -postScript AuditPaddingRegion.java 082d9680 082d97ff 0900
```

`AssembleSh4.java` assembles the project's bounded source format through a
stand-alone Ghidra `AssemblyBuffer`, round-trip decodes every instruction, and
writes no bytes to the analyzed program. It accepts `.org`, `.align`, `.byte`,
`.word`, `.long`, and labels. Data directives are little-endian.

```sh
tools/ghidra/headless-analyze.sh work/ghidra-projects v36mfd-app \
  -process APP.BIN -noanalysis \
  -scriptPath tools/ghidra \
  -postScript AssembleSh4.java \
    patches/app-mfd-ram-module-stage0.s \
    work/ghidra-exports/ram-module/app-mfd-ram-module-stage0-publish-after-init.bin \
    082d9680 082d9800 0900 \
    work/ghidra-exports/ram-module/app-mfd-ram-module-stage0-publish-after-init.lst
```

Prefer `make assemble` (`tools/build_firmware.py --assemble`) to assemble all
active SH-4 modules incrementally with size and high-water checks. Executable
verification of assembled SH-4 modules runs natively under `qemu-system-sh4`
via `make test-full` / `make verify`.

Use `-noanalysis` for focused queries against the existing analyzed project.
The flag prevents an exploratory export from restarting full program analysis.

The local Ghidra database is not evidence by itself. Regenerate the applicable
JSON report with `tools/app_mfd_activation.py`,
`tools/app_config_selection.py`, `tools/app_mfd_can.py`,
`tools/app_mfd_hmi_sources.py`, `tools/app_mfd_parameter_hooks.py`,
`tools/app_mfd_nismo.py`, or `tools/app_mfd_laplog.py` to bind reviewed
conclusions to the exact APP hash.
The main sheet entry, navigation override, GT UI consumers, and INFO EcoScore
distinction are checked by `tools/app_mfd_entry.py`.

`ExportGraph.java` writes the exact program identity, function inventory, and
resolved call edges used by the project-scoped Memgraph projection.
`ExportXrefs.java` writes direct data references and mapped SH-4 literal-pool
pointer candidates. Both exports remain under ignored `work/` paths:

```sh
tools/ghidra/headless-analyze.sh work/ghidra-projects v36mfd-app \
  -process APP.BIN -noanalysis -readOnly \
  -scriptPath tools/ghidra \
  -postScript ExportGraph.java \
    work/ghidra-exports/graph/x2j-app-x2j92044 \
  -postScript ExportXrefs.java \
    work/ghidra-exports/graph/x2j-app-x2j92044
```

`program.csv` binds the export to the executable SHA-256, Ghidra language, and
program name. `funcs.csv`, `calls.csv`, and `xrefs.csv` provide structural
inputs only. Reviewed semantics and provenance remain in compact tracked
sources under `defs/`; `tools/memgraph/ingest.py` validates both layers before
rebuilding the graph.

## Loader workspace

The loader runs from the flash bank mapped at physical zero, so the registered
BOT container is imported flat at base `0x00000000`:

```sh
tools/ghidra/headless-analyze.sh work/ghidra-projects v36mfd-bot-x2ed0001 \
  -import work/firmware-candidates/nissan-loading-root/ZZPROG/X2E/BOT/BOT0001 \
  -processor "SuperH4:LE:32:default" \
  -loader BinaryLoader -loader-baseAddr 0x00000000
```

The service console reaches its command handlers through the eight-byte records
of the command registry, so auto-analysis defines none of them. Print the
executable entries of the verified registry:

```sh
python3 -c 'import json; report = json.load(open("refs/bot-console-evidence.json")); \
image = [row for row in report["images"] \
         if row["input"]["image_id"] == "x2e-bot-x2ed0001"][0]; \
handlers = sorted({int(record["handler"], 16) \
                   for record in image["command_registry"]["commands"]} \
                  | {0x000116c0, 0x00040f60}); \
print(" ".join("%08x" % value for value in handlers if 0 < value < 0x3efaf4))'
```

Then create those function entries in the local database:

```sh
tools/ghidra/headless-analyze.sh work/ghidra-projects v36mfd-bot-x2ed0001 \
  -process BOT0001 -noanalysis \
  -scriptPath tools/ghidra \
  -postScript SeedFunctions.java <addresses>
```

`SeedFunctions.java` aborts the transaction of an address it cannot
disassemble, and that abort discards the whole batch. Registry record 85 names
`atd` with the RAM handler `0x13c28d38`, which lies outside the container, so
the address filter above excludes it.

Export the loader structure to the path declared by the registry:

```sh
tools/ghidra/headless-analyze.sh work/ghidra-projects v36mfd-bot-x2ed0001 \
  -process BOT0001 -noanalysis -readOnly \
  -scriptPath tools/ghidra \
  -postScript ExportGraph.java \
    work/ghidra-exports/graph/x2e-bot-x2ed0001 \
  -postScript ExportXrefs.java \
    work/ghidra-exports/graph/x2e-bot-x2ed0001
```
