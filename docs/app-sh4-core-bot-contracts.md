# SH-4 core, concurrency, heap, MFM1 budget, BOT0001 integrity, and mode-2 contracts

## Evidence boundary

This document binds byte-identified static evidence from:

- `X2J/APP/APP.BIN` (SHA-256 `b5c3613aa2a06a81a447097b11d0b39af3c20291c1b471f34e9c23b9732504a6`, mapped at `0x08002000`, `35,443,668` bytes)
- `ZZPROG/X2E/BOT/BOT0001` (`x2e-bot-x2ed0001`, SHA-256 `3bf5e714e99d9abfd8d5a777ef7a726b4102e0a382e388a7cb3b487136e1bc1b`, `4,127,476` bytes)
- `patches/app-mfd-stage1.s` and `patches/app-mfd-parameter-module.s`

Regenerate and verify the deterministic report with:

```sh
uv run python tools/app_sh4_core_bot_contracts.py \
  --output refs/app-sh4-core-bot-contracts-evidence.json \
  --check refs/app-sh4-core-bot-contracts-evidence.json
```

All results are static proofs from owned images and tracked sources; no hardware was flashed or exercised.

## 1. Custom parameter allowlist safety and Sub-CPU capacity

Downstream renderer verification (`docs/app-mfd-hmi-contracts.md`) established that five `Input Value` slots (`ext 16..20`, G-force metrics) dereference `value0` as a `float32*` sample array (`pointer_float32_array_unsafe_for_int`). Writing an integer scalar into `value0` for `ext 16..20` causes an invalid memory access on SH-4.

- `tools/app_mfd_hmi_sources.py` classifies each `ContentSlot` with `renderer_value_class` and `safe_for_scalar_u32`:
  - `10` plain integer scalars (`scalar_int32`): `ext 3, 4, 5, 6, 7, 8, 10, 11, 14, 23`
  - `2` packed single-word `value0` slots (`packed_u32_value0`): `ext 12` (`fuel_remainder`) and `ext 22` (`steering_angle`)
  - `5` unsafe G-force `float32*` pointer slots (`pointer_float32_array_unsafe_for_int`): `ext 16..20`
- `tools/mfd_parameter_config.py` and `tools/mfd_parameter_app_backend.py` restrict `SCALAR_TARGETS` to the `12` safe single-word targets (`ext 3..8, 10, 11, 12, 14, 22, 23`) and unconditionally reject `ext 16..20` during both INI compilation and binary `MFDP` validation, while retaining `MFDP_WIRE_MAX_SLOTS = 17` (`708` B wire / `712` B RAM slot geometry).
- `VCAN_SUB` `AFCAN0` hardware RX capacity is `31` unique CAN IDs (`docs/vcan-sub-firmware.md`). Stock V36 occupies `19..21` slots, leaving `10..12` free new CAN IDs on V36.
- **Defense-in-depth requirement for `MFM1 v5`**: frozen `MFM1 v4` (`patches/app-mfd-parameter-module.s` lines `818..837`) still checks `0x03..0x17` excluding only `0x09, 0x0d, 0x0f, 0x15` and therefore permits `0x10..0x14` if an uncompiled binary `MFDP` blob is injected directly. `MFM1 v5` must reject `0x10..0x14` on-target before deployment approval.

## 2. SH-4 cache coherence (`0x092e2e40` and `cacheLib`)

`usrInit` (`0x092a4dc0`) initializes `cacheLib` via `0x0933a1c0(1, 0xa202)` -> `*0x09f6503c` = `cacheSh7750LibInit` (`0x092e1fc0`), populating the `cacheLib` vtable at `0x0a1cd2dc`:

| Vtable offset | Function | Address | Verified SH-4 mechanism |
|---:|---|---:|---|
| `+0x10` | `flushRtn` | `0x092e2560` | Calls `0x092e1f20` (`ocbwb @r0` `0x00b3`, 32 B stride) or walks OC tag array `0xf4000000`, then calls `pipeFlushRtn` (`0x092e1fa0`, `synco` `0x00ab`) |
| `+0x14` | `invalidateRtn` | `0x092e2ac0` | For `I-cache` (`0`): checks `MMUCR.AT` (`*0xff000010 & 1`); calls P2-uncached IC-line/IC-tag-array (`0xf0000000`) invalidator or writes `CCR | 0x0800` (`CCR.ICI`) via P2-uncached `0x092e1b60` (`*0xff00001c` + 8 architectural `nop`s) |
| `+0x1c` | `textUpdateRtn` | `0x092e2e40` | Calls `flushRtn(1, addr, size)` then `invalidateRtn(0, addr, size)` |

Every hardware cache-control helper stored in `0x0a1cb554..0x0a1cb574` is converted to P2 uncached space via `(addr & 0x1fffffff) | 0xa0000000`. Both `0x092e2560` and `0x092e2ac0` accept addresses satisfying `((addr + 0x60000000) & 0xffffffff) > 0x1fffffff` and `addr <= 0xdfffffff`:

- Fixed P0 RAM (`0x0eccdf9c`, stage 1): **accepted**
- `OSM_Malloc` heap P0 (`0x0ecd0450..`) and P1 (`0x8ecd0450..`): **accepted**
- Uncached P2 (`0xa0000000..0xbfffffff`): **rejected** (`-1`)

Calling `0x092e2e40(addr, bytes)` therefore guarantees complete D-cache flush, write-buffer barrier (`synco`), and I-cache coherence for both stage-1 fixed RAM and `OSM_Malloc`-allocated `MFM1` images.

## 3. `MGR_CAN` ISR execution context, 114-task priority map, and concurrency audit

### Hardware ISR call chain for `MGR_CAN` callbacks

`/SUBCPU` is constructed by `GDIC_SCPU` (`0x08856090..0x088560a8`) over `GDIC_UARTN` (`0x0830b81a`) over `PDIC_SCIF` (`0x082ff080`). `PDIC_SCIF_connectHandler` (`0x082fefa6`) attaches `0x082ffe04` directly to the SH7770 SCIF hardware interrupt via `0x0820b900` (`intConnect`). Every CAN RX frame (`0x62`) and Sub-CPU diagnostic status (`0x64`) runs synchronously inside the SCIF hardware ISR on the 8,000-byte VxWorks interrupt stack (`intContext() != 0`):

```text
SH7770 SCIF RX IRQ -> 0x082ffe04 -> 0x083012d6 -> 0x0830bcd4 (GDIC_UARTN)
  -> 0x0830c1cc -> 0x0830c8ec (BCC/ACK) -> 0x08858b28 (GDIC_SCPU /SUBCPU)
  -> 0x0885a868 -> 0x0885b186 -> 0x08b3ecc4 (MGR_MCAN_Call_Back)
  -> 0x0ecce440 (stage1_can_callback) -> MFM1 module_callback
```

This directly explains why `MGR_CAN` lock/unlock (`0x08b3eecc` / `0x08b3eef0`) guard `taskLock` (`0x0936f160`) / `taskUnlock` (`0x0936f1e0`) behind `if (intContext() == 0)` (`0x0933f500`).

### 114-task boot priority map (`0x08211638` and `0x082099dc`)

`OSM_TaskCreate` (`0x082099dc`) spawns VxWorks tasks at `vxworks_priority = osm_priority + 100` (lower number preempts higher number). The contiguous boot task name pool (`0x093a664c..0x093a6bc0`) defines exactly `114` boot tasks in `0x08211638`:

| Task | OSM prio | VxWorks prio | Stack (B) | Entry | Role |
|---|---:|---:|---:|---:|---|
| `SYS_shell` | `2` | `102` | `10,000` | `0x082c2100` | Serial/USB console (`m`, `call`) |
| `SYS_timer` | `4` | `104` | `5,000` | `0x082c3c8c` | System timer |
| `OSM_memmgr` | `5` | `105` | `3,000` | `0x0820ec48` | Memory manager |
| `IOL_timer` | `6` | `106` | `5,000` | `0x082fd070` | I/O timer |
| `SYS_ctrl` | `7` | `107` | `5,000` | `0x082be05c` | System control |
| `IOM_hddctrl` | `9` | `109` | `2,000` | `0x0844e1e4` | HDD controller |
| `IOM_dev` | `10` | `110` | `5,000` | `0x082f7c98` | Device I/O dispatcher |
| `MSCD_mgr` | `26` | `126` | `6,000` | `0x089e3fa8` | USB mass storage |
| `PLD_Mgr` | `39` | `139` | `5,000` | `0x082dc908` | Program loader manager |
| `HMI_input` | `40` | `140` | `8,000` | `0x08aea148` | Physical switch/touch input |
| `HDLMFD_Task` | `51` | `151` | `10,000` | `0x09200c1c` | MFD 20 ms worker |
| `HDLMFD_File` | `64` | `164` | `8,000` | `0x09216510` | MFD logging/file task |
| `HMI_menu` | `104` | `204` | `48,000` | `0x08aecac8` | HMI UI/menu renderer |
| `EMS_mgr` | `116` | `216` | `12,000` | `0x0928904c` | Eco/EMS manager |
| `PLD_Exe` | `138` | `238` | `10,240` | `0x082d9800` | Program loader executor |

### Concurrency safety verdict

- **`stage1_can_callback` (`0x0ecce440`) and `MFM1 module_callback`**: **ISR-safe**. Zero blocking calls, zero allocation, zero spinlocks.
- **`stage1_initialize` (`tas.b @r0`)**: **Deadlock-free**. Non-blocking try-lock; any preempting task that loses `tas.b` immediately returns `-1` without spinning.
- **Double-buffered mailbox (`module_callback` ISR -> `module_run_worker` task)**: **Sound on single-core SH-4**. Program-order visibility holds between an interrupted task and an ISR on the same core; any ISR preemption mid-copy increments `published_generation` and forces clean rejection.
- **`MFM1 v5` event 7 (`module_console_adopt`) preemption guard**: `SYS_shell` (prio `102`) strictly preempts `HDLMFD_Task` (prio `151`). In `MFM1 v4`, an unconditional store to `callbacks_blocked` followed by `module_console_adopt_unblock_reject` could clear an active `stage1_worker` adoption lock. `MFM1 v5` atomically claims `callbacks_blocked` via SH-4 `tas.b @r1` and jumps straight to `module_console_adopt_reject` when already nonzero (verified in both Ghidra and QEMU scenario `console-module-adopt-callback-blocked-race`), and enforces the 12-target allowlist (`0x0f..0x15` rejected) on-target.

## 4. `PRM_TBL_TOP_t` header roles and `OSM_Malloc` system partition size

`BOT0001` `SYS_Fil_appliBssInitial` (`0x0003021c`) directly identifies the six section words in the `APP.BIN` header at `0x08002010..0x08002024`:

| Address | Value | Role |
|---:|---:|---|
| `0x08002010` | `0x08002000` | `text_start` |
| `0x08002014` / `0x08002018` | `0x09f63f70` | `text_end` / `data_start` |
| `0x0800201c` / `0x08002020` | `0x0a1cf3d0` | `data_end` / `bss_start` (and trailing 4-byte checksum word; `APP.BIN` ends at `0x0a1cf3d4`) |
| `0x08002024` | `0x0eccd510` | `bss_end` / kernel `pMemPoolStart` (`FREE_RAM_ADRS`; also at `0x080022d8` and `0x09f65148`) |

`kernelInit` (`0x0936a100`) places the `8,000`-byte (`0x1f40`) interrupt stack at `[pMemPoolStart, pMemPoolStart + 0x1f40)` and subtracts the `8,000`-byte (`0x1f40`) root stack from `sysMemTop` (`0x14f7c000`), handing the remainder to `usrRoot` (`0x092a4ec0`) -> `memSysPartId` (`0x0cb5ccd4`):

- **Stock `OSM_Malloc` system partition (`0x0cb5ccd4`)**: `[0x0eccf450, 0x14f7a0c0)` = **`103,459,952` bytes (`98.67 MiB`, `0x062aac70`)**
- **With `4,096`-byte `[0x0eccd510, 0x0ecce510)` reservation**: `[0x0ecd0450, 0x14f7a0c0)` = **`103,455,856` bytes (`0x062a9c70`, `-0.00396%`)**

## 5. Worst-case MFM1 SH-4 instruction and cycle budget

Deterministic static worst-case counts derived from `patches/app-mfd-stage1.s`, `patches/app-mfd-parameter-module.s`, and `0x0905d4e0` (table-driven CRC-32, `10` SH-4 instructions/byte):

| Workload | Worst-case insns | Nominal (`400 MHz`, `1.5 CPI`) | Conservative (`200 MHz`, `2.0 CPI`) | Share of 20 ms tick |
|---|---:|---:|---:|---:|
| SCIF ISR callback (`12` safe frames) | `450` | `1.69 us` | `4.50 us` | n/a (ISR) |
| SCIF ISR callback (`17` wire max) | `545` | `2.04 us` | `5.45 us` | n/a (ISR) |
| 20 ms worker (`10` `scalar_int32`) | `3,706` | `13.90 us` | `37.06 us` | `0.185%` |
| 20 ms worker (`12` safe targets) | `4,436` | `16.64 us` | `44.36 us` | `0.222%` |
| 20 ms worker (`17` wire max) | `6,261` | `23.48 us` | `62.61 us` | `0.313%` |
| `MFDP` CRC-32 (`708` B max) | `7,080` | `26.55 us` | `70.80 us` | adopt-time |
| `MFM1` CRC-32 (`65,536` B max) | `655,360` | `2.46 ms` | `6.55 ms` | adopt-time (not 20 ms worker) |

## 6. `X2ED0001 BOT0001` APP-loader integrity audit

Tracing `BOT0001` (`x2e-bot-x2ed0001`) from disk selection to the jump into `APP.BIN` proves that **zero cryptographic signature, RSA/HMAC/SHA check, version gate, or external manifest check exists**:

1. **File fallback (`0x000323f0`)**: selects `APP.BIN` -> fallback `APP.TMP` -> fallback `APP.BAK`.
2. **Size gate (`0x00032144`, `SYS_Sta_selectLoadAppCheck`)**: requires file size in `[0x00000080, 0x03ffe080]`.
3. **Header gate (`0x00030444`)**: reads first `0x800` bytes to `0x08002000` and checks only `*(0x08002000) == 0xffffffff`, `*(0x08002004)` in `[0x08002000, 0x0bfe0000]`, `*(0x08002008) == 0`, and `*(0x0800200c) == 0xffffffff`.
4. **Parallel BSS bounds and zeroing (`0x0003021c`, `SYS_Fil_appliBssInitial`)**: checks `text_start >= 0x08002000`, `text_end <= data_start`, `data_end <= bss_start`, `bss_end <= 0x14adffff` (`SDRAM_END`), then zeroes `[bss_start + 4, bss_end)` (skipping the trailing 4-byte checksum word at `bss_start`).
5. **Parallel checksum (`0x000300ac` `f_SYS_FileSum` -> `0x0001c1bc` / `0x0001c294`)**: computes the 32-bit little-endian end-around-carry sum over `[0x08002004, 0x08002000 + size - 4)` and requires `(sum + trailing_u32) == 0`.
6. **Handoff (`0x000274a8`)**: writes `'CMPL'` (`0x434d504c`) to `*0x08002000` (`0x00032e8c`), disables interrupts (`0x000c5500`), tears down peripherals/caches, reads `*(uint32_t *)0xa8002004` via P2 uncached alias (`0x00032980`, yielding `0x08002500` on `X2J92044`), and jumps directly to it.

## 7. `ZZATTRIB.DAT` bytes `2..7` exhaustion and cross-family mode-2 tails

### `ZZATTRIB.DAT` bytes `2..7`

Exhaustive aligned literal scan of `X2J92044 APP.BIN` finds **exactly 4** references to `0x096299ac` (`"/ZZPROG/X2J/ZZATTRIB.DAT"`):

- `0x082d2740` (`0x082d278c`) and `0x082d3d08` (`0x082d3d54`): existence and `size >= 8` probes only.
- `0x082d28ec` (`0x082d2970`): checks `size >= 8` and passes **only `*(uint16_t *)buf` (bytes `0..1`)** to `0x082d2978`.
- `0x082d3e98` (`0x082d3f1c`): checks `size >= 8` and passes a constant without reading payload bytes.

`BOT0001` contains zero occurrences of `ZZATTRIB`. Bytes `2..7` therefore have **zero consumers** in both `APP.BIN` and `BOT0001`.

### Cross-family mode-2 tails

- **Four `mkdir` calls in `0x082dba04`**: each calls `0x082e13a0(1, path)` and ignores the return value. Inside `0x082e13a0`, HDD mode (`0x082c01c4() == 4`) invokes `0x082c4264` and returns `-1` on any non-zero error (including `EEXIST`) while logging `"ERROR: can't create directory: %s "`; non-HDD mode delegates to `0x0844f634`.
- **Exhaustive 88-selector `0x082dcd78` family routing**: auditing the raw SH-4 `mov.l @(disp, pc)` loads for all 88 switch entries (`0x00..0x57`) proves:
  - `35` selectors (`0x0b`, `0x2e..0x4f`) add no family prefix.
  - `49` selectors (`0x00..0x0a`, `0x0c..0x2d`, `0x50`, `0x51`, `0x54`, `0x57`) call `0x082de190` (**candidate family** `0x0a683ad0`), covering `APP`, `DSP`, `XTP`, `BOT`, `CNFTBL` (`0x0a, 0x10, 0x2d`), all `ECU_UP/*` (`0x11..0x1d, 0x23..0x2c`), `PLD_TMP/*`, `SKIN` (`0x1e`), `SKIN/SPLASH` (`0x1f`), `SKIN/SPLASH/TYPE` (`0x20`), `LANG_TMP` (`0x54`), and `SKIN_TMP` (`0x57`). In particular, `0x082dd472` (selector `0x20`) loads `0x082dd67c` (`0x082de190`, candidate family), correcting the earlier prose note that attributed `0x20` to `0x082de180`.
  - **Only `4` selectors** (`0x52` `/{installed}/LANG`, `0x53` `/{installed}/LANG_TMP`, `0x55` `/{installed}/SKIN`, `0x56` `/{installed}/SKIN_TMP`) call `0x082de180` (**installed family** `0x0a683ad4`).
- **Installed family transition point**: `0x082ddf5c` reads the 3-byte installed family directly from active NOR flash (`0xa00110dc` or `0xa01810dc`). Installed family identity therefore changes when the mode-2 `BOT` stage flashes the candidate `BOT` into NOR flash and takes effect on the subsequent boot.
