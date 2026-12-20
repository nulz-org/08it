# Documentation

This directory contains reviewed technical findings, binary contracts,
boot-flow analyses, localization specifications, and patch designs for the
Nissan/Infiniti 08IT platform. Durable claims cite a byte-identified source
image or reproducible hardware observation.

## Source image, layout, and platform contracts

- [`source-image.md`](source-image.md): verified MK4050GAC disk image, MBR
  layout, exact HDD1 byte range, and extraction boundaries.
- [`hdd1-inventory.md`](hdd1-inventory.md): active system-file manifest,
  firmware version identifiers, configuration variants, and initial APP layout.
- [`hdd1-graphics.md`](hdd1-graphics.md): hash-bound extraction and CRC
  validation of embedded PNG resources across `SKIN` RCL containers and APP
  images.
- [`app-image-layout.md`](app-image-layout.md): flat `APP.BIN` mapping at
  `0x08002000`, header words, SH-4 entry sequence, and complete primary
  initializer control flow.
- [`app-configuration-selection.md`](app-configuration-selection.md):
  `NaviType_Const` selection of all five `CONF08` (`CNFTBL`) variants, factory
  override, transform boundary, and `ConfigTable`/`DefaultTable` precedence.
- [`app-vehicle-type-consumers.md`](app-vehicle-type-consumers.md): exhaustive
  inventory of `VehicleType` readers, the non-HEV GT-R predicate, and the
  sensor pulse-filter side effect.
- [`app-platform-contracts.md`](app-platform-contracts.md): `MGR_CAN` 63-handle
  occupancy, 9-block `OSM_prom` (`0xa0380000`) NOR Flash table, `SYS_CNF_write`
  persistence, `VehicleType` label formatter, and hidden EcoScore sheet.
- [`app-runtime-contracts.md`](app-runtime-contracts.md): SRAM layout and reset
  boundaries, HVAC `VehicleType` consumers, `IOM_Stg` USB `/x` binding,
  Bluetooth `NaviType_Const` predicate, and DVD startup registration.
- [`app-sh4-core-bot-contracts.md`](app-sh4-core-bot-contracts.md): SH-4
  `cacheTextUpdate` cache coherency, SCIF ISR `MGR_CAN` callback chain,
  114-task VxWorks priority map, `OSM_Malloc` heap geometry, `BOT0001` APP
  checksum handoff, and mode-2 family routing.

## Service console, USB CDC, and serial flashing

- [`app-console-evidence.md`](app-console-evidence.md): `xanavi>` console
  strings, command-registry entries (`sys`, `xrcnf`, `mfd`, CAN diagnostics),
  and vehicle-label formatting paths.
- [`app-console-ram-transport.md`](app-console-ram-transport.md): bounded
  `xanavi>` `m`, `d`, `call`, CRC-32, and cache-sync RAM transport contract.
- [`app-usb-console-runtime-contracts.md`](app-usb-console-runtime-contracts.md):
  USB CDC-ACM descriptors (`VID 0x04a4`, `PID 0x0083`), `/tyCo/usb` terminal
  options, USB-to-CDC hot-swap triggers, production SCIF6 strap disable, and
  `Input Value` whole-boot lifetime.
- [`app-console-serial-bench.md`](app-console-serial-bench.md): read-only
  `xanavi>` bench telemetry adapter, POSIX/cross-platform serial framing, and
  resumable CRC-32-verified NOR Flash / PROM dumping.
- [`bench-serial-flasher.md`](bench-serial-flasher.md): `SFL1` / `MRL1`
  position-independent SH-4 RAM serial flasher and dumper over USB CDC-ACM,
  including delta flashing, HDD1 readback verification, atomic promotion, and
  clean normal reboot.
- [`bot-console-evidence.md`](bot-console-evidence.md): service console in the
  six analyzed European `BOT0001` loader containers (`/tyCo/0`, 100-command
  registry, `d`/`m`/`call`, `promd`/`proms`, SCIF divider table).

## MFD activation, CAN, HMI, Nismo, and storage

- [`app-mfd-activation.md`](app-mfd-activation.md): secondary APP entry,
  configuration getters, all four direct `0x5245` startup gates, MFD and EMS
  task creation, and `SYS_CNF_write`.
- [`app-mfd-entry.md`](app-mfd-entry.md): `mfd 2 0` software-event path to the
  main MFD sheet selector, navigation override, internal HMI events, GT-flag
  consumers, and INFO record kind 7.
- [`app-mfd-entry-v36-contracts.md`](app-mfd-entry-v36-contracts.md):
  center-switch tables (`0x105c` key mapping), secret key combos, Voice Menu
  entry, `HDM_Screen_JudgeInterrupt` matrix, `BRK` polarity, camera mux, and
  audio/amp contracts.
- [`app-mfd-can.md`](app-mfd-can.md): exact 12 compiled MFD CAN registrations,
  44 decoded fields, numeric conversions, length guards, and receive-loss
  behavior.
- [`app-mfd-can-manager.md`](app-mfd-can-manager.md): 40-byte `MGR_CAN`
  registration request, callback ABI, `NoticeType` semantics, record
  capacities, and SCPU 16-bit identifier encoding.
- [`app-mfd-can-platform.md`](app-mfd-can-platform.md): cross-check of the 12
  APP MFD frames against ECM mailbox tables, official vehicle network signal
  matrices, and homologous platform observations.
- [`app-mfd-can-hmi.md`](app-mfd-can-hmi.md): APP-only `0x59a` and `0x2d5`
  fields through `HDLMFD_Getval` and HMI conversion, pressure modes, gear/fuel
  packing, and unit resources.
- [`subcpu-vcan-contracts.md`](subcpu-vcan-contracts.md): V850ES `VCAN_SUB.BIN`
  `AFCAN0` 500 kbps bus timing, `UARTA0` framing, 31 safe RX message buffers
  (`MB0..MB30`), TX buffer `MB31`, and combined RX slot headroom.
- [`app-mfd-hmi-sources.md`](app-mfd-hmi-sources.md): 33-slot HMI source
  override, direct input-value paths, runtime content IDs, and compiled scene
  layouts.
- [`app-mfd-hmi-contracts.md`](app-mfd-hmi-contracts.md): live draw switch
  audit across all MFD content slots, scalar vs `float32*` pointer safety,
  gauge scale/unit tables, RCL gear icons, and CAN loss/reset contracts.
- [`app-mfd-ui-touch-contracts.md`](app-mfd-ui-touch-contracts.md): 19
  `MFD_ID_SHEET_*` screens, `800 x 480` paint table, `hms_cbitable` menu and
  touch hooks, GDI/`FDL Font` canvas primitives, and slot-ceiling extension
  hooks.
- [`app-mfd-nismo.md`](app-mfd-nismo.md): Gear Position special-function gate,
  Nismo resources and callbacks, persistent Nismo and `LapLogSw` state, and
  Time Logger footer-menu effect.
- [`app-mfd-laplog.md`](app-mfd-laplog.md): lap and travel message dispatch,
  detailed-log request gate, UI resource catalog, and ordinary/detailed file
  formats.
- [`app-mfd-nismo-laplog-contracts.md`](app-mfd-nismo-laplog-contracts.md):
  `HDLMFD` status word bits, `OBJ_DriveInfo` media enums, Time Logger UI
  string bindings, `/MFD/TLOG` write-error recovery, and `/USER/MFD/MTR/MTRINFO.dat`
  persistence.
- [`app-mfd-storage-and-extensibility.md`](app-mfd-storage-and-extensibility.md):
  binary codecs for `MTRINFO.dat`, `TLOG*.dat`, and `TIME*.dat` / CSV files,
  plus MFD persistence and extensibility boundaries.

## Layer 2 runtime, ECU control, and QEMU verification

- [`app-mfd-parameter-hooks.md`](app-mfd-parameter-hooks.md): `HDLMFD_Task`
  20 ms lifecycle, 10 ms raw timebase, initialization and worker hook literals,
  callback commit order, and HMI scalar publication boundary.
- [`app-mfd-ram-layout.md`](app-mfd-ram-layout.md): kernel memory-pool
  contract, fixed 4 KiB RAM reservation, and descriptor/stage-1 runtime layout.
- [`app-mfd-ram-module.md`](app-mfd-ram-module.md): single long aligned SH-4
  NOP cave inventory, cache and allocation primitives, and 382-byte stage-0
  bootstrap contract.
- [`app-mfd-stage1.md`](app-mfd-stage1.md): 1,394-byte persistent Stage-1 core
  (`MFD1`), versioned `MFS1` service ABI, `MFM1` dynamic-module container,
  stable CAN callbacks, and worker-owned replacement protocol.
- [`app-mfd-qemu-execution.md`](app-mfd-qemu-execution.md): independent QEMU
  SH7751R execution methodology, instruction-address and conditional-branch
  coverage tracking, and software-vs-hardware verification boundary.
- [`app-ecu-control-0x6ff.md`](app-ecu-control-0x6ff.md): ECU Control CAN wire
  contract and native `800 x 480` widget specification for Map Switching,
  Launch Control, Rotational Idle, and live telemetry.

## Program updates, firmware packages, and English localization

- [`update-without-hdd.md`](update-without-hdd.md): native optical/USB PLD
  update tasks, `MMAIN001.DAT` and `ZZATTRIB.DAT` contracts, 92-byte
  `/LOADING.DAT` journal, APP/DSP trailing checksum, and `/x` USB mount path.
- [`app-pld-usb-object5-patch.md`](app-pld-usb-object5-patch.md): surgical
  14-byte `PLD object 5 -> USB slot 3` patch enabling USB package updates while
  preserving optical DVD (`object 6 -> slot 0`) recovery.
- [`firmware-package-analysis.md`](firmware-package-analysis.md): analysis of
  European 08IT program-disc ISO images, all six European APP and BOT builds,
  loader startup predicates, and cross-family compatibility boundaries.
- [`firmware-language-matrix.md`](firmware-language-matrix.md): separation of
  byte-verified owned and European firmware images, official update bulletins,
  and unverified external reports.
- [`app-localization-comparison.md`](app-localization-comparison.md):
  cross-image comparison of `X2J92044` against the six European APPs (`CNFTBL`,
  MFD gates, `INDEX`-aligned UI strings, `LANG/`, `SKIN/`).
- [`app-localization-bot-contracts.md`](app-localization-bot-contracts.md):
  embedded DynaComware `FDL Font` metrics, word-wrap codec gate, regional
  metric units to preserve, `BOT0001` dual-bank NOR Flash layout, and
  `/LOADING.DAT` lifecycle.
- [`app-localization-option-a-patch.md`](app-localization-option-a-patch.md):
  pure-data Option A English localization baseline on `X2J92044 APP.BIN` and
  disjoint composition with Stage 0.
- [`app-localization-voice-and-compact.md`](app-localization-voice-and-compact.md):
  `LANG/VOICE` (`VOC/VFM`) loader contracts and Option A Compact profile
  preserving native pure-ASCII slots.
- [`app-localization-full-en.md`](app-localization-full-en.md): self-contained
  Full English overlay translating active Japanese UI string slots in
  `X2J92044 APP.BIN` while preserving metric units and `printf` safety.

## CarPlay USB streamer (WIP)

- [`carplay-usb-protocol.md`](carplay-usb-protocol.md): `CP08` v1 USB 2.0
  High-Speed Bulk binary framing protocol (`512`-byte bulk endpoints, RGB565
  video bands, PCM audio, and touch/switch/encoder uplink).
- [`app-carplay-streamer-contracts.md`](app-carplay-streamer-contracts.md):
  static SH-4 contracts in `X2J92044 APP.BIN` for USB class driver registration,
  Plane 3 double-buffered RGB565 display output, `IOM_Dsp` audio streaming,
  `ImposeMgr` OSD clipping, and input interception.

## Research governance, assets, and tooling

- [`assets/`](assets/): repository logo (`logo.svg`) and real-hardware README
  demo (`demo.gif`).
- [`semantic-graph.md`](semantic-graph.md): architecture of the reproducible
  Memgraph projection over Ghidra exports and tracked reviewed claims.
- [`research-roadmap.md`](research-roadmap.md): evidence stages and work
  tracks across activation, CAN semantics, custom instruments, Nismo, updates,
  and localization.
