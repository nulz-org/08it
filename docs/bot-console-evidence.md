# 08IT loader console evidence

## Evidence identity

This analysis applies to the six European update-package loader containers
registered in `defs/firmware-images.toml`. Every offset in this document is a
loader file offset and, because the loader runs from the flash bank mapped at
physical zero, also its runtime address.

| Image | Release | Build stamp | Size | SHA-256 | Layout |
|---|---|---|---:|---|---|
| `x1e-bot-x1eh0001` | X1EH0001 | 2014/08/20-14:40:55 | 4127476 | `978f445cd5e3109484e58ebab682c410454be8c79d9e80206d45fd4be5c76116` | `loader-data-13a8e4` |
| `x2e-bot-x2ed0001` | X2ED0001 | 2014/08/20-15:01:25 | 4127476 | `3bf5e714e99d9abfd8d5a777ef7a726b4102e0a382e388a7cb3b487136e1bc1b` | `loader-data-13a8e4` |
| `x3e-bot-x3e80002` | X3E80002 | 2014/05/14-15:16:08 | 4127476 | `151b3713cc40fbca010e9e6c03c1b539f1e0bf6e95dfccb0ca0fca36a8cc4fdb` | `loader-data-13a8e4` |
| `x1e-bot-x1eg0001` | X1EG0001 | 2014/08/20-14:36:55 | 4127188 | `e6df0d772b4939ba8c6f957caf0b3a1f3acbdc038ae16b4a6142840d4d071883` | `loader-data-13a7e4` |
| `x2e-bot-x2ec0001` | X2EC0001 | 2014/08/20-14:54:54 | 4127188 | `d63964f9c1a4b52664c43c812260530cc1b5df3d2b71b07a0f15b2fa35e2aa9f` | `loader-data-13a7e4` |
| `x3e-bot-x3e50002` | X3E50002 | 2014/04/24-20:45:59 | 4127188 | `7f680e98463d9b10fc7d68c7dc1472d3146fdf50cc58906e57ee4925055d6aa9` | `loader-data-13a7e4` |

Generate the machine-readable report with:

```sh
python3 tools/bot_console_evidence.py --output refs/bot-console-evidence.json
```

The verifier resolves each image through the registry, rejects a registry size
or hash mismatch, a release that the loader body does not carry, changed
handler code, a changed command name list, a moved invariant handler, a changed
literal, changed referenced text, a changed divider table, a changed PROM block
table, and any release-invariant section that stops matching across the six
images. Naming one or more image identifiers limits the run to those images.

## Console device

The loader binds its console in `console_device_setup` at `0x000116c0`. The
routine builds the device name from `"%s%d"` and `"/tyCo/"` with channel `0`,
opens `/tyCo/0` with flags `2`, then issues two `ioctl` calls on the returned
descriptor.

| Property | Site | Value |
|---|---:|---|
| Channel immediate | `0x000116dc` | `0` |
| Open flags | `0x00011744` | `2` |
| Baud `ioctl` function | `0x00011752` | `4` |
| Baud value | `0x00011812` | `9600` |
| Line `ioctl` function | `0x00011756` | `3` |
| Line option value | `0x0001175a` | `0x7f` |
| Receive and transmit buffer | `0x00011810` | `512` |

The console therefore comes up at 9600 bps without any external configuration,
and the reviewed loader offers no command that changes that rate. The
`pdicscif` handler reports and toggles debug output only. The one console route
to another rate is `call <ioctl> <descriptor> 4 <rate>`, where the descriptor
is the word held in the release-local descriptor slot.

## Command registry

The registry base is the pool word at `0x00020b6c`. Records are 8 bytes: a
pointer to a NUL-terminated name followed by a handler address. The table ends
with the `btm` record and a zero handler. Every reviewed image carries 100
executable commands plus that terminator.

| Layout | Base | Table SHA-256 |
|---|---:|---|
| `loader-data-13a8e4` | `0x0013a8e4` | `ac9920fa1df53300d148e0281b96a61ded62d9b706d17703a8ee308c9542c984` |
| `loader-data-13a7e4` | `0x0013a7e4` | `1bffd5baf322dcfa3d01c6776aed1a0da7ca897b124b7c8faf3f99d1ae9a92be` |

The command names are identical in both layouts. 76 handler addresses are also
identical; the remaining 25 shift by `0x100` or `0xf8` and belong to the
operating-system, driver, and diagnostic libraries: `ts`, `tr`, `tshow`, `b`,
`bd`, `bdall`, `c`, `cret`, `s`, `so`, `ti`, `l`, `mRegs`, `e`, `tt`,
`dbgHelp`, `spy`, `spyStop`, `ms`, `pdicusart`, `gdicscpu`, `devs`, `drvs`,
`fds`, and `mgrcan`.

Handlers that hold the same entry address in every reviewed image:

| Command | Handler | Role |
|---|---:|---|
| `i` | `0x000173f0` | Task summary |
| `co` | `0x00015e68` | Console lock |
| `cf` | `0x00015ef4` | Console release |
| `m` | `0x00017424` | Interactive memory read |
| `d` | `0x000175b4` | Memory dump |
| `call` | `0x0001efa0` | Indirect function call |
| `proms` | `0x00018dbc` | PROM block status |
| `promd` | `0x00018c04` | PROM block dump |
| `ver` | `0x0001f080` | Version report |
| `fcopy` | `0x000362dc` | File copy |
| `pdicscif` | `0x00040dc4` | SCIF driver diagnostics |
| `sys` | `0x0001f2b8` | System configuration |
| `btm` | `0x00000000` | Terminator |

Record 85 names `atd` with the handler `0x13c28d38`, which lies in RAM rather
than in the container. It is the only registry record whose handler is outside
the loader image.

## Memory commands

`d <address> <count> <width>` prints `count` elements of `width` 1, 2, or 4
bytes, 16 bytes per line, with an ASCII column. Any other width falls back to
1, and the address is masked down to the element boundary. `m <address>
<width>` reads and rewrites one element interactively. Both handlers call
`0x00015e68` on entry and `0x00015ef4` on exit; `0x00015e68` takes a lazily
created binary semaphore and counts recursive entries by the calling task.
Both keep their last arguments in fixed RAM words, so a bare repeat continues
the previous request.

| State | Site | Value |
|---|---:|---|
| Dump element count | `0x00017790` | `0x13c223f0` |
| Dump element width | `0x00017794` | `0x13c223f4` |
| Dump address | `0x00017798` | `0x13c223f8` |
| Read element width | `0x00017588` | `0x13c223ec` |
| PROM dump element count | `0x00018cac` | `0x13c22410` |

`call` takes a target address and up to ten arguments, passes the first four in
`r4` through `r7` and the rest on the stack, then prints the return value as
`"\nvalue = %d, = 0x%x\n"`.

## PROM area

`promd <block> <count>` dumps one of nine PROM blocks and reuses the `d`
handler at `0x000175b4` for the output. For each block it prints the true PROM
data from flash base `0xa0380000`, then the RAM dummy area, then the write work
area. `proms` prints the block table with used sizes and a written or blank
marker.

The block table is the same in both layouts and has SHA-256
`fb54fdd4bb4071b49c206996fe15a470a0e0688714ae6c5657bfc2cf3272049c`. Records are
16 bytes: identifier, work offset, PROM offset, and size.

| Block | Work offset | PROM offset | Flash address | Size |
|---:|---:|---:|---:|---:|
| 0 | `0x00000000` | `0x00000000` | `0xa0380000` | 131056 |
| 1 | `0x00000000` | `0x00020000` | `0xa03a0000` | 131056 |
| 2 | `0x00040000` | `0x00074000` | `0xa03f4000` | 8176 |
| 3 | `0x00042000` | `0x00076000` | `0xa03f6000` | 8176 |
| 4 | `0x00044000` | `0x00078000` | `0xa03f8000` | 32 |
| 5 | `0x00044030` | `0x0007a000` | `0xa03fa000` | 32 |
| 6 | `0x00044060` | `0x0007c000` | `0xa03fc000` | 8176 |
| 7 | `0x00046060` | `0x0007e000` | `0xa03fe000` | 8176 |
| 8 | `0x00048060` | `0x00072000` | `0xa03f2000` | 688 |

`0xa0380000` is a third flash region alongside `0xa0000000` and `0xa0180000`.
Blocks 0 and 1 share one work offset, and the status command labels a block as
a mirror of another, so the nine records do not describe nine independent
areas.

## SCIF controller

The `pdicscif` settings report reads its constants from the same pool:

| Constant | Site | Value |
|---|---:|---|
| Register base | `0x000410c0` | `0xff923000` |
| Channel offset | `0x00041042` | `0x1000` |
| Peripheral clock | `0x000410cc` | `48000000` |

`pdicscif <channel> <command>` accepts channels 0 through 9 and commands 1
show settings, 2 show status, 3 show register, 4 debug on, 5 debug off, and 6
show register. None of them writes a rate.

The driver converts a requested rate through a 20-record table terminated by a
zero record. Records are 8 bytes: the rate, the clock-select value, the
bit-rate register, and a zero halfword. The table content is the same in both
layouts, with SHA-256
`d31702e33599c3829eac5b5b058b52fe05e98d414dbfb3b1f1ad12f45123fcdd`. Each row
reproduces its own rate through `bps = clock / (32 * 4**clock_select * (brr +
1))` within 1 percent, except the two rows marked below.

| Requested | Clock select | Bit-rate register | Produced |
|---:|---:|---:|---:|
| 75 | 3 | 0 | 23437.5 (unreachable) |
| 110 | 3 | 212 | 110.04 |
| 134 | 3 | 174 | 133.93 |
| 150 | 3 | 155 | 150.24 |
| 200 | 3 | 116 | 200.32 |
| 300 | 3 | 77 | 300.48 |
| 600 | 2 | 155 | 600.96 |
| 1200 | 2 | 77 | 1201.92 |
| 1800 | 1 | 207 | 1802.88 |
| 2400 | 1 | 155 | 2403.85 |
| 3600 | 1 | 103 | 3605.77 |
| 4800 | 1 | 77 | 4807.69 |
| 7200 | 0 | 155 | 9615.38 (mismatched) |
| 9600 | 0 | 155 | 9615.38 |
| 19200 | 0 | 77 | 19230.77 |
| 31250 | 0 | 47 | 31250.0 |
| 38400 | 0 | 38 | 38461.54 |
| 57600 | 0 | 25 | 57692.31 |
| 115200 | 0 | 12 | 115384.62 |
| 500000 | 0 | 2 | 500000.0 |

At a 48 MHz peripheral clock, 75 bps needs a bit-rate register of 311 and does
not fit the 8-bit field; that row carries the divider for 23437.5 bps. The
7200 bps row carries the 9600 bps divider even though clock select 0 with
bit-rate register 207 would produce 7211.54 bps. Requesting either rate
therefore yields a different line rate, and the remaining 18 rows are usable.

## Release-local layout

The two layouts differ by a `0x100` shift of the data segment and a `0x20`
shift of several RAM objects. Code regions are byte-identical, so every
release-local value is a pool word read from a fixed site.

| Value | Site | `loader-data-13a8e4` | `loader-data-13a7e4` |
|---|---:|---:|---:|
| Command table | `0x00020b6c` | `0x0013a8e4` | `0x0013a7e4` |
| Console name buffer | `0x00011840` | `0x13c8d308` | `0x13c8d2e8` |
| Console descriptor slot | `0x00011838` | `0x13e4ef38` | `0x13e4ef18` |
| Console `open` | `0x00011860` | `0x000e1320` | `0x000e1220` |
| Console `ioctl` | `0x00011844` | `0x000e18c0` | `0x000e17c0` |
| PROM block table | `0x00018cc4` | `0x00111238` | `0x00111138` |
| PROM status block table | `0x00018e80` | `0x00111238` | `0x00111138` |
| Read address state | `0x00017584` | `0x13c5c4ac` | `0x13c5c48c` |
| Read output state | `0x00017590` | `0x13c5a350` | `0x13c5a330` |
| Dump output state | `0x000177c4` | `0x13c5a350` | `0x13c5a330` |
| PROM work base | `0x00018cd8` | `0x13c8df98` | `0x13c8df78` |
| PROM status work base | `0x00018e88` | `0x13c8df98` | `0x13c8df78` |
| PROM write work base | `0x00018ce0` | `0x13d21ed4` | `0x13d21eb4` |
| Divider table | none | `0x00145944` | `0x00145844` |

The divider table has no pool site in the reviewed regions; the verifier binds
it by content and by the hash of the whole table.

## Hash-bound code

| Region | Offset | Size | SHA-256 |
|---|---:|---:|---|
| `console_device_setup` | `0x000116c0` | 176 | `1b1abc8395b1c44e783d7dee674111090042245bddecf4c8d62b0c074e9f9af5` |
| `console_lock` | `0x00015e68` | 112 | `c014eb26222a8925c9898d8f6393270ff02ed3e6416331890b06caa80d3f66c5` |
| `console_release` | `0x00015ef4` | 74 | `cee0ce69a09d5b62cd7ac2c50d2bf47f7414b28a50fdccdad835ed7f41b9a772` |
| `scif_settings_command` | `0x00040dc4` | 122 | `1ee87c60b326e7fc61b5915fe37fbc3af0ec690c3d6954f16adfd0796120803b` |
| `scif_settings_report` | `0x00040f60` | 224 | `3de9b8534ffde59d0370e8cdaf398ed5c4e4a70b98a0b8d4d180eda73a1d2fe0` |
| `memory_dump_handler` | `0x000175b4` | 472 | `129840363c2e8e20cddc0ace8f1c8a524c5f997b73ae60419fd3962e7950f4a6` |
| `memory_read_handler` | `0x00017424` | 348 | `b1d230783cc58f1f0689a675a6a0f41131db71a5f15c3972fa259e437b791fd3` |
| `call_handler` | `0x0001efa0` | 76 | `1b3b0680df6fbe70a41fec984ecfbf4187aabd5aeb2ee14767f62a6af8303858` |
| `prom_dump_handler` | `0x00018c04` | 166 | `eb5130bfcd34a9d1a2e2780764690dc4d83e83b3f5f8d1f722995abd24e4d65b` |
| `prom_status_handler` | `0x00018dbc` | 184 | `a7bff1ada6ddd9fcbc5135fad42af3d9bee9dc063977809ada40fd20e4c2b03c` |

## Semantic projection

`x2e-bot-x2ed0001` carries the loader structural export and the reviewed
sources `defs/x2e-bot-x2ed0001.functions.csv`,
`defs/x2e-bot-x2ed0001.entities.csv`, and
`defs/x2e-bot-x2ed0001.relationships.csv`. Ten reviewed functions, eleven
domain entities, and 26 typed relationships bind the console device, the memory
transport and its sticky state, the PROM parameter area, and the SCIF settings
path to the regions in this document and to the pointers of the generated
report. `defs/projection-locks.toml` holds the exact inventory and digest, and
[`semantic-graph.md`](semantic-graph.md) describes the projection contract.

## Interpretation limits

- The console binding is a static code and literal observation. No hardware
  session confirms the electrical link, framing, or console availability.
- The reviewed command registry exposes memory read, memory dump, and
  arbitrary-call entries, but no checked block-transfer or checksum protocol.
- The memory commands validate neither the address nor the mapped size, and
  they perform no cache synchronization.
- The `ioctl` function numbers are observed. Their `FIOBAUDRATE` and
  `FIOSETOPTIONS` names come from the documented VxWorks values, and no loader
  symbol confirms them.
- The PROM block table matches `X2J92044 APP.BIN` (`0x093a55d4`) identically;
  its nine-block `0xa0380000` layout (including `SYS_CNF` `DefaultTable` in
  Block 2 and `ConfigTable` in Block 3, mirror table `0x09f67724`, and
  `OSM_prom_write` NOR Flash persistence) is verified in
  [`app-platform-contracts.md`](app-platform-contracts.md).
- The reviewed images are the six European update-package loaders. The
  installed Japanese loader remains unread, while the 4-region container layout
  (`0x0962d724` in `X2J92044 APP.BIN`: immutable 64 KB `0xa0000000` bank-select
  reset stub, 1,472 KB `0xa0010000` Bank 0, 1,024 KB `0xa0180000` `OPNG`/Boot-UI
  with 39 PNGs, and ~1,471 KB `+0x170000`-relinked Bank 1 failsafe) and 3-phase
  fail-safe NOR Flash commit (`0x082da2d8`) are verified across all six European
  BOT images in [`app-localization-bot-contracts.md`](app-localization-bot-contracts.md).
- The application binds its own console the same way and with the same rate.
  That path belongs to the application evidence and is outside this verifier.
- The reviewed sources describe `x2e-bot-x2ed0001`. Their handler addresses and
  code regions are identical in all six containers, while the command-table
  region cited by the registry rows belongs to the `loader-data-13a8e4` layout.
