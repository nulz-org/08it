# USB CDC-ACM serial adapter and read-only bench runbook

Machine-verified static contract and POSIX TTY host adapter for the 08IT USB CDC-ACM `xanavi>` console (`VID 0x04a4`, `PID 0x0083`) on `X2J92044 APP.BIN` (`b5c3613aa2a06a81a447097b11d0b39af3c20291c1b471f34e9c23b9732504a6`).

Reproduce and verify offline:

```sh
uv run python tools/app_console_serial_adapter.py --check refs/app-console-bench-evidence.json
uv run pytest tests/test_app_console_serial_adapter.py -v
```

## 1. Verified read-only bench command suite

All 12 bench handlers are bound by exact index, ASCII name, and handler address in the hash-verified 254-entry registry (`0x09f4fe48`, SHA-256 `d9ecc788014256e1adb45ff53babd7c66586282b768e93c9b4c0a69a4816fb30`):

- `d` (`0x0820c75c`): wraps output in recursive console lock `co(0x1e)` (`0x0820b010`, literal `0x0820c934`) and unlock `cf()` (`0x0820b09c`, literal `0x0820c974`), preventing interleaved task output inside a memory dump block.
- `ms` (`0x09342d20`): calls `memPartShow(*memSysPartId, type)` (`0x09342d40` on `0x0a1cd3a8`), exposing live system heap headroom without modifying memory.
- `ver` (`0x082bfec8`) and `verall 0` (`0x082cd3cc`, read-only branch `param_1 == 0` verified at `0x082cd3dc`): print installed BOT flash header, APP HDD header, and peripheral firmware versions (Sub-CPU, DSP, DVD mechanism).
- `proms` (`0x0820df64`), `switch 2` (`0x0914e900`), `xrcnf` (`0x084f7ea8`), `mgrcan` (`0x08b3ef14`), `mgrvcan` (`0x0831fc18`), and the six read-only `sys 2` queries (`sys 2 1 1 1`, `sys 2 1 2 1`, `sys 2 4 1`, `sys 2 3 1`, `sys 2 3 2`, `sys 2 6`) capture full target configuration and runtime state without writing Flash or RAM.
- Direct read-only memory reads capture raw strap register `0xb80f0022` (2 B), latched APP boot mode `0x09f74810` (4 B), live `MGR_CAN` handle count `0x0a01ead4` (4 B), installed BOT Bank 0 family bytes `0xa00110dc` (4 B), and Bank 1/OPNG `CMPL` marker `0xa0181000` (4 B).

`BenchReadOnlyCollector` enforces a strict prefix allow/deny guard rejecting all write or state-mutating commands (`m`, `sys 2 7/8/9/99`, `usbrb`, `rm`, `pld`, `switch 1/3`, and any `call` other than stock read-only CRC-32 `0x0905d4e0`).

## 2. Resumable, hardware-CRC-32-verified NOR Flash / PROM dump

`BenchFlashDumper` acquires the missing target `X2J` BOT and PROM dumps over USB CDC without opening the unit or touching NOR Flash:

- **Chunking**: `4,096` bytes per `d <addr>,1024,4` command (`256` 16-byte rows, `~18,208` B ASCII – safely below the `65,536`-byte frame bound).
- **Hardware verification**: every `65,536`-byte sector (and once for the full region upon completion) invokes `call 0x0905d4e0,0,<addr>,<size>` on the SH-4 and asserts exact equality with local `zlib.crc32`.
- **Resumability**: each CRC-verified 64 KiB sector is flushed to `<out>.part` + `<out>.checkpoint.json`; after a cable disconnect, re-running resumes cleanly from the last verified sector boundary.

| Region | Range | Size | `d` chunks (4 KiB) | CRC-32 calls (64 KiB) | Est. time @ 200 KB/s | Est. time @ 50 KB/s |
|---|---|---:|---:|---:|---:|---:|
| `prom` | `0xa0380000..0xa0400000` | `512 KiB` | `128` | `8` | `11.7 s` | `46.6 s` |
| `bank0` | `0xa0000000..0xa0180000` | `1.5 MiB` | `384` | `24` | `35.0 s` | `139.8 s` |
| `full` | `0xa0000000..0xa0400000` | `4.0 MiB` | `1,024` | `64` | `93.2 s` | `372.9 s` |

## 3. POSIX TTY adapter for `MFDP` and `MFM1` sessions

`PosixTtyTransport` opens `/dev/cu.usbmodem*` (macOS `AppleUSBCDC`) or `/dev/ttyACM*` (Linux `cdc_acm`) in POSIX raw mode (`CLOCAL | CREAD`, `VMIN = 0`, `VTIME = 0`) so the host does not double-echo or mangle newlines against `/tyCo/usb`'s `OPT_TERMINAL` (`0x7f`) discipline.

`drive_response_paced_session` connects `PosixTtyTransport` directly to the existing checked `ResponsePacedMfdpSession` and `ResponsePacedMfm1Session` state machines via `ResponsePacedByteDriver`, preserving strict response-paced framing, immutable code CRC verification, interactive `m` prompt verification, and worker-owned adoption polling.

## 4. First live bench session commands (manual operator use only)

1. Trigger USB CDC-ACM (`04a4:0083`) via `/x/UsbDebugStart.ivanaX` or physical sequence `PUSHAUDIO` x3 -> `MAP` x3 -> `PUSHAUDIO` x3.
2. Collect read-only telemetry:

```sh
uv run python tools/app_console_serial_adapter.py \
  --port /dev/cu.usbmodemXXXX \
  --collect-telemetry work/bench-telemetry.json
```

3. Dump PROM (`512 KiB`) and full NOR Flash (`4 MiB`, containing target `X2J` BOT):

```sh
uv run python tools/app_console_serial_adapter.py \
  --port /dev/cu.usbmodemXXXX --dump-region prom --dump-out work/x2j-prom-512k.bin

uv run python tools/app_console_serial_adapter.py \
  --port /dev/cu.usbmodemXXXX --dump-region full --dump-out work/x2j-nor-flash-4m.bin
```
