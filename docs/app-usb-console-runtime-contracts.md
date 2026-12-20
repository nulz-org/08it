# USB CDC-ACM, production console strap gates, `Input Value` lifetime, and PLD object-5 contracts

Machine-verified static evidence for `X2J92044 APP.BIN` (`b5c3613aa2a06a81a447097b11d0b39af3c20291c1b471f34e9c23b9732504a6`) and `X2ED0001 BOT0001` (`3bf5e714e99d9abfd8d5a777ef7a726b4102e0a382e388a7cb3b487136e1bc1b`).

Reproduce and verify:

```sh
uv run python tools/app_usb_console_runtime_contracts.py --check refs/app-usb-console-runtime-contracts-evidence.json
uv run pytest tests/test_app_usb_console_runtime_contracts.py -v
```

## 1. USB CDC-ACM hardware descriptors and `/tyCo/usb` line discipline

The complete compiled USB CDC-ACM descriptor block resides at `0x09f83e46..0x09f841c8` in `X2J92044 APP.BIN`:

| Field | Value | Address |
|---|---|---:|
| Vendor ID (`idVendor`) | `0x04a4` (Hitachi, Ltd.) | `0x09f83e4e` / `0x09f83e60` |
| Product ID (`idProduct`) | `0x0083` (`bcdDevice = 0x0100`) | `0x09f83e50` / `0x09f83e62` |
| Full-Speed / High-Speed | `bcdUSB = 0x0110` / `0x0200`, `bDeviceClass = 0x02` (CDC), `EP0 = 64 B` | `0x09f83e46` / `0x09f83e58` |
| Configuration | `wTotalLength = 67 B`, `2` interfaces, `bmAttributes = 0xc0` (**Self-powered**, `0 mA`) | `0x09f83e6a` |
| Interface 0 (CDC Control) | Class `0x02`, SubClass `0x02` (**ACM**), Protocol `0x01`, `bmCapabilities = 0x02`, **EP3 IN Interrupt `0x83`** (`16 B`, `bInterval = 16`) | `0x09f83e74..0x09f83ea1` |
| Interface 1 (CDC Data) | Class `0x0a`, **EP1 OUT Bulk `0x01`** (`64 B` FS / `512 B` HS), **EP2 IN Bulk `0x82`** (`64 B` FS / `512 B` HS) | `0x09f83ea2..0x09f83ecb` |
| UTF-16LE String 0 / 1 / 2 | `0x0409` (en-US) / `"Hitachi, Ltd."` / `"08IT Global Car Navigation System"` | `0x09f83f84` / `0x09f84084` / `0x09f84184` |

Because the unit implements standard USB CDC-ACM (`02/02/01` + `0a/00/00`), macOS (`AppleUSBCDC`) and Linux (`cdc_acm`) enumerate it natively without vendor drivers.

### `/tyCo/usb` TTY parameters (`0x084f065c`, `0x084f0864`, `0x084f0778`)

- `0x084f0864(0)` registers `/tyCo/usb` via `tyCoDevCreate` with a **`2,048`-byte** ring buffer (`0x084f08fc`), opens it `O_RDWR`, and applies **`ioctl(fd, FIOSETOPTIONS=3, 0x7f)`** (`OPT_TERMINAL`: `OPT_ECHO | OPT_CRMOD | OPT_TANDEM | OPT_7_BIT | OPT_MON_TRAP | OPT_ABORT | OPT_LINE`). Echo, CR/LF translation (`OPT_CRMOD`), and canonical line mode (`OPT_LINE`) are all enabled by default.
- `0x084f0778(0xf)` redirects global `fd 0, 1, 2` (`ioGlobalStdSet`) and `logFdSet` to `/tyCo/usb`, and calls `ioctl(orig_fd, FIOCANCEL=0xe, 0)` on `/tyCo/0`.
- `0x084f065c` spawns `tCdcEvtChk` (`0x084f0584`, VxWorks priority `160`, stack `5,120` B) and `tCdcSigWatch` (`0x084f04f4`, priority `161`, stack `2,048` B) – both strictly lower priority than `SYS_shell` (`102`) and `HDLMFD_Task` (`151`).

### Same-boot normal USB -> CDC transition

`0x084ef81c` (USB debug start) has **exactly 3** aligned literal references in `X2J92044 APP.BIN`:

1. `0x089d9920` (`USB_Mgr` insert handler): probes `/x/UsbDebugStart.ivanaX` (`0x089da0a8`) **before** recognition publication (`0x089d9e34`, where `stage0` hooks), invokes `0x084ef81c(2)`, and parks only the `USB_Mgr` task on `semTake(-1)`.
2. `0x0914d390` (`HMI_Sw_checkConsoleMode`): physical secret button sequence **`PUSHAUDIO` x3 -> `MAP` x3 -> `PUSHAUDIO` x3** calls `0x084ef81c(2)` directly without requiring a second USB stick.
3. `0x084ef8c0` (`usbrb 2` console command).

Unplugging a normal USB stick after `stage0`/`stage1`/`MFM1`/`MFDP` load does not modify `[0x0eccd510, 0x0ecce510)` or `OSM_Malloc` heap allocations. Transitioning to USB CDC in the same boot via either trigger leaves `stage1`, active `MFM1`, active `MFDP`, `HDLMFD_Task`, and `MGR_CAN` SCIF ISR running uninterrupted.

## 2. Production console strap gates (`0xb80f0022`, `SCIF6 SCSCR`, `SYS_shell`)

`usrAppInit` (`0x08004ac0` in `APP.BIN` and its 210-byte counterpart `0x00013f60` in `X2ED0001 BOT0001`) inspects the hardware boot-mode strap `(~*(uint16_t *)0xb80f0022) & 0x38`:

- **Production straps `0x00` (mode 1), `0x08` (mode 2), `0x28` (mode 6)**: BOTH `BOT0001` and `APP.BIN` execute `ioGlobalStdSet(0..2, -1)`, `logFdSet(-1)`, and `*(uint16_t *)0xff926008 = 0` (SH7770 **SCIF6 `SCSCR = 0`**), disabling the physical serial UART console after `usrRoot` initially configures `/tyCo/0` (`512` B buffer, `9,600` baud, `0x7f`).
- **MMU text-segment protection (`sysHwInit` `0x08003500` == `BOT0001 0x000128e0`, 312 bytes identical)**: sets `*0x0cb5dafc = 1` (enabling `vmTextProtect` in `usrRoot` `0x092a4ec0`) **only** for dev modes `0x10` (3), `0x18` (4), and `0x30` (7). Production straps `0x00`/`0x08` leave MMU text protection disabled (`0`) and write `0x000e0000` to `0xffc00030`.
- **`SYS_shell` (`0x082c2100`, priority `102`, `80`-byte line limit) is still spawned on production units**: its spawn gate `*0x0cb5dc50 == 0` (checked in both `0x08211638` and `0x085dfa3c`) is set to `1` only when VxWorks built-in `tShell` (`*0x0cb5dc48`, `shellInit` `0x09350d80` has `0` callers in `APP.BIN`) or `*0x0cb5dc54` (`0` in `.bss`) is nonzero. Triggering `0x084ef81c(2)` via `/x/UsbDebugStart.ivanaX` or `PUSHAUDIO` x3 -> `MAP` x3 -> `PUSHAUDIO` x3 therefore **bypasses the `0xb80f0022` SCIF6 serial-console disable** and attaches the live `SYS_shell` (`xanavi>`) to `/tyCo/usb` without modifying NOR flash.
- **Zero command-level production gates**: `0x082c1f52` (parser, up to 12 numeric args, 254-entry common table), `0x091e1028` (`mfd`, including `mfd 5` `Input Value`, `mfd 2 0`/`6`, `mfd 6`, `mfd 28`/`29`), `0x082c0100` (`sys`, `param_1 < 4`), `0x0914e900` (`switch`), `0x084ef8c0` (`usbrb`), and `m`/`d`/`call` contain zero strap or `SYS_CNF` gates.

## 3. Exact lifetime of the 33 `Input Value` source records (`0x0a1709e0`)

The 33-entry table `[0x0a1709e0, 0x0a170b6c)` (`396` bytes, `12` bytes/entry) sits in `APP.BIN` `.data` (`0` nonzero initial words -> all `33` slots start in `mode = 0 = V-CAN`).

An exhaustive aligned 32-bit literal scan of `X2J92044 APP.BIN` proves **only 12 references** into `[0x0a1709d0, 0x0a170b6c)`:
- `11` references inside `0x091e44b8` (`MFD_HMI_retrieveMetric`, read-only),
- `1` reference (`0x091e5900`) inside `0x091e58d8` (`MFD_HMI_setSourceOverride`, write-only), whose sole caller in `APP.BIN` is `mfd 5` (`0x091e1028` via `0x091e157c`).

Result: the 33 source records are **RAM-only, whole-boot persistent**, are never cleared by `IGN OFF`, page/sheet switches, or `MTRINFO.dat` (`0x119e`/`0x119f`/`0x11da`), and have **zero competing stock writers** against `MFM1`.

## 4. Three-point static audit of `PLD object 5 -> USB slot 3`

Stock `X2J92044` maps `object 6 -> DataVol slot 0` (DVD), `object 5 -> slot 1` (legacy CF), and `object 1 -> slot 2` (HDD). A future persistent USB package loader would require three disjoint changes:

1. `0x082e2472` inside `PLD_getOBJid` (`0x082e2444`): change `mov #1,r9` (`0xe901`) to `mov #3,r9` (`0xe903`, USB `DataVol` slot 3).
2. `0x082d2458` (package-source classifier): accept `object 5` (currently returns `0` for any object other than `6` or `1`).
3. Add an explicit controlled `SYS_Load` transition selecting `object 5` (all 14 stock transitions select only `1`, `6`, or `7`).

Because `object 6 -> slot 0` (DVD) is untouched by all three changes, stock DVD recovery remains intact. This seam remains unpatched and deferred while the two-level `stage0`/`stage1`/`MFM1` + USB CDC path covers rapid iteration.
