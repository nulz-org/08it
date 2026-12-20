# APP MFD Nismo, LapLog, Status Word, and File Storage Contracts

## Evidence boundary

This contract applies to `X2J/APP/APP.BIN` (`x2j-app-x2j92044`, SHA-256
`b5c3613aa2a06a81a447097b11d0b39af3c20291c1b471f34e9c23b9732504a6`).
The deterministic offline verifier checks every referenced SH-4 instruction,
literal pool entry, enum table, UI string binding, file descriptor record, and
dispatch record, and emits `refs/app-mfd-nismo-laplog-contracts-evidence.json`:

```sh
uv run python tools/app_mfd_nismo_laplog_contracts.py --check
```

## OBJ_DriveInfo enums and USB vs CF resolution

`OBJ_DriveInfo_debug` (`0x083a4f94`) exposes the three compiled `0x20`-byte-stride
enum tables governing external removable storage and HDD fault reporting:

- **`RecogSts` (`0x0966b474`, bitmask `1 << i`)**:
  `0x01 = RECOGWAY`, **`0x02 = RECOGCOMP`**, `0x04 = EJECTWAY`, `0x08 = CHACKING`,
  `0x10 = NODISC`, `0x20 = LOADINGWAY`, `0x40 = STOP`, `0x80 = RECOGRELOADWAY`.
- **`ObstSts` (`0x0966b574`, 0-based `0..14`)**:
  `0 = NOERR`, `1 = HEIGHTERR`, `2 = CONNECTERR`, `3 = POWEROFF`,
  `4 = COMMUNICATIONERR`, `5 = HIGHTEMPERR`, `6 = LOWTEMPERR`, `7 = MECHAERR`,
  `8 = DISCERR`, `9 = READWRITEERR`, `10 = REGIONCODEERR`,
  `11 = AUTHORIZATIONERR`, `12 = RENTALEXPIRED`, `13 = NOTSUPPORTFILE`,
  `14 = NOTSUPORTDEVICE`.
- **`MediaType` (`0x0966b754`, 0-based `0..10`)**:
  `0 = CD`, `1 = CD-ROM`, `2 = Mixed CD,CD Extra`, `3 = dtsCD`, `4 = DVD`,
  `5 = HDD`, `6 = CF`, `7 = CF ADAPTER`, **`8 = USB`**, `9 = IPOD`, `10 = MTPOTHER`.

Internal `HDLMFD` identifiers (`cf_insert_st`, `cf_remain`, `cf_err_info`,
`file_num_laplog_cf`) name external removable drive index `3` (`IOM_Stg` device
`7`). Both `HDLMFD_OBJ_DriveInfoStsCFSet` (`0x0920c638`) and
`CURRENT_STATUS_ENCODER` (`0x0920ee48`) strictly require **`cf_insert_st == 2`
(`RECOGCOMP`) AND `media_type == 8` (`USB`)**, explicitly rejecting `CF` (`6`),
`CF ADAPTER` (`7`), `IPOD` (`9`), and `MTPOTHER` (`10`).

## Complete 32-bit HDLMFD status word (`0x0920ee48`) and `0x05f0` mask

`CURRENT_STATUS_ENCODER` (`0x0920ee48`) encodes `HDLMFD_tbl` (`0x0ec46c84`,
field names verified in `0x09f049d4..0x09f04bd4`) plus GPS local-clock validity
(`0x0ec44b3a`, updated by `0x09202f14` from `HDLMFD_OBJ_GPSInfoGet` `0x0920c814`
and `0x0920cefc` bits `0x02`/`0x08`) into a 32-bit status word:

| Bits | Mask | Source field | Physical condition | In `0x05f0` | `0x091e6e38` code | `LAP_START` ordinary error |
|---|---|---|---|:---:|---:|---:|
| `0..3` | `0x0000000f` | `0x0ec46c84 + 0x1c` (`hdd_err_info`) | HDD `ObstSts` (`0..14`; `0 = NOERR`, via `HDLMFD_OBJ_EvtSwitch` event `3`) | No | - | `21` (`0x15`) |
| `4..7` | `0x000000f0` | `0x0ec46c84 + 0x20` (`cf_err_info`) | USB `ObstSts` (`0..14`; `0 = NOERR`, via `HDLMFD_OBJ_EvtSwitch` event `4`) | **Yes** | **`0x28`** (3rd) | - |
| `8` | `0x00000100` | `+0x18` (`cf_insert_st`), `+0x24` (`media_type`) | NOT (`cf_insert_st == 2 [RECOGCOMP] && media_type == 8 [USB]`) | **Yes** | **`0x17`** (1st) | - |
| `9` | `0x00000200` | `+0x00/+0x04` (`hdd_remainH/L`) | HDD free space `<= 100,000` bytes (`0x000186a0`) | No | - | `24` (`0x18`) |
| `10` | `0x00000400` | `+0x10/+0x14` (`cf_remainH/L`) | USB free space `<= 100,000` bytes (`0x000186a0`) | **Yes** | **`0x19`** (2nd) | - |
| `11` | `0x00000800` | `+0x38` (`file_num_laplog_cf`) | `file_num_laplog_cf >= 255` (`> 254`) | No | - | - |
| `12` | `0x00001000` | `+0x28` (`file_num_laplist_hdd`) | `file_num_laplist_hdd >= 255` (`> 254`) | No | - | `27` (`0x1b`) |
| `13` | `0x00002000` | `+0x30` (`file_num_trvsect_hdd`) | `file_num_trvsect_hdd >= 10` (`> 9`) | No | - | - |
| `14` | `0x00004000` | `+0x2c` (`file_num_trvmark_hdd`) | `file_num_trvmark_hdd >= 10` (`> 9`) | No | - | - |
| `15` | `0x00008000` | `0x0ec44b3a` (`0x0ec44b0c + 0x2e`) | GPS local time invalid (`!= 1`) | No | - | `30` (`0x1e`) |
| `16` | `0x00010000` | `+0x00/+0x04` (`hdd_remainH/L`) | `100,000 < hdd_remain <= 1,000,000` bytes (1 MB warning) | No | - | - |
| `17` | `0x00020000` | `+0x10/+0x14` (`cf_remainH/L`) | `100,000 < cf_remain <= 1,000,000` bytes (1 MB warning) | No | - | - |
| `18` | `0x00040000` | `+0x38` (`file_num_laplog_cf`) | `240 <= file_num_laplog_cf <= 254` | No | - | - |
| `19` | `0x00080000` | `+0x28` (`file_num_laplist_hdd`) | `240 <= file_num_laplist_hdd <= 254` | No | - | - |
| `20` | `0x00100000` | `+0x30` (`file_num_trvsect_hdd`) | Statically unreachable (`> 239` checked only after `> 9` fails) | No | - | - |
| `21` | `0x00200000` | `+0x2c` (`file_num_trvmark_hdd`) | Statically unreachable (`> 239` checked only after `> 9` fails) | No | - | - |

`0x05f0` equals `0x0100 | 0x0400 | 0x00f0`, matching the exact 6 bits checked by
`HMI_STATUS_REDUCER` (`0x091e6e38`) in priority order: bit 8 (`0x17`, `NO USB`),
bit 10 (`0x19`, `USB FULL`), bits 4..7 (`0x28`, USB `ObstSts` fault), else `0`.
In `LAP_START` (`0x09212670`), ordinary lap timing additionally rejects active
recording (`*(u16*)0x0ec44b6c != 0` -> error `40`) and HDD-not-ready
(`0x0921b7d4() != 0` -> error `36`), then independently checks
`data[1] == 1 && (status & 0x05f0) == 0` to start detailed USB LapLog.

## Direct UI string bindings and Nismo gate audit

- **Footer menu item `0` -> `LapLogSw`**: `0x091ef11c` passes descriptor
  `0x0a171f50` to `MFD_ID_MENU_FOOTER_MENU`. Offset `+0x08` holds UI string ID
  **`0x1fd4`** (`index_key = "H88"`, JP **`"詳細ログ出力"`** at `0x098c2d6c`).
  Its check state is initialized from `LapLogSw` (`0x091e9148`) and toggled by
  `0x091ef20c`.
- **Time Logger USB banner (`0x091fb5e8`, `0x091fbbb0..0x091fbcd4`)**: Drawn
  only when `LapLogSw == 1`:
  - `reduced_status == 0x17` -> UI string **`0x2049`** (`"NO USB"`, `#d6d6d6`/`#adadad`).
  - `reduced_status == 0x19` -> UI string **`0x2048`** (`"USB FULL"`, `#d6d6d6`/`#adadad`).
  - `reduced_status == 0x00` and recording active (`*(u16*)0x0a171bee != 0`) ->
    UI string **`0x204a`** (`"USB LOGGING"`, `#f70000`/`#c60000`).
  - `reduced_status == 0x00` (idle) or `0x28` (USB `ObstSts` fault) -> no banner.
- **Async LapLog error popups (`0x091e8068..0x091e80ee`)**: On `0x11c5` from
  `HDLMFD_FTaskErrAnsLapLog` (`0x09215b64`), HMI clears `0x0a171bee = 0` and
  shows:
  - `23` (`0x17`, USB removed): **`0x2171`** (`"USBメモリが接続されていません"`, `A4x`).
  - `25` (`0x19`, USB full): **`0x2179`** (`"USBメモリの空き容量がありません"`, `A4y`).
  - `32` (`0x20`, single-session cap): **`0x217b`** (`"1回の記録の上限に達しました。\rロギング機能を終了します"`, `At3`).
  - any other error: **`0x217a`** (`"データの転送に失敗しました。\rロギング機能を終了します"`, `At2`).
- **Nismo sheet header & gate absence**: `0x091ef374` sets headers `0x16bc`
  (`"故障診断"` / X2ED2001 `"System Diagnostic Menu"`) and `0x169d`
  (`"マルチファンクション"` / X2ED2001 `"Multifunction"`) and toggles
  `"NISMO[ON]"` / `"NISMO[OFF]"`. Static audit of all PC-relative literals in
  `0x091ef11c`, `0x091ef20c`, `0x091ef374`, `0x091ef430`, and `0x091ef5d0`
  confirms zero regional, destination, `SYS_CNF`, or CAN gates beyond
  `VehicleType == 0x5245` plus scene `8` / scene `10`.

## `HDLMFD_File` error handling and TLOG failure isolation

The `HDLMFD_File` task dispatches 10 messages at `0x09f0cccc` (`0x11d1` READ
`0x0921662c`, `0x11d2` WRITE `0x09216874`, ..., `0x11d9` CFREADY `0x0921822c`,
`0x11da` CLEAR_ALL `0x09218344`) over a 16-entry descriptor table at
`0x09f0cd24` (`0x24` bytes/entry):

- `[0..2]`: drive `7` (USB) `/MFD/TLOG/TLOGTEMP.dat` (prefix `TLOG`)
- `[3]`: drive `4` (HDD) `/USER/MFD/TIME/TIMETEMP.dat` (prefix `TIME`)
- `[10]`: drive `4` (HDD) `/USER/MFD/CTL/CTLINFO.dat` (`0x1144` bytes)
- `[11]`: drive `4` (HDD) `/USER/MFD/MTR/MTRINFO.dat` (`124` bytes)
- `[12]`: drive `7` (USB) `/MFD/DMP/TRACELOG1.dat`
- `[13..15]`: drive `4` (HDD) `/USER/MFD/CTL/{TIMELIST,TRV1LIST,TRV2LIST}.dat`

Error handling and recovery contracts:

- **Error codes**: `3` (`IOM_Stg_openFunc`), `4` (`IOM_Stg_closeFunc`), `5`
  (`IOM_Stg_lseekFunc`), `6` (`IOM_Stg_writeFunc`), `8` (`IOM_Stg_readFunc` /
  open-for-read), `9` (size mismatch on `CTLINFO.dat`/`MTRINFO.dat` -> auto
  `IOM_Stg_unlinkFunc` `0x0844f358` + recreate via `0x09218570`), `10`
  (`IOM_Stg_creatFunc` / sequence `> 999` in `0x092187c0`), `11` (`unlink`),
  `18` (`rmdir`), `20` (`0x14`, `HDLMFD_FileReqEnd` `0x09219e70` abort override),
  `40` (`0x28`, invalid request parameter).
- **Power-off retry**: Storage error `-221` (`0xff23`, `STG POWEROFF`) triggers
  a single sleep (`0x092164d4`) and retry on both `0x11d1` READ and `0x11d2`
  WRITE; `-237` (`0xff13`) queries `IOM_Stg_getErrno` (`0x0844fc24`) into
  `0x0a17671c`.
- **TLOG failure isolation (`0x09214488` -> `0x09215b64`)**: `HDLMFD_WriteAns_LapLog`
  retries failed USB writes up to **10 times** (`0x0c9e6430`). On exhaustion, it
  maps absent USB (bit 8) to `err_fct = 23` (`0x17`) or keeps the file error
  code; even on a successful write (`err == 0`), if `(status & 0x0500) == 0x0400`
  (USB present and free `<= 100 KB`), it sets `err_fct = 25` (`0x19`).
  `HDLMFD_FTaskErrAnsLapLog` (`0x09215b64`) purges only pending TLOG messages
  (`data[1] in {1, 2, 3}`) from queue `0x0c9dcbb8`, notifies HMI via `0x11c5`,
  and clears only `0x0c9e63e8 = 0`, **leaving ordinary HDD lap timing running**.
- **HDD space guards (`0x092142b0..0x092142f8`)**: After HDD writes, free space
  `<= 100 KB` aborts via `0x09215978(24)`; free space `<= 1 MB` posts warning
  `0x11c3(6)`.

## Physical persistence, reset, and rollback of `0x119e` / `0x119f` (`MTRINFO.dat`)

Requests `0x119e` (SAVE, `0x09213e54` -> `0x11d2` `data[1]=12`) and `0x119f`
(RESTORE, `0x09213ee4` -> `0x11d1` `data[1]=12`) are backed by a **124-byte
(`0x7c`) file on HDD `/USER`**: **`/USER/MFD/MTR/MTRINFO.dat`** (descriptor
index `11`, drive `4` – not NOR Flash PROM and not SRAM):

| Offset | Size | Field |
|---|---:|---|
| `0x00..0x03` | 4 | Active MFD scene index (`mod 11`) |
| `0x04..0x73` | 112 | 4 x 28-byte User Settings meter layouts (`0x0c821dfc`) |
| `0x74..0x77` | 4 | Nismo mode (`0x0a171c44`) |
| `0x78..0x7b` | 4 | `LapLogSw` (`0x0a171c40`, forced to `0` on restore if Nismo != `1`) |

Recovery and rollback behavior:

- **Size corruption**: `0x09218e2c` unlinks mismatched `MTRINFO.dat` (`0x0844f358`)
  and recreates a clean empty file (`0x09218570`).
- **Read error at boot**: `0x091e8042` skips `0x091e703c` (leaving `Nismo = 0`
  and `LapLogSw = 0`), while `0x091e3d7c` logs `MSG_TYPE_HDLMFD_METER_READ_ANS
  ERROR!!`, enables MFD buttons, and sets ready flag `0x0a170ce8 = 1`.
- **Factory clear (`0x11da`, `0x09218344`)**: Removes `/USER/MFD` and `/MFD`
  via `IOM_StgFunc_rmdirFunc` (`0x0844f720`) and zeroes the three in-RAM list
  buffers (`0x0c9e6a70`, `0x0c9e8a54`, `0x0c9eaa38`).
- **Operational implication**: Rolling back Nismo mode and `LapLogSw` requires
  only restoring or deleting `/USER/MFD/MTR/MTRINFO.dat` on HDD `/USER` (or
  toggling `NISMO[OFF]` via `mfd 2 6`) with zero NOR Flash writes.
