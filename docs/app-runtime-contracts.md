# APP.BIN Static Runtime Contracts: SRAM Layout, HVAC VehicleType, TLOG Storage, and MGR_BT / DVD Init

## Evidence identity

This specification applies to the owned `X2J92044` `APP.BIN`
(`b5c3613aa2a06a81a447097b11d0b39af3c20291c1b471f34e9c23b9732504a6`) and, for
the SRAM directory comparison, the exact European `X2ED2001` `APP2001`
registered in [`defs/firmware-images.toml`](../defs/firmware-images.toml).

Reproduce and check the machine-readable evidence report
[`refs/app-runtime-contracts-evidence.json`](../refs/app-runtime-contracts-evidence.json)
with:

```sh
uv run python tools/app_runtime_contracts.py \
  --output refs/app-runtime-contracts-evidence.json \
  --check refs/app-runtime-contracts-evidence.json
```

No source image is modified and no hardware or storage write is performed.

## 1. SRAM Layout Schema and Reset Boundaries (`0x0820b190`)

`SRAM_validateAndResetLayout` (`0x0820b190`, `310 B`, called from
`secondary_app_entry` `0x08211638` and `0x085dfa3c`) validates the 128 KiB
battery-backed SRAM window `[0xb5fe0000, 0xb6000000)` against the `"OPEN"`
(`0x4f50454e`) sentinels at `0xb5fe0000` and `0xb5ffefe4` and the 8-byte
schema tag at `0xb5fe0004` and `0xb5ffefe8` (`"X2J02-00"` in `X2J92044`,
`"X2J03-00"` in all six acquired European APPs):

| Condition | Helper | Cleared range | Size | Preserved data |
|---|---|---|---:|---|
| Only bytes `6..7` differ (minor revision) | `0x0820b53c` (`SRAM_clearFlexRegion`) | `0xb5fe42e0..0xb5ffefdf` | `0x1ad00` (109,824 B) | 15 FIXED objects `< 0xb5fe42e0` (`MMI_UNIT`, `MMI_UNIT2`, `OBJ_ODOMETER`, `OBJ_CARPOS`, `OBJ_CARPOSROAD`, `OBJ_CARINFO`, `OBJ_TELSET`, `IMU1/2`, `OBJ_SETTING`, `OBJ_SETTING2`, `OBJ_AVOIDAREA/2`, `SDL_UNIT`, `MMI_ADJ`) |
| Bytes `0..5` differ (`X2J02-` vs `X2J03-`) or both `"OPEN"` sentinels invalid | `0x0820b5a0` (`SRAM_clearFullRegion`) | `0xb5fe0000..0xb5ffffef` | `0x1fff0` (131,056 B) | Only the final 16 bytes `0xb5fffff0..0xb5ffffff` |

Comparing the complete 16-byte-entry SRAM directory tables (`63` entries at
`0x093a4428` in `X2J92044` vs `62` entries at `0x090e3808` in `X2ED2001`)
establishes two engineering properties:

- **Reason for the `X2J02-` -> `X2J03-` major bump**: four FIXED structs grew
  by `+1,936 B` (`0x790`) in `X2ED2001` (`OBJ_SETTING2`: `2,000 -> 2,600 B`,
  `OBJ_AVOIDAREA`: `656 -> 1,024 B`, `OBJ_AVOIDAREA2`: `656 -> 1,024 B`,
  `OBJ_SETTING`: `2,000 -> 2,600 B`), moving `FLEX_AREA_TOP` from `0xb5fe42e0`
  to `0xb5fe4a70` and shifting `45` entries; `EMS` (`id=60`, `256 B`) is
  present only in `X2J92044`.
- **`SYS_CNF` independence from SRAM**: zero `SYS_CNF` / `CNFTBL` /
  `ConfigTable` records exist in the 63-entry SRAM directory. A major SRAM
  reset (`X2J02-` <-> `X2J03-`) wipes `OBJ_SETTING`, `BLUETOOTH`, `MMI_UNIT`,
  `EMS`, and navigation/calibration state, but does **not** erase `SYS_CNF`
  `ConfigTable` (`VehicleType`). Option A preserves `X2J02-00` and triggers no
  SRAM reset.

## 2. HVAC `VehicleType` Consumers (`0x08c7db70`, `0x08c7e1b8`)

The two `SYS_CNF_autoSelRead` call sites at `0x08c7dec2` (inside
`HVAC_adjustDriverTemp` `0x08c7db70`) and `0x08c7e50e` (inside
`HVAC_adjustPassengerTemp` `0x08c7e1b8`), both belonging to the HVAC climate
controller calling `HVAC_HMI_Ac_sendSw` (`0x08c76858`), pass literal
`DataId = 1` (`VehicleType`, 2 bytes) and evaluate:

```c
((uint16_t)(vehicle_type + 0x9ebf)) <= 1
```

This predicate matches only `VehicleType == 0x6141` or `0x6142`. Setting
`VehicleType = 0x5245` does not enter the `0x6141`/`0x6142` climate-control
branch.

## 3. Detailed `TLOG` (`LapLog`) Storage Binding (`IOM_Stg` `devNo = 7 -> /x`)

The 36-byte `MFD_FILE_DESC` table at `0x09f0cd24` binds:

- Records `0..2` (`/MFD/TLOG`, `/MFD/TLOG/TLOGTEMP.dat`, prefix `TLOG`,
  accessed through `0x09218570` and `0x0921a6f4`) to **`IOM_Stg` `devNo = 7`**.
- Record `3` (`/USER/MFD/TIME`, `/USER/MFD/TIME/TIMETEMP.dat`, prefix `TIME`)
  to **`IOM_Stg` `devNo = 4`**.

Scanning all aligned 32-bit references to `IOM_Stg_registerDevice`
(`0x0844e4b8`, populating the 10-entry, 100-byte-stride table at `0x0d2f6d78`)
recovers the complete set of three registrars in `X2J92044`:

| `devNo` | Mount prefix | Registrar | Medium |
|---:|---|---|---|
| `1..4` | `/dev1` .. `/dev4` | `0x0843d94c -> 0x0843d9a8` (`IOM_Hdd_registerStgDevices`) | Internal HDD partitions (`devNo 4` -> `/dev4/USER/MFD/TIME`) |
| `5` | *(unregistered)* | None | Legacy CF is not registered in `IOM_Stg` |
| `6` | `/CDROM1` | `0x0864b3d4` (`IOM_Dvd_registerStgDevice`) | Optical DVD drive |
| `7` | `/x` | `0x089daf2c -> 0x089daf58` (`USB_MgrFile_registStg`) | Native USB mass storage (`DataVol` slot 3; `devNo 7` -> `/x/MFD/TLOG`) |

Detailed `TLOG` unconditionally targets native USB `/x/MFD/TLOG` via
`USB_MgrFile_openFile` (`0x089db3ac`); legacy `"CF"` strings in diagnostic
counters are historical labels from earlier hardware generations.

## 4. `MGR_BT` BTFW Predicate (`0x091d6ce8`) and DVD Record-0 Init (`0x082dc7f4`)

- **`MGR_BT_isModulePresentByNaviType` (`0x091d6ce8`, `182 B`)**: calls
  `SYS_InfoRead(0x3e, buf)` (`NaviType_Const`):
  - Returns `0` when `NaviType_Const < 2` (`0 = N2DIN`, `1 = W2DIN*` low-grade
    2DIN units), skipping `MGR_BT` background BTFW registration and trigger.
  - Returns `1` when `NaviType_Const >= 2` (`2 = M3H`, `3 = PREMIUM`, logged as
    EUC-JP `"LOW以外"` / `"Other than LOW"`), enabling `MGR_BT` and BTFW.
  - Fails open returning `1` (`"There is no other way.<Module Start Check ON>"`)
    if `SYS_InfoRead(0x3e)` returns an error.
- **DVD background record-0 registration (`0x082dc7f4`)**: `secondary_app_entry`
  (`0x08211638`) invokes `SYS_Load_rootInit` (`0x082dc8e8`), which calls
  `PLD_initBackgroundState` (`0x082dc7f4`, full body `124 B` through
  `0x082dc870`). After clearing its state buffers and querying `0x082ddaa0(0)`,
  `0x082dc7f4` unconditionally calls `PLD_registerBackgroundEcuControl(0,
  *(uint32_t*)0x0cbfecc4)` (`0x082dda28`), binding record `0` to the `IOM`
  display/mechanism control block at `*0x0cbfecc4`. All aligned references to
  `0x082dda28` are exhausted by `0x082d1074` (`SYS_Load_registerEcuControl`)
  and `0x082dc86c` (`PLD_initBackgroundState`).
