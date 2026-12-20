# Surgical 14-byte `PLD object 5 -> USB slot 3` patch (`X2J92044 APP.BIN`)

Exhaustive static trace, reproducible 14-byte in-place code patch, and live QEMU SH7751R verification enabling controlled USB package updates via `PLD object 5` -> native USB `DataVol` slot `3` (`/x`) while keeping stock DVD recovery (`object 6 -> slot 0`) untouched (`deployable: false`).

Reproduce and verify:

```sh
uv run python tools/app_pld_usb_object5_patch.py --check refs/app-pld-usb-object5-patch-evidence.json
uv run pytest tests/test_app_pld_usb_object5_patch.py -v
```

## 1. Exhaustive `SYS_Load` `getObj`/`setObj` audit

An exhaustive aligned 32-bit scan of `X2J92044 APP.BIN` confirms **24** references to `getObj` (`0x082d1d80`) and **6** references to `setObj` (`0x082d1d94`). Tracing all 24 `getObj` consumers revealed an essential fourth site (`SYS_Load_getDriveObjId` `0x082d030c` called by removable-media probe `0x082d0cc8`) that would otherwise have queried legacy CF slot `1` for `object 5`:

- **Removable media probe (`0x082d0cc8 -> 0x082d030c`)**: `0x082d0cc8` already passes `param_2 = 0` for `object 6` (DVD) and `param_2 = 1` for `object 5` (CF->USB). Inside `0x082d030c`, `param_2 == 1` calls `OBJ_DriveInfo_getObjID(&cache1, 1)` at `0x082d0378` (`01e5`). Changing only `0x082d0378` to `03e5` (`_mov #3,r5`) resolves `object 5` to USB `DataVol` slot `3` while leaving `param_2 == 0` (DVD slot `0`) untouched.
- **Source classifier (`0x082d2458`)**: 10-byte in-place edit at `[0x082d2466, 0x082d2470)` replaces `0688 1d8d 06e1 1630 1b8d` with `0688 1d89 0588 1b89 0900` (`cmp/eq #6,r0; bt +1d; cmp/eq #5,r0; bt +1b; nop`), returning removable class `1` for both `object 6` (DVD) and `object 5` (USB) while preserving `object 1` (HDD mode switch `0/2/3`) and `0` for all other values.
- **PLD DataVol resolver (`PLD_getOBJid` `0x082e2444`)**: 2-byte edit at `0x082e2472` (`01e9 -> 03e9`, `_mov #3,r9`) maps `object 5` to USB `DataVol` slot `3` (`/x`) across all `PLD_Exe` staging operations while keeping `object 6 -> slot 0` (DVD) and `object 1 -> slot 2` (HDD) intact.
- **Controlled trigger and completion safety**:
  - None of the 14 stock `SYS_Load` automatic transitions are altered, so inserting an ordinary USB stick never auto-triggers a firmware update. USB updates are triggered only explicitly via `setObj(5)` (`0x082d1d94`).
  - Both DVD eject (`0x082d3534`) and state-14 `LOADINGWAY`/`NODISC` eject+reboot (`0x082d3788`) gate strictly on `getObj() == 6`. Consequently, a USB `object 5` update never actuates the DVD drive and never enters an infinite auto-reboot loop while the USB stick remains inserted (operator completes via IGN cycle or `usbrb 0`).

## 2. Patch identity and disjointness

- **Input**: `X2J92044 APP.BIN` (`b5c3613aa2a06a81a447097b11d0b39af3c20291c1b471f34e9c23b9732504a6`).
- **Output (`deployable: false`)**: `e0cb610fd59499555e04707459d8b593bf63b3b31dfd8e2c0d74bc5a30837a9b`, valid trailing end-around-carry checksum `0x5a711c03` (`validation_value = 0x00000000`).
- **Total bytes modified**: `14` code bytes across 3 spans (`9` differing code bytes + `4` checksum bytes = `13` total differing bytes in the 35 MiB image).
- **Disjointness**: strictly disjoint from all non-checksum spans of `Option A + stage-0` (minimum separation **`29,200` bytes**).

## 3. Live QEMU SH7751R verification

All three exact patched functions extracted from the patched `APP.BIN` passed 16/16 live `QEMU 11.1.1` (`sh7751r`) test cases:

- `SYS_Load_getDriveObjId` (`0x082d030c`): `param_2=0` -> slot `0` (`0x55000000`), `param_2=1` -> slot `3` (`0x55000003`), `param_2=2` -> `0xffffffff`.
- `SYS_Load_classifySource` (`0x082d2458`): `obj=6` -> `1`, `obj=5` -> `1`, `obj=1` (`mode=0/6/11`) -> `0/2/3`, `obj in {0, 4, 7, 99}` -> `0`.
- `PLD_getOBJid` (`0x082e2444`): `obj=5` -> slot `3` (`0x55000003`), `obj=6` -> slot `0` (`0x55000000`), `obj=1` -> slot `2` (`0x55000002`), `obj=7` -> `0`.
