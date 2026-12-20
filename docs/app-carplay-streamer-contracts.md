# CarPlay USB Streamer Static Contracts (`X2J92044 APP.BIN`)

## Evidence boundary

Static reverse-engineering contracts for a thin SH-4 CarPlay USB streamer client
targeting `X2J92044 APP.BIN`
(`b5c3613aa2a06a81a447097b11d0b39af3c20291c1b471f34e9c23b9732504a6`, flat load
base `0x08002000`, SH7770 / SH-4A, VxWorks).

All addresses, register offsets, structure layouts, and call chains below come
from direct disassembly/decompilation of `X2J92044 APP.BIN`. Target hardware
execution, active DU plane occupancy at runtime, PCM byte endianness/interleave,
and audio source arbitration remain unverified on hardware until bench testing.

---

## 1. Display Unit (`DU`) hardware planes & `800 x 480` RGB565 framebuffer

The SH7770 Display Unit MMIO block is mapped at **`0xfff80000`** and exposes
**6 hardware planes** (`plane_id = 0..5`, linear table `0x0937eeb8 = [0..5]`).
Each plane owns a `0x100`-byte register bank at
`0xfff80000 + (plane_id + 1) * 0x100` (`0xfff80100..0xfff80600`).

### Verified DU API and MMIO layout

| Function / Register | Address | Exact behavior |
|---|---|---|
| `DS1PR` (plane order & visibility) | `0xfff80018` | 6 nibbles (`bits 23..0`): each 4-bit slot holds `[bit3 = visible, bits2..0 = plane_id]`. |
| `PnMR` (color mode / swap) | `0xfff80000 + (id+1)*0x100 + 0x00` | Low 2 bits = color mode (`0` = 8-bit palette, `2` = 16-bit RGB565 as used by `xglLayerMgr_updateFrame` `0x08042888`). Setting bitmask `0x00090080` triggers hardware VSYNC buffer swap. |
| `PnMWR` (memory stride width) | `+0x04` | Clamped to `[16..4096]`, masked by `0x1ff0` (16-pixel alignment; `800 = 0x320` is valid, stock XGL default is `816 x 480`). |
| `PnDSA0R` / `PnDSA1R` / `PnDSA2R` | `+0x20` / `+0x24` / `+0x28` | 16-byte aligned (`& 0xfffffff0`) framebuffer base addresses for double/triple buffering. |
| `PnDSYR` (height) | `+0x3c` | Plane height (`<= 4095`; stock `480`). |
| `DU_setDispDimension` | `0x080b66cc` | `(plane_id, visible, color_mode, buf0, buf1, buf2, stride_w, height)` (8 args; `r5 = visible` passes straight to `DU_setPlaneVisible`) -> sets visibility, programs `PnMR`, `PnDSA0..2`, stride/height, clears `+0x38`. |
| `DU_setColorMode` | `0x080b72c0` | `(plane_id, mode)` -> writes `PnMR & ~3 | mode`. |
| `DU_setBufAddrs` | `0x080b72e0` | `(plane_id, buf0, buf1, buf2)` -> writes `PnDSA0R/1R/2R` masked `& 0xfffffff0`. |
| `DU_setStride` | `0x080b735c` | `(plane_id, width, height)` -> writes `PnMWR` (`& 0x1ff0`) and `+0x3c`. |
| `DU_setPlaneVisible` | `0x080b6774` | `(plane_id, visible)` -> toggles bit 3 of matching `plane_id` slot in `0xfff80018`. |
| `DU_isPlaneVisible` | `0x080b6808` | `(plane_id)` -> queries visibility bit in `0xfff80018`. |
| `DU_setPlaneOrder` | `0x080b6874` | `(const uint32_t *ids, int count)` -> rewrites plane z-order in `0xfff80018` preserving visibility bits. |
| `DU_setPlanePosition` / `get` | `0x080b6950` | Plane display origin `(x, y)`. |
| `DU_setPlaneWindow` / `get` | `0x080b6a4c` | Plane clipping window `(x, y, w, h)`. |
| `DU_setPlaneOverlayMode` | `0x080b6b84` | Blend / EOR / opaque overlay mode. |
| `DU_swapBuffer` | `0x080b70d4` | `(plane_id)` -> sets `0x00090080` in `PnMR` for VSYNC buffer flip (`xglSwapBufferAsync` `0x080221a4`). |
| `DU_getActiveBufIdx` | `0x080b7340` | `(plane_id)` -> reads active display buffer bit `plane_id + 16` from hardware status register (`0` = `DSA0`, `1` = `DSA1`); used by `xglLayerMgr_updateFrame` (`0x08042888`) to select the opposite back buffer. |
| `DU_getDispDimension` | `0x080b74ec` | Reads back `(color_mode, dsa0, dsa1, dsa2, stride, height)` for `plane_id`. |
| `xglDispLayer` | `0x08022308` | Mutex-guarded wrapper around `DU_setPlaneVisible(layer, mode != 0)`. |
| `xglSwapLayerPosition` | `0x080223ac` | Mutex-guarded wrapper around `DU_setPlaneOrder` swapping two layers. |

### Live bench observation (`DS1PR` `0xfff80018 = 0x763c5a98`, all 6 planes)

Captured on the live 08IT bench unit (`Slot 0` = **highest** z-order / frontmost,
`Slot 5` = **lowest** z-order / background, verified by swapping `Plane 1` and
`Plane 3` via `xglSwapLayerPosition(1, 3)`):

| `DS1PR` slot (top -> bottom z-order) | Nibble | Plane ID | Visible | `PnMR` | Buffer `DSA0` | Live role |
|---|---|---|---|---|---|---|
| Slot 0 (`bits 3..0`) | `0x8` | `Plane 0` | `1` | `0x00011002` | `0x17e70000` (filled `0xfe1f` transparent key) | Top transparent overlay (`800 x 480`, RGB565) |
| Slot 1 (`bits 7..4`) | `0x9` | `Plane 1` | `1` | `0x00011102` | `0x17353a00` / `0x16a69c00` | Main HMI / MFD / `SV_IMPOSE_VOL` (`800 x 480`, RGB565) |
| Slot 2 (`bits 11..8`) | `0xa` | `Plane 2` | `1` | `0x00011202` | `0x17417200` (filled `0xfe1f`, `ALPHAR=0x7f`) | Translucent overlay (`800 x 480`, RGB565) |
| Slot 3 (`bits 15..12`) | `0x5` | `Plane 5` | `0` (free) | `0x00015002` | `0x17867a00` (`400 x 480`, stride `0x480`) | Disabled split-screen map |
| Slot 4 (`bits 19..16`) | `0xc` | `Plane 4` | `1` | `0x00015002` | `0x16b25400` (`800 x 480`, stride `0x980`) | Main scrolling navigation map |
| **Slot 5 (`bits 23..20`)** | **`0x3`** | **`Plane 3`** | **`0` (free)** | **`0x00014300`** | **`0x16a00000` (all zeros)** | **Unused plane – verified live for `800 x 480` RGB565 CarPlay** |

### Live bench verification (2026-12-10, confirmed on target 08IT)

- **DU DMA from `OSM_Malloc` heap confirmed live:** allocated `0xbb800`
  (`768,000` B = `800 x 480 x 2`) at `0x0effd310` via `OSM_Malloc` (`0x08209608`),
  filled top half `0x1f1f` / bottom half `0xf8f8` via `memset` (`0x09338280`),
  flushed via `cacheSh7750TextUpdate` (`0x092e2e40`), configured **`Plane 3`**
  via `DU_setDispDimension(3, 0, 2, 0x0effd310, 0x0effd310, 0, 800, 480)`,
  `DU_setPlanePosition(3, 0, 0)`, `DU_setPlaneWindow(3, 0, 0, 800, 480)`,
  swapped into `Slot 1` via `xglSwapLayerPosition(1, 3)` (`DS1PR = 0x769c5ab8`),
  and enabled `DU_setPlaneVisible(3, 1)` -> **two-color `800 x 480` RGB565
  image rendered cleanly on the physical 08IT display**, then restored cleanly
  (`DU_setPlaneVisible(3, 0)`, `xglSwapLayerPosition(1, 3)`, `OSM_Free`).
- **OSD note:** because `AUDIO_ID_SHEET_SV_IMPOSE_VOL` draws on `Plane 1`
  (pushed under `Plane 3`), active impose state is directly readable via
  `*(uint32_t *)(*(uint32_t *)0x09fe670c + 0x14)` (from `0x08a97dfc` /
  `UnMap Impose` `0x08aad8c4`). When non-zero, `Plane 3` shrinks its clipping
  window via `DU_setPlaneWindow(3, 0, 0, 800, 400)` so volume/climate impose
  bars on `Plane 1` remain visible without hooking `hms_ex_impose.c`.

### Streamer integration path & DMA cache coherence

- Allocate two `16`-byte-aligned `800 x 480 x 2 B = 768,000` B (`0xbb800`)
  RGB565 framebuffers directly from `OSM_Malloc` (`0x08209608`) – no special
  `0x16..0x17` VRAM allocator is needed.
- Flush dirty lines with `cacheSh7750Flush(1, addr, len)` (`0x092e2560`) or
  `cacheSh7750TextUpdate` (`0x092e2e40`) (or write via uncached P2 alias
  `0xa0000000 | (addr & 0x1fffffff)`) before `DU_swapBuffer(3)` (`0x080b70d4`).
- On CarPlay activation: configure `Plane 3`, swap into `Slot 1` via
  `xglSwapLayerPosition(1, 3)`, and enable `DU_setPlaneVisible(3, 1)`.
- On reverse camera / MFD / `BACK` long-press: disable `DU_setPlaneVisible(3, 0)`
  and swap back `xglSwapLayerPosition(1, 3)` without disturbing XGL/HMI state.

---

## 2. Raw touchscreen (`IOM_SW`) and physical switch/encoder intercept

### Raw touch coordinates

`IOM_SW` delivers raw touch coordinates through a single funnel before any
`hms_cbitable` widget hit-testing:

- **`IOM_Sw_touchNotify` (`0x08338b80`)**:
  - Signature: `void IOM_Sw_touchNotify(int state, int x, int y)`
  - `state`: `0 = PUSH` (`0x0964d35c`), `1 = REPEAT` (drag/move), `2 = RELEASE`.
  - Only 2 callers in `APP.BIN` (`0x08338ab0`, `0x08338b08`).
  - Calls `IOM_Sw_touchDispatch` (`0x08338134`) through literal pool slot **`0x08338c30`**.
- **`IOM_Sw_touchDispatch` (`0x08338134`)**:
  - Sole caller is `0x08338b80`.
  - Packs `{ msg_type=0x048d, msg_event=0x4a39, kind=0x03e8, state, x, y, timestamp }` and sends to `0x08337ccc`.
- **Single-point intercept seam:** redirect literal **`0x08338c30`** (`0x08338134 -> carplay_touch_hook`). When CarPlay overlay is inactive, tail-call `0x08338134(state, x, y)`. When active, enqueue `(state, x, y)` to the USB OUT ring and return `0` so touches do not leak to hidden stock HMI widgets underneath.

### Physical switches, steering-wheel controls, rotary encoder, and `BACK` long-press

All physical switch (`0x4a38`: `SW_Pri`, `SW_Sec`, `StrSW` steering wheel,
`RearSW`) and rotary encoder (`0x4a39` -> `fn_encod` `0x0914cfbc`) events funnel
through **`HMI_Sw` (`0x0914c684(void *raw_msg, uint32_t *out_evt)`)**:

- `raw_msg + 0x0a` (`u16`): event type (`0x4a38` = switches, `0x4a39` = encoder).
- `raw_msg + 0x0c` (`u32`): `(unit_mask & 0xff000000) | key_no`
  (`0x01000000`/`0x02000000` = panel/secondary, `0x03000000` = center switch `csw` -> `fn_csw` `0x0914cb50`, `0x04000000` = steering wheel -> `fn_strsw` `0x0914de68`).
- `raw_msg + 0x10` (`u32`): key state (`0 = PUSH`, `1 = REPEAT`, `2 = RELEASE`).
- `raw_msg + 0x1c` (`u32`): timestamp.
- Before table lookup, `0x0914c684` invokes six pre-dispatch hooks
  (`PTR_FUN_0914c86c..0914c880`); returning nonzero consumes the event without
  forwarding it to stock HMI.
- **Single-point button/encoder intercept:** `HMI_Sw` (`0x0914c684`) has a
  **single caller literal at `0x0914c664`**; returning `0` drops the event
  cleanly without dispatching to stock HMI (whereas returning `1` dispatches
  `out_evt`). Redirecting `0x0914c664 -> cp08_sw_hook` handles:
  1. Long-press detection on `BACK` (`0x01020001`, 2nd native `REPEAT`) to
     toggle the CarPlay layer while preserving short-press `BACK` (stock menu
     when inactive, CarPlay Back when active) and suppressing trailing `RELEASE`.
  2. Forwarding menu rotary dial (`0x01040000`, `DIRECT` at `raw_msg + 0x14`,
     `PULSE` at `raw_msg + 0x18` per `0x0914cfbc`), `ENTER`, and D-pad keys to
     Radxa when CarPlay is active, while always passing `0x01040001` (volume
     encoder) and non-CarPlay controls through to stock `0x0914c684`.
- **Live bench switch/encoder/touch capture (`swm 2` on `xanavi>`, 2026-12-10):**
  - **Raw touch coordinates:** already calibrated in display pixels `0..799 x 0..479`, with **inverted Y axis** (`top-left = (12, 456)`, `bottom-right = (782, 25)` -> `y_carplay = 479 - y_touch`), smooth `REPEAT` stream during drag, and **`(0, 0)` on `RELEASE`** (client must report cached `(last_x, last_y)` on `RELEASE`).
  - **`ENTER`**: `0x01020000`
  - **`BACK`**: **`0x01020001`** (`SW_Pri`, `key_no = 0x01`), emitting native `PUSH` (`state = 0`), periodic `REPEAT` (`state = 1`) while held, and `RELEASE` (`state = 2`).
  - **D-pad / joystick arrows (4 directions)**: `0x01020200`, `0x01020202`, `0x01020204`, `0x01020206`.
  - **Menu rotary dial**: **`ENCODER(01040000)`** (`DIRECT: +1 / -1, PULSE: 1`).
  - **Volume rotary encoder**: **`ENCODER(01040001)`** (`DIRECT: -1 / +1, PULSE: 1`).
- Low-level `IOM_SW` emulation targets from `0x0833da04`: `0x0833d668`
  (`EmulateSwEvent_SW`), `0x0833d7b0` (`EmulateSwEvent_SW_Pri_Encod`),
  `0x08338f20` (`EmulateSwEvent_TP`).

---

## 3. USB 2.0 High-Speed Host class driver (`usbd*`)

`X2J92044 APP.BIN` includes a complete VxWorks USB Host stack (`usbd*`) with a
built-in dynamic class driver registry supporting exact `(class, subclass, VID,
PID)` matching.

### Verified USB Host API

| Function | Address | Exact contract |
|---|---|---|
| `usbClassDrvInstall` | `0x084c1b08` | 15 args (4 regs + 11 stack words `0x2c` B): `(cId, scId, vId, pId, pInit, pCheck, pInsert, pRemove, create, delete /* ignored */, open, close, read, write, ioctl)`. Requires non-NULL `pInit` (`+0x00`), `open` (`+0x18`), `close` (`+0x1c`), and `ioctl` (`+0x28`) (returns `-1` otherwise); NULL optional slots default to internal no-op `PTR_LAB_084c1db0`. Live reference caller: `0x08509bec`. |
| `usbClassDrvUninstall` | `0x084c1f64` | `(drvNum)` -> removes previously installed USB class driver entry (or `-1` to uninstall all). |
| `usbdAbortRequest` | `0x084c51ec` | `(pipe, req_id)` -> cancels an in-flight USB transfer (`req_id` `1..64`); required on `msgQReceive` timeout before reusing the DMA buffer (verified in live Bulk caller `0x084acc70`). |
| `usbClassDrvJudge` | `0x084c8784` | Matches `(cId == entry+8 && scId == entry+9)` AND `((entry.vId == 0 && entry.pId == 0) || (entry.vId == vId && entry.pId == pId))`. |
| `usbdAttach` | `0x084c6ea0` | Matches device descriptor `(dev+0x38, dev+0x39, vid@+0x3c, pid@+0x3e)`, then interface descriptor `(dev+0x61, dev+0x62, vid, pid)`. Calls `pInit(*(uint32_t *)(pDev + 0x118))` = `pInit(ep0_pipe)` where `*(uint32_t *)(ep0_pipe + 4) == pIface` (`pDev + 0x58`), then `pCheck`, `usbAddDeviceList`, and `pInsert(drvNum)`. |
| `usbdCreatePipe` | `0x084c4234` | `(pIface, mode /* 0=IN, 1=OUT */, type /* 1=ISO, 2=BULK, 3=INTR */, &pipe_handle)` -> walks `pIface` endpoints, calls `usbdSetupPipe` (`0x084c9c44`), allocates pipe semaphore, returns `0` on success. |
| `usbdDestroyPipe` / `usbdAbortPipe` | `0x084c44c4` / `0x084c4604` | Automatically invoked by `uhubDisconnectPort` (`0x084c36d0`) for all active endpoint pipes on unplug before calling `pRemove(drvNum)`. |
| `usbdSetupPipe` | `0x084c9c44` | `(dev, iface, ep_desc, &pipe_handle)` -> low-level HC pipe setup (`*(pipe + 4) = iface`, `*(iface + 0x58) = dev`). |
| `usbdDataTransfer` | `0x084c4d70` | `(pipe, type, ope, buf, len, timeout, cb_fn, cb_arg, &req_id)` -> submits DMA transfer.<br>- `type`: `1 = ISO`, **`2 = BULK`**, `3 = INTR`.<br>- `len`: **`1..65535` B (`0xFFFF`)** for BULK/ISO (`<= 64` B for INTR).<br>- `ope`: `0` = IN, **`0x80000000`** = IN `| USBD_SHORT_XFER_OK`, `1` = OUT, **`0x40000001`** = OUT `| USBD_ADD_NULL_PACKET`.<br>- **Verified async callback ABI** (from live Bulk caller `0x084acc70` -> `0x084ada5a` -> `0x084ad7f8`): `void cb_fn(void *cb_arg /* r4 */, int status /* r5, 0=OK */, int req_id /* r6 */, int actual_bytes /* r7 */)` – `0x084ad7f8` forwards `{status, req_id, actual_bytes}` (12 B) via `msgQSend` (`0x0936aa60`).<br>- Timeout cancel helper: `PTR_FUN_084ace34(pipe, req_id)`. |

### Zero-conflict coexistence with USB flash sticks

Registering our streamer with `usbClassDrvInstall(0xFF, 0xCA, CUSTOM_VID,
CUSTOM_PID, ...)` matches **only** the Radxa ZERO 3E Linux USB Gadget
(`bInterfaceClass = 0xFF`, `bInterfaceSubClass = 0xCA`, matching `VID/PID`).
Standard USB mass-storage sticks (`class 0x08`) continue routing untouched to
`USB2_mscd` (`0x084e9580`) and our USB `APP.BIN` updater.

---

## 4. Pure digital PCM audio path (`IOM_Dsp` -> `CXD_DSP`)

Stock digital USB-iPod playback (`IPOD_MNG`) streams uncompressed `32 / 44.1 /
48 kHz` PCM directly into the `CXD_DSP` audio pipeline without any analog
DAC -> ADC conversion.

### Verified digital PCM API

| Function / Buffer | Address | Exact contract |
|---|---|---|
| `IOM_Dsp_startDecode` | `0x08460418` | `(const short *req_52b)` -> starts DSP decode/stream (`MSG 0x04d0 / event 0x2001`). In `IPOD_MNG` (`0x0911c3cc`), `req` is a zeroed `52`-byte (`0x34`) struct with a single nonzero field `*(uint16_t *)(req + 0x08)`: **`7 = PCM32` (32 kHz), `8 = PCM44` (44.1 kHz), `9 = PCM48` (48 kHz)** (`req[+0x20]` must be `0` = Front audio). Calls `0x084689d0(0, taskIdSelf())` (`0x0936f7e0`), storing the caller's VxWorks `taskId` in **`0x0d32a0b8`** for async reply delivery. Returns `0` on success (`-0x65` invalid param, `-0x66` send fail). |
| `IOM_Dsp_stopDecode` | `0x0846089c` | `(short stream_out /* 0 */, short event_num /* 0 */)` -> sends `MSG 0x04d0 / event 0x2003` to stop active DSP stream. |
| `IOM_Dsp_getStreamBuf0` | `0x08460fc0` | Calls `0x08468f58(0)` -> returns **`0x0d31a09c`** (`32,768` B ping-pong PCM buffer 0). |
| `IOM_Dsp_getStreamBuf1` | `0x08460fd8` | Calls `0x08468f58(1)` -> returns **`0x0d32209c`** (`32,768` B ping-pong PCM buffer 1). |
| `IOM_Dsp_getStreamBuf` | `0x08468f58` | `(uint8_t idx)` -> returns `(void *)(0x0d31a09c + idx * 0x8000)`. |
| `IOM_Dsp_requestWriteStream` | `0x08460ff0` | `(uint32_t buf_idx /* 0 or 1 */, int byte_len /* <= 0x8000 */)` -> sends `MSG 0x04d0 / event 0x2007` to `IOM_Dsp` (`0x084610b8`, handler `IOM_DecStt_transitionPCM` `0x0846d0c0`). |
| `IOM_Dsp` async reply (`0x04d5`) | `0x08467580` / `0x084676cc` / `0x08467810` | Looks up caller `taskId` via `0x084689f8(0)` (`0x0d32a0b8`) and sends a 32-byte `OSM_MsgSend` message with **`msg_type = 0x04d5`** (`data[0] = 0` OK/completion, `6` status/error, `7` fatal error) back to the task that called `IOM_Dsp_startDecode`. |
| `ACL_requestChgSrc` | `0x0881d390` | Audio Controller source switch (logged wrapper `0x0881bbec`). Verified enum values from `0x08819c44`: `ACL_SRCTARGET_FRONT = 0`, `ACL_SRCTARGET_REAR = 1`; `ACL_SRCTYPE_IPOD = 0`, `CD = 1`, `DVD = 2`, `BTA = 4`, `HDA = 5`, `USB_A = 6`, `AUX = 9`; `ACL_SRCAPPOINT_SELECT_USBIPOD = 0x0d`, `HDA = 0x24`, `AUX = 0x25`. |

### Live bench verification of `IOM_Dsp` PCM48 (2026-12-10)

Executed directly on the target 08IT bench unit via `xanavi>` `call`:
- `IOM_Dsp_getStreamBuf0()` (`0x08460fc0`) -> `0x0d31a09c`
- `IOM_Dsp_getStreamBuf1()` (`0x08460fd8`) -> `0x0d32209c`
- `IOM_Dsp_startDecode(req_52b_pcm48)` (`0x08460418`) -> **`0`** (DSP entered `[DEC1]` PCM48 stream mode, logging `[DEC1] DSP buffer is empty`)
- `IOM_Dsp_requestWriteStream(0, 0x8000)` (`0x08460ff0`) -> **`0`**
- `IOM_Dsp_stopDecode(0, 0)` (`0x0846089c`) -> **`0`**

### Phase 2 prototype artifacts (`CP08` v1)

- Protocol specification: [`docs/carplay-usb-protocol.md`](carplay-usb-protocol.md)
  (`VID 0x1209`, `PID 0x0817`, `0xFF/0xCA/0x01`, `12` bands x `800 x 40` RGB565
  + `4,096` B `PCM48` + touch/key/encoder/status).
- Linux USB Gadget & test streamer (`Radxa ZERO 3E` / any Linux UDC):
  [`tools/carplay-gadget/setup_usb_gadget.sh`](../tools/carplay-gadget/setup_usb_gadget.sh),
  [`tools/carplay-gadget/cp08_test_streamer.c`](../tools/carplay-gadget/cp08_test_streamer.c),
  [`tools/carplay-gadget/cp08_proto.h`](../tools/carplay-gadget/cp08_proto.h).
- Position-independent SH-4 client & QEMU/RAM-staging tool:
  [`patches/app-carplay-streamer.s`](../patches/app-carplay-streamer.s),
  [`tools/app_carplay_streamer.py`](../tools/app_carplay_streamer.py),
  [`tools/carplay_protocol.py`](../tools/carplay_protocol.py).
- Layer 2 ABI v2.0 integration (`defs/mfd-abi.toml`, `patches/app-carplay-streamer.s`):
  - 5th companion plugin (`install_order = 5`, magic `0x38305043` `"CP08"`,
    code slot `0x0A0EEC00..0x0A0FEC00`, static BSS `0x0A00E500..0x0A00F500`).
  - Uniform 32-byte ABI v2.0 header at `+0x00..+0x1F` (`install`, `restore`,
    `tick_20ms = NULL`, `ctrl_cmd 1..4`); body `[0x20:]` remains 100% PIC for
    standalone `xanavi>` RAM staging.
  - Strict chained hook discipline on `0x08338C30` (touch) and `0x0914C664`
    (switches/encoder): `CARPLAY -> ECU_CTRL -> MFD_UI -> stock`. While hidden,
    all touch/switch events tail-call `orig_touch_fn` / `orig_sw_fn`; when
    hidden with USB connected, `BACK` short-press is deferred to `RELEASE` and
    replayed as a synthetic `PUSH` so holding `BACK` to open CarPlay never
    triggers a spurious back-navigation in stock HMI/MFD. While visible,
    CarPlay consumes touch, `BACK`, `ENTER`, 8-way D-pad (forwarding cardinals
    and swallowing diagonals `0x01020201/3/5/7`), and menu encoder while
    continuing to chain volume encoder (`0x01040001`) and unrelated keys.
  - On-demand `Plane 3` programming: cold-boot `cp08_install` never touches DU
    registers (avoiding lower-priority `MDP_ctrl` `0x0824037c` reset and
    unsynchronized `DS1PR` RMW). Each `cp08_set_visible(1)` checks
    `DU_isPlaneVisible(3)` (`0x080B6808`) to refuse stealing an active `SFL1`
    HUD, programs the private `Plane 3` register bank (`DU_setColorMode`,
    `DU_setBufAddrs`, `DU_setStride`, `0xFFF80438 = 0`, `DU_setPlanePosition`,
    `DU_setPlaneWindow`) and resyncs `back_buf_idx`, then toggles visibility
    strictly through mutex-guarded `xglSwapLayerPosition` / `xglDispLayer`.
  - Mutexes (`usb_sem`, `state_sem`) use `semMCreate(0x09)`
    (`SEM_Q_PRIORITY | SEM_INVERSION_SAFE`), and `taskSpawn("CP08_RX")` runs
    before `usbClassDrvInstall`.
  - Warm USB hot-reload (`warm_flag == 1`) detaches and re-attaches only the two
    hook literals while preserving `CP08_RX`, USB class driver, and `fb0`/`fb1`/`rx_buf`;
    cold `DEACTIVATE` (`warm_flag == 0`) refuses teardown before stopping
    `CP08_RX` if USB is attached (preventing both `uhub` UAF and zombie worker),
    otherwise performs full synchronized teardown in strict 6-module LIFO order
    (`CARPLAY -> MFD_MON -> ECU_CTRL -> MFD_LOG -> MFD_UI -> MFDM`).
  - **USB port sharing with `Auto USB Serial`**: the physical USB port cannot
    run CDC-ACM Device (`Auto USB Serial = ON`) and USB Host (CarPlay Gadget)
    simultaneously; disable `Settings -> Other -> Auto USB Serial` and reboot
    for USB Host CarPlay operation.
- Verified VxWorks/OS primitives used by the SH-4 client: `OSM_Malloc` (`0x08209608`),
  `OSM_Free` (`0x082096bc`), `OSM_Sleep` (`0x08209d50`), `memcpy` (`0x093381e0`),
  `memset` (`0x09338280`), `cacheSh7750Flush` (`0x092e2560`, `ocbwb`),
  `cacheSh7750Clear` (`0x092e2780`, `ocbp`), `cacheSh7750Invalidate`
  (`0x092e2ac0`, `ocbi`), `cacheSh7750TextUpdate` (`0x092e2e40`),
  `msgQCreate` (`0x0936a360`), `msgQDelete` (`0x0936a6a0`),
  `msgQSend` (`0x0936aa60`), `msgQReceive` (`0x0936ade0`),
  `semMCreate` (`0x0936c960`), `semDelete` (`0x0936c1e0`),
  `semTake` (`0x092e6800`), `semGive` (`0x092e65e0`),
  `taskSpawn` (`0x0936dbc0`), `taskLock` (`0x0936f160`),
  `taskUnlock` (`0x0936f1e0`), `tickGet` (`0x09370340`).
