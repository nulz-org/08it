# CP08 v1 USB 2.0 High-Speed Bulk Streaming Protocol

## Overview

`CP08` v1 is a compact, 4-byte-aligned, little-endian binary protocol over two
USB 2.0 High-Speed Bulk endpoints (`wMaxPacketSize = 512`) linking a Linux USB
Gadget host companion (`Radxa ZERO 3E`) with the SH7770 (`X2J92044 APP.BIN`)
VxWorks USB Host client.

Design constraints driven directly by `X2J92044 APP.BIN`:

- `usbdDataTransfer` (`0x084c4d70`) caps a single Bulk transfer at `65,535` B
  (`0xFFFF`). `CP08` caps every packet at `65,024` B (`0xFE00` = `127 * 512` B,
  both USB HS packet-aligned and SH-4 32-B cache-line-aligned) so one Bulk
  transfer equals one packet with zero stream-reassembly state on SH-4 and no
  trailing 511-byte partial-packet tail in HCD.
- `EP1 IN` uses `USBD_SHORT_XFER_OK` (`0x80000000`). Because Linux FunctionFS
  `write()` does not set `req->zero` and Linux VFS short-circuits `write(..., 0)`
  before `f_fs.c`, every downlink packet below `65,024` B must satisfy
  `(16 + payload_len) % 512 != 0` for deterministic short-packet termination
  without ZLP (audio uses fixed `4,096` B chunks -> `4,116` B; dynamic
  dirty-rects widen by 1 px or split if `(24 + w * h * 2) % 512 == 0`).
- `EP2 OUT` uses `USBD_ADD_NULL_PACKET` (`0x40000001`).
- Every header and sub-header is a multiple of 4 bytes so SH-4 executes only
  naturally aligned 16-bit and 32-bit loads/stores.

---

## USB Identification

| Descriptor field | Value | Notes |
|---|---|---|
| `idVendor` | `0x1209` | pid.codes open-source VID |
| `idProduct` | `0x0817` | `08IT` streamer identity |
| `bDeviceClass` / `SubClass` / `Protocol` | `0x00 / 0x00 / 0x00` | Interface-defined |
| Interface 0 `bInterfaceClass` | `0xFF` | Vendor-specific (zero conflict with `0x08` USB MSC) |
| Interface 0 `bInterfaceSubClass` | `0xCA` | `usbClassDrvInstall(0xFF, 0xCA, 0x1209, 0x0817, ...)` |
| Interface 0 `bInterfaceProtocol` | `0x01` | `CP08` v1 |
| `EP1 IN` (`0x81`) | Bulk, `512` B HS (`64` B FS) | `Radxa -> 08IT`: video bands/rects, digital PCM, control |
| `EP2 OUT` (`0x02`) | Bulk, `512` B HS (`64` B FS) | `08IT -> Radxa`: touch, keys, rotary dial, status |

---

## Common 16-byte Packet Header (`cp08_hdr_t`)

All multibyte integers are little-endian.

| Offset | Size | Field | Description |
|---|---|---|---|
| `0x00` | 4 | `magic` | `0x38305043` (`"CP08"` in ASCII LE) |
| `0x04` | 2 | `type` | Packet type identifier |
| `0x06` | 2 | `flags` | Bitmask (`bit 0 = 0x0001`: `CP08_FLAG_EOF`) |
| `0x08` | 4 | `seq` | Monotonic sender sequence counter |
| `0x0C` | 4 | `payload_len` | Payload byte length (`0..65008`); total packet size = `16 + payload_len` (`<= 65024`) |

---

## Downlink Packets (`EP1 IN`: `Radxa -> 08IT`)

### `0x0001` – `CP08_PKT_VIDEO_RECT`

Writes an RGB565 little-endian rectangle into the inactive `Plane 3`
back-buffer (`800 x 480`, `1,600` B/row).

| Offset | Size | Field | Constraints |
|---|---|---|---|
| `0x10` | 2 | `x` | `x < 800`, `x + w <= 800` |
| `0x12` | 2 | `y` | `y < 480`, `y + h <= 480` |
| `0x14` | 2 | `w` | `1 <= w <= 800` |
| `0x16` | 2 | `h` | `1 <= h <= 480` |
| `0x18` | `w * h * 2` | `pixels` | Raw RGB565 LE pixels (`payload_len == 8 + w * h * 2`) |

- **Fast full-width band path:** when `x == 0 && w == 800`, pixels copy in one
  contiguous `memcpy(back_buf + y * 1600, pixels, h * 1600)`.
- **Canonical full-frame band geometry:** `12` bands of `800 x 40` pixels
  (`64,000` B pixels + `24` B headers = **`64,024` B**, `64024 % 512 == 24 != 0`).
  Band 11 (`y = 440, h = 40`) sets `flags |= CP08_FLAG_EOF (0x0001)`.
- **On `CP08_FLAG_EOF`:** the SH-4 client flushes D-cache
  (`cacheSh7750Flush(1, back_buf, 768000)`), flips hardware VSYNC via
  `DU_swapBuffer(3)` (`0x080b70d4`), swaps its back-buffer index (`0 <-> 1`),
  and synchronizes the `Plane 3` clipping window against the live `ImposeMgr`
  OSD count (`*(uint32_t *)(*(uint32_t *)0x09fe670c + 0x14)`).
- **Double-buffering contract for partial `dirty-rect` updates:** the SH-4
  client swaps `fb0 <-> fb1` on `CP08_FLAG_EOF` without copying `front -> back`.
  Any sender using partial dirty rectangles (instead of full 12-band frames)
  must therefore send two full frames after `SHOW`/reconnect and thereafter send
  the union `dirty(N) | dirty(N-1)` on each frame so both hardware buffers stay
  synchronized without 2-frame ghosting.

### `0x0002` – `CP08_PKT_AUDIO_PCM`

Delivers a pure digital 16-bit stereo PCM chunk into the `IOM_Dsp` ping-pong
buffers (`0x0d31a09c` / `0x0d32209c`).

| Offset | Size | Field | Constraints |
|---|---|---|---|
| `0x10` | 2 | `format` | `7` = `PCM32` (32 kHz), `8` = `PCM44` (44.1 kHz), `9` = `PCM48` (48 kHz) |
| `0x12` | 2 | `reserved` | `0` |
| `0x14` | `N` | `pcm_data` | `4 <= N <= 32768`, `N % 4 == 0`, `payload_len == 4 + N` |

- **Canonical chunk size:** `4,096` B (`1,024` stereo 16-bit frames = `21.33 ms`
  at `48 kHz`). Total packet size = `16 + 4 + 4096 = 4,116` B (`4116 % 512 == 20 != 0`).
- If `IOM_Dsp` is stopped or `format` changed, the SH-4 client starts it via
  `IOM_Dsp_startDecode` (`0x08460418`), clears the `IOM_Dsp` async reply taskId
  slot (`0x0d32a0b8`) to suppress `OSM_MsgSend` errors to the raw worker task,
  copies PCM into ping-pong buffer `buf_idx`, flushes D-cache via
  `cacheSh7750Flush(1, buf, N)` (`0x092e2560`), and calls
  `IOM_Dsp_requestWriteStream(buf_idx, N)` (`0x08460ff0`).

### `0x0003` – `CP08_PKT_CTRL`

Control commands (`payload_len == 8`, total `24` B):

| Offset | Size | Field | Values |
|---|---|---|---|
| `0x10` | 4 | `cmd` | `1` = `SHOW`, `2` = `HIDE`, `3` = `AUDIO_STOP`, `4` = `PING` |
| `0x14` | 4 | `arg` | Command argument (reserved `0` in v1) |

---

## Uplink Packets (`EP2 OUT`: `08IT -> Radxa`)

### `0x0101` – `CP08_PKT_TOUCH`

Payload `12` B (total `28` B):

| Offset | Size | Field | Description |
|---|---|---|---|
| `0x10` | 4 | `state` | `0` = `PUSH`, `1` = `REPEAT` (drag), `2` = `RELEASE` |
| `0x14` | 2 | `x` | Display X `0..799` (cached `last_x` on `RELEASE`) |
| `0x16` | 2 | `y` | Display Y `0..479`, already top-left (`479 - raw_y`, cached on `RELEASE`) |
| `0x18` | 4 | `ts` | `tickGet()` timestamp |

### `0x0102` – `CP08_PKT_KEY`

Payload `12` B (total `28` B):

| Offset | Size | Field | Description |
|---|---|---|---|
| `0x10` | 4 | `code` | Native 08IT switch code (`0x01020001` BACK short emits symmetric `PUSH` + `RELEASE`, `0x01020000` ENTER, `0x01020200/2/4/6` D-pad) |
| `0x14` | 4 | `state` | `0` = `PUSH`, `1` = `REPEAT`, `2` = `RELEASE` |
| `0x18` | 4 | `ts` | `tickGet()` timestamp |

### `0x0103` – `CP08_PKT_ENCODER`

Payload `12` B (total `28` B):

| Offset | Size | Field | Description |
|---|---|---|---|
| `0x10` | 4 | `code` | Native 08IT encoder code (`0x01040000` menu rotary dial) |
| `0x14` | 4 | `direct` | Signed direction (`+1` CW, `-1` CCW) |
| `0x18` | 4 | `pulse` | Pulse count (`>= 1`) |

### `0x0104` – `CP08_PKT_STATUS`

Payload `16` B (total `32` B):

| Offset | Size | Field | Description |
|---|---|---|---|
| `0x10` | 4 | `visible` | `1` when `Plane 3` CarPlay overlay is active |
| `0x14` | 4 | `impose_active` | Live non-zero `ImposeMgr` OSD count |
| `0x18` | 4 | `audio_format` | Active `IOM_Dsp` format (`0` stopped, `7`/`8`/`9` PCM) |
| `0x1C` | 4 | `rx_frames` | Total completed `CP08_FLAG_EOF` video frames swapped |
