# V-CAN Sub-CPU (`VCAN_SUB.BIN`) and GDIC SCPU host contracts

## Evidence boundary

This specification documents byte-identified static contracts from:

- `VCAN_SUB.BIN` v19 (`x2e-subcpu-vcan-v19`, SHA-256
  `c4f105c2e428750828ebd595579782102a112fe06745b58f37df87fc746edc04`,
  size `61,556` bytes, segment 0 `[0x70, 0xf070)` mapped at V850 flash base
  `0x00011000`, build tag `2012022108IT_VCAhex`, tail metadata `v0x19` /
  `2012-02-21`). The payload is byte-identical across all six acquired European
  package branches (`X1E`/`X2E`/`X3E`).
- Owned `X2J/APP/APP.BIN` (`x2j-app-x2j92044`, SHA-256
  `b5c3613aa2a06a81a447097b11d0b39af3c20291c1b471f34e9c23b9732504a6`, mapped at
  `0x08002000`).

Regenerate and verify the deterministic report with:

```sh
uv run python tools/subcpu_vcan_contracts.py \
  --output refs/subcpu-vcan-contracts-evidence.json \
  --check refs/subcpu-vcan-contracts-evidence.json
```

Target `X2J` Sub-CPU version and live runtime occupancy remain hardware-verified
boundaries.

## 1. MCU architecture, clock proof, and bus topology

`VCAN_SUB.BIN` segment 0 (`0x00011000..0x0001ffff`, active code + rodata end at
`0x000159e4`) is unencrypted Renesas/NEC V850ES firmware (`V850:LE:32:default`,
uPD70F328x/SG2 or FG2 peripheral map) compiled with NEC CA850 (tail-placed
`prepare` prologues).

Two independent hardware peripheral setups cross-prove **`fXX = 32 MHz`**:

1. **Single CAN controller (`AFCAN0`)** (`0x000158c8..0x000159e4`, initialized by
   `0x00015358`):
   - `ch_count = 1`, `C0GM = 0x03fec000`, `C0CTRL = 0x03fec040`,
     `C0MB = 0x03fec100`.
   - `C0GMCS = 0x00` (`/1`), `C0BRP = 0x03` (`/4`), `C0BTR = 0x120b`
     (`TSEG1 = 12 TQ`, `TSEG2 = 3 TQ`, `SJW = 2 TQ`, `16 TQ/bit`, sample point
     `81.25%`) -> **`500.0 kbps`** at `32 MHz`.
   - All four hardware acceptance masks (`0x000158f0..0x000158ff`) are
     `0x1fffffff` (exact ID match; zero wildcard sharing across IDs).
   - 32 hardware message buffers: `MB0..MB30` (**31 RX buffers**, `MCONF = 0x89`)
     and `MB31` (**1 TX buffer**, `0x03fec4e0`, `MCONF = 0x01`, `MFLAGS = 0x88`).
2. **Host serial link (`UARTA0` <-> SH-4 `/SUBCPU`)** (`0x0001132a` vs `APP.BIN`
   `0x08856004`):
   - `UA0CTL1 = 0x00`, `UA0CTL2 = 0x46` (`70`), `UA0CTL0 = 0xfe` (8E1, LSB-first)
     -> `32 MHz / (2 * 70) = 228,571 bps` (`-0.79%` vs `APP.BIN`'s `/SUBCPU`
     baud literal `0x00038400 = 230,400 bps` at `0x08856004`).
   - Framing (`0x000113e8` TX, `0x0001180c` RX): `DLE/STX (0x10 0x02)` +
     `0x10`-stuffed payload + `DLE/ETX (0x10 0x03)` + XOR BCC + `0xff`.

An exhaustive MMIO audit across all 95 functions confirms that `VCAN_SUB.BIN`
touches **only** `AFCAN0`, `UARTA0`, `TMM0` (`0xfffff690`), `WDT2`
(`0xfffff6d1 = 0xac`), Port 3 alternate-function selectors (`0xfffff446`,
`0xfffffc66`), and their interrupt control registers (`0xfffff150`, `0xfffff162`,
`0xfffff164`, `0xfffff17e..0xfffff184`). There is no second CAN controller and
no GPIO button, parking-brake, or buzzer logic in `VCAN_SUB.BIN`.

## 2. Exact CAN timeouts, Bus-Off, and command `0x64`

Timer ISR `0x0001111a` (`TMM0`) increments the tick accumulator at `gp - 0x6f7a`
by **`2`** per interrupt (`2 ms` step); timer manager `0x00011296` decrements
active millisecond timers against this accumulator:

| Mechanism | Sub-CPU function | Exact timing | Wire notification to SH-4 |
|---|---|---|---|
| RX frame loss (stage 1) | `0x00012386` | **`1000 ms`** (`0x03e8`) | `[0x64, id_hi, id_lo, 0x34]` (reloads `1000 ms`) |
| RX frame loss (stage 2) | `0x00012386` | **`2000 ms` total** (`+1000 ms`) | `[0x64, id_hi, id_lo, 0x35]` (stops timer `0xffff`) |
| RX frame recovery | `0x00012b48` | Immediate on next RX frame | `[0x64, id_hi, id_lo, 0x33]` (reloads `1000 ms`) |
| TX timeout (stage 1 / 2) | `0x00012386` | `1000 ms` / `2000 ms` total | `[0x64, id_hi, id_lo, 0x31]` / `0x32` |
| Bus-Off recovery | `0x000121da` | **`2000 ms`** | `[0x63, 0x31]` (`CANBus_OFF`) -> `[0x63, 0x32]` (`Confirmed_Bus_Off`) -> `[0x63, 0x30]` (`CANBus_ON`) |
| `NoticeType 0x32` cycle | `0x000133b8` | `cycle * 100 ms` | `[0x65, id_hi, id_lo, data...]` |
| HVAC TX / RX diff | `0x000140b4`, `0x00014ad6` | `100 ms` TX / `1000 ms` RX diff | `[0x67, rx_mask, 8B * cnt]` |

The diagnostic timer pool (`gp - 0x6774`, initialized in `0x00012a20`) holds
`50` (`0x32`) entries shared across RX and TX diagnostic subscriptions.

## 3. Exact `0x800..0xffff` CAN ID behavior

When registering a CAN RX ID (`0x41` or `0x43`), allocator `0x00013700` writes
the 16-bit ID directly into AFCAN0 `C0MIDH_m` (`+0x0c`) with an unmasked left
shift:

```asm
0x000137c4: mov r6, r15
0x000137c6: shl 0x2, r15
0x000137c8: st.h r15, 0xc[r11]   ; C0MIDH_m = (id_u16 << 2)
```

- `0x000..0x7ff`: valid 11-bit standard CAN IDs in bits `12..2` (`IDE = 0`).
- `0x800..0x1fff`: spills into reserved `C0MIDH_m` bits `14..13`.
- `0x2000..0xffff`: bit 13 sets `C0MIDH_m` bit 15 (`IDE = 1`, 29-bit extended
  frame mode with zeroed `C0MIDL_m`), while RX ISR `0x00013194` unconditionally
  masks every received ID with `& 0x7ff`.

Standard 11-bit CAN IDs (`0x000..0x7ff`) are therefore the only hardware-valid
IDs on the V-CAN Sub-CPU.

## 4. Critical 31-slot hardware RX ceiling, off-by-one bug, and combined V36 budget

Even though `APP.BIN`'s `GDIC SCPU` driver allocates `64` software RX-ID groups
and `MGR_CAN` exposes `63` operational handles, **`VCAN_SUB.BIN` enforces a
stricter hardware limit of 31 safe RX CAN IDs (`MB0..MB30`)**:

- RAM initialization `0x00012a20` clears three 31-element arrays:
  - `gp - 0x6e40`: `31 * 28 = 0x364` bytes (RX descriptors), immediately
    followed by the `rx_count` byte at `gp - 0x6adc`.
  - `gp - 0x6ad8`: `31 * 8 = 0xf8` bytes (RX notice states).
  - `gp - 0x69e0`: `31 * 20 = 0x26c` bytes (RX cycle timers).
- RX ISR `0x00013194` only advances the RX ring when message-buffer index
  `uVar6 < 0x1f` (`0..30`).
- **No per-ID RX unregister exists**: all 16 host commands in `0x00011b84`
  (`0x23, 0x25, 0x41..0x44, 0x51..0x55, 0x61..0x64, 0x79`) never free an RX
  message buffer (`0x44` configures HVAC RX diff mode, not unregister; `0x55`
  stops periodic TX only; `APP.BIN` `GDIC_SCPU_CLOSE` at `0x08857018` sends no
  unregister packet). Only global reset `0x23` (`0x00012dc0`) clears all 32 MBs.
- **Factory off-by-one bug at `0x0001370e`**: `movea 0x1f, r0, r1; cmp r1, r15;
  bnh 0x0001371c` allows `rx_count <= 31` instead of `< 31`. Registering a
  **32nd** unique CAN RX ID (`rx_count == 31`) overwrites **`MB31` (`0x03fec4e0`,
  the sole TX buffer)** and writes slot 31 to `gp - 0x6e40 + 31 * 0x1c =
  gp - 0x6adc`, **corrupting `rx_count` and adjacent Sub-CPU RAM**.

### Combined V36 hardware RX budget (`MGR_CAN` + `IOM_AC` HVAC)

`IOM_AC` (`0x08346dfc -> 0x083453f8 -> 0x088563f4`, command `0x43`) registers
HVAC RX CAN IDs from `0x09f78748` into the **same 31 AFCAN0 RX buffers** (note
`0x54a` overlaps with `MGR_CAN`, while `0x54b`/`0x54c`/`0x54d`/`0x54e` are new):

| HVAC type | `IOM_AC` HVAC RX IDs (`0x09f78748`) | New IDs beyond `MGR_CAN` V36 | V36 + `0x5245` AFCAN0 RX used | Safe free AFCAN0 RX slots (max `31`) | All-options worst case used (`free`) |
|---:|---|---|---:|---:|---:|
| `0` | `0x54a, 0x54b` | `0x54b` (`+1`) | `19 / 31` | **`12`** | `26 / 31` (`5`) |
| `1..3` | `0x54a, 0x54b, 0x54d, 0x54e` | `0x54b, 0x54d, 0x54e` (`+3`) | `21 / 31` | **`10`** | `28 / 31` (`3`) |
| `4` | `0x54a, 0x54b, 0x54c` | `0x54b, 0x54c` (`+2`) | `20 / 31` | **`11`** | `27 / 31` (`4`) |

**Consequence for `MFM1` / custom CAN parameters**: although `MFM1` allows up to
`17` unique CAN IDs and `APP.BIN` allows `64` software RX groups, **the V-CAN
Sub-CPU hardware ceiling permits at most `10..12` brand-new unique CAN RX IDs**
on a non-HEV V36 with `VehicleType = 0x5245` (while subscribing to an already
registered ID costs `0` new AFCAN0 message buffers because `0x000133b8`
deduplicates by ID).
