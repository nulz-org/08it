# APP.BIN image layout and entry path

## Evidence identity

This analysis applies only to `X2J/APP/APP.BIN` with SHA-256
`b5c3613aa2a06a81a447097b11d0b39af3c20291c1b471f34e9c23b9732504a6`
and size 35,443,668 bytes. The file identity comes from the verified HDD1
manifest.

Run the verifier against the disposable HDD1 extraction:

```sh
python3 tools/app_image.py work/hdd1-root/X2J/APP/APP.BIN \
  --manifest refs/mk4050gac-hdd1-manifest.json \
  --output refs/app-bin-layout.json
```

The generated report contains the exact header words, identifier strings,
entry bytes, resolved PC-relative literals, address conversions, and
initializer prefix.

## File-backed address mapping

The 32-bit little-endian word at file offset `0x10` is `0x08002000`. Using
that value as the file-backed base produces this exact interval:

| Property | Value |
|---|---:|
| Base address | `0x08002000` |
| File size | `0x021cd3d4` |
| End address, exclusive | `0x0a1cf3d4` |
| Last byte address | `0x0a1cf3d3` |

The conversion is `file offset = address - 0x08002000`. Header value
`0x0a1cf3d0` maps to file offset `0x021cd3d0`, the final aligned 32-bit word.
This exact boundary relationship and the executable entry relationship below
support the mapping. They do not identify the loader or assign names to every
header field.

## Observed header words

| File offset | Little-endian value | Mapping relation |
|---:|---:|---|
| `0x00` | `0xffffffff` | Sentinel value |
| `0x04` | `0x08002500` | Inside file mapping |
| `0x08` | `0x00000000` | Outside file mapping |
| `0x0c` | `0xffffffff` | Sentinel value |
| `0x10` | `0x08002000` | Mapping base |
| `0x14` | `0x09f63f70` | Inside file mapping |
| `0x18` | `0x09f63f70` | Inside file mapping |
| `0x1c` | `0x0a1cf3d0` | Final mapped 32-bit word |
| `0x20` | `0x0a1cf3d0` | Final mapped 32-bit word |
| `0x24` | `0x0eccd510` | Outside file mapping |
| `0x84` | `0x092a4dc0` | Inside file mapping |

The header also contains byte-exact strings including `si_x2j9`,
`/SI/08/X2J9/si`, `2016/02/23-16:54:52`, `X2J92044`, `X2JF004400`,
`Clarion`, and `X1_F`. Their offsets are recorded in the generated report.

## Entry sequence

Header value `0x08002500` maps to file offset `0x500`. The first 16 bytes at
that location form this SH-4 little-endian sequence:

| Address | Bytes | Operation |
|---:|---|---|
| `0x08002500` | `03 d1` | `mov.l @(disp,pc),r1` |
| `0x08002502` | `12 60` | `mov.l @r1,r0` |
| `0x08002504` | `0e 40` | `ldc r0,sr` |
| `0x08002506` | `03 df` | `mov.l @(disp,pc),r15` |
| `0x08002508` | `03 d0` | `mov.l @(disp,pc),r0` |
| `0x0800250a` | `1a 21` | `xor r1,r1` |
| `0x0800250c` | `0b 40` | `jsr @r0` |
| `0x0800250e` | `1e 41` | `ldc r1,gbr` |

Resolving the three PC-relative loads gives:

| Literal address | File offset | Loaded value | Use in sequence |
|---:|---:|---:|---|
| `0x08002510` | `0x510` | `0x0a1cb800` | Address read before loading `SR` |
| `0x08002514` | `0x514` | `0x08002000` | Loaded into `R15` |
| `0x08002518` | `0x518` | `0x092a4dc0` | Indirect `JSR` target |

Mapped address `0x0a1cb800` contains `0x400000f0`, so the sequence loads that
value into `SR`. It loads `0x08002000` into `R15`, clears `R1`, calls
`0x092a4dc0` through `R0`, and loads zero into `GBR` in the `JSR` delay slot.
The resolved call target equals the independent word stored at header offset
`0x84`.

## Initializer control flow

Address `0x092a4dc0` maps to file offset `0x012a2dc0`. The complete function
body ends before its literal pool at `0x092a4e68`, covers 168 bytes, and has
SHA-256 `acfd7a42b8454c86a1cc8562bd44fb333efb146f50284b1cab99b0cba3c39ee2`.
Its prologue saves `R8` through `R14` and `PR`.

The function first waits on two mapped words:

| Flag address | File offset | Compared value | File initial value |
|---:|---:|---:|---:|
| `0x0a1cafec` | `0x021c8fec` | `0x12348765` | `0x12348765` |
| `0x0a1caff0` | `0x021c8ff0` | `0x5a5ac3c3` | `0x5a5ac3c3` |

The branch after the second comparison returns to the first comparison, so a
failed second check repeats both checks. The values stored in the file match
the two comparison constants. Runtime code can modify these locations before
or during entry, so the file values do not prove that either loop completes on
hardware.

After both comparisons pass, the function makes these statically resolved
indirect calls:

| Call address | Target address | Target file offset |
|---:|---:|---:|
| `0x092a4e10` | `0x08004de0` | `0x00002de0` |
| `0x092a4e16` | `0x0933a1c0` | `0x013381c0` |
| `0x092a4e1c` | `0x092e5700` | `0x012e3700` |
| `0x092a4e20` | `0x092e31a0` | `0x012e11a0` |
| `0x092a4e26` | `0x08003500` | `0x00001500` |
| `0x092a4e2c` | `0x092a3c40` | `0x012a1c40` |
| `0x092a4e30` | `0x0933a200` | `0x01338200` |
| `0x092a4e34` | `0x0933a200` | `0x01338200` |
| `0x092a4e3a` | `0x08003760` | `0x00001760` |
| `0x092a4e50` | `0x0936a100` | `0x01368100` |

The final call can be described without naming an unknown subsystem. It passes
the mapped code address `0x092a4ec0` in `R4`, `0x00001f40` in `R5`, the word
`0x0eccd510` read through mapped address `0x09f65148` in `R6`, and the
preceding call's return value in `R7`. It also places `0x00001f40` and
`0x0000000d` at stack offsets 0 and 4. The code pointer maps to file offset
`0x012a2ec0` and begins with a verified 18-byte SH-4 prologue. If the call
returns, the initializer restores its stack and saved registers and returns.

The argument roles and the callee at `0x0936a100` remain unnamed. Numeric
values such as `0x1f40` and `0x0d` are not labeled as a stack size, priority,
or identifier until the callee establishes those semantics.

## Interpretation limits

- The values and instruction relationships above are direct byte-level
  observations plus standard SH-4 instruction semantics.
- The field at `0x04` is a candidate entry address because it maps to the
  verified sequence. Runtime transfer to it has not been observed.
- The purposes of `0x09f63f70`, `0x0a1cf3d0`, and `0x0eccd510` remain unknown.
- The header owner, integrity checks, and pre-entry boot stages remain unknown.
- The resolved calls establish static control-flow targets, not successful
  execution, side effects, or subsystem identities.

## Next verification target

Trace the callee at `0x0936a100` far enough to establish how it consumes the
six arguments and whether it stores or invokes code pointer `0x092a4ec0`.
Then trace the pointed function through its first named application subsystem
without assigning semantics from numeric constants alone.
