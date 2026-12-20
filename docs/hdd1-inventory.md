# HDD1 system inventory

## Method and scope

The inventory is generated from the disposable HDD1 extraction described in
[`source-image.md`](source-image.md). The exact full-image and partition hashes
are declared in `refs/mk4050gac-source.json`.

```sh
python3 tools/hdd1_manifest.py work/hdd1-root \
  --source refs/mk4050gac-source.json \
  --output refs/mk4050gac-hdd1-manifest.json
```

The generated manifest contains 32 active system files:

| Class | Files |
|---|---:|
| `code` | 4 |
| `config` | 5 |
| `resource` | 22 |
| `metadata` | 1 |

The manifest excludes `~ENTR~` service entries and macOS Spotlight and FSEvents
metadata. HDD2, HDD3, and HDD4 are not part of this extraction or manifest.
FAT modification times are local timestamps without a recorded timezone.

## Executable and firmware files

| Paths | Size | SHA-256 | Observed identifier |
|---|---:|---|---|
| `X2J/APP/APP.BIN`, `APP.BAK` | 35,443,668 | `b5c3613aa2a06a81a447097b11d0b39af3c20291c1b471f34e9c23b9732504a6` | `X2J92044`, `APP0044`, `SH7770(NaviCore)` |
| `X2J/DSP/DSP.BIN`, `DSP.BAK` | 908,724 | `bef34bed04802992fb2350735fc3d66d426b0cf4b45b080cc7b84b1485456223` | `090114n`; modules labeled `090113 loader`, `090113 main1`, and `090113 main2` |

Each current `BIN`/`BAK` pair is byte-identical. The APP identifiers occur at
file offsets `0xdc`, `0x1376420`, and in source paths beginning at `0x139b01c`.
These strings identify the image and its build material; they do not by
themselves prove which runtime paths execute on the target unit.

## Model configuration

Each current configuration file is 2,000 bytes and contains an identifier at
offset zero.

| Path | Embedded identifier | SHA-256 |
|---|---|---|
| `X2J/CNFTBL/CONF08_M3H.BIN` | `CONF08_M3H_6` | `11766cae3f3711cb0e9114b438740435aca63e821df7af24ba67e1250374e5a4` |
| `X2J/CNFTBL/CONF08_N2DIN.BIN` | `CONF08_N2DIN11` | `e37aa2f4dee28316870873fb36da2fb9c9b42c05ac99c02815ddfb059f64fa2c` |
| `X2J/CNFTBL/CONF08_PREMIUM.BIN` | `CONF08_PREIMUM_6` | `075c6b2cc50980cfe5118b18848618380a7616b797dfede1ab125650f892f74a` |
| `X2J/CNFTBL/CONF08_W2DIND.BIN` | `CONF08_W2DIND14` | `ae186223e4024af5674ff9b573b61e3a4a24c99ea20f99eb7d5d398c2611318f` |
| `X2J/CNFTBL/CONF08_W2DINM.BIN` | `CONF08_W2DINM_6` | `ca291494f055b9f14f0b09d955c5517cee9b4d9120d3727a982c23721a4de4c8` |

`PREIMUM` is the spelling stored in the file. Selecting a table at runtime has
not yet been observed.

## Language and display resources

`X2J/LANG/LANGVER.DAT` contains the eight ASCII bytes `00000.23` and has
SHA-256 `fb7d3cdc2eb1dcb34f99b67b18cde0a5faaa2c7820ab70d7288d1cc9b42211e0`.
The 22 resource records cover the active voice, grammar, cluster-image, and
splash files. Their individual sizes and hashes are in the generated manifest.

## APP image layout observation

`APP.BIN` has no ELF or other recognized executable container signature. Its
first ten 32-bit little-endian words are:

| File offset | Value |
|---:|---:|
| `0x00` | `0xffffffff` |
| `0x04` | `0x08002500` |
| `0x08` | `0x00000000` |
| `0x0c` | `0xffffffff` |
| `0x10` | `0x08002000` |
| `0x14` | `0x09f63f70` |
| `0x18` | `0x09f63f70` |
| `0x1c` | `0x0a1cf3d0` |
| `0x20` | `0x0a1cf3d0` |
| `0x24` | `0x0eccd510` |

The reproducible verifier described in
[`app-image-layout.md`](app-image-layout.md) confirms that treating
`0x08002000` as the file-backed base maps `0x08002500` to file offset `0x500`.
The SH-4 sequence at that offset resolves its PC-relative literals, loads SR,
R15, and GBR, and calls address `0x092a4dc0`. That target maps to file offset
`0x012a2dc0`. The verifier covers its complete 168-byte function body, two
wait conditions, ten statically resolved calls, and the final call that passes
code pointer `0x092a4ec0` in `R4` to callee `0x0936a100`. The address
`0x0a1cf3d0` maps to the final 32-bit word of the 35,443,668-byte file.

These relationships support a flat file-backed mapping from `0x08002000`
through `0x0a1cf3d3`, with candidate entry address `0x08002500`. Header field
names, loader ownership, and the purpose of `0x09f63f70` and `0x0eccd510` remain
unverified.

## Next verification target

The next narrow objects are callee `0x0936a100` and code pointer
`0x092a4ec0`. The callee's use of that pointer must be established before the
pointed function is traced through the first named application subsystem.
