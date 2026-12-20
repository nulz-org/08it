# MK4050GAC source image

## Evidence identity

The current byte-identified source is a complete GNU ddrescue image of the
owned Toshiba MK4050GAC disk.

| Property | Value |
|---|---|
| Image size | `40,007,761,920` bytes |
| Sector size | `512` bytes |
| Sector count | `78,140,160` |
| Full SHA-256 | `4acaca6c8128a60f7d7fa3cab3a8854bc0f88226f30ee9c33baebf8a2e377df9` |
| First 1 MiB SHA-256 | `64ce7e01b83eadeba015edabe49205515592f8cfe06160a64c062f1e6c9a7c3b` |
| ddrescue result | 100% rescued, zero non-tried bytes, zero bad-sector bytes |

The full SHA-256 was recomputed from the backup image on 2026-08-15 and
matched the recorded value. `refs/mk4050gac-source.json` is the structured
source descriptor.

## Partition table

The MBR contains four contiguous primary FAT32 partitions and no active entry.
Only HDD1 is included in the current evidence manifest.

| Partition | MBR type | Start sector | Sector count | Size in bytes | Scope |
|---|---:|---:|---:|---:|---|
| ITM HDD1 | `0x0b` | 63 | 1,526,112 | 781,369,344 | System partition, in scope |
| ITM HDD2 | `0x0c` | 1,526,175 | 54,492,480 | 27,900,149,760 | Out of scope |
| ITM HDD3 | `0x0c` | 56,018,655 | 18,603,270 | 9,524,874,240 | Out of scope |
| ITM HDD4 | `0x0c` | 74,621,925 | 3,518,235 | 1,801,336,320 | Narrow non-personal configuration only |

The MBR signature is `55aa`. The end of each partition is the start of the
next partition, and HDD4 ends at sector 78,140,160, the exact image boundary.

## HDD1 extraction

The manifest input is a disposable byte slice. The source image is not mounted
or modified:

```sh
dd if=/path/to/verified.img of=work/MK4050GAC-hdd1.img \
  bs=512 skip=63 count=1526112
7z t work/MK4050GAC-hdd1.img
7z x -y work/MK4050GAC-hdd1.img -owork/hdd1-root
```

The resulting HDD1 image is exactly 781,369,344 bytes and has SHA-256
`d189bbe5066e024d48140a83cefef4466bd2aa714835fba6be5f2bfc501523e0`.
7-Zip identifies it as FAT32 with 2,048-byte clusters and reports no archive or
filesystem read errors.

## Host metadata observation

The verified HDD1 image contains `.Spotlight-V100` and `.fseventsd`. Their
presence is a direct observation. The available records do not establish the
exact point at which macOS created them, so the image is not described as a
pristine pre-mount filesystem.

The host-generated directories, `~ENTR~` service entries, and their contents
are excluded from the current system-file manifest. The active files under
`X2J` are bound individually by size and SHA-256 in
`refs/mk4050gac-hdd1-manifest.json`.
