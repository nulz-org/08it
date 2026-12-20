# HDD1 Embedded Graphics

## Evidence boundary

The input is the extracted HDD1 filesystem bound by
`refs/mk4050gac-hdd1-manifest.json` to partition SHA-256
`d189bbe5066e024d48140a83cefef4466bd2aa714835fba6be5f2bfc501523e0`.
The extractor verifies the size and SHA-256 of every one of the 32 declared
system files before scanning their bytes.

The generated PNG files, galleries, and extraction manifests are local work
products and are not committed.

## Direct observations

`tools/graphics_extract.py` finds 30,410 complete PNG datastream occurrences in
20 verified files. Every stream begins with the PNG signature, ends with a
complete `IEND` chunk, and has a valid CRC for every chunk. The extracted files
contain byte-identical source ranges.

| Source group | Files | PNG occurrences |
|---|---:|---:|
| `X2J/SKIN/IMAGE/**/*.RCL` | 6 | 29,840 |
| `X2J/SKIN/SPLASH/**/*.RCL` | 12 | 482 |
| `X2J/APP/APP.BIN` | 1 | 44 |
| `X2J/APP/APP.BAK` | 1 | 44 |
| Total | 20 | 30,410 |

The occurrences contain 12,922 byte-unique PNG files by SHA-256. `APP.BIN` and
`APP.BAK` are byte-identical and therefore contain the same 44 streams. The 12
splash containers form five byte-distinct sets:

- `TYPE0`, `TYPE4`, and `TYPE8`
- `TYPE1` and `TYPE3`
- `TYPE2`, `TYPE6`, and `TYPE10`
- `TYPE5` and `TYPE7`
- `TYPE9` and `TYPE11`

The six `SKIN/IMAGE` containers contain between 4,834 and 5,026 PNG streams
each. The 12 splash containers contain between 30 and 45 streams each.

All 30,410 extracted files were independently opened by ImageMagick. A
byte-range verification compared every extracted file with its recorded source
offset. The generated gallery contains 104 HTML pages; all 87,222 local links
resolve to existing output files.

## Reproduction

```sh
python3 tools/graphics_extract.py work/hdd1-root \
  --manifest refs/mk4050gac-hdd1-manifest.json \
  --output work/graphics
```

Open `work/graphics/index.html` to browse by source file or to use the
byte-deduplicated gallery. `manifest.json` and `manifest.csv` record source
hashes, source offsets, PNG dimensions and color types, extracted hashes, and
output paths.

Run the executable verification suite with:

```sh
python3 -m unittest discover -s tests -v
```

## Interpretation and limits

The RCL resources store standard PNG datastreams, so inspection does not
require a proprietary pixel decoder. This establishes the compiled resource
inventory only. It does not identify the RCL resource IDs, prove which images
are requested at runtime, or associate an image with MFD behavior. Those
relationships require RCL table analysis and code references. The scan also
does not classify arbitrary non-PNG byte regions as graphics without format
evidence.
