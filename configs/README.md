# MFD configurations

This directory contains declarative TOML inputs for custom Nissan/Infiniti 08IT
Multi-Function Display layouts and CAN signal definitions. Extracted firmware,
patched application images, and captured personal data do not belong here.

## Files

- [`signals-catalog.toml`](signals-catalog.toml): canonical CAN signal catalog
  defining native chassis/ECM signals (`nissan.*`) and extended ECU telemetry
  signals (`jk08a.*`) with bit geometry, scaling, validity bounds, and units.
- [`custom-mfd.toml`](custom-mfd.toml): default custom MFD configuration mapping catalog
  or inline `[signal.<name>]` definitions onto dials, bars, digital readouts,
  scrolling graphs, and multi-parameter tables with custom titles, units, tick
  marks, warning thresholds, and decimal formats.

## Compiling and hot-reloading

Compile a TOML configuration into the compact CRC-32-verified `MFDC` binary
(`<= 16 KiB`) consumed by `MFDM-v6`:

```sh
make config-build CONFIG=configs/custom-mfd.toml OUTPUT=work/out/config.bin
```

Two USB hot-reload paths are supported on the head unit without reflashing
`APP.BIN`:

- Copy a TOML file to `/MFD/config.toml` on any FAT32 USB stick; the on-device
  SH-4 TOML compiler parses and applies it on USB insert.
- Copy a precompiled binary to `/MFD/config.bin` for direct `MFDC` loading.

Pass `CONFIG=configs/custom-mfd.toml` to `make build` or `make install` to
embed the configuration as the cold-boot default inside `APP0001`.
