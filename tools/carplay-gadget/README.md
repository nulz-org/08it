# Radxa ZERO 3E USB Gadget & CP08 v1 Test Streamer

This directory contains the Linux USB 2.0 High-Speed Gadget side of the `CP08`
v1 streaming prototype targeting `Radxa ZERO 3E` (RK3566, `USB 2.0 OTG` port).

## Hardware wiring safety (bench & vehicle)

- **Never connect `+5 V VBUS` from the 08IT USB Host port directly to the Radxa
  power rail.** The 08IT USB Host port supplies `500 mA` max and must not power
  the SBC or fight an external `5 V >= 3 A` supply.
- Use a data-only OTG cable (cut/taped `+5 V` VBUS pin on the 08IT side, `D+`,
  `D-`, and `GND` connected) while powering `Radxa ZERO 3E` from a dedicated
  `5 V / 3 A` supply via its GPIO `5V`/`GND` pins or a power-injection Y-cable.

## Build on Radxa ZERO 3E

```sh
cd tools/carplay-gadget
make
```

## Run end-to-end bench test with 08IT

1. Prepare the ConfigFS + FunctionFS USB Gadget (`VID 0x1209`, `PID 0x0817`,
   `bInterfaceClass = 0xFF`, `bInterfaceSubClass = 0xCA`, `EP1 IN` / `EP2 OUT`
   `512 B` High-Speed Bulk):

   ```sh
   sudo chmod +x setup_usb_gadget.sh
   sudo ./setup_usb_gadget.sh prepare
   ```

2. Start the test streamer and bind UDC automatically:

   ```sh
   sudo ./cp08_test_streamer --ffs /dev/ffs-cp08 --bind-udc auto --fps 30
   ```

   Options:
   - `--no-audio` disables the `48 kHz` stereo PCM sine stream.
   - `--audio-be` byte-swaps 16-bit PCM samples for quick `CXD_DSP` endianness
     verification.
   - `--audio-hz <Hz>` changes the left-channel tone (right channel = major third
     above for quick stereo/interleave check).

3. Clean up after testing:

   ```sh
   sudo ./setup_usb_gadget.sh teardown
   ```

## Systemd autostart on Radxa ZERO 3E

Install `cp08-streamer.service` and the binaries into `/opt/cp08-streamer/` to
bring up the FunctionFS gadget automatically at boot:

```sh
sudo install -d /opt/cp08-streamer
sudo install -m 755 setup_usb_gadget.sh cp08_test_streamer /opt/cp08-streamer/
sudo cp cp08-streamer.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now cp08-streamer.service
```

## Carlinkit CPC200-CCPA bridge & HW H.264 benchmark (`cp08_carlinkit`)

`cp08_carlinkit.c` + `autokit_proto.h` implement the AutoKit USB protocol
(`0x1314:0x1520/0x1521`), `CP08 -> AutoKit` input translation, linear
`8/16/24/44.1/48 kHz -> PCM48` resampler, and a GStreamer mainline hardware
decode/convert pipeline (`v4l2slh264dec` `rkvdec` + `v4l2convert` `rockchip-rga`
-> `RGB16` `800 x 480`).

```sh
./cp08_carlinkit --self-test
sudo ./cp08_carlinkit --bench-h264 /tmp/test_800x480.h264
sudo ./cp08_carlinkit --probe-carlinkit
```

## Offline loopback check (macOS / Linux without UDC)

```sh
make
./cp08_test_streamer --loopback /tmp/cp08_tx.bin --frames 2 --audio-chunks 2
./cp08_carlinkit --self-test
```

## Live macOS/Linux 08IT display emulator

Run `uv run python tools/carplay_mac_viewer.py` on a host connected to the
Radxa gadget (directly or over VirtualHere) for a live `800 x 480` RGB565
window, `PCM48` audio playback (`ffplay`), and interactive touch/key/encoder
uplink.
