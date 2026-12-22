"""Unit tests for tools/bench_screenshot.py pixel conversion, PNG encoding, and CLI."""

from __future__ import annotations

import struct
from typing import TYPE_CHECKING
import zlib

from tools import bench_screenshot as mod

if TYPE_CHECKING:
    from pathlib import Path

    import pytest


def test_pixel16_to_rgb888_rgb555_and_rgb565() -> None:
    # XRGB1555: R=31 (0x7C00), G=31 (0x03E0), B=31 (0x001F), transparent key 0x7E1F -> black
    row = struct.pack("<4H", 0x7C00, 0x03E0, 0x001F, mod.XRGB1555_TRANSPARENT_KEY)
    rgb = mod.pixel16_to_rgb888(row, 4, 1, 4, fmt="rgb555")
    assert list(rgb) == [255, 0, 0, 0, 255, 0, 0, 0, 255, 0, 0, 0]

    # RGB565: R=31 (0xF800), G=63 (0x07E0), B=31 (0x001F)
    row565 = struct.pack("<3H", 0xF800, 0x07E0, 0x001F)
    rgb565 = mod.pixel16_to_rgb888(row565, 3, 1, 3, fmt="rgb565")
    assert list(rgb565) == [255, 0, 0, 0, 255, 0, 0, 0, 255]


def test_encode_rgb888_png_produces_valid_png_chunks() -> None:
    rgb = bytes([255, 0, 0, 0, 255, 0, 0, 0, 255, 255, 255, 255])
    png = mod.encode_rgb888_png(rgb, 2, 2)
    assert png[:8] == b"\x89PNG\r\n\x1a\n"
    ihdr_len = struct.unpack(">I", png[8:12])[0]
    assert png[12:16] == b"IHDR"
    w, h, bit_depth, color_type = struct.unpack(">IIBB", png[16:26])
    assert (w, h, bit_depth, color_type) == (2, 2, 8, 2)
    assert png[-12:] == b"\x00\x00\x00\x00IEND\xaeB`\x82"
    # Verify IDAT decompresses to exact filtered scanlines
    pos = 8 + 12 + ihdr_len
    idat_len = struct.unpack(">I", png[pos : pos + 4])[0]
    assert png[pos + 4 : pos + 8] == b"IDAT"
    raw = zlib.decompress(png[pos + 8 : pos + 8 + idat_len])
    assert raw == b"\x00" + rgb[:6] + b"\x00" + rgb[6:]


def test_cli_accepts_both_device_out_and_makefile_port_output(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    captured: list[tuple[str | None, Path]] = []

    def _fake_capture(
        device: str | None, out_path: Path, **_kwargs: object
    ) -> dict[str, object]:
        captured.append((device, out_path))
        return {"device": device or "auto", "out": str(out_path), "png_bytes": 123}

    monkeypatch.setattr(mod, "capture_screenshot", _fake_capture)

    out1 = tmp_path / "shot1.png"
    assert mod.main(["--port", "COM5", "--output", str(out1)]) == 0
    assert captured[-1] == ("COM5", out1)

    out2 = tmp_path / "shot2.png"
    assert mod.main(["--device", "/dev/ttyACM0", "--out", str(out2)]) == 0
    assert captured[-1] == ("/dev/ttyACM0", out2)
