"""Unit tests for tools/bench_screenshot.py pixel conversion, PNG encoding, and CLI."""

from __future__ import annotations

import struct
from typing import TYPE_CHECKING
import zlib

import pytest

from tools import bench_screenshot as mod
from tools._bench_serial_flash.session import call_u32
from tools.app_console_serial_adapter import (
    BenchConsoleError,
    ConsoleResponseSessionError,
)

if TYPE_CHECKING:
    from pathlib import Path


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


def test_read_until_prompt_handles_trailing_async_log_after_prompt() -> None:
    class _FakeTransport:
        def __init__(self, payload: bytes) -> None:
            self._buf = payload
            self._pos = 0

        def read(self, max_bytes: int, timeout_seconds: float) -> bytes:
            del timeout_seconds
            chunk = self._buf[self._pos : self._pos + max_bytes]
            self._pos += len(chunk)
            return chunk

        def write(self, data: bytes) -> int:
            return len(data)

        def close(self) -> None:
            pass

    async_tail = b"[HMI_ASYNC] " + b"X" * 120 + b"\r\n"
    payload = (
        b"call 0x0933faa0,1,0x0c800000,16\n"
        + (b"\xaa" * 16)
        + b"\nvalue = 16, = 0x10\r\nxanavi> "
        + async_tail
    )
    got = mod._read_until_prompt(
        _FakeTransport(payload), min_bytes=32 + 16 + 10, timeout_seconds=1.0
    )
    assert got == payload

    trimmed = mod._trim_call_response(
        b"[PRIOR]\ncall 0x0905d4e0\r\nvalue = 42, = 0x2a\r\nxanavi> " + async_tail,
        b"call 0x0905d4e0",
    )
    assert mod.parse_call_result(trimmed) == 42


def test_call_u32_ignores_stale_value_before_command_echo() -> None:
    class _ChunkedTransport:
        def __init__(self, chunks: list[bytes]) -> None:
            self._chunks = list(chunks)

        def read(self, max_bytes: int, timeout_seconds: float) -> bytes:
            del max_bytes, timeout_seconds
            return self._chunks.pop(0) if self._chunks else b""

        def write(self, data: bytes) -> int:
            return len(data)

        def close(self) -> None:
            pass

    stale = b"call 0x0905d4e0\r\nvalue = 999, = 0x3e7\r\nxanavi> "
    tail = b"[ASYNC] " + b"Z" * 100 + b"\r\n"
    fresh = b"call 0x08209608,256\r\nvalue = 1234, = 0x4d2\r\nxanavi> " + tail

    assert mod._call_u32(_ChunkedTransport([stale, fresh]), 0x08209608, 256) == 1234
    assert (
        call_u32(
            _ChunkedTransport([stale, fresh]), 0x08209608, 256, timeout_seconds=1.0
        )
        == 1234
    )


class _IoctlTransport:
    def __init__(self, fail_enter: bool) -> None:
        self.fail_enter = fail_enter
        self.writes: list[bytes] = []
        self._rx = bytearray()

    def write(self, data: bytes) -> int:
        self.writes.append(data)
        tail = b"[ASYNC_LOG] " + b"A" * 100 + b"\r\n"
        if b"0x41" in data and not self.fail_enter:
            self._rx.extend(
                data.rstrip(b"\r\n") + b"\r\nvalue = 0, = 0x0\r\nxanavi> " + tail
            )
        elif b"0x7f" in data:
            self._rx.extend(
                data.rstrip(b"\r\n") + b"\nvalue = 0, = 0x0\nxanavi> " + tail
            )
        elif b"0x0933faa0" in data:
            self._rx.extend(data + b"ABCD" + b"\nvalue = 4, = 0x4\nxanavi> " + tail)
        return len(data)

    def read(self, max_bytes: int, timeout_seconds: float) -> bytes:
        del timeout_seconds
        if not self._rx:
            return b""
        out = bytes(self._rx[:max_bytes])
        del self._rx[:max_bytes]
        return out

    def close(self) -> None:
        pass


def test_binary_read_region_restores_stock_options_on_enter_timeout_and_long_tail(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    req = mod._BinaryReadRequest(
        start_addr=0x0C800000,
        total_bytes=4,
        chunk_bytes=4,
        timeout_seconds=0.5,
        verify_crc=False,
    )

    tr_ok = _IoctlTransport(fail_enter=False)
    data, retries = mod._binary_read_region(tr_ok, req)
    assert data == b"ABCD"
    assert retries == 0
    assert any(b"0x41" in w for w in tr_ok.writes)
    assert any(b"0x7f" in w for w in tr_ok.writes)

    orig_read_until = mod._read_until_prompt

    def _fast_read_until(
        transport: mod.ByteTransport,
        *,
        min_bytes: int = 0,
        timeout_seconds: float = 15.0,
        require_value: bool = False,
        cmd_prefix: bytes | None = None,
    ) -> bytes:
        del timeout_seconds
        return orig_read_until(
            transport,
            min_bytes=min_bytes,
            timeout_seconds=0.05,
            require_value=require_value,
            cmd_prefix=cmd_prefix,
        )

    monkeypatch.setattr(mod, "_read_until_prompt", _fast_read_until)
    tr_fail = _IoctlTransport(fail_enter=True)
    with pytest.raises(BenchConsoleError):
        mod._binary_read_region(tr_fail, req)
    assert any(b"0x7f" in w for w in tr_fail.writes), (
        "OPT_TERMINAL_STOCK must be restored even when OPT_BINARY_LINE wait times out"
    )


def test_screenshot_session_retries_session_error_and_always_closes_transport(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    closed = False

    class _DummyTransport:
        def read(self, max_bytes: int, timeout_seconds: float) -> bytes:
            del max_bytes, timeout_seconds
            return b""

        def write(self, data: bytes) -> int:
            return len(data)

        def close(self) -> None:
            nonlocal closed
            closed = True

    session = mod.ScreenshotSession(device_path="/dev/null", freeze=True)
    session._transport = _DummyTransport()
    session._owns_transport = True
    session.tmp_buf = 0x0EF00000

    attempts = 0
    synced = 0

    def _fake_capture_once(
        *, buf_index: int | None = None
    ) -> tuple[bytes, dict[str, object]]:
        nonlocal attempts
        del buf_index
        attempts += 1
        if attempts == 1:
            raise ConsoleResponseSessionError("stale call result")
        return b"\x00\x00\x00", {"ok": True}

    def _fake_sync(_timeout: float = 5.0) -> mod.ConsoleResponseFrameBuffer:
        nonlocal synced
        synced += 1
        return mod.ConsoleResponseFrameBuffer()

    monkeypatch.setattr(session, "_capture_rgb_once", _fake_capture_once)
    monkeypatch.setattr(session, "sync_prompt", _fake_sync)
    rgb, meta = session.capture_rgb()
    assert rgb == b"\x00\x00\x00"
    assert meta["ok"] is True
    assert attempts == 2
    assert synced == 1

    def _failing_free(*_args: object) -> int:
        raise ConsoleResponseSessionError("bad free response")

    monkeypatch.setattr(mod, "_call_u32", _failing_free)
    session.close()
    assert closed is True
    assert session.tmp_buf == 0
