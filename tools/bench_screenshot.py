"""Fast tear-free SH7770 Display Unit screenshot capture over the 08IT USB CDC console.

Captures a frozen, tear-free front-buffer snapshot of a DU plane (default: Plane 1,
main HMI/MFD layer, 800 x 480 XRGB1555):
  1. Allocates a temporary snapshot buffer via `OSM_Malloc` (`0x08209608`).
  2. Acquires `xglDispCtrl_take` (`0x08022150`) to prevent buffer swaps during copy,
     queries the active front buffer via `DU_getActiveBufIdx(plane)` (`0x080b7340`),
     copies the front buffer with `memcpy` (`0x093381e0`), and immediately releases
     `xglDispCtrl_give` (`0x0802217c`) (~15 ms total lock time).
  3. Streams the frozen snapshot over `/tyCo/usb` via `ioctl(1, FIOSETOPTIONS, 0x71)` +
     binary `write(1, tmp, len)` (`0x0933faa0`) at ~900 KiB/s (~0.8 s per frame),
     restores `0x7f`, frees `tmp` via `OSM_Free` (`0x082096bc`), and encodes lossless PNG.
"""

from __future__ import annotations

import argparse
import contextlib
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
import struct
import sys
import time
from typing import Self
import zlib

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from tools.app_console_serial_adapter import (  # noqa: E402
    BenchConsoleError,
    BenchReadOnlyCollector,
    ByteTransport,
    ConsoleResponseFrameBuffer,
    ConsoleResponseSessionError,
    _encode_console_line,
    _read_until_root_prompt,
    display_call_line,
    find_default_08it_device,
    has_call_response,
    hex32,
    open_serial_transport,
    parse_call_result,
    parse_display_words,
    trim_call_response,
)

DU_BASE = 0xFFF80000
DU_DS1PR = 0xFFF80018
DU_GET_ACTIVE_BUF_IDX_VA = 0x080B7340
XGL_DISP_CTRL_TAKE_VA = 0x08022150
XGL_DISP_CTRL_GIVE_VA = 0x0802217C
OSM_MALLOC_VA = 0x08209608
OSM_FREE_VA = 0x082096BC
MEMCPY_VA = 0x093381E0
VX_WRITE_VA = 0x0933FAA0
VX_IOCTL_VA = 0x0933FB00
CRC32_VA = 0x0905D4E0
FIOSETOPTIONS = 3
OPT_TERMINAL_STOCK = 0x7F
OPT_BINARY_LINE = (
    0x41  # OPT_LINE | OPT_ECHO only (disables CRMOD/TANDEM/7_BIT/ABORT/MON_TRAP)
)
XRGB1555_TRANSPARENT_KEY = 0x7E1F


def _png_chunk(tag: bytes, payload: bytes) -> bytes:
    crc = zlib.crc32(tag)
    crc = zlib.crc32(payload, crc) & 0xFFFFFFFF
    return struct.pack(">I", len(payload)) + tag + payload + struct.pack(">I", crc)


def encode_rgb888_png(rgb_bytes: bytes, width: int, height: int) -> bytes:
    """Encode packed 24-bit RGB rows into a standard PNG image."""
    row_stride = width * 3
    if len(rgb_bytes) != row_stride * height:
        raise ValueError(
            f"RGB buffer size {len(rgb_bytes)} != expected {row_stride * height}"
        )
    raw = bytearray((row_stride + 1) * height)
    src = memoryview(rgb_bytes)
    for y in range(height):
        dst_off = y * (row_stride + 1)
        raw[dst_off] = 0
        raw[dst_off + 1 : dst_off + 1 + row_stride] = src[
            y * row_stride : (y + 1) * row_stride
        ]
    ihdr = struct.pack(">IIBBBBB", width, height, 8, 2, 0, 0, 0)
    idat = zlib.compress(bytes(raw), level=6)
    return (
        b"\x89PNG\r\n\x1a\n"
        + _png_chunk(b"IHDR", ihdr)
        + _png_chunk(b"IDAT", idat)
        + _png_chunk(b"IEND", b"")
    )


def pixel16_to_rgb888(  # noqa: PLR0913
    buf: bytes,
    width: int,
    height: int,
    stride_pixels: int,
    *,
    fmt: str = "rgb555",
    hide_transparent_key: bool = True,
) -> bytes:
    """Convert little-endian 16-bit DU framebuffer (XRGB1555 default, or RGB565) to RGB888."""
    out = bytearray(width * height * 3)
    out_idx = 0
    if fmt == "rgb565":
        for y in range(height):
            row_off = y * stride_pixels * 2
            row_pixels = struct.unpack_from(f"<{width}H", buf, row_off)
            for px in row_pixels:
                if hide_transparent_key and (px & 0x7FFF) == XRGB1555_TRANSPARENT_KEY:
                    out_idx += 3
                    continue
                out[out_idx] = ((px >> 11) & 0x1F) * 255 // 31
                out[out_idx + 1] = ((px >> 5) & 0x3F) * 255 // 63
                out[out_idx + 2] = (px & 0x1F) * 255 // 31
                out_idx += 3
    else:
        for y in range(height):
            row_off = y * stride_pixels * 2
            row_pixels = struct.unpack_from(f"<{width}H", buf, row_off)
            for px in row_pixels:
                if hide_transparent_key and (px & 0x7FFF) == XRGB1555_TRANSPARENT_KEY:
                    out_idx += 3
                    continue
                out[out_idx] = ((px >> 10) & 0x1F) * 255 // 31
                out[out_idx + 1] = ((px >> 5) & 0x1F) * 255 // 31
                out[out_idx + 2] = (px & 0x1F) * 255 // 31
                out_idx += 3
    return bytes(out)


def find_default_device() -> str:
    return str(find_default_08it_device(BenchConsoleError))


def _read_u32_words(
    transport: ByteTransport,
    frames: ConsoleResponseFrameBuffer,
    address: int,
    word_count: int,
    timeout_seconds: float,
) -> tuple[int, ...]:
    cmd = display_call_line(address, word_count, 4)
    transport.write(_encode_console_line(cmd, b"\r"))
    frame = _read_until_root_prompt(
        transport, frames, timeout_seconds=timeout_seconds, read_chunk_bytes=4096
    )
    return parse_display_words(frame, address, word_count, 4)


def _read_until_prompt(
    transport: ByteTransport,
    *,
    min_bytes: int = 0,
    timeout_seconds: float = 15.0,
    require_value: bool = False,
    cmd_prefix: bytes | None = None,
) -> bytes:
    buf = bytearray()
    deadline = time.monotonic() + timeout_seconds
    while time.monotonic() < deadline:
        chunk = transport.read(16384, min(0.25, max(0.01, deadline - time.monotonic())))
        if chunk:
            buf.extend(chunk)
            if len(buf) >= min_bytes:
                if require_value:
                    if has_call_response(buf, cmd_prefix):
                        return bytes(buf)
                elif min_bytes > 0:
                    tail_start = max(0, min_bytes - 16)
                    if b"xanavi>" in buf[tail_start:]:
                        return bytes(buf)
                elif b"xanavi>" in buf[-64:]:
                    return bytes(buf)
    raise BenchConsoleError(
        f"Timed out waiting for xanavi> (received {len(buf)} B, need >= {min_bytes} B)"
    )


def _trim_call_response(raw: bytes, cmd_prefix: bytes | None = None) -> bytes:
    return trim_call_response(raw, cmd_prefix)


def _call_u32(transport: ByteTransport, func_va: int, *args: int) -> int:
    arg_str = ",".join(hex32(a) if a > 0xFFFF else str(a) for a in args)
    cmd = f"call {hex32(func_va)}" + (f",{arg_str}" if arg_str else "")
    cmd_bytes = cmd.encode("ascii")
    transport.write(cmd_bytes + b"\r")
    raw = _read_until_prompt(
        transport, timeout_seconds=5.0, require_value=True, cmd_prefix=cmd_bytes
    )
    return parse_call_result(_trim_call_response(raw, cmd_bytes))


def _binary_read_chunk(
    transport: ByteTransport,
    addr: int,
    n: int,
    timeout_seconds: float,
) -> bytes:
    cmd = f"call 0x{VX_WRITE_VA:08x},1,0x{addr:08x},{n}\n".encode("ascii")
    transport.write(cmd)
    raw = _read_until_prompt(
        transport, min_bytes=len(cmd) + n + 10, timeout_seconds=timeout_seconds
    )
    cmd_idx = raw.find(cmd)
    if cmd_idx < 0:
        raise BenchConsoleError(
            f"Command echo missing at {hex32(addr)}: head={raw[:64]!r}"
        )
    p_start = cmd_idx + len(cmd)
    p_end = p_start + n
    trailer = raw[p_end:]
    expected_val = f"value = {n}, = 0x{n:x}".encode("ascii")
    if expected_val not in trailer:
        raise BenchConsoleError(
            f"Binary transfer framing mismatch at {hex32(addr)}: trailer={trailer[:80]!r}"
        )
    return raw[p_start:p_end]


@dataclass(frozen=True)
class _BinaryReadRequest:
    start_addr: int
    total_bytes: int
    chunk_bytes: int
    timeout_seconds: float
    verify_crc: bool = True


@dataclass(frozen=True)
class _DuPlaneGeometry:
    ds1pr: int
    pnmr: int
    stride: int
    width: int
    height: int
    dsas: tuple[int, int, int]


def _recover_corrupted_chunks(
    transport: ByteTransport,
    req: _BinaryReadRequest,
    out: bytearray,
    hw_total_crc: int,
) -> int:
    retries = 0
    offset = 0
    while offset < req.total_bytes:
        n = min(req.chunk_bytes, req.total_bytes - offset)
        cmd_crc = f"call 0x{CRC32_VA:08x},0,0x{req.start_addr + offset:08x},{n}".encode(
            "ascii"
        )
        transport.write(cmd_crc + b"\n")
        hw_chunk_crc = parse_call_result(
            _trim_call_response(
                _read_until_prompt(
                    transport,
                    timeout_seconds=5.0,
                    require_value=True,
                    cmd_prefix=cmd_crc,
                ),
                cmd_crc,
            )
        )
        if (zlib.crc32(out[offset : offset + n]) & 0xFFFFFFFF) != hw_chunk_crc:
            ok = False
            for _ in range(3):
                retries += 1
                chunk_data = _binary_read_chunk(
                    transport, req.start_addr + offset, n, req.timeout_seconds
                )
                if (zlib.crc32(chunk_data) & 0xFFFFFFFF) == hw_chunk_crc:
                    out[offset : offset + n] = chunk_data
                    ok = True
                    break
            if not ok:
                raise BenchConsoleError(
                    f"CRC-32 mismatch persisted at {hex32(req.start_addr + offset)} after 3 retries"
                )
        offset += n
    if (zlib.crc32(out) & 0xFFFFFFFF) != hw_total_crc:
        raise BenchConsoleError("Final CRC-32 mismatch after chunk recovery")
    return retries


def _binary_read_region(
    transport: ByteTransport,
    req: _BinaryReadRequest,
) -> tuple[bytes, int]:
    """Stream raw bytes from target RAM via ioctl(1, 3, 0x41) + write(1, addr, n),
    with optional hardware CRC-32 verification and per-chunk retry."""
    hw_total_crc = (
        _call_u32(transport, CRC32_VA, 0, req.start_addr, req.total_bytes)
        if req.verify_crc
        else 0
    )

    enter_cmd = (
        f"call 0x{VX_IOCTL_VA:08x},1,{FIOSETOPTIONS},0x{OPT_BINARY_LINE:02x}".encode(
            "ascii"
        )
    )
    exit_cmd = (
        f"call 0x{VX_IOCTL_VA:08x},1,{FIOSETOPTIONS},0x{OPT_TERMINAL_STOCK:02x}".encode(
            "ascii"
        )
    )
    out = bytearray(req.total_bytes)
    retries = 0
    try:
        transport.write(enter_cmd + b"\r")
        _read_until_prompt(
            transport,
            timeout_seconds=5.0,
            require_value=True,
            cmd_prefix=enter_cmd,
        )
        offset = 0
        while offset < req.total_bytes:
            n = min(req.chunk_bytes, req.total_bytes - offset)
            out[offset : offset + n] = _binary_read_chunk(
                transport, req.start_addr + offset, n, req.timeout_seconds
            )
            offset += n

        if req.verify_crc and (zlib.crc32(out) & 0xFFFFFFFF) != hw_total_crc:
            retries = _recover_corrupted_chunks(transport, req, out, hw_total_crc)
    finally:
        with contextlib.suppress(BenchConsoleError, OSError):
            transport.write(exit_cmd + b"\n")
            _read_until_prompt(
                transport,
                timeout_seconds=5.0,
                require_value=True,
                cmd_prefix=exit_cmd,
            )

    return bytes(out), retries


def _read_du_plane_geometry(
    transport: ByteTransport,
    frames: ConsoleResponseFrameBuffer,
    plane: int,
) -> _DuPlaneGeometry:
    ds1pr = _read_u32_words(transport, frames, DU_DS1PR, 1, 5.0)[0]
    plane_base = DU_BASE + (plane + 1) * 0x100
    regs = _read_u32_words(transport, frames, plane_base, 16, 5.0)
    pnmr = regs[0]
    stride = regs[1] & 0x1FF0
    width = regs[4]
    height = regs[5]
    dsas = (regs[8], regs[9], regs[10])
    if width <= 0 or height <= 0 or stride < width or dsas[0] == 0:
        raise RuntimeError(
            f"Invalid DU Plane {plane} geometry: pnmr={hex32(pnmr)} "
            f"stride={stride} {width}x{height} dsa0={hex32(dsas[0])}"
        )
    return _DuPlaneGeometry(ds1pr, pnmr, stride, width, height, dsas)


def _copy_frozen_plane(
    transport: ByteTransport,
    tmp_buf: int,
    plane: int,
    buf_index: int | None,
    geom: _DuPlaneGeometry,
) -> tuple[int, int]:
    take_rc = _call_u32(transport, XGL_DISP_CTRL_TAKE_VA)
    if take_rc != 0:
        raise BenchConsoleError(f"xglDispCtrl_take failed: {take_rc}")
    total_bytes = geom.stride * geom.height * 2
    try:
        if buf_index is None:
            active_idx = _call_u32(transport, DU_GET_ACTIVE_BUF_IDX_VA, plane)
            if active_idx not in (0, 1, 2) or geom.dsas[active_idx] == 0:
                active_idx = 0
        else:
            active_idx = buf_index
        dsa_addr = geom.dsas[active_idx]
        uncached_src = 0xA0000000 | (dsa_addr & 0x1FFFFFFF)
        _call_u32(transport, MEMCPY_VA, tmp_buf, uncached_src, total_bytes)
    finally:
        _call_u32(transport, XGL_DISP_CTRL_GIVE_VA)
    return active_idx, dsa_addr


def _alloc_snapshot_buf(transport: ByteTransport, total_bytes: int) -> int:
    tmp_buf = _call_u32(transport, OSM_MALLOC_VA, total_bytes)
    if tmp_buf == 0:
        raise BenchConsoleError(f"OSM_Malloc({total_bytes}) failed")
    return tmp_buf


class ScreenshotSession:
    """Persistent USB CDC capture session reusing one OSM_Malloc snapshot buffer."""

    def __init__(  # noqa: PLR0913
        self,
        device_path: str | None = None,
        *,
        plane: int = 1,
        chunk_bytes: int = 65536,
        timeout_seconds: float = 15.0,
        pixel_format: str = "rgb555",
        freeze: bool = True,
        transport: ByteTransport | None = None,
    ) -> None:
        self.device_path = device_path or (
            "<transport>" if transport is not None else find_default_device()
        )
        self.plane = plane
        self.chunk_bytes = chunk_bytes
        self.timeout_seconds = timeout_seconds
        self.pixel_format = pixel_format
        self.freeze = freeze
        self._owns_transport = transport is None
        self._transport: ByteTransport | None = transport
        self._geom: _DuPlaneGeometry | None = None
        self.tmp_buf: int = 0

    @property
    def transport(self) -> ByteTransport:
        if self._transport is None:
            raise RuntimeError("ScreenshotSession is not open")
        return self._transport

    @property
    def geom(self) -> _DuPlaneGeometry:
        if self._geom is None:
            raise RuntimeError("ScreenshotSession is not open")
        return self._geom

    def sync_prompt(self, timeout_seconds: float = 5.0) -> ConsoleResponseFrameBuffer:
        self.transport.read(8192, 0.05)
        collector = BenchReadOnlyCollector(
            self.transport, timeout_seconds=timeout_seconds
        )
        collector.sync_prompt()
        return collector.frames

    def __enter__(self) -> Self:
        if self._transport is None:
            self._transport = open_serial_transport(
                self.device_path, error_cls=BenchConsoleError
            )
        try:
            frames = self.sync_prompt()
            self._geom = _read_du_plane_geometry(self.transport, frames, self.plane)
            if self.freeze:
                total_bytes = self._geom.stride * self._geom.height * 2
                self.tmp_buf = _alloc_snapshot_buf(self.transport, total_bytes)
        except Exception:
            self.close()
            raise
        return self

    def close(self) -> None:
        transport = self._transport
        if transport is None:
            return
        try:
            if self.tmp_buf != 0:
                buf = self.tmp_buf
                self.tmp_buf = 0
                with contextlib.suppress(
                    BenchConsoleError, ConsoleResponseSessionError, OSError
                ):
                    _call_u32(transport, OSM_FREE_VA, buf)
        finally:
            if self._owns_transport:
                self._transport = None
                transport.close()

    def __exit__(self, *_exc: object) -> None:
        self.close()

    def capture_rgb(
        self,
        *,
        buf_index: int | None = None,
    ) -> tuple[bytes, dict[str, object]]:
        last_err: Exception | None = None
        for attempt in range(2):
            try:
                return self._capture_rgb_once(buf_index=buf_index)
            except (BenchConsoleError, ConsoleResponseSessionError) as err:
                last_err = err
                if attempt == 0:
                    self.sync_prompt()
        assert last_err is not None
        raise last_err

    def _capture_rgb_once(
        self,
        *,
        buf_index: int | None = None,
    ) -> tuple[bytes, dict[str, object]]:
        geom = self.geom
        total_bytes = geom.stride * geom.height * 2
        self.transport.read(8192, 0.01)
        t0 = time.monotonic()

        if self.freeze:
            active_idx, dsa_addr = _copy_frozen_plane(
                self.transport, self.tmp_buf, self.plane, buf_index, geom
            )
            read_src = self.tmp_buf
        else:
            active_idx = 0 if buf_index is None else buf_index
            dsa_addr = geom.dsas[active_idx]
            read_src = dsa_addr

        raw_fb, crc_retries = _binary_read_region(
            self.transport,
            _BinaryReadRequest(
                start_addr=read_src,
                total_bytes=total_bytes,
                chunk_bytes=self.chunk_bytes,
                timeout_seconds=self.timeout_seconds,
                verify_crc=self.freeze,
            ),
        )
        elapsed = time.monotonic() - t0
        rgb = pixel16_to_rgb888(
            raw_fb, geom.width, geom.height, geom.stride, fmt=self.pixel_format
        )
        meta: dict[str, object] = {
            "device": self.device_path,
            "plane": self.plane,
            "active_buf_index": active_idx,
            "frozen_snapshot": self.freeze,
            "crc_verified": self.freeze,
            "crc_retries": crc_retries,
            "ds1pr": hex32(geom.ds1pr),
            "pnmr": hex32(geom.pnmr),
            "buffer_address": hex32(dsa_addr),
            "width": geom.width,
            "height": geom.height,
            "stride_pixels": geom.stride,
            "elapsed_seconds": round(elapsed, 2),
            "throughput_kib_s": round((total_bytes / elapsed) / 1024.0, 1)
            if elapsed > 0
            else 0.0,
        }
        return rgb, meta

    def capture_png(
        self,
        out_path: Path,
        *,
        buf_index: int | None = None,
    ) -> dict[str, object]:
        rgb, meta = self.capture_rgb(buf_index=buf_index)
        geom = self.geom
        png = encode_rgb888_png(rgb, geom.width, geom.height)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_bytes(png)
        return {
            **meta,
            "output_path": str(out_path),
            "png_bytes": len(png),
        }


def capture_screenshot(  # noqa: PLR0913
    device_path: str | None,
    out_path: Path,
    *,
    plane: int = 1,
    buf_index: int | None = None,
    chunk_bytes: int = 65536,
    timeout_seconds: float = 15.0,
    pixel_format: str = "rgb555",
    freeze: bool = True,
) -> dict[str, object]:
    with ScreenshotSession(
        device_path,
        plane=plane,
        chunk_bytes=chunk_bytes,
        timeout_seconds=timeout_seconds,
        pixel_format=pixel_format,
        freeze=freeze,
    ) as session:
        return session.capture_png(out_path, buf_index=buf_index)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--device",
        "--port",
        dest="device",
        default=None,
        help="Serial console device path (default: auto-detect 08IT USB CDC)",
    )
    parser.add_argument(
        "--plane",
        type=int,
        default=1,
        choices=range(6),
        help="SH7770 DU plane index (default: 1 = main HMI/MFD)",
    )
    parser.add_argument(
        "--buf",
        type=int,
        default=None,
        choices=(0, 1, 2),
        help="Override DU buffer index DSA0/DSA1/DSA2 (default: live active front buffer)",
    )
    parser.add_argument(
        "--chunk-bytes",
        type=int,
        default=65536,
        help="Bytes per binary write(1) call (default: 65536)",
    )
    parser.add_argument(
        "--format",
        choices=("rgb555", "rgb565"),
        default="rgb555",
        help="16-bit DU pixel format (default: rgb555 = XRGB1555)",
    )
    parser.add_argument(
        "--no-freeze",
        action="store_true",
        help="Skip xglDispCtrl lock + OSM_Malloc snapshot (read live framebuffer directly)",
    )
    parser.add_argument(
        "--out",
        "--output",
        dest="out",
        type=Path,
        default=None,
        help="Output PNG path (default: work/bench-screenshots/screen-<timestamp>.png)",
    )
    args = parser.parse_args(argv)
    if args.out is None:
        stamp = datetime.now(tz=UTC).astimezone().strftime("%Y%m%d-%H%M%S")
        out_path = ROOT / "work" / "bench-screenshots" / f"screen-{stamp}.png"
    else:
        out_path = args.out
    info = capture_screenshot(
        args.device,
        out_path,
        plane=args.plane,
        buf_index=args.buf,
        chunk_bytes=args.chunk_bytes,
        pixel_format=args.format,
        freeze=not args.no_freeze,
    )
    for k, v in info.items():
        print(f"{k}: {v}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
