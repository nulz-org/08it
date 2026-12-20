"""Cross-platform unit tests for tools/serial_transport.py (Windows/macOS/Linux)."""

from __future__ import annotations

from types import SimpleNamespace
from typing import Any

import pytest

from tools import serial_transport


class _FakeSerial:
    def __init__(self, chunks: list[bytes] | None = None) -> None:
        self._buf = bytearray()
        self._pending_chunks = list(chunks or [])
        self.written = bytearray()
        self.timeout: float | None = 0.0
        self.flushed = False
        self.closed = False
        self.input_reset = False

    @property
    def in_waiting(self) -> int:
        return len(self._buf)

    def read(self, size: int = 1) -> bytes:
        if not self._buf and self._pending_chunks:
            self._buf.extend(self._pending_chunks.pop(0))
        if not self._buf:
            return b""
        n = min(size, len(self._buf))
        out = bytes(self._buf[:n])
        del self._buf[:n]
        return out

    def write(self, data: bytes | memoryview) -> int:
        b = bytes(data)
        self.written.extend(b)
        return len(b)

    def flush(self) -> None:
        self.flushed = True

    def reset_input_buffer(self) -> None:
        self.input_reset = True

    def close(self) -> None:
        self.closed = True


def test_discover_prioritizes_hitachi_08it_vid_pid_across_os(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    fake_ports = [
        SimpleNamespace(device="COM3", vid=0x0403, pid=0x6001),
        SimpleNamespace(device="/dev/cu.Bluetooth-Incoming-Port", vid=None, pid=None),
        SimpleNamespace(device="COM12", vid=serial_transport.USB_CDC_VID, pid=serial_transport.USB_CDC_PID),
        SimpleNamespace(device="/dev/ttyACM0", vid=0x2341, pid=0x0043),
        SimpleNamespace(device="/dev/cu.debug-console", vid=None, pid=None),
    ]
    monkeypatch.setattr(serial_transport.list_ports, "comports", lambda: fake_ports)
    monkeypatch.setattr(serial_transport.glob, "glob", lambda _pat: [])

    ports = serial_transport.discover_08it_serial_ports()
    assert ports[0] == "COM12"
    assert "COM3" in ports
    assert "/dev/ttyACM0" in ports
    assert not any("Bluetooth" in p or "debug-console" in p for p in ports)
    assert serial_transport.find_default_08it_device() == "COM12"


def test_find_default_device_raises_when_empty(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(serial_transport.list_ports, "comports", lambda: [])
    monkeypatch.setattr(serial_transport.glob, "glob", lambda _pat: [])

    with pytest.raises(serial_transport.SerialTransportError, match="04A4:0083"):
        serial_transport.find_default_08it_device()


def test_pyserial_transport_read_returns_available_without_blocking() -> None:
    fake = _FakeSerial(chunks=[b"xanavi>", b"OK\n"])
    tr = serial_transport.PySerialTransport(fake)  # type: ignore[arg-type]

    # First read gets first chunk via 1-byte blocking read + immediate in_waiting drain
    first = tr.read(4096, 1.0)
    assert first == b"xanavi>"
    assert fake.timeout == 1.0

    # Write and flush-on-close semantics
    assert tr.write(b"ver\r") == 4
    assert bytes(fake.written) == b"ver\r"
    tr.close()
    assert fake.flushed is True
    assert fake.closed is True

    with pytest.raises(serial_transport.SerialTransportError, match="closed"):
        tr.write(b"x")
