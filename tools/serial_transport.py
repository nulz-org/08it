"""Cross-platform serial transport (Windows, macOS, Linux) for 08IT USB CDC.

Auto-discovers the 08IT Hitachi USB CDC-ACM interface (VID 0x04A4, PID 0x0083)
via ``serial.tools.list_ports`` on all platforms, falling back to platform
serial device patterns when VID/PID metadata is unavailable.
"""

from __future__ import annotations

import contextlib
import glob
import os
from typing import TYPE_CHECKING, Protocol

import serial
from serial.tools import list_ports

if TYPE_CHECKING:
    from pathlib import Path

USB_CDC_VID = 0x04A4
USB_CDC_PID = 0x0083
DEFAULT_BAUD_RATE = 115200

_POSIX_PATTERNS = (
    "/dev/cu.usbmodem*",
    "/dev/cu.usbserial*",
    "/dev/cu.SLAB_USBtoUART*",
    "/dev/cu.wchusbserial*",
    "/dev/ttyACM*",
    "/dev/ttyUSB*",
)


class SerialTransportError(RuntimeError):
    """Raised when opening, reading, writing, or discovering a serial port fails."""


class ByteTransport(Protocol):
    """Minimal byte-stream transport (pyserial, POSIX PTY, or test mock)."""

    def write(self, data: bytes) -> int: ...
    def read(self, max_bytes: int, timeout_seconds: float) -> bytes: ...
    def close(self) -> None: ...


def _is_candidate_device_name(device: str) -> bool:
    low = device.lower()
    if "bluetooth" in low or "debug-console" in low:
        return False
    if low.startswith("com") and low[3:].isdigit():
        return True
    return any(
        token in device
        for token in (
            "/dev/cu.usbmodem",
            "/dev/cu.usbserial",
            "/dev/cu.SLAB_USBtoUART",
            "/dev/cu.wchusbserial",
            "/dev/ttyACM",
            "/dev/ttyUSB",
        )
    )


def discover_08it_serial_ports() -> list[str]:
    """Return candidate serial ports, prioritizing 08IT USB CDC (04A4:0083)."""
    exact: list[str] = []
    fallback: list[str] = []
    seen: set[str] = set()

    try:
        ports = list(list_ports.comports())
    except (OSError, serial.SerialException, RuntimeError):
        ports = []

    for info in sorted(ports, key=lambda p: p.device or ""):
        dev = info.device
        if not dev or dev in seen:
            continue
        if info.vid == USB_CDC_VID and info.pid == USB_CDC_PID:
            seen.add(dev)
            exact.append(dev)
        elif _is_candidate_device_name(dev):
            seen.add(dev)
            fallback.append(dev)

    if os.name == "posix":
        for pat in _POSIX_PATTERNS:
            for path in sorted(glob.glob(pat)):  # noqa: PTH207
                if path not in seen:
                    seen.add(path)
                    fallback.append(path)

    return exact + fallback


def find_default_08it_device(error_cls: type[Exception] = SerialTransportError) -> str:
    """Return the highest-priority detected 08IT serial port or raise."""
    ports = discover_08it_serial_ports()
    if not ports:
        raise error_cls(
            "No 08IT USB CDC serial port found (expected VID:PID 04A4:0083, "
            "COM*, /dev/cu.usbmodem*, or /dev/ttyACM*). Pass --port explicitly."
        )
    return ports[0]


class SerialLike(Protocol):
    """Minimal subset of `serial.Serial` used by `PySerialTransport`."""

    @property
    def in_waiting(self) -> int: ...

    timeout: float | None

    def read(self, size: int = 1, /) -> bytes: ...
    def write(self, data: bytes | memoryview, /) -> int | None: ...
    def flush(self) -> None: ...
    def close(self) -> None: ...


class PySerialTransport:
    """Cross-platform raw serial transport backed by pyserial."""

    def __init__(
        self,
        ser: SerialLike,
        *,
        error_cls: type[Exception] = SerialTransportError,
    ) -> None:
        self._ser = ser
        self._error_cls = error_cls
        self._closed = False

    @classmethod
    def open_path(
        cls,
        device_path: str | Path,
        *,
        baud_rate: int = DEFAULT_BAUD_RATE,
        write_timeout: float = 5.0,
        flush_input: bool = True,
        error_cls: type[Exception] = SerialTransportError,
    ) -> PySerialTransport:
        try:
            ser = serial.Serial(
                port=str(device_path),
                baudrate=baud_rate,
                bytesize=serial.EIGHTBITS,
                parity=serial.PARITY_NONE,
                stopbits=serial.STOPBITS_ONE,
                timeout=0.0,
                write_timeout=write_timeout,
                xonxoff=False,
                rtscts=False,
                dsrdtr=False,
            )
            if flush_input:
                ser.reset_input_buffer()
        except (serial.SerialException, OSError) as exc:
            raise error_cls(f"cannot open serial port {device_path}: {exc}") from exc
        return cls(ser, error_cls=error_cls)

    def write(self, data: bytes) -> int:
        if self._closed:
            raise self._error_cls("transport is closed")
        total = 0
        view = memoryview(data)
        try:
            while total < len(view):
                written = self._ser.write(view[total:])
                if written is None or written <= 0:
                    raise self._error_cls("short write on serial transport")
                total += written
        except (serial.SerialTimeoutException, serial.SerialException, OSError) as exc:
            raise self._error_cls(f"serial write failed: {exc}") from exc
        return total

    def read(self, max_bytes: int, timeout_seconds: float) -> bytes:
        if self._closed:
            raise self._error_cls("transport is closed")
        if max_bytes <= 0:
            return b""
        try:
            waiting = self._ser.in_waiting
            if waiting > 0:
                return bytes(self._ser.read(min(max_bytes, waiting)))
            if timeout_seconds <= 0:
                return b""
            self._ser.timeout = timeout_seconds
            first = self._ser.read(1)
            if not first:
                return b""
            rem = max_bytes - 1
            if rem > 0:
                more = self._ser.in_waiting
                if more > 0:
                    return bytes(first) + bytes(self._ser.read(min(rem, more)))
            return bytes(first)
        except (serial.SerialException, OSError) as exc:
            raise self._error_cls(f"serial read failed: {exc}") from exc

    def close(self) -> None:
        if self._closed:
            return
        self._closed = True
        with contextlib.suppress(serial.SerialException, OSError):
            self._ser.flush()
        with contextlib.suppress(serial.SerialException, OSError):
            self._ser.close()


def open_serial_transport(
    device_path: str | Path,
    *,
    baud_rate: int = DEFAULT_BAUD_RATE,
    write_timeout: float = 5.0,
    error_cls: type[Exception] = SerialTransportError,
) -> PySerialTransport:
    """Open a cross-platform serial transport for the given device path."""
    return PySerialTransport.open_path(
        device_path,
        baud_rate=baud_rate,
        write_timeout=write_timeout,
        error_cls=error_cls,
    )
