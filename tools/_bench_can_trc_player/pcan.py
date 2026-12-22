"""Cross-platform PCANBasic / MacCAN ctypes transport and channel helpers."""

from __future__ import annotations

from contextlib import contextmanager, suppress
import ctypes
from pathlib import Path
import sys
import time
from typing import TYPE_CHECKING, Self

if TYPE_CHECKING:
    from collections.abc import Generator


def default_pcan_library(platform: str | None = None) -> str:
    """Return default PCAN-Basic shared library name/path for the host OS."""
    plat = sys.platform if platform is None else platform
    if plat == "win32":
        return "PCANBasic.dll"
    if plat == "darwin":
        return "/usr/local/lib/libPCBUSB.dylib"
    return "libpcanbasic.so"


DEFAULT_PCBUSB_LIB = default_pcan_library()

# PCANBasic / MacCAN constants
PCAN_USBBUS_BASE = 0x50
PCAN_USBBUS_COUNT = 8
PCAN_BAUD_500K = 0x001C
PCAN_BAUD_250K = 0x011C
PCAN_BAUD_125K = 0x031C
PCAN_MESSAGE_STANDARD = 0x00
PCAN_MESSAGE_EXTENDED = 0x02
PCAN_CHANNEL_CONDITION = 0x0D
PCAN_CHANNEL_AVAILABLE = 0x01
PCAN_CHANNEL_OCCUPIED = 0x02
PCAN_ERROR_OK = 0x00000
PCAN_ERROR_QXMTFULL = 0x00080

BAUD_MAP: dict[int, int] = {
    500000: PCAN_BAUD_500K,
    250000: PCAN_BAUD_250K,
    125000: PCAN_BAUD_125K,
}


class TPCANMsg(ctypes.Structure):
    """PCANBasic / MacCAN standard CAN 2.0 frame structure."""

    _fields_ = [
        ("ID", ctypes.c_uint32),
        ("MSGTYPE", ctypes.c_uint8),
        ("LEN", ctypes.c_uint8),
        ("DATA", ctypes.c_uint8 * 8),
    ]


class PcanError(RuntimeError):
    """Raised when PCANBasic reports a non-OK PCAN status."""


def _load_pcan_library(lib_path: str) -> ctypes.CDLL:
    """Load PCANBasic.dll (WinDLL on Windows) or libPCBUSB/libpcanbasic (CDLL)."""
    if sys.platform == "win32":
        candidates = [lib_path]
        local_dll = Path(__file__).resolve().parents[1] / "PCANBasic.dll"
        if lib_path == "PCANBasic.dll" and local_dll.is_file():
            candidates.insert(0, str(local_dll))
        last_err: OSError | None = None
        for cand in candidates:
            try:
                return ctypes.WinDLL(cand)
            except OSError as exc:
                last_err = exc
        raise PcanError(
            f"Failed to load {lib_path!r} ({last_err}). "
            "Install PEAK-System PCAN-USB driver + PCAN-Basic (PCANBasic.dll) "
            "or place matching 64-bit/32-bit PCANBasic.dll next to this script."
        ) from last_err
    try:
        return ctypes.CDLL(lib_path)
    except OSError as exc:
        raise PcanError(f"Failed to load PCAN library {lib_path!r}: {exc}") from exc


@contextmanager
def high_res_timer() -> Generator[None, None, None]:
    """Request 1 ms Windows multimedia timer resolution during live CAN replay."""
    if sys.platform != "win32":
        yield
        return
    winmm = None
    try:
        winmm = ctypes.windll.winmm
        winmm.timeBeginPeriod(1)
    except (OSError, AttributeError):
        winmm = None
    try:
        yield
    finally:
        if winmm is not None:
            with suppress(OSError, AttributeError):
                winmm.timeEndPeriod(1)


class PcanBus:
    """Thin ctypes wrapper over PCANBasic.dll / libPCBUSB.dylib for 11-bit CAN TX."""

    def __init__(
        self,
        channel: int,
        bitrate: int = 500000,
        lib_path: str = DEFAULT_PCBUSB_LIB,
    ) -> None:
        if bitrate not in BAUD_MAP:
            raise ValueError(
                f"Unsupported bitrate {bitrate}; supported: {sorted(BAUD_MAP)}"
            )
        self.channel = channel
        self.bitrate = bitrate
        self._lib = _load_pcan_library(lib_path)
        self._configure_prototypes()
        self._opened = False

    def _configure_prototypes(self) -> None:
        self._lib.CAN_Initialize.argtypes = [
            ctypes.c_uint16,
            ctypes.c_uint16,
            ctypes.c_uint8,
            ctypes.c_uint32,
            ctypes.c_uint16,
        ]
        self._lib.CAN_Initialize.restype = ctypes.c_uint32

        self._lib.CAN_Uninitialize.argtypes = [ctypes.c_uint16]
        self._lib.CAN_Uninitialize.restype = ctypes.c_uint32

        self._lib.CAN_Write.argtypes = [ctypes.c_uint16, ctypes.POINTER(TPCANMsg)]
        self._lib.CAN_Write.restype = ctypes.c_uint32

        self._lib.CAN_GetValue.argtypes = [
            ctypes.c_uint16,
            ctypes.c_uint8,
            ctypes.c_void_p,
            ctypes.c_uint32,
        ]
        self._lib.CAN_GetValue.restype = ctypes.c_uint32

        if hasattr(self._lib, "CAN_GetErrorText"):
            self._lib.CAN_GetErrorText.argtypes = [
                ctypes.c_uint32,
                ctypes.c_uint16,
                ctypes.c_char_p,
            ]
            self._lib.CAN_GetErrorText.restype = ctypes.c_uint32

    def _format_error(self, status: int) -> str:
        if hasattr(self._lib, "CAN_GetErrorText"):
            buf = ctypes.create_string_buffer(256)
            rc = self._lib.CAN_GetErrorText(
                ctypes.c_uint32(status), ctypes.c_uint16(0x09), buf
            )
            if rc == PCAN_ERROR_OK:
                text = buf.value.decode("ascii", errors="ignore").strip()
                if text:
                    return f"0x{status:05x} ({text})"
        return f"0x{status:05x}"

    @classmethod
    def probe_channels(
        cls, lib_path: str = DEFAULT_PCBUSB_LIB
    ) -> list[tuple[int, str, int]]:
        """Return list of (handle, name, condition) for attached PCAN-USB channels."""
        lib = _load_pcan_library(lib_path)
        lib.CAN_GetValue.argtypes = [
            ctypes.c_uint16,
            ctypes.c_uint8,
            ctypes.c_void_p,
            ctypes.c_uint32,
        ]
        lib.CAN_GetValue.restype = ctypes.c_uint32
        found: list[tuple[int, str, int]] = []
        for idx in range(1, PCAN_USBBUS_COUNT + 1):
            handle = PCAN_USBBUS_BASE + idx
            cond = ctypes.c_uint32(0)
            st = lib.CAN_GetValue(
                ctypes.c_uint16(handle),
                ctypes.c_uint8(PCAN_CHANNEL_CONDITION),
                ctypes.byref(cond),
                ctypes.c_uint32(4),
            )
            if st == PCAN_ERROR_OK and cond.value != 0:
                found.append((handle, f"PCAN_USBBUS{idx}", int(cond.value)))
        return found

    def open(self) -> None:
        st = self._lib.CAN_Initialize(
            ctypes.c_uint16(self.channel),
            ctypes.c_uint16(BAUD_MAP[self.bitrate]),
            ctypes.c_uint8(0),
            ctypes.c_uint32(0),
            ctypes.c_uint16(0),
        )
        if st != PCAN_ERROR_OK:
            raise PcanError(
                f"CAN_Initialize(0x{self.channel:02x}) failed: {self._format_error(st)}"
            )
        self._opened = True

    def close(self) -> None:
        if self._opened:
            self._lib.CAN_Uninitialize(ctypes.c_uint16(self.channel))
            self._opened = False

    def send(self, can_id: int, data: bytes, *, extended: bool = False) -> None:
        if not self._opened:
            raise PcanError("PCAN channel is not open")
        if len(data) > 8:
            raise ValueError(f"CAN payload exceeds 8 bytes: {len(data)}")
        msg = TPCANMsg()
        msg.ID = can_id
        msg.MSGTYPE = PCAN_MESSAGE_EXTENDED if extended else PCAN_MESSAGE_STANDARD
        msg.LEN = len(data)
        for i, b in enumerate(data):
            msg.DATA[i] = b
        for _ in range(5):
            st = self._lib.CAN_Write(ctypes.c_uint16(self.channel), ctypes.byref(msg))
            if st == PCAN_ERROR_OK:
                return
            if st == PCAN_ERROR_QXMTFULL:
                time.sleep(0.002)
                continue
            raise PcanError(
                f"CAN_Write(0x{can_id:03x}) failed: {self._format_error(st)}"
            )
        raise PcanError(f"CAN_Write(0x{can_id:03x}) TX queue remained full")

    def __enter__(self) -> Self:
        self.open()
        return self

    def __exit__(self, *_exc: object) -> None:
        self.close()


def parse_channel_name(value: str) -> int:
    text = value.strip().upper()
    if text.startswith("PCAN_USBBUS"):
        idx = int(text.removeprefix("PCAN_USBBUS"))
        if 1 <= idx <= PCAN_USBBUS_COUNT:
            return PCAN_USBBUS_BASE + idx
    if text.startswith("0X"):
        return int(text, 16)
    raise ValueError(f"Unsupported PCAN channel {value!r} (expected PCAN_USBBUS1..8)")
