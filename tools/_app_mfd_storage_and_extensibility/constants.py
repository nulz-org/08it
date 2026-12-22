"""Constants for X2J92044 MFD storage files and extensibility bounds."""

from __future__ import annotations

from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]

SCHEMA_VERSION = 1
DEFAULT_APP_PATH = Path("work/hdd1-root/X2J/APP/APP.BIN")
DEFAULT_OUTPUT_PATH = ROOT / "refs" / "app-mfd-storage-extensibility-evidence.json"

EXPECTED_APP_SHA256 = "b5c3613aa2a06a81a447097b11d0b39af3c20291c1b471f34e9c23b9732504a6"
APP_RUNTIME_BASE = 0x08002000

MTRINFO_SIZE = 124
MTRINFO_CUSTOM_SCENE_COUNT = 4
MTRINFO_PALETTES_PER_SCENE = 7
MFD_TOTAL_SCENE_COUNT = 11
MFD_TOTAL_CONTENT_COUNT = 33

TLOG_HEADER_SIZE = 8
TLOG_METADATA_SIZE = 0x418  # 1,048 bytes
TLOG_PREFIX_SIZE = TLOG_HEADER_SIZE + TLOG_METADATA_SIZE  # 0x420 = 1,056 bytes
TLOG_SAMPLE_SIZE = 0x44  # 68 bytes
TLOG_RING_CAPACITY = 1000
TLOG_FLUSH_THRESHOLD = 950  # > 949
TLOG_BATCH_SAMPLES = 900
TLOG_MAX_SAMPLES = 180000  # > 179,999 -> error 32 (1 hour @ 20 ms)
TLOG_DOUBLE_BUF_TOTAL = 0x21778  # 0x428 + 2 * 0x109a8

TIME_RECORD_SIZE = 0x20  # 32 bytes
TIME_MAX_TICKS_10MS = 3599999  # 9:59:59'99
TIME_VIEW_MAX_TAIL_RECORDS = 99
FILE_LIST_ENTRY_SIZE = 32
FILE_LIST_MAX_TIME = 255
FILE_LIST_MAX_TRV = 10
FILE_LIST_RAM_STRIDE = 0x1FE4  # 4 + 255 * 32

GPS_ARCSEC_SCALE = 1843200.0  # 0x1c2000 = 512 * 3600 (1/512 arcsec per unit)

PALETTE_NAMES = (
    "Meter Big",
    "Meter Small Left Top",
    "Meter Small Center Top",
    "Meter Small Right Top",
    "Meter Small Left Bottom",
    "Meter Small Center Bottom",
    "Meter Small Right Bottom",
)

TIME_BUTTON_LABELS = {
    1: "START ,",
    2: "STOP  ,",
    3: "MARKER,",
    9: "END   ,",
}
