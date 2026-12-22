"""Shared constants and binary helpers for platform contract verification."""

from __future__ import annotations

import hashlib
from pathlib import Path
import struct
import tomllib
from typing import Any

ROOT = Path(__file__).resolve().parent.parent.parent
APP_BASE = 0x08002000
DEFAULT_OUTPUT = ROOT / "refs" / "app-platform-contracts-evidence.json"

MGR_CAN_REGIST_VA = 0x08B3E600
MGR_CAN_REGIST_DIAG_VA = 0x08B3E820
MGR_CAN_COUNTER_VA = 0x0A01EAD4
MGR_CAN_TABLE_BASE_VA = 0x0C1D2498
MGR_CAN_MAX_HANDLES = 63
SCPU_MAX_RX_GROUPS = 64

OSM_PROM_TABLE_APP_VA = 0x093A55D4
OSM_PROM_TABLE_BOT_OFF = 0x00111238
OSM_PROM_FLASH_BASE_VA = 0xA0380000
OSM_PROM_RAM_BASE_VA = 0x0CB6DE4C
OSM_PROM_MIRROR_TABLE_VA = 0x09F67724
OSM_PROM_READ_ADDR_VA = 0x0820D980
OSM_PROM_WRITE_VA = 0x0820DA34
OSM_PROM_ERASE_VA = 0x0820D9DC

UI_STR_PTR_TABLE_VA = 0x09FE6A60
UI_STR_IDX_TABLE_VA = 0x09FFF4B0


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def r32(buf: bytes, va: int, base: int = APP_BASE) -> int:
    return struct.unpack_from("<I", buf, va - base)[0]


def r16(buf: bytes, va: int, base: int = APP_BASE) -> int:
    return struct.unpack_from("<H", buf, va - base)[0]


def s8(v: int) -> int:
    return v - 256 if v >= 128 else v


def s12(v: int) -> int:
    return v - 4096 if v >= 2048 else v


def read_cstr(buf: bytes, va: int, encoding: str = "ascii", max_len: int = 160) -> str:
    off = va - APP_BASE
    end = buf.find(b"\x00", off, off + max_len)
    if end == -1:
        raise ValueError(f"Unterminated string at 0x{va:08x}")
    return buf[off:end].decode(encoding)


def find_le32(buf: bytes, value: int, base: int = APP_BASE) -> list[int]:
    pat = struct.pack("<I", value)
    hits: list[int] = []
    pos = 0
    while True:
        idx = buf.find(pat, pos)
        if idx == -1:
            break
        hits.append(base + idx)
        pos = idx + 1
    return hits


def site_digest(buf: bytes, va: int, size: int) -> dict[str, Any]:
    off = va - APP_BASE
    chunk = buf[off : off + size]
    return {
        "va": f"0x{va:08x}",
        "file_offset": f"0x{off:08x}",
        "size_bytes": size,
        "sha256": sha256_bytes(chunk),
    }


def load_registered_image(image_id: str) -> tuple[dict[str, Any], bytes]:
    with (ROOT / "defs" / "firmware-images.toml").open("rb") as f:
        reg = tomllib.load(f)
    entry = next(img for img in reg["image"] if img["id"] == image_id)
    path = ROOT / entry["local_path"]
    data = path.read_bytes()
    actual_sha = sha256_bytes(data)
    if len(data) != entry["size_bytes"] or actual_sha != entry["sha256"]:
        raise ValueError(f"Image {image_id} hash/size mismatch")
    return entry, data
