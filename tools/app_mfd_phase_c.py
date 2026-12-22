"""Phase C companion module builder and MLVLG v2 schema/validator for V36 08IT MFD.

Owns:
  - The 44-channel MLVLG v2 (MegaLogViewer Rev 0.94, big-endian) schema matching
    configs/signals-catalog.toml and native V36 chassis + GPS channels.
  - Deterministic assembly of patches/app-mfd-phase-c.s via Ghidra AssembleSh4.java
    at PHASE_C_VA (0x0A0BEC00, 64 KiB VMENU TTS tail slot) with the pre-built
    3,940-byte MLVLG v2 header blob embedded at PHASE_C_MLG_HDR_VA (0x09FFF500)
    and static BSS [0x0A000500..0x0A009500) in the reclaimed INDEX table cave.
  - Pure-Python MLVLG v2 stream validator and decoder used by QEMU and bench tests.
"""

from __future__ import annotations

import argparse
from dataclasses import dataclass
import hashlib
import math
from pathlib import Path
import struct
import subprocess
import sys
from typing import TYPE_CHECKING, Any

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from tools.mfd_abi import ABI  # noqa: E402

if TYPE_CHECKING:
    from collections.abc import Sequence

# Canonical ABI v2.0 addresses from defs/mfd-abi.toml
INDEX_TABLE_CAVE_START_VA = int(ABI["caves"]["index_ptr_table"]["start_va"])
INDEX_TABLE_CAVE_END_VA = int(ABI["caves"]["index_ptr_table"]["end_va"])

PHASE_C_MAGIC = int(ABI["plugins"]["mfd_log"]["magic"])  # "MFLG" (0x474C464D)
PHASE_C_ABI_VERSION = int(ABI["abi_version"])  # 0x00020000
PHASE_C_VERSION = 2
PHASE_C_VA = int(
    ABI["slots"]["mfd_log_code"]["start_va"]
)  # 0x0A0BEC00 (64 KiB VMENU slot)
PHASE_C_CODE_MAX_SIZE = int(ABI["slots"]["mfd_log_code"]["size"])  # 0x10000
PHASE_C_MLG_HDR_VA = int(ABI["slots"]["mfd_log_mlg_hdr"]["start_va"])  # 0x09FFF500
PHASE_C_MLG_HDR_MAX_SIZE = int(
    ABI["slots"]["mfd_log_mlg_hdr"]["size"]
)  # 0x1000 (4 KiB)
PHASE_C_STATE_VA = int(ABI["slots"]["mfd_log_state"]["start_va"])  # 0x0A000500
PHASE_C_STATE_SIZE = int(ABI["slots"]["mfd_log_state"]["size"])  # 0x1000 (4 KiB)
PHASE_C_BUF_A_VA = int(ABI["slots"]["mfd_log_buf_a"]["start_va"])  # 0x0A001500
PHASE_C_BUF_B_VA = int(ABI["slots"]["mfd_log_buf_b"]["start_va"])  # 0x0A005500
PHASE_C_BUF_SIZE = int(ABI["slots"]["mfd_log_buf_a"]["size"])  # 0x4000 (16 KiB each)
PHASE_C_BSS_END_VA = PHASE_C_BUF_B_VA + PHASE_C_BUF_SIZE  # 0x0A009500

DEFAULT_PHASE_C_ASM = ROOT / "patches" / "app-mfd-phase-c.s"
DEFAULT_PHASE_C_BIN = (
    ROOT / "work" / "ghidra-exports" / "phase-c" / "app-mfd-phase-c.bin"
)

# MLVLG v2 wire constants (Philip Tobin Rev 0.94, all big-endian)
MLG_FORMAT_VERSION = 2
MLG_HEADER_SIZE = 24
MLG_FIELD_SIZE = 89
MLG_FIELD_NAME_SIZE = 34
MLG_FIELD_UNITS_SIZE = 10
MLG_FIELD_CATEGORY_SIZE = 34
MLG_MARKER_MESSAGE_SIZE = 50
MLG_MARKER_BLOCK_SIZE = 4 + MLG_MARKER_MESSAGE_SIZE  # 54 bytes (no CRC)

MLG_U08 = 0
MLG_S08 = 1
MLG_U16 = 2
MLG_S16 = 3
MLG_U32 = 4
MLG_S32 = 5
MLG_S64 = 6
MLG_F32 = 7

MLG_DISPLAY_FLOAT = 0

MLG_TYPE_STRUCTS: dict[int, str] = {
    MLG_U08: ">B",
    MLG_S08: ">b",
    MLG_U16: ">H",
    MLG_S16: ">h",
    MLG_U32: ">I",
    MLG_S32: ">i",
    MLG_S64: ">q",
    MLG_F32: ">f",
}

# 13 CAN IDs cached in PC_STATE.mlg_mb_ptrs[0..12] (exact index order used by SH-4 packer)
MLG_CAN_IDS: tuple[int, ...] = (
    0x002,  # 0: SteeringAngle (LE S16 @ 0..1)
    0x180,  # 1: RPM (BE U16 @ 0..1), AccelPedal (U08 @ 5)
    0x280,  # 2: VehicleSpeed (BE U16 @ 4..5, 0.01 km/h)
    0x2A0,  # 3: LatG (BE U16 @ 1..2), YawRate (BE U16 @ 3..4)
    0x2B4,  # 4: BrakePress (BE U16 @ 0..1)
    0x551,  # 5: CoolantTemp (U08 @ 0)
    0x6F0,  # 6: BFS (1..2), EngLoad (3), APCTiming (4), IgnTiming (5), KnockTiming (6..7)
    0x6F1,  # 7: MAF (0..1), ThrottleTgt (2..3), ThrottleAbs (4), FuelInhibit (5), KnockCount (6)
    0x6F2,  # 8: InjPW_B1 (0..1), InjPW_B2 (2..3)
    0x6F3,  # 9: AFR_B1 (0..1), AFR_B2 (2..3), AFFactor (4..5), ActiveMap (7)
    0x6F5,  # 10: CVTC_In_Tgt/B1/B2 (0..2), CVTC_Ex_Tgt/B1/B2 (5..7)
    0x6F6,  # 11: MAF_V_B1/B2 (0..3), STFT_B1/B2 (4..7)
    0x6F7,  # 12: IAT (0), OilTemp (1), Battery (2), LTFT_B1/B2 (4..7)
)


@dataclass(frozen=True)
class MlgField:
    name: str
    field_type: int
    units: str
    scale: float
    transform: float
    digits: int
    category: str

    @property
    def size(self) -> int:
        return struct.calcsize(MLG_TYPE_STRUCTS[self.field_type])


# Exact 44-channel full telemetry schema (75 bytes payload, 80 bytes/data block).
# MegaLogViewer evaluates physical = (raw + transform) * scale.
MLG_FIELDS: tuple[MlgField, ...] = (
    # +0x00 (4 B): Session elapsed time in ms -> seconds
    MlgField("Time", MLG_U32, "s", 0.001, 0.0, 3, "Time"),
    # +0x04 (2 B): 0x280[4..5] BE (fallback INPUT[8]*100)
    MlgField("Speed", MLG_U16, "km/h", 0.01, 0.0, 2, "Chassis"),
    # +0x06 (2 B): 0x180[0..1] BE
    MlgField("RPM", MLG_U16, "RPM", 0.125, 0.0, 0, "Engine"),
    # +0x08 (1 B): 0x180[5]
    MlgField("AccelPedal", MLG_U08, "%", 100.0 / 255.0, 0.0, 1, "Engine"),
    # +0x09 (1 B): 0x551[0] (default 40 -> 0 degC)
    MlgField("CoolantTemp", MLG_U08, "degC", 1.0, -40.0, 0, "Temps"),
    # +0x0A (1 B): 0x6F7[1] (default 50 -> 0 degC)
    MlgField("OilTemp", MLG_U08, "degC", 1.0, -50.0, 0, "Temps"),
    # +0x0B (1 B): 0x6F7[0] (default 50 -> 0 degC)
    MlgField("IAT", MLG_U08, "degC", 1.0, -50.0, 0, "Temps"),
    # +0x0C (1 B): 0x6F7[2]
    MlgField("Battery", MLG_U08, "V", 0.08, 0.0, 2, "Electrical"),
    # +0x0D (2 B): 0x6F0[1..2] BE
    MlgField("BFS", MLG_U16, "ms", 0.00048828125, 0.0, 3, "Fuel"),
    # +0x0F (1 B): 0x6F0[3]
    MlgField("EngineLoad", MLG_U08, "%", 0.78125, 0.0, 1, "Engine"),
    # +0x10 (1 B): 0x6F0[4] (default 110 -> 0 deg; (raw - 110) * -1 = 110 - raw)
    MlgField("APCTiming", MLG_U08, "deg", -1.0, -110.0, 0, "Ignition"),
    # +0x11 (1 B): 0x6F0[5] S08
    MlgField("IgnTiming", MLG_S08, "deg", 1.0, 0.0, 0, "Ignition"),
    # +0x12 (2 B): 0x6F0[6..7] BE S16
    MlgField("KnockTiming", MLG_S16, "deg", 0.00390625, 0.0, 2, "Ignition"),
    # +0x14 (2 B): 0x6F1[0..1] BE
    MlgField("MAF", MLG_U16, "g/s", 0.01, 0.0, 2, "Airflow"),
    # +0x16 (2 B): 0x6F1[2..3] BE
    MlgField("ThrottleTgt", MLG_U16, "%", 0.030773387235753676, 0.0, 1, "Airflow"),
    # +0x18 (1 B): 0x6F1[4]
    MlgField("ThrottleAbs", MLG_U08, "%", 100.0 / 255.0, 0.0, 1, "Airflow"),
    # +0x19 (1 B): 0x6F1[5]
    MlgField("FuelInhibit", MLG_U08, "mask", 1.0, 0.0, 0, "Fuel"),
    # +0x1A (1 B): 0x6F1[6]
    MlgField("KnockCount", MLG_U08, "cnt", 1.0, 0.0, 0, "Ignition"),
    # +0x1B (2 B): 0x6F2[0..1] BE
    MlgField("InjPW_B1", MLG_U16, "ms", 0.01, 0.0, 2, "Fuel"),
    # +0x1D (2 B): 0x6F2[2..3] BE
    MlgField("InjPW_B2", MLG_U16, "ms", 0.01, 0.0, 2, "Fuel"),
    # +0x1F (2 B): 0x6F3[0..1] BE
    MlgField("AFR_B1", MLG_U16, "AFR", 0.002, 0.0, 2, "Fuel"),
    # +0x21 (2 B): 0x6F3[2..3] BE
    MlgField("AFR_B2", MLG_U16, "AFR", 0.002, 0.0, 2, "Fuel"),
    # +0x23 (2 B): 0x6F3[4..5] BE
    MlgField("AFFactor", MLG_U16, "ratio", 0.00006103515625, 0.0, 3, "Fuel"),
    # +0x25 (1 B): 0x6F3[7] (raw + 1 -> MAP 1..5)
    MlgField("ActiveMap", MLG_U08, "MAP", 1.0, 1.0, 0, "Engine"),
    # +0x26 (1 B): 0x6F5[0] (default 128 -> 0 deg)
    MlgField("CVTC_In_Tgt", MLG_U08, "deg", 0.5, -128.0, 1, "VVT"),
    # +0x27 (1 B): 0x6F5[1] (default 128 -> 0 deg)
    MlgField("CVTC_In_B1", MLG_U08, "deg", 0.5, -128.0, 1, "VVT"),
    # +0x28 (1 B): 0x6F5[2] (default 128 -> 0 deg)
    MlgField("CVTC_In_B2", MLG_U08, "deg", 0.5, -128.0, 1, "VVT"),
    # +0x29 (1 B): 0x6F5[5] (default 128 -> 0 deg)
    MlgField("CVTC_Ex_Tgt", MLG_U08, "deg", 0.5, -128.0, 1, "VVT"),
    # +0x2A (1 B): 0x6F5[6] (default 128 -> 0 deg)
    MlgField("CVTC_Ex_B1", MLG_U08, "deg", 0.5, -128.0, 1, "VVT"),
    # +0x2B (1 B): 0x6F5[7] (default 128 -> 0 deg)
    MlgField("CVTC_Ex_B2", MLG_U08, "deg", 0.5, -128.0, 1, "VVT"),
    # +0x2C (2 B): 0x6F6[0..1] BE
    MlgField("MAF_V_B1", MLG_U16, "V", 0.005, 0.0, 3, "Airflow"),
    # +0x2E (2 B): 0x6F6[2..3] BE
    MlgField("MAF_V_B2", MLG_U16, "V", 0.005, 0.0, 3, "Airflow"),
    # +0x30 (2 B): 0x6F6[4..5] BE S16 (default 25600 -> 0.0%)
    MlgField("STFT_B1", MLG_S16, "%", 0.00390625, -25600.0, 2, "Fuel"),
    # +0x32 (2 B): 0x6F6[6..7] BE S16 (default 25600 -> 0.0%)
    MlgField("STFT_B2", MLG_S16, "%", 0.00390625, -25600.0, 2, "Fuel"),
    # +0x34 (2 B): 0x6F7[4..5] BE S16 (default 25600 -> 0.0%)
    MlgField("LTFT_B1", MLG_S16, "%", 0.00390625, -25600.0, 2, "Fuel"),
    # +0x36 (2 B): 0x6F7[6..7] BE S16 (default 25600 -> 0.0%)
    MlgField("LTFT_B2", MLG_S16, "%", 0.00390625, -25600.0, 2, "Fuel"),
    # +0x38 (2 B): 0x2B4[0..1] BE
    MlgField("BrakePress", MLG_U16, "%", 0.02, 0.0, 1, "Chassis"),
    # +0x3A (2 B): 0x002[0..1] LE swapped to BE S16
    MlgField("SteerAngle", MLG_S16, "deg", 0.1, 0.0, 1, "Chassis"),
    # +0x3C (2 B): 0x2A0[1..2] BE U16 (default 32768 -> 0.0 G)
    MlgField("LatG", MLG_U16, "G", -0.004, -32768.0, 2, "Chassis"),
    # +0x3E (2 B): 0x2A0[3..4] BE U16 (default 32768 -> 0.0 deg/s)
    MlgField("YawRate", MLG_U16, "deg/s", -0.25, -32768.0, 1, "Chassis"),
    # +0x40 (1 B): Decoded gear 0..9 from INPUT[20] (ext 21) ((value0 >> 6) & 0x3F)
    MlgField("Gear", MLG_U08, "gear", 1.0, 0.0, 0, "Drivetrain"),
    # +0x41 (2 B): Computed longitudinal G (0.01 G) from PC_STATE + 0x6C
    MlgField("LongG", MLG_S16, "G", 0.01, 0.0, 2, "Chassis"),
    # +0x43 (4 B): GPS latitude raw (1/1843200 deg) from 0x0EC45CB4 + 0x90
    MlgField("GPS_Lat", MLG_S32, "deg", 1.0 / 1843200.0, 0.0, 6, "GPS"),
    # +0x47 (4 B): GPS longitude raw (1/1843200 deg) from 0x0EC45CB4 + 0x94
    MlgField("GPS_Lon", MLG_S32, "deg", 1.0 / 1843200.0, 0.0, 6, "GPS"),
)

MLG_NUM_FIELDS = len(MLG_FIELDS)
MLG_RECORD_LENGTH = sum(f.size for f in MLG_FIELDS)
MLG_DATA_BLOCK_SIZE = 4 + MLG_RECORD_LENGTH + 1  # 80 bytes
MLG_HEADER_BLOB_SIZE = MLG_HEADER_SIZE + MLG_NUM_FIELDS * MLG_FIELD_SIZE  # 3,940 bytes

assert MLG_NUM_FIELDS == 44, f"expected 44 fields, got {MLG_NUM_FIELDS}"
assert MLG_RECORD_LENGTH == 75, f"expected 75 B payload, got {MLG_RECORD_LENGTH}"
assert MLG_DATA_BLOCK_SIZE == 80, f"expected 80 B data block, got {MLG_DATA_BLOCK_SIZE}"
assert MLG_HEADER_BLOB_SIZE == 3940, (
    f"expected 3940 B header blob, got {MLG_HEADER_BLOB_SIZE}"
)


def _encode_ascii_padded(text: str, size: int) -> bytes:
    raw = text.encode("ascii")
    if len(raw) >= size:
        raise ValueError(f"MLVLG text exceeds {size - 1} bytes: {text!r}")
    return raw + bytes(size - len(raw))


def build_mlg_header_blob(
    fields: Sequence[MlgField] = MLG_FIELDS,
    start_timestamp: int = 0,
) -> bytes:
    """Build the exact big-endian MLVLG v2 file header + field descriptor table."""
    rec_len = sum(f.size for f in fields)
    data_begin = MLG_HEADER_SIZE + len(fields) * MLG_FIELD_SIZE
    header = struct.pack(
        ">6sHIIIHH",
        b"MLVLG\x00",
        MLG_FORMAT_VERSION,
        start_timestamp & 0xFFFFFFFF,
        0,
        data_begin,
        rec_len,
        len(fields),
    )
    parts = [header]
    for f in fields:
        desc = b"".join(
            (
                struct.pack(">B", f.field_type),
                _encode_ascii_padded(f.name, MLG_FIELD_NAME_SIZE),
                _encode_ascii_padded(f.units, MLG_FIELD_UNITS_SIZE),
                struct.pack(
                    ">Bffb",
                    MLG_DISPLAY_FLOAT,
                    f.scale,
                    f.transform,
                    f.digits,
                ),
                _encode_ascii_padded(f.category, MLG_FIELD_CATEGORY_SIZE),
            )
        )
        assert len(desc) == MLG_FIELD_SIZE
        parts.append(desc)
    blob = b"".join(parts)
    assert len(blob) == data_begin
    return blob


def _parse_mlg_fields(data: bytes, num_fields: int) -> tuple[list[MlgField], int]:
    fields: list[MlgField] = []
    off = MLG_HEADER_SIZE
    for _ in range(num_fields):
        ftype = data[off]
        name = data[off + 1 : off + 35].split(b"\x00", 1)[0].decode("ascii")
        units = data[off + 35 : off + 45].split(b"\x00", 1)[0].decode("ascii")
        disp, scale, transform, digits = struct.unpack_from(">Bffb", data, off + 45)
        if disp != MLG_DISPLAY_FLOAT:
            raise ValueError(f"unexpected display_style {disp} for {name}")
        if not (math.isfinite(scale) and math.isfinite(transform)):
            raise ValueError(f"non-finite scale/transform for {name}")
        cat = data[off + 55 : off + 89].split(b"\x00", 1)[0].decode("ascii")
        fields.append(MlgField(name, ftype, units, scale, transform, digits, cat))
        off += MLG_FIELD_SIZE
    return fields, off


def _decode_mlg_data_block(
    data: bytes,
    off: int,
    block_idx: int,
    fields: Sequence[MlgField],
    rec_len: int,
) -> tuple[dict[str, float], int]:
    end = off + 4 + rec_len + 1
    if end > len(data):
        raise ValueError(f"truncated data block at offset {off}")
    payload = data[off + 4 : off + 4 + rec_len]
    crc = data[off + 4 + rec_len]
    exp_crc = sum(payload) & 0xFF
    if crc != exp_crc:
        raise ValueError(
            f"block {block_idx} CRC mismatch: got 0x{crc:02x}, expected 0x{exp_crc:02x}"
        )
    row: dict[str, float] = {}
    poff = 0
    for f in fields:
        raw_val = struct.unpack_from(MLG_TYPE_STRUCTS[f.field_type], payload, poff)[0]
        row[f.name] = (raw_val + f.transform) * f.scale
        poff += f.size
    return row, end


def _parse_mlg_blocks(
    data: bytes,
    off: int,
    fields: Sequence[MlgField],
    rec_len: int,
) -> tuple[list[dict[str, float]], list[tuple[int, int, str]]]:
    records: list[dict[str, float]] = []
    markers: list[tuple[int, int, str]] = []
    block_idx = 0
    while off < len(data):
        if off + 4 > len(data):
            raise ValueError(f"truncated block header at offset {off}")
        btype = data[off]
        counter = data[off + 1]
        ts_10us = struct.unpack_from(">H", data, off + 2)[0]
        if counter != (block_idx & 0xFF):
            raise ValueError(
                f"block {block_idx} counter mismatch: got {counter}, expected {block_idx & 0xFF}"
            )
        if btype == 0:
            row, off = _decode_mlg_data_block(data, off, block_idx, fields, rec_len)
            records.append(row)
        elif btype == 1:
            end = off + MLG_MARKER_BLOCK_SIZE
            if end > len(data):
                raise ValueError(f"truncated marker block at offset {off}")
            msg = data[off + 4 : end].split(b"\x00", 1)[0].decode("ascii")
            markers.append((counter, ts_10us, msg))
            off = end
        else:
            raise ValueError(f"unknown MLVLG block type {btype} at offset {off}")
        block_idx += 1
    return records, markers


def parse_and_validate_mlg(data: bytes) -> dict[str, Any]:
    """Strictly validate an MLVLG v2 byte stream and decode all data & marker records."""
    if len(data) < MLG_HEADER_SIZE:
        raise ValueError(f"truncated MLVLG header: {len(data)} bytes")
    magic, version, start_ts, info_start, data_begin, rec_len, num_fields = (
        struct.unpack_from(">6sHIIIHH", data, 0)
    )
    if magic != b"MLVLG\x00":
        raise ValueError(f"invalid MLVLG magic: {magic!r}")
    if version != MLG_FORMAT_VERSION:
        raise ValueError(f"unsupported MLVLG version: {version}")
    expected_begin = MLG_HEADER_SIZE + num_fields * MLG_FIELD_SIZE
    if data_begin != expected_begin:
        raise ValueError(
            f"data_begin mismatch: got {data_begin}, expected {expected_begin}"
        )
    if len(data) < data_begin:
        raise ValueError("truncated MLVLG field descriptors")

    fields, off = _parse_mlg_fields(data, num_fields)
    calc_rec_len = sum(f.size for f in fields)
    if rec_len != calc_rec_len:
        raise ValueError(
            f"record_length mismatch: header={rec_len} calc={calc_rec_len}"
        )

    records, markers = _parse_mlg_blocks(data, off, fields, rec_len)
    return {
        "start_timestamp": start_ts,
        "info_start": info_start,
        "data_begin": data_begin,
        "record_length": rec_len,
        "fields": fields,
        "records": records,
        "markers": markers,
    }


def assemble_phase_c(
    asm_path: Path = DEFAULT_PHASE_C_ASM,
    out_path: Path = DEFAULT_PHASE_C_BIN,
) -> dict[str, Any]:
    """Assemble patches/app-mfd-phase-c.s at PHASE_C_VA (0x0A0BEC00); MLVLG v2 header is emitted at 0x09FFF500."""
    code_tmp = out_path.with_suffix(".code.bin")
    lst_path = out_path.with_suffix(".lst")
    code_tmp.parent.mkdir(parents=True, exist_ok=True)
    code_tmp.unlink(missing_ok=True)
    lst_path.unlink(missing_ok=True)
    cmd = [
        str(ROOT / "tools" / "ghidra" / "headless-analyze.sh"),
        str(ROOT / "work" / "ghidra-projects"),
        "v36mfd-app",
        "-process",
        "APP.BIN",
        "-noanalysis",
        "-readOnly",
        "-scriptPath",
        str(ROOT / "tools" / "ghidra"),
        "-postScript",
        "AssembleSh4.java",
        str(asm_path),
        str(code_tmp),
        f"0x{PHASE_C_VA:08x}",
        f"0x{PHASE_C_VA + PHASE_C_CODE_MAX_SIZE:08x}",
        "0000",
        str(lst_path),
    ]
    res = subprocess.run(  # noqa: S603
        cmd, cwd=ROOT, capture_output=True, text=True, check=False
    )
    if res.returncode != 0 or not code_tmp.exists():
        raise RuntimeError(
            f"AssembleSh4 failed (rc={res.returncode}):\n{res.stdout[-2000:]}\n{res.stderr[-2000:]}"
        )
    raw = code_tmp.read_bytes()
    # Trim trailing zero padding past the assembled code end (find last non-zero 4-byte aligned word)
    code_end = len(raw)
    while code_end > 64 and raw[code_end - 4 : code_end] == b"\x00\x00\x00\x00":
        code_end -= 4
    code_end = (code_end + 3) & ~3
    code = raw[:code_end]
    if len(code) > PHASE_C_CODE_MAX_SIZE:
        raise ValueError(
            f"MFD_LOG code ({len(code)} B) exceeds PHASE_C_CODE_MAX_SIZE ({PHASE_C_CODE_MAX_SIZE} B)"
        )
    magic, abi_ver = struct.unpack_from("<II", code, 0)
    if magic != PHASE_C_MAGIC or abi_ver != PHASE_C_ABI_VERSION:
        raise ValueError(
            f"MFD_LOG header mismatch: magic=0x{magic:08x} abi=0x{abi_ver:08x}"
        )

    hdr_blob = build_mlg_header_blob()
    parsed = parse_and_validate_mlg(hdr_blob)
    assert len(parsed["fields"]) == MLG_NUM_FIELDS
    assert parsed["record_length"] == MLG_RECORD_LENGTH

    out_path.write_bytes(code)
    code_tmp.unlink(missing_ok=True)
    return {
        "va": PHASE_C_VA,
        "code_size": len(code),
        "code_headroom": PHASE_C_CODE_MAX_SIZE - len(code),
        "mlg_hdr_va": PHASE_C_MLG_HDR_VA,
        "mlg_hdr_size": len(hdr_blob),
        "total_size": len(code) + len(hdr_blob),
        "sha256": hashlib.sha256(code).hexdigest(),
        "out_path": str(out_path),
    }


def parse_mfd_log_header(blob: bytes) -> dict[str, int]:
    if len(blob) < 32:
        raise ValueError(f"MFD_LOG blob too short: {len(blob)}")
    magic, abi_ver, install_va, restore_va, tick_va, ctrl_va, state_va, flags = (
        struct.unpack_from("<8I", blob, 0)
    )
    if magic != PHASE_C_MAGIC or abi_ver != PHASE_C_ABI_VERSION:
        raise ValueError(
            f"Invalid MFD_LOG header: magic=0x{magic:08x}, abi=0x{abi_ver:08x}"
        )
    return {
        "magic": magic,
        "abi_ver": abi_ver,
        "install_va": install_va,
        "restore_va": restore_va,
        "tick_va": tick_va,
        "ctrl_va": ctrl_va,
        "state_va": state_va,
        "flags": flags,
    }


def load_phase_c_blob(bin_path: Path = DEFAULT_PHASE_C_BIN) -> bytes:
    blob = bin_path.read_bytes()
    if len(blob) < 32 or len(blob) > PHASE_C_CODE_MAX_SIZE:
        raise ValueError(f"MFD_LOG binary length invalid: {len(blob)}")
    parse_mfd_log_header(blob)
    return blob


def main() -> int:
    parser = argparse.ArgumentParser(description="Assemble V36 Phase C module")
    parser.add_argument("--assemble", action="store_true", help="Assemble SH-4 source")
    parser.add_argument("--asm", type=Path, default=DEFAULT_PHASE_C_ASM)
    parser.add_argument("--out", type=Path, default=DEFAULT_PHASE_C_BIN)
    args = parser.parse_args()
    if args.assemble:
        info = assemble_phase_c(args.asm, args.out)
        print(
            f"Assembled Phase C: code={info['code_size']} B "
            f"(headroom={info['code_headroom']} B), "
            f"mlg_hdr={info['mlg_hdr_size']} B @ 0x{info['mlg_hdr_va']:08x}, "
            f"total={info['total_size']} B, sha256={info['sha256']}"
        )
        return 0
    hdr = build_mlg_header_blob()
    parsed = parse_and_validate_mlg(hdr)
    print(
        f"MLVLG v2 schema OK: {len(parsed['fields'])} fields, "
        f"record_length={parsed['record_length']} B, "
        f"data_block={MLG_DATA_BLOCK_SIZE} B, header={len(hdr)} B"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
