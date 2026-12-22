"""VQ ECU Control (0x6FF TX / 0x6F8 ACK) modular plugin builder (ABI v2.0).

Assembles patches/app-mfd-ecu-control.s via Ghidra AssembleSh4.java at
ECU_CTRL_VA (0x0A0CEC00, 64 KiB VMENU TTS tail slot) with static state at
ECU_CTRL_STATE_VA (0x0A00B500, 4 KiB).
"""

from __future__ import annotations

import argparse
import hashlib
from pathlib import Path
import struct
import subprocess
import sys
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from tools.mfd_abi import ABI  # noqa: E402

ECU_CTRL_MAGIC = int(ABI["plugins"]["ecu_ctrl"]["magic"])  # "ECUC"
ECU_CTRL_ABI_VERSION = int(ABI["abi_version"])  # 0x00020000
ECU_CTRL_INIT_MAGIC = 0x31554345  # "ECU1"
ECU_CTRL_VA = int(
    ABI["slots"]["ecu_ctrl_code"]["start_va"]
)  # 0x0A0CEC00 (64 KiB VMENU slot)
ECU_CTRL_CODE_MAX_SIZE = int(ABI["slots"]["ecu_ctrl_code"]["size"])  # 0x10000
ECU_CTRL_STATE_VA = int(ABI["slots"]["ecu_ctrl_state"]["start_va"])  # 0x0A00B500
ECU_CTRL_STATE_SIZE = int(ABI["slots"]["ecu_ctrl_state"]["size"])  # 0x1000 (4 KiB)
ECU_CTRL_BSS_END_VA = ECU_CTRL_STATE_VA + ECU_CTRL_STATE_SIZE  # 0x0A00C500

# First-class modular ECU Control Widget content_ids (dynamically injected into view_meta[56..59])
ECU_WIDGET_CIDS: dict[int, str] = {
    56: "ECU: Engine Map",
    57: "ECU: Launch Control",
    58: "ECU: Rotational Idle",
    59: "ECU: Telemetry",
}

DEFAULT_ECU_CTRL_ASM = ROOT / "patches" / "app-mfd-ecu-control.s"
DEFAULT_ECU_CTRL_BIN = (
    ROOT / "work" / "ghidra-exports" / "ecu-control" / "app-mfd-ecu-control.bin"
)

# Canonical 0x6FF opcodes (JK08A Telemetry v3 + ECU Control 0x40..0x42; 0x20..0x2F reserved for Live Tuning)
OP_START = 0x01
OP_STOP = 0x02
OP_AUTOSTART = 0x03
OP_WATCH_CLEAR = 0x10
OP_MAP_SELECT = 0x40
OP_LAUNCH_RPM_ADJ = 0x41
OP_ROTATIONAL_IDLE = 0x42

# Bottom-up relative button rects (dx, dy, dw, dh) per widget cid (56..59) for Small (260x182) & Big (522x366).
# Must match ec_btns_56..59_{sm,big} in patches/app-mfd-ecu-control.s (y=0 bottom, y=15 title, y=h top).
ECU_WIDGET_SMALL_RECTS: dict[int, tuple[tuple[str, int, int, int, int], ...]] = {
    56: (
        ("MAP 1", 17, 96, 43, 43),
        ("MAP 2", 63, 96, 43, 43),
        ("MAP 3", 109, 96, 43, 43),
        ("MAP 4", 155, 96, 43, 43),
        ("MAP 5", 201, 96, 43, 43),
    ),
    57: (
        ("RPM -", 18, 119, 106, 47),
        ("RPM +", 136, 119, 106, 47),
        ("RESET", 56, 66, 148, 47),
    ),
    58: (("ROT. IDLE", 21, 66, 218, 47),),
    59: (
        ("STREAM", 21, 119, 218, 47),
        ("AUTOSTART", 21, 66, 218, 47),
    ),
}

ECU_WIDGET_BIG_RECTS: dict[int, tuple[tuple[str, int, int, int, int], ...]] = {
    56: (
        ("MAP 1", 76, 174, 43, 43),
        ("MAP 2", 158, 174, 43, 43),
        ("MAP 3", 240, 174, 43, 43),
        ("MAP 4", 322, 174, 43, 43),
        ("MAP 5", 404, 174, 43, 43),
    ),
    57: (
        ("RPM -", 40, 168, 134, 47),
        ("RPM +", 194, 168, 134, 47),
        ("RESET", 348, 168, 134, 47),
    ),
    58: (("ROTATIONAL IDLE", 110, 164, 302, 47),),
    59: (
        ("STREAM", 110, 204, 302, 47),
        ("AUTOSTART", 110, 138, 302, 47),
    ),
}


def crc16_ccitt_false(data: bytes) -> int:
    crc = 0xFFFF
    for b in data:
        crc ^= b << 8
        for _ in range(8):
            crc = (
                ((crc << 1) ^ 0x1021) & 0xFFFF if crc & 0x8000 else (crc << 1) & 0xFFFF
            )
    return crc


def build_0x6ff_frame(prefix6: bytes) -> bytes:
    if len(prefix6) != 6:
        raise ValueError(f"Expected 6-byte prefix, got {len(prefix6)}")
    return prefix6 + struct.pack(">H", crc16_ccitt_false(prefix6))


def assemble_ecu_control(
    asm_path: Path = DEFAULT_ECU_CTRL_ASM,
    out_path: Path = DEFAULT_ECU_CTRL_BIN,
) -> dict[str, Any]:
    out_path.parent.mkdir(parents=True, exist_ok=True)
    code_tmp = out_path.with_suffix(".raw.bin")
    lst_path = out_path.with_suffix(".lst")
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
        f"0x{ECU_CTRL_VA:08x}",
        f"0x{ECU_CTRL_VA + ECU_CTRL_CODE_MAX_SIZE:08x}",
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
    code_end = len(raw)
    while code_end > 64 and raw[code_end - 4 : code_end] == b"\x00\x00\x00\x00":
        code_end -= 4
    code_end = (code_end + 3) & ~3
    code = raw[:code_end]
    if len(code) > ECU_CTRL_CODE_MAX_SIZE:
        raise ValueError(
            f"ECU Control code ({len(code)} B) exceeds {ECU_CTRL_CODE_MAX_SIZE} B"
        )
    magic, abi_ver = struct.unpack_from("<II", code, 0)
    if magic != ECU_CTRL_MAGIC or abi_ver != ECU_CTRL_ABI_VERSION:
        raise ValueError(
            f"ECU Control header mismatch: magic=0x{magic:08x}, abi=0x{abi_ver:08x}"
        )
    out_path.write_bytes(code)
    code_tmp.unlink(missing_ok=True)
    return {
        "va": ECU_CTRL_VA,
        "code_size": len(code),
        "code_headroom": ECU_CTRL_CODE_MAX_SIZE - len(code),
        "state_va": ECU_CTRL_STATE_VA,
        "bss_end_va": ECU_CTRL_BSS_END_VA,
        "sha256": hashlib.sha256(code).hexdigest(),
        "out_path": str(out_path),
    }


def load_ecu_control_blob(bin_path: Path = DEFAULT_ECU_CTRL_BIN) -> bytes:
    blob = bin_path.read_bytes()
    if len(blob) < 32 or len(blob) > ECU_CTRL_CODE_MAX_SIZE:
        raise ValueError(f"ECU Control binary size out of bounds: {len(blob)}")
    parse_ecu_control_header(blob)
    return blob


def parse_ecu_control_header(blob: bytes) -> dict[str, int]:
    fields = struct.unpack_from("<8I", blob, 0)
    if fields[0] != ECU_CTRL_MAGIC or fields[1] != ECU_CTRL_ABI_VERSION:
        raise ValueError(
            f"ECU Control header mismatch: magic=0x{fields[0]:08x}, abi=0x{fields[1]:08x}"
        )
    return {
        "magic": fields[0],
        "abi_ver": fields[1],
        "install": fields[2],
        "restore": fields[3],
        "tick": fields[4],
        "ctrl": fields[5],
        "state_va": fields[6],
        "flags": fields[7],
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="Assemble V36 ECU Control module")
    parser.add_argument("--assemble", action="store_true", help="Assemble SH-4 source")
    parser.add_argument("--asm", type=Path, default=DEFAULT_ECU_CTRL_ASM)
    parser.add_argument("--out", type=Path, default=DEFAULT_ECU_CTRL_BIN)
    args = parser.parse_args()
    if args.assemble:
        info = assemble_ecu_control(args.asm, args.out)
        print(
            f"Assembled ECU Control: code={info['code_size']} B "
            f"(headroom={info['code_headroom']} B), "
            f"va=0x{info['va']:08x}, state=0x{info['state_va']:08x}, "
            f"sha256={info['sha256']}"
        )
        return 0
    blob = load_ecu_control_blob(args.out)
    hdr = parse_ecu_control_header(blob)
    print(
        f"ECU Control OK: {len(blob)} B, entries={ {k: hex(v) for k, v in hdr.items()} }"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
