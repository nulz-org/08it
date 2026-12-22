"""Universal MFD Monitor Plugin (MFD_MON) builder for 08IT R35 GT-R MFD (ABI v2.0).

Implements Tabular Multi-Parameter Views (cid 60..63), TOML Threshold Warnings,
Peak Hold overlays, and atomic A/B persistence (MFDMON.A/B).
"""

from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import struct
import subprocess
import sys
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from tools.mfd_abi import ABI  # noqa: E402

MFD_MON_MAGIC = int(ABI["plugins"]["mfd_mon"]["magic"])  # "MMON"
MFD_MON_ABI_VERSION = int(ABI["abi_version"])
MFD_MON_VA = int(ABI["slots"]["mfd_mon_code"]["start_va"])
MFD_MON_CODE_MAX_SIZE = int(ABI["slots"]["mfd_mon_code"]["size"])
MFD_MON_STATE_VA = int(ABI["slots"]["mfd_mon_state"]["start_va"])
MFD_MON_STATE_SIZE = int(ABI["slots"]["mfd_mon_state"]["size"])
EXPECTED_MFD_MON_SHA256 = (
    "48d94ae7efba8d0b45985298b22718eea5f6b46348ac9d35e40d716ea54b0b81"
)

DEFAULT_MFD_MON_ASM = ROOT / "patches" / "app-mfd-monitor.s"
DEFAULT_MFD_MON_BIN = (
    ROOT / "work" / "ghidra-exports" / "mfd-mon" / "app-mfd-monitor.bin"
)


def parse_mfd_mon_header(blob: bytes) -> dict[str, int]:
    if len(blob) < 32:
        raise ValueError(f"MFD_MON blob too short: {len(blob)}")
    magic, abi_ver, install_va, restore_va, tick_va, ctrl_va, state_va, flags = (
        struct.unpack_from("<8I", blob, 0)
    )
    if magic != MFD_MON_MAGIC or abi_ver != MFD_MON_ABI_VERSION:
        raise ValueError(f"Invalid MFD_MON header: magic={magic:#x}, abi={abi_ver:#x}")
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


def assemble_mfd_mon(
    asm_path: Path = DEFAULT_MFD_MON_ASM,
    out_path: Path = DEFAULT_MFD_MON_BIN,
) -> dict[str, Any]:
    out_path.parent.mkdir(parents=True, exist_ok=True)
    raw_path = out_path.with_suffix(".raw.bin")
    lst_path = out_path.with_suffix(".lst")
    raw_path.unlink(missing_ok=True)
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
        str(raw_path),
        f"0x{MFD_MON_VA:08x}",
        f"0x{MFD_MON_VA + MFD_MON_CODE_MAX_SIZE:08x}",
        "0000",
        str(lst_path),
    ]
    res = subprocess.run(  # noqa: S603
        cmd, cwd=ROOT, capture_output=True, text=True, check=False
    )
    if res.returncode != 0 or not raw_path.exists():
        raise RuntimeError(
            f"AssembleSh4 failed (rc={res.returncode}):\n{res.stdout[-2000:]}\n{res.stderr[-2000:]}"
        )
    raw = raw_path.read_bytes()
    code_end = len(raw)
    while code_end > 64 and raw[code_end - 4 : code_end] == b"\x00\x00\x00\x00":
        code_end -= 4
    code_end = (code_end + 3) & ~3
    code = raw[:code_end]
    if len(code) > MFD_MON_CODE_MAX_SIZE:
        raise ValueError(
            f"MFD_MON code ({len(code)} B) exceeds {MFD_MON_CODE_MAX_SIZE} B"
        )
    magic, abi_ver = struct.unpack_from("<II", code, 0)
    if magic != MFD_MON_MAGIC or abi_ver != MFD_MON_ABI_VERSION:
        raise ValueError(f"MFD_MON header mismatch: magic={magic:#x}, abi={abi_ver:#x}")
    out_path.write_bytes(code)
    return {
        "out_path": str(out_path),
        "va": f"0x{MFD_MON_VA:08x}",
        "state_va": f"0x{MFD_MON_STATE_VA:08x}",
        "code_bytes": len(code),
        "headroom_bytes": MFD_MON_CODE_MAX_SIZE - len(code),
        "sha256": hashlib.sha256(code).hexdigest(),
    }


def load_mfd_mon_blob(path: Path = DEFAULT_MFD_MON_BIN) -> bytes:
    blob = path.read_bytes()
    if len(blob) < 32 or len(blob) > MFD_MON_CODE_MAX_SIZE:
        raise ValueError(f"Invalid MFD_MON blob size: {len(blob)}")
    magic, abi_ver = struct.unpack_from("<II", blob, 0)
    if magic != MFD_MON_MAGIC or abi_ver != MFD_MON_ABI_VERSION:
        raise ValueError(f"Invalid MFD_MON header: magic={magic:#x}, abi={abi_ver:#x}")
    return blob


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--assemble", action="store_true", help="Assemble MFD_MON SH-4 binary"
    )
    parser.add_argument("--out", type=Path, default=DEFAULT_MFD_MON_BIN)
    args = parser.parse_args(argv)
    if args.assemble:
        print(json.dumps(assemble_mfd_mon(out_path=args.out), indent=2))
        return 0
    blob = load_mfd_mon_blob(args.out)
    hdr = parse_mfd_mon_header(blob)
    print(
        json.dumps(
            {"size": len(blob), "sha256": hashlib.sha256(blob).hexdigest(), **hdr},
            indent=2,
        )
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
