"""Universal MFD UI Platform (MFD_UI) builder for 08IT R35 GT-R MFD (ABI v2.0)."""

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

MFD_UI_MAGIC = int(ABI["plugins"]["mfd_ui"]["magic"])  # "MFUI"
MFD_UI_ABI_VERSION = int(ABI["abi_version"])
MFD_UI_VA = int(ABI["slots"]["mfd_ui_code"]["start_va"])
MFD_UI_CODE_MAX_SIZE = int(ABI["slots"]["mfd_ui_code"]["size"])
MFD_UI_STATE_VA = int(ABI["slots"]["mfd_ui_state"]["start_va"])
MFD_UI_STATE_SIZE = int(ABI["slots"]["mfd_ui_state"]["size"])
EXPECTED_MFD_UI_SHA256 = (
    "df52f2b85d1c647290cae415acb851ba79b19892f44cfdd7eb6b46f7934c981b"
)

DEFAULT_MFD_UI_ASM = ROOT / "patches" / "app-mfd-ui.s"
DEFAULT_MFD_UI_BIN = ROOT / "work" / "ghidra-exports" / "mfd-ui" / "app-mfd-ui.bin"


def parse_mfd_ui_header(blob: bytes) -> dict[str, int]:
    if len(blob) < 32:
        raise ValueError(f"MFD_UI blob too short: {len(blob)}")
    magic, abi_ver, install_va, restore_va, tick_va, ctrl_va, state_va, flags = (
        struct.unpack_from("<8I", blob, 0)
    )
    if magic != MFD_UI_MAGIC or abi_ver != MFD_UI_ABI_VERSION:
        raise ValueError(f"Invalid MFD_UI header: magic={magic:#x}, abi={abi_ver:#x}")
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


def assemble_mfd_ui(
    asm_path: Path = DEFAULT_MFD_UI_ASM,
    out_path: Path = DEFAULT_MFD_UI_BIN,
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
        f"0x{MFD_UI_VA:08x}",
        f"0x{MFD_UI_VA + MFD_UI_CODE_MAX_SIZE:08x}",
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
    if len(code) > MFD_UI_CODE_MAX_SIZE:
        raise ValueError(
            f"MFD_UI code ({len(code)} B) exceeds {MFD_UI_CODE_MAX_SIZE} B"
        )
    magic, abi_ver = struct.unpack_from("<II", code, 0)
    if magic != MFD_UI_MAGIC or abi_ver != MFD_UI_ABI_VERSION:
        raise ValueError(f"MFD_UI header mismatch: magic={magic:#x}, abi={abi_ver:#x}")
    out_path.write_bytes(code)
    return {
        "out_path": str(out_path),
        "va": f"0x{MFD_UI_VA:08x}",
        "state_va": f"0x{MFD_UI_STATE_VA:08x}",
        "code_bytes": len(code),
        "headroom_bytes": MFD_UI_CODE_MAX_SIZE - len(code),
        "sha256": hashlib.sha256(code).hexdigest(),
    }


def load_mfd_ui_blob(path: Path = DEFAULT_MFD_UI_BIN) -> bytes:
    blob = path.read_bytes()
    if len(blob) < 32 or len(blob) > MFD_UI_CODE_MAX_SIZE:
        raise ValueError(f"Invalid MFD_UI blob size: {len(blob)}")
    magic, abi_ver = struct.unpack_from("<II", blob, 0)
    if magic != MFD_UI_MAGIC or abi_ver != MFD_UI_ABI_VERSION:
        raise ValueError(f"Invalid MFD_UI header: magic={magic:#x}, abi={abi_ver:#x}")
    return blob


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--assemble", action="store_true", help="Assemble MFD_UI SH-4 binary"
    )
    args = parser.parse_args(argv)
    if args.assemble:
        print(json.dumps(assemble_mfd_ui(), indent=2))
        return 0
    parser.error("--assemble is required")
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
