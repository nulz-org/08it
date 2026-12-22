"""Constants, container builder, and Ghidra assembler driver for MFDM-v6."""

from __future__ import annotations

import hashlib
from pathlib import Path
import subprocess

from tools.app_mfd_stage1 import DEFAULT_STAGE1_MFD1, build_dynamic_module
from tools.mfd_abi import ABI
from tools.qemu_sh4_execution import MODULE_BASE

ROOT = Path(__file__).resolve().parents[2]
DEFAULT_V6_ASM = Path("patches/app-mfd-v6-config-module.s")
DEFAULT_V6_CODE_BIN = Path(
    "work/ghidra-exports/v6-config-module/app-mfd-v6-config-module.bin"
)
DEFAULT_CUSTOM_TOML = Path("configs/custom-mfd.toml")

V6_CODE_MAX_SIZE = int(ABI["slots"]["mfdm_embedded"]["size"]) - 136
V6_CODE_SIZE = 18360
EXPECTED_V6_CODE_SHA256 = (
    "21ba7a10ee3a8520ca911f90f78f36bdd6567cd7feb5875324774dac1a89c544"
)
V6_EVENT_ENTRY_IN_CODE = 0x0000
V6_CALLBACK_ENTRY_IN_CODE = 0x0180
V6_CONFIG_USB_PATH = "/x/MFD/config.bin"
V6_USB_TOML_PATH = "/x/MFD/config.toml"
V6_USB_BIN_PATH = "/x/MFD/config.bin"
V6_HDD_CFG_PATH = "/dev4/USER/MFD/MTR/MFDCFG.bin"
V6_HDD_LAY_PATH = "/dev4/USER/MFD/MTR/MFDLAY.dat"
V6_TOML_OVERRIDE_VA = 0x0ECCDAE8

V6_DIAL_FMT_VA = 0x0ECCDB20
V6_HEAP_BUF_SZ_VA = 0x0ECCDB1C
V6_EXT_INPUT_PTR_VA = 0x0ECCDB18
V6_S2_FLAG_VA = 0x0ECCDB14
V6_RT_BASE_VA = 0x0ECCD630
V6_UNDO_CNT_VA = 0x0ECCDB0C
V6_OWNER_BASE_VA = 0x0ECCDB10
INPUT_VALUE_TABLE_VA = 0x0A1709E0

__all__ = [
    "DEFAULT_CUSTOM_TOML",
    "DEFAULT_STAGE1_MFD1",
    "DEFAULT_V6_ASM",
    "DEFAULT_V6_CODE_BIN",
    "EXPECTED_V6_CODE_SHA256",
    "INPUT_VALUE_TABLE_VA",
    "ROOT",
    "V6_CALLBACK_ENTRY_IN_CODE",
    "V6_CODE_MAX_SIZE",
    "V6_CODE_SIZE",
    "V6_CONFIG_USB_PATH",
    "V6_DIAL_FMT_VA",
    "V6_EVENT_ENTRY_IN_CODE",
    "V6_EXT_INPUT_PTR_VA",
    "V6_HDD_CFG_PATH",
    "V6_HDD_LAY_PATH",
    "V6_HEAP_BUF_SZ_VA",
    "V6_OWNER_BASE_VA",
    "V6_RT_BASE_VA",
    "V6_S2_FLAG_VA",
    "V6_TOML_OVERRIDE_VA",
    "V6_UNDO_CNT_VA",
    "V6_USB_BIN_PATH",
    "V6_USB_TOML_PATH",
    "assemble_v6_mfdm",
    "build_v6_mfdm",
    "sha256_bytes",
]


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def build_v6_mfdm(
    can_ids: tuple[int, ...],
    code_path: Path = DEFAULT_V6_CODE_BIN,
) -> bytes:
    """Wrap assembled PIC SH-4 MFDM-v6 code in an immutable MFM1 container."""
    code = code_path.read_bytes()
    if len(code) == 0 or len(code) % 4 != 0 or len(code) > V6_CODE_MAX_SIZE:
        raise ValueError(
            f"MFDM code size {len(code)} must be 4-byte aligned and in (0, {V6_CODE_MAX_SIZE}]"
        )
    build_id = 0x56360000 | int.from_bytes(hashlib.sha256(code).digest()[:2], "little")
    return build_dynamic_module(
        code,
        can_ids,
        event_entry_in_code=V6_EVENT_ENTRY_IN_CODE,
        callback_entry_in_code=V6_CALLBACK_ENTRY_IN_CODE,
        build_id=build_id,
        min_can_slots=17,
    )


def assemble_v6_mfdm(
    asm_path: Path = DEFAULT_V6_ASM,
    out_path: Path = DEFAULT_V6_CODE_BIN,
) -> dict[str, object]:
    asm_full = asm_path if asm_path.is_absolute() else ROOT / asm_path
    out_full = out_path if out_path.is_absolute() else ROOT / out_path
    out_full.parent.mkdir(parents=True, exist_ok=True)
    raw_path = out_full.with_suffix(".raw.bin")
    lst_path = out_full.with_suffix(".lst")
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
        str(asm_full),
        str(raw_path),
        f"0x{MODULE_BASE:08x}",
        f"0x{MODULE_BASE + V6_CODE_MAX_SIZE:08x}",
        "0000",
        str(lst_path),
    ]
    res = subprocess.run(cmd, cwd=ROOT, capture_output=True, text=True, check=False)  # noqa: S603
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
    if len(code) > V6_CODE_MAX_SIZE:
        raise ValueError(f"MFDM code ({len(code)} B) exceeds {V6_CODE_MAX_SIZE} B")
    out_full.write_bytes(code)
    return {
        "out_path": str(out_full),
        "code_bytes": len(code),
        "headroom_bytes": V6_CODE_MAX_SIZE - len(code),
        "sha256": sha256_bytes(code),
    }
