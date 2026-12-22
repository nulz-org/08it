"""Build and QEMU-verify the MFM1-v6 unified custom MFD runtime module."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys

if __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from tools._app_mfd_v6_config_module.constants import (
    DEFAULT_CUSTOM_TOML,
    DEFAULT_STAGE1_MFD1,
    DEFAULT_V6_ASM,
    DEFAULT_V6_CODE_BIN,
    EXPECTED_V6_CODE_SHA256,
    INPUT_VALUE_TABLE_VA,
    ROOT,
    V6_CALLBACK_ENTRY_IN_CODE,
    V6_CODE_MAX_SIZE,
    V6_CODE_SIZE,
    V6_CONFIG_USB_PATH,
    V6_DIAL_FMT_VA,
    V6_EVENT_ENTRY_IN_CODE,
    V6_EXT_INPUT_PTR_VA,
    V6_HDD_CFG_PATH,
    V6_HDD_LAY_PATH,
    V6_HEAP_BUF_SZ_VA,
    V6_OWNER_BASE_VA,
    V6_RT_BASE_VA,
    V6_S2_FLAG_VA,
    V6_TOML_OVERRIDE_VA,
    V6_UNDO_CNT_VA,
    V6_USB_BIN_PATH,
    V6_USB_TOML_PATH,
    assemble_v6_mfdm,
    build_v6_mfdm,
    sha256_bytes,
)
from tools._app_mfd_v6_config_module.hooks import _V6AbiHooks
from tools._app_mfd_v6_config_module.verify_security import verify_v6_module_qemu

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
    "_V6AbiHooks",
    "assemble_v6_mfdm",
    "build_v6_mfdm",
    "main",
    "sha256_bytes",
    "verify_v6_module_qemu",
]


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--assemble", action="store_true", help="Assemble MFDM SH-4 code"
    )
    args = parser.parse_args(argv)
    if args.assemble:
        print(json.dumps(assemble_v6_mfdm(), indent=2))
        return 0
    parser.error("--assemble is required")
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
