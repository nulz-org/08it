"""Declarative SH-4 module manifest, constants, and status inspection."""

from __future__ import annotations

from dataclasses import dataclass
import hashlib
from pathlib import Path
from typing import Any
import zlib

from tools._bench_dump.session import (
    DEFAULT_UNIVERSAL_DUMPER_ASM,
    DEFAULT_UNIVERSAL_DUMPER_BIN,
    DEFAULT_UNIVERSAL_DUMPER_MAX_SIZE,
    DEFAULT_UNIVERSAL_MINILOADER_ASM,
    DEFAULT_UNIVERSAL_MINILOADER_BIN,
    DEFAULT_UNIVERSAL_MINILOADER_MAX_SIZE,
)
from tools._bench_serial_flash.protocol import (
    DEFAULT_MINILOADER_ASM,
    DEFAULT_MINILOADER_BIN,
    DEFAULT_MINILOADER_MAX_SIZE,
    DEFAULT_STAGER_ASM,
    DEFAULT_STAGER_BIN,
    DEFAULT_STAGER_MAX_SIZE,
)
from tools.app_carplay_streamer import (
    CARPLAY_CODE_MAX_SIZE,
    CARPLAY_VA,
)
from tools.app_carplay_streamer import DEFAULT_CARPLAY_BIN as CARPLAY_DEFAULT_BIN
from tools.app_carplay_streamer import SOURCE_PATH as CARPLAY_SOURCE_PATH
from tools.app_mfd_ecu_control import (
    DEFAULT_ECU_CTRL_ASM,
    DEFAULT_ECU_CTRL_BIN,
    ECU_CTRL_CODE_MAX_SIZE,
    ECU_CTRL_VA,
)
from tools.app_mfd_monitor import (
    DEFAULT_MFD_MON_ASM,
    DEFAULT_MFD_MON_BIN,
    MFD_MON_CODE_MAX_SIZE,
    MFD_MON_VA,
)
from tools.app_mfd_persistent_bundle import (
    DEFAULT_AUTOLOAD_BIN,
    EMBEDDED_CODE_SIZE,
    EMBEDDED_CODE_VA,
)
from tools.app_mfd_phase_c import (
    DEFAULT_PHASE_C_ASM,
    DEFAULT_PHASE_C_BIN,
    PHASE_C_CODE_MAX_SIZE,
    PHASE_C_VA,
)
from tools.app_mfd_ram_module import (
    CODE_CAVE_ADDRESS,
    CODE_CAVE_END_EXCLUSIVE,
    STAGE0_SOURCE_LOGICAL_PATH,
)
from tools.app_mfd_stage1 import (
    DEFAULT_STAGE1_MFD1,
    STAGE1_ENTRY_ADDRESS,
    STAGE1_PAYLOAD_END_EXCLUSIVE,
    STAGE1_SOURCE_LOGICAL_PATH,
)
from tools.app_mfd_toml_compiler import (
    DEFAULT_TOML_COMPILER_BIN,
    TOML_COMPILER_CAVE_END,
    TOML_COMPILER_VA,
)
from tools.app_mfd_ui import (
    DEFAULT_MFD_UI_ASM,
    DEFAULT_MFD_UI_BIN,
    MFD_UI_CODE_MAX_SIZE,
    MFD_UI_VA,
)
from tools.app_mfd_v6_config_module import (
    DEFAULT_V6_ASM,
    DEFAULT_V6_CODE_BIN,
    V6_CODE_MAX_SIZE,
)
from tools.qemu_sh4_execution import MODULE_BASE

ROOT = Path(__file__).resolve().parents[2]

GHIDRA_PROJECT_DIR = Path("work/ghidra-projects")
GHIDRA_PROJECT_NAME = "v36mfd-app"
GHIDRA_PROGRAM_NAME = "APP.BIN"
GHIDRA_SYNTHETIC_PROJECT_NAME = "v36mfd-sh4-asm"
GHIDRA_SYNTHETIC_PROGRAM_NAME = "SH4_ASM.BIN"
GHIDRA_HEADLESS_SCRIPT = Path("tools/ghidra/headless-analyze.sh")
GHIDRA_SCRIPTS_DIR = Path("tools/ghidra")

BLOBS_MANIFEST_NAME = "MANIFEST.json"
BLOBS_MANIFEST_SCHEMA_VERSION = 1

DEFAULT_STAGE0_BIN = Path(
    "work/ghidra-exports/ram-module/app-mfd-ram-module-stage0-publish-after-init.bin"
)
DEFAULT_STAGE1_BIN = Path("work/ghidra-exports/stage1/app-mfd-stage1-v5.bin")
DEFAULT_BUILD_OUTPUT = Path("work/out")


class BuildError(RuntimeError):
    """Raised when assembly, blob verification, packaging, or firmware build fails."""


@dataclass(frozen=True)
class Sh4ModuleSpec:
    """Declarative specification for one Ghidra-assembled SH-4 binary module."""

    id: str
    source: Path
    origin_va: int
    end_va: int
    fill_pattern: str
    output_path: Path
    trim_mode: str  # "fixed" | "trim_zero_u32" | "used_align4"
    description: str
    optional: bool = False

    @property
    def max_size(self) -> int:
        return self.end_va - self.origin_va

    @property
    def listing_path(self) -> Path:
        return self.output_path.with_suffix(".lst")

    @property
    def archive_name(self) -> str:
        return self.output_path.name


def rel_to_root(path: Path) -> Path:
    return path.relative_to(ROOT) if path.is_absolute() else path


# Position-independent RAM CAN mailbox feeder for demo GIF capture (declared here
# to avoid circular imports with tools/_bench_demo_gif/feeder.py).
DEFAULT_CAN_FEEDER_ASM = ROOT / "patches" / "bench-can-feeder.s"
DEFAULT_CAN_FEEDER_BIN = (
    ROOT / "work" / "ghidra-exports" / "demo-gif" / "bench-can-feeder.bin"
)
CAN_FEEDER_MAX_SIZE = 512


SH4_MODULES: tuple[Sh4ModuleSpec, ...] = (
    Sh4ModuleSpec(
        id="stage0",
        source=Path(STAGE0_SOURCE_LOGICAL_PATH),
        origin_va=CODE_CAVE_ADDRESS,
        end_va=CODE_CAVE_END_EXCLUSIVE,
        fill_pattern="0900",
        output_path=DEFAULT_STAGE0_BIN,
        trim_mode="fixed",
        description="Stage-0 code-cave hook wrappers and /x/MFD1 loader",
    ),
    Sh4ModuleSpec(
        id="stage1",
        source=Path(STAGE1_SOURCE_LOGICAL_PATH),
        origin_va=STAGE1_ENTRY_ADDRESS,
        end_va=STAGE1_PAYLOAD_END_EXCLUSIVE,
        fill_pattern="0900",
        output_path=DEFAULT_STAGE1_BIN,
        trim_mode="fixed",
        description="Stage-1 persistent MFD core (wrapped into MFD1 container)",
    ),
    Sh4ModuleSpec(
        id="autoload",
        source=Path("patches/app-mfd-embedded-autoload.s"),
        origin_va=EMBEDDED_CODE_VA,
        end_va=EMBEDDED_CODE_VA + EMBEDDED_CODE_SIZE,
        fill_pattern="0000",
        output_path=rel_to_root(DEFAULT_AUTOLOAD_BIN),
        trim_mode="fixed",
        description="Cold-boot embedded autoload, USB PLD/eject hooks, and dial formatter",
    ),
    Sh4ModuleSpec(
        id="mfdm_v6",
        source=rel_to_root(DEFAULT_V6_ASM),
        origin_va=MODULE_BASE,
        end_va=MODULE_BASE + V6_CODE_MAX_SIZE,
        fill_pattern="0000",
        output_path=rel_to_root(DEFAULT_V6_CODE_BIN),
        trim_mode="trim_zero_u32",
        description="MFDM-v6 position-independent custom MFD runtime (CAN/layout/graphs)",
    ),
    Sh4ModuleSpec(
        id="toml_compiler",
        source=Path("patches/app-mfd-toml-compiler.s"),
        origin_va=TOML_COMPILER_VA,
        end_va=TOML_COMPILER_CAVE_END,
        fill_pattern="0000",
        output_path=rel_to_root(DEFAULT_TOML_COMPILER_BIN),
        trim_mode="trim_zero_u32",
        description="On-device SH-4 TOML parser and MFDC v3 overlay compiler",
    ),
    Sh4ModuleSpec(
        id="mfd_ui",
        source=rel_to_root(DEFAULT_MFD_UI_ASM),
        origin_va=MFD_UI_VA,
        end_va=MFD_UI_VA + MFD_UI_CODE_MAX_SIZE,
        fill_pattern="0000",
        output_path=rel_to_root(DEFAULT_MFD_UI_BIN),
        trim_mode="trim_zero_u32",
        description="MFD_UI companion plugin (Settings screen, banks, picker UI)",
    ),
    Sh4ModuleSpec(
        id="mfd_log",
        source=rel_to_root(DEFAULT_PHASE_C_ASM),
        origin_va=PHASE_C_VA,
        end_va=PHASE_C_VA + PHASE_C_CODE_MAX_SIZE,
        fill_pattern="0000",
        output_path=rel_to_root(DEFAULT_PHASE_C_BIN),
        trim_mode="trim_zero_u32",
        description="MFD_LOG companion plugin (50 Hz MLVLG v2 datalogger and accel timer)",
    ),
    Sh4ModuleSpec(
        id="ecu_ctrl",
        source=rel_to_root(DEFAULT_ECU_CTRL_ASM),
        origin_va=ECU_CTRL_VA,
        end_va=ECU_CTRL_VA + ECU_CTRL_CODE_MAX_SIZE,
        fill_pattern="0000",
        output_path=rel_to_root(DEFAULT_ECU_CTRL_BIN),
        trim_mode="trim_zero_u32",
        description="ECU_CTRL companion plugin (0x6FF TX / 0x6F8 ACK interactive widgets)",
    ),
    Sh4ModuleSpec(
        id="mfd_mon",
        source=rel_to_root(DEFAULT_MFD_MON_ASM),
        origin_va=MFD_MON_VA,
        end_va=MFD_MON_VA + MFD_MON_CODE_MAX_SIZE,
        fill_pattern="0000",
        output_path=rel_to_root(DEFAULT_MFD_MON_BIN),
        trim_mode="trim_zero_u32",
        description="MFD_MON companion plugin (tabular views, warnings, peak hold)",
    ),
    Sh4ModuleSpec(
        id="carplay_streamer",
        source=rel_to_root(CARPLAY_SOURCE_PATH),
        origin_va=CARPLAY_VA,
        end_va=CARPLAY_VA + CARPLAY_CODE_MAX_SIZE,
        fill_pattern="0000",
        output_path=rel_to_root(CARPLAY_DEFAULT_BIN),
        trim_mode="trim_zero_u32",
        description="CARPLAY companion plugin (CP08 v1 USB 2.0 HS Bulk streamer, ABI v2.0)",
    ),
    Sh4ModuleSpec(
        id="serial_flasher",
        source=rel_to_root(DEFAULT_STAGER_ASM),
        origin_va=0x00000000,
        end_va=DEFAULT_STAGER_MAX_SIZE,
        fill_pattern="0000",
        output_path=rel_to_root(DEFAULT_STAGER_BIN),
        trim_mode="used_align4",
        description="SFL1 position-independent USB CDC APP.BIN serial flasher stager",
    ),
    Sh4ModuleSpec(
        id="serial_miniloader",
        source=rel_to_root(DEFAULT_MINILOADER_ASM),
        origin_va=0x00000000,
        end_va=DEFAULT_MINILOADER_MAX_SIZE,
        fill_pattern="0000",
        output_path=rel_to_root(DEFAULT_MINILOADER_BIN),
        trim_mode="used_align4",
        description="MRL1 raw-binary RAM micro-loader for fast SFL1 staging",
    ),
    Sh4ModuleSpec(
        id="universal_dumper",
        source=rel_to_root(DEFAULT_UNIVERSAL_DUMPER_ASM),
        origin_va=0x00000000,
        end_va=DEFAULT_UNIVERSAL_DUMPER_MAX_SIZE,
        fill_pattern="0000",
        output_path=rel_to_root(DEFAULT_UNIVERSAL_DUMPER_BIN),
        trim_mode="used_align4",
        description="URD1 target-independent read-only USB CDC APP.BIN/NOR dumper",
    ),
    Sh4ModuleSpec(
        id="universal_miniloader",
        source=rel_to_root(DEFAULT_UNIVERSAL_MINILOADER_ASM),
        origin_va=0x00000000,
        end_va=DEFAULT_UNIVERSAL_MINILOADER_MAX_SIZE,
        fill_pattern="0000",
        output_path=rel_to_root(DEFAULT_UNIVERSAL_MINILOADER_BIN),
        trim_mode="used_align4",
        description="UMRL target-independent raw-binary micro-loader with inline CRC-32",
    ),
    Sh4ModuleSpec(
        id="bench_can_feeder",
        source=rel_to_root(DEFAULT_CAN_FEEDER_ASM),
        origin_va=0x00000000,
        end_va=CAN_FEEDER_MAX_SIZE,
        fill_pattern="0000",
        output_path=rel_to_root(DEFAULT_CAN_FEEDER_BIN),
        trim_mode="used_align4",
        description="DFED position-independent RAM CAN mailbox feeder for demo GIF capture",
    ),
)

CARPLAY_MODULE = next(spec for spec in SH4_MODULES if spec.id == "carplay_streamer")

# Module IDs required to build persistent APP0001 (stage0 is verified from refs/).
BUILD_REQUIRED_IDS: tuple[str, ...] = (
    "autoload",
    "mfdm_v6",
    "toml_compiler",
    "mfd_ui",
    "mfd_log",
    "ecu_ctrl",
    "mfd_mon",
    "carplay_streamer",
)
FLASHER_REQUIRED_IDS: tuple[str, ...] = ("serial_flasher", "serial_miniloader")
DUMPER_REQUIRED_IDS: tuple[str, ...] = ("universal_dumper", "universal_miniloader")


def iter_modules(*, include_carplay: bool = False) -> tuple[Sh4ModuleSpec, ...]:
    """Return active SH-4 module specs (carplay_streamer is now a core Layer 2 plugin)."""
    _ = include_carplay
    return SH4_MODULES


def module_by_id(module_id: str, *, include_carplay: bool = True) -> Sh4ModuleSpec:
    for spec in iter_modules(include_carplay=include_carplay):
        if spec.id == module_id:
            return spec
    raise KeyError(f"Unknown SH-4 module id: {module_id!r}")


def resolve_default_config_toml(root: Path = ROOT) -> Path:
    """Resolve the default MFD TOML config (configs/custom-mfd.toml)."""
    return root / "configs/custom-mfd.toml"


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def crc32_u32(data: bytes) -> int:
    return zlib.crc32(data) & 0xFFFFFFFF


def list_modules_manifest(
    *,
    include_carplay: bool = False,
    root: Path = ROOT,
) -> dict[str, Any]:
    """Build a JSON-serializable manifest of all SH-4 modules and local build state."""
    modules_out: list[dict[str, Any]] = []
    for spec in iter_modules(include_carplay=include_carplay):
        src_path = root / spec.source
        out_path = root / spec.output_path
        exists = out_path.is_file()
        stale = False
        size_bytes: int | None = None
        if exists:
            size_bytes = out_path.stat().st_size
            if src_path.is_file():
                stale = src_path.stat().st_mtime > out_path.stat().st_mtime
        modules_out.append(
            {
                "id": spec.id,
                "source": str(spec.source),
                "source_exists": src_path.is_file(),
                "origin_va": f"0x{spec.origin_va:08x}",
                "end_va": f"0x{spec.end_va:08x}",
                "max_size_bytes": spec.max_size,
                "fill_pattern": spec.fill_pattern,
                "trim_mode": spec.trim_mode,
                "output_path": str(spec.output_path),
                "archive_name": spec.archive_name,
                "exists": exists,
                "stale": stale,
                "size_bytes": size_bytes,
                "optional": spec.optional,
                "description": spec.description,
            }
        )
    mfd1_path = root / DEFAULT_STAGE1_MFD1
    stage1_bin = root / DEFAULT_STAGE1_BIN
    mfd1_exists = mfd1_path.is_file()
    mfd1_stale = (
        mfd1_exists
        and stage1_bin.is_file()
        and stage1_bin.stat().st_mtime > mfd1_path.stat().st_mtime
    )
    default_cfg = resolve_default_config_toml(root)
    return {
        "module_count": len(modules_out),
        "default_config_toml": str(default_cfg.relative_to(root))
        if default_cfg.is_relative_to(root)
        else str(default_cfg),
        "mfd1_container": {
            "output_path": str(DEFAULT_STAGE1_MFD1),
            "archive_name": DEFAULT_STAGE1_MFD1.name,
            "exists": mfd1_exists,
            "stale": mfd1_stale,
            "size_bytes": mfd1_path.stat().st_size if mfd1_exists else None,
        },
        "modules": modules_out,
    }
