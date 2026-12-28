"""Universal strictly read-only USB CDC dumper for any Nissan/Infiniti 08IT build.

Works on any unknown 08IT firmware (JDM X2J*, EU X1E*/X2E*/X3E*, GCC X1G*,
USDM X1U*/X2U*, etc.) without hardcoded X2J92044 function addresses or paths:

  1. Syncs the built-in `xanavi>` USB CDC console (`04A4:0083`) and reads the
     live APP.BIN header at `0x08002000` (`family`, `release`, section bounds)
     plus minimal VxWorks kernel primitives (`malloc`, `free`, `cacheLib`,
     `open`/`close`/`read`/`write`/`ioctl`/`lseek`) strictly via read-only `d`,
     verifying every candidate against masked SH-4 opcode signatures.
  2. Stages the tiny PIC SH-4 `UMRL` micro-loader and strictly read-only `URD1`
     dumper into an 8 KiB RAM allocation (zero write/unlink/rename opcodes in
     the binary), resolves `co`/`cf` (+ optional `taskDelay`) on-device via
     unique signature scan, and streams `/dev1/<FAMILY>/APP/APP.BIN` (or
     `APP.BAK` / NOR Flash `BOT`) with per-chunk IEEE CRC-32 and resume support.
  3. Saves a read-only backup + SHA-256 receipt (and optionally runs
     `tools/resolve_target.py` to generate a target symbol/layout report).
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from tools._bench_dump.discovery import (  # noqa: E402
    DiscoveredTarget,
    LiveAppHeader,
    UniversalDumpError,
    discover_target_primitives,
    discover_target_primitives_from_image,
    discover_target_primitives_with_reader,
    read_live_app_header,
)
from tools._bench_dump.qemu_verify import (  # noqa: E402
    verify_universal_dumper_in_qemu,
)
from tools._bench_dump.session import (  # noqa: E402
    BOT_NOR_BANK0_SIZE,
    BOT_NOR_BASE,
    DEFAULT_UNIVERSAL_DUMPER_ASM,
    DEFAULT_UNIVERSAL_DUMPER_BIN,
    DEFAULT_UNIVERSAL_DUMPER_MAX_SIZE,
    DEFAULT_UNIVERSAL_MINILOADER_ASM,
    DEFAULT_UNIVERSAL_MINILOADER_BIN,
    DEFAULT_UNIVERSAL_MINILOADER_MAX_SIZE,
    URD1_ALLOC_SIZE,
    URD1_MAGIC_U32,
    URD1_PROTO_VERSION,
    assemble_universal_dumper,
    exit_and_free_urd1,
    load_universal_dumper_blob,
    load_universal_miniloader_blob,
    pack_umrl_cfg,
    pack_urd1_param,
    run_universal_dump_session,
    stage_and_enter_urd1,
    urd1_session,
    validate_dump_session_options,
    write_universal_receipt,
)
from tools._bench_serial_flash.protocol import (  # noqa: E402
    DEFAULT_DUMP_CHUNK,
    MAX_READ_CHUNK,
    SerialFlashError,
)
from tools._resolve_target.signatures import ResolverError  # noqa: E402
from tools.app_console_serial_adapter import ConsoleResponseSessionError  # noqa: E402
from tools.build_firmware import (  # noqa: E402
    DUMPER_REQUIRED_IDS,
    BuildError,
    assemble_all,
    check_ghidra_available,
    resolved_blobs_context,
)
from tools.resolve_target import format_target_toml, resolve_app_image  # noqa: E402
from tools.serial_transport import (  # noqa: E402
    SerialTransportError,
    find_default_08it_device,
    open_serial_transport,
)

__all__ = [
    "BOT_NOR_BANK0_SIZE",
    "BOT_NOR_BASE",
    "DEFAULT_UNIVERSAL_DUMPER_ASM",
    "DEFAULT_UNIVERSAL_DUMPER_BIN",
    "DEFAULT_UNIVERSAL_DUMPER_MAX_SIZE",
    "DEFAULT_UNIVERSAL_MINILOADER_ASM",
    "DEFAULT_UNIVERSAL_MINILOADER_BIN",
    "DEFAULT_UNIVERSAL_MINILOADER_MAX_SIZE",
    "ROOT",
    "URD1_ALLOC_SIZE",
    "URD1_MAGIC_U32",
    "URD1_PROTO_VERSION",
    "DiscoveredTarget",
    "LiveAppHeader",
    "UniversalDumpError",
    "assemble_universal_dumper",
    "build_arg_parser",
    "discover_target_primitives",
    "discover_target_primitives_from_image",
    "discover_target_primitives_with_reader",
    "exit_and_free_urd1",
    "load_universal_dumper_blob",
    "load_universal_miniloader_blob",
    "main",
    "pack_umrl_cfg",
    "pack_urd1_param",
    "read_live_app_header",
    "run_universal_dump_session",
    "stage_and_enter_urd1",
    "urd1_session",
    "validate_dump_session_options",
    "verify_universal_dumper_in_qemu",
    "write_universal_receipt",
]


def build_arg_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        description=(
            "Universal strictly read-only USB CDC dumper for any 08IT firmware "
            "(auto-discovers family, paths, and VxWorks primitives via `d`)."
        )
    )
    p.add_argument(
        "--port",
        default=None,
        help="Serial device path (default: auto-detect VID:PID 04A4:0083)",
    )
    p.add_argument(
        "--blobs-dir",
        type=Path,
        default=None,
        help="Directory or prebuilt sh4-blobs.zip containing URD1/UMRL blobs (skips Ghidra)",
    )
    p.add_argument(
        "--output",
        type=Path,
        default=None,
        help="Explicit output file path (default: work/backups/<RELEASE>_APP_<crc32>.bin)",
    )
    p.add_argument(
        "--backup-dir",
        type=Path,
        default=ROOT / "work" / "backups",
        help="Directory for automatic backup output (default: work/backups)",
    )
    p.add_argument(
        "--chunk-size",
        type=int,
        default=DEFAULT_DUMP_CHUNK,
        help=f"Read chunk size in bytes (1..{MAX_READ_CHUNK}, default: {DEFAULT_DUMP_CHUNK})",
    )
    p.add_argument(
        "--probe-only",
        action="store_true",
        help="Discover target and probe APP.BIN/APP.BAK size and CRC-32 without downloading",
    )
    p.add_argument(
        "--dump-bak",
        action="store_true",
        help="Dump /dev1/<FAMILY>/APP/APP.BAK instead of APP.BIN",
    )
    p.add_argument(
        "--dump-bot",
        type=Path,
        default=None,
        help="Read-only dump of NOR Flash BOT Bank 0 (0xa0000000+0x180000) to the given path",
    )
    p.add_argument(
        "--dump-mem",
        type=Path,
        default=None,
        help="Read-only dump of an arbitrary address range (--mem-addr / --mem-size)",
    )
    p.add_argument(
        "--mem-addr",
        type=lambda s: int(s, 0),
        default=BOT_NOR_BASE,
        help=f"Start virtual address for --dump-mem (default: 0x{BOT_NOR_BASE:08x})",
    )
    p.add_argument(
        "--mem-size",
        type=lambda s: int(s, 0),
        default=BOT_NOR_BANK0_SIZE,
        help=f"Byte length for --dump-mem (default: 0x{BOT_NOR_BANK0_SIZE:06x})",
    )
    p.add_argument(
        "--resolve",
        action="store_true",
        help="Run tools/resolve_target.py on the dumped APP.BIN and save <backup>.target.toml",
    )
    p.add_argument(
        "--assemble",
        action="store_true",
        help="Assemble URD1 and UMRL SH-4 blobs via Ghidra and exit",
    )
    p.add_argument(
        "--verify-qemu",
        action="store_true",
        help="Run live QEMU SH7751R verification for UMRL and URD1 and exit",
    )
    return p


def load_cli_dumper_blobs(
    blobs_dir: Path | None,
    *,
    root: Path = ROOT,
) -> tuple[bytes, bytes]:
    """Load prebuilt URD1/UMRL blobs from --blobs-dir, work/, or Ghidra auto-assembly."""
    try:
        with resolved_blobs_context(blobs_dir, root=root) as blobs:
            missing = blobs.missing_ids(DUMPER_REQUIRED_IDS)
            if not missing:
                d_blob = load_universal_dumper_blob(
                    blobs.path_for("universal_dumper"), auto_assemble=False
                )
                m_blob = load_universal_miniloader_blob(
                    blobs.path_for("universal_miniloader"), auto_assemble=False
                )
                return d_blob, m_blob
    except BuildError as exc:
        raise UniversalDumpError(str(exc)) from exc

    if blobs_dir is not None:
        raise UniversalDumpError(
            f"Blobs source {blobs_dir} is missing required dumper blobs: {', '.join(missing)}. "
            "Download the latest sh4-blobs.zip from Releases."
        )

    ghidra_ok, _detail = check_ghidra_available(root)
    if ghidra_ok:
        assemble_all(
            module_ids=DUMPER_REQUIRED_IDS,
            synthetic_project=True,
            root=root,
        )
        with resolved_blobs_context(None, root=root) as blobs:
            return (
                load_universal_dumper_blob(
                    blobs.path_for("universal_dumper"), auto_assemble=False
                ),
                load_universal_miniloader_blob(
                    blobs.path_for("universal_miniloader"), auto_assemble=False
                ),
            )

    raise UniversalDumpError(
        "Missing prebuilt universal dumper blobs and Ghidra is not installed. "
        "Download sh4-blobs.zip from Releases and re-run with "
        "`--blobs-dir sh4-blobs.zip`, or install Ghidra 12.1.4 + JDK 21 and run "
        "`uv run python tools/build_firmware.py --assemble --synthetic-project`."
    )


def _attach_target_resolution(report: dict[str, Any]) -> None:
    backup_str = report.get("backup_path")
    if not isinstance(backup_str, str):
        return
    backup_path = Path(backup_str)
    try:
        doc = resolve_app_image(backup_path.read_bytes())
    except ResolverError as exc:
        print(
            f"[resolve] Skipped target map for {backup_path}: {exc}",
            file=sys.stderr,
        )
        report["target_resolution_error"] = str(exc)
        return
    toml_path = backup_path.with_suffix(".target.toml")
    toml_path.write_text(format_target_toml(doc), encoding="utf-8")
    st = doc["status"]
    print(
        f"[resolve] Wrote {toml_path}: sfl1={st['sfl1_resolved']}/{st['sfl1_total']}, "
        f"funcs={st['functions_resolved']}/{st['functions_total']}, "
        f"globals={st['globals_resolved']}/{st['globals_total']}, "
        f"layer2_struct_delta={st['layer2_struct_delta']}"
    )
    report["target_map_path"] = str(toml_path)
    report["target_status"] = st
    report["target_layout"] = doc["layout"]


def _validate_cli_args(args: argparse.Namespace) -> tuple[Path | None, int, int]:
    if args.dump_bot is not None and args.dump_mem is not None:
        raise UniversalDumpError("Cannot combine --dump-bot and --dump-mem")
    raw_mem_path = args.dump_bot if args.dump_bot is not None else args.dump_mem
    dump_mem_path = Path(raw_mem_path) if raw_mem_path is not None else None
    mem_addr = BOT_NOR_BASE if args.dump_bot is not None else int(args.mem_addr)
    mem_size = BOT_NOR_BANK0_SIZE if args.dump_bot is not None else int(args.mem_size)

    if dump_mem_path is not None:
        if args.resolve:
            raise UniversalDumpError(
                "Cannot combine --resolve with --dump-bot / --dump-mem"
            )
        if args.output is not None:
            raise UniversalDumpError(
                "Cannot combine --output with --dump-bot / --dump-mem"
            )
    elif args.probe_only:
        if args.resolve:
            raise UniversalDumpError("Cannot combine --probe-only with --resolve")
        if args.output is not None:
            raise UniversalDumpError("Cannot combine --probe-only with --output")

    validate_dump_session_options(
        chunk_size=args.chunk_size,
        dump_bak=args.dump_bak,
        probe_only=args.probe_only,
        dump_mem_path=dump_mem_path,
        mem_addr=mem_addr,
        mem_size=mem_size,
    )
    return dump_mem_path, mem_addr, mem_size


def main(argv: list[str] | None = None) -> int:
    args = build_arg_parser().parse_args(argv)
    try:
        if args.assemble:
            print(json.dumps(assemble_universal_dumper(), indent=2))
            return 0
        if args.verify_qemu:
            print(json.dumps(verify_universal_dumper_in_qemu(), indent=2))
            return 0

        dump_mem_path, mem_addr, mem_size = _validate_cli_args(args)
        dumper_blob, miniloader_blob = load_cli_dumper_blobs(args.blobs_dir)
        port = args.port or find_default_08it_device(UniversalDumpError)
        print(f"[open] {port} (universal read-only USB CDC dumper)")
        transport = open_serial_transport(port, error_cls=UniversalDumpError)
        try:
            report = run_universal_dump_session(
                transport,
                port=port,
                dumper_blob=dumper_blob,
                miniloader_blob=miniloader_blob,
                out_path=args.output,
                backup_dir=args.backup_dir,
                dump_bak=args.dump_bak,
                probe_only=args.probe_only,
                dump_mem_path=dump_mem_path,
                mem_addr=mem_addr,
                mem_size=mem_size,
                chunk_size=args.chunk_size,
            )
        finally:
            transport.close()

        if args.resolve and report.get("action") == "dumped":
            _attach_target_resolution(report)
    except (
        UniversalDumpError,
        SerialFlashError,
        SerialTransportError,
        ConsoleResponseSessionError,
        BuildError,
    ) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1

    print(json.dumps(report, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
