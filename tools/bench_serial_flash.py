"""Persistent serial APP.BIN flasher for the Nissan/Infiniti 08IT (X2J92044).

Stages a compact, position-independent SH-4 binary (SFL1) into an
OSM_Malloc RAM buffer over the USB CDC-ACM xanavi> console, verifies its RAM
CRC-32, synchronizes I-cache, and runs a CRC-32-framed binary session over
/tyCo/usb (raw mode) to:

  1. Probe /dev1/X2J/APP/APP.BIN (and APP.BAK) read-only for exact size & CRC-32.
  2. Stream either a compact delta patch (COPY_BASE from live APP.BIN + WRITE_DATA
     for changed spans) or a full image into /dev1/X2J/APP/APP.TMP.
  3. Close APP.TMP, re-read every byte fresh from HDD1, and verify BOTH full
     IEEE CRC-32 and the native 08IT end-around-carry trailing checksum (== 0).
  4. Atomically promote APP.TMP -> APP.BAK -> APP.BIN and synchronize APP.BAK
     using the stock PLD_Exe commit sequence with rollback on pre-commit failure.
  5. Restore /tyCo/usb OPT_TERMINAL (0x7f), free all heap buffers, and optionally
     trigger a clean normal reboot via `0x082bdd5c(0)` + `0x082be0e4()` (never
     `usbrb 0`, which sets SRAM `MapRenew` mode 2 / CONSULT-III USB Rewrite).
"""

from __future__ import annotations

import argparse
import contextlib
import json
from pathlib import Path
import shutil
import sys
import time

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from tools._bench_serial_flash.delta import (  # noqa: E402
    apply_delta_ops,
    build_delta_ops,
    build_full_write_ops,
    select_matching_base,
    summarize_ops,
    validate_target_app_image,
)
from tools._bench_serial_flash.delta import (  # noqa: E402
    make_valid_eac_image as _make_valid_eac_image,
)
from tools._bench_serial_flash.nor_verify import (  # noqa: E402
    DEFAULT_NOR_SECTOR_SIZE,
    NorVerificationPlan,
    dump_memory_region,
    load_nor_sector_crc_map,
    parse_nor_range_spec,
    plan_nor_verification_runs,
    resolve_nor_map_contiguous_range,
    validate_nor_sector_verification_args,
    verify_nor_map_runs,
)
from tools._bench_serial_flash.protocol import (  # noqa: E402
    CACHE_TEXT_UPDATE_VA,
    CMD_CLOSE_AND_VERIFY_TMP,
    CMD_COPY_BASE,
    CMD_OPEN_TMP,
    CMD_PROBE,
    CMD_PROMOTE,
    CMD_QUIT,
    CMD_READ_BASE,
    CMD_READ_MEM,
    CMD_READY,
    CMD_WRITE_DATA,
    CONSOLE_LOCK_CO_VA,
    CONSOLE_UNLOCK_CF_VA,
    CRC32_VA,
    DEFAULT_DUMP_CHUNK,
    DEFAULT_LAST_FLASHED_CACHE,
    DEFAULT_MINILOADER_ASM,
    DEFAULT_MINILOADER_BIN,
    DEFAULT_MINILOADER_MAX_SIZE,
    DEFAULT_STAGER_ASM,
    DEFAULT_STAGER_BIN,
    DEFAULT_STAGER_MAX_SIZE,
    DEFAULT_STOCK_BASE,
    DEFAULT_TARGET_IMAGE,
    DU_IS_PLANE_VIS_VA,
    DU_SET_DISP_DIM_VA,
    DU_SET_PLANE_POS_VA,
    DU_SET_PLANE_VIS_VA,
    DU_SET_PLANE_WIN_VA,
    ERR_ARG,
    ERR_CMD,
    ERR_CRC,
    ERR_LEN,
    EXPECTED_APP_SIZE,
    EXPECTED_MINILOADER_SHA256,
    EXPECTED_MINILOADER_SIZE,
    EXPECTED_STAGER_SHA256,
    EXPECTED_STAGER_SIZE,
    MAX_READ_CHUNK,
    MAX_WRITE_CHUNK,
    MINILOADER_OFFSET_IN_ALLOC,
    MINILOADER_READY_TOKEN,
    OSM_FREE_VA,
    OSM_MALLOC_VA,
    PROBE_TARGET_BAK,
    PROBE_TARGET_BIN,
    PROBE_TARGET_TMP,
    PROMOTE_COMMIT_MAGIC,
    PROTOCOL_VERSION,
    REQ_HDR_SIZE,
    RESP_SIZE,
    SFL1_MAGIC_BYTES,
    SFL1_MAGIC_U32,
    SFR1_MAGIC_BYTES,
    SFR1_MAGIC_U32,
    STATUS_NAMES,
    VX_CLOSE_VA,
    VX_IOCTL_VA,
    VX_LSEEK_VA,
    VX_OPEN_VA,
    VX_READ_VA,
    VX_RENAME_VA,
    VX_TASK_DELAY_VA,
    VX_UNLINK_VA,
    VX_WRITE_VA,
    XGL_SWAP_LAYER_POS_VA,
    CopyOp,
    DeltaOp,
    SerialFlashError,
    Sfl1Client,
    Sfr1Response,
    WriteOp,
    assemble_serial_flasher,
    crc32_u32,
    decode_response,
    encode_request,
    load_miniloader_blob,
    load_serial_flasher_blob,
    sha256_bytes,
    status_label,
)
from tools._bench_serial_flash.qemu_verify import (  # noqa: E402
    verify_serial_flasher_in_qemu,
)
from tools._bench_serial_flash.session import call_u32 as _call_u32  # noqa: E402
from tools._bench_serial_flash.session import (  # noqa: E402
    dump_base_app,
    execute_flash_session,
    exit_and_free_sfl1,
    find_default_device,
    stage_and_enter_sfl1,
)
from tools.app_console_serial_adapter import hex32  # noqa: E402
from tools.serial_transport import (  # noqa: E402
    SerialTransportError,
    open_serial_transport,
)

# Verified reboot primitives (never invoke MapRenew mode 2)
SRAM_SET_REBOOT_MODE_VA = 0x082BDD5C
SYS_REBOOT_VA = 0x082BE0E4

__all__ = [
    "CACHE_TEXT_UPDATE_VA",
    "CMD_CLOSE_AND_VERIFY_TMP",
    "CMD_COPY_BASE",
    "CMD_OPEN_TMP",
    "CMD_PROBE",
    "CMD_PROMOTE",
    "CMD_QUIT",
    "CMD_READY",
    "CMD_READ_BASE",
    "CMD_READ_MEM",
    "CMD_WRITE_DATA",
    "CONSOLE_LOCK_CO_VA",
    "CONSOLE_UNLOCK_CF_VA",
    "CRC32_VA",
    "DEFAULT_DUMP_CHUNK",
    "DEFAULT_LAST_FLASHED_CACHE",
    "DEFAULT_MINILOADER_ASM",
    "DEFAULT_MINILOADER_BIN",
    "DEFAULT_MINILOADER_MAX_SIZE",
    "DEFAULT_NOR_SECTOR_SIZE",
    "DEFAULT_STAGER_ASM",
    "DEFAULT_STAGER_BIN",
    "DEFAULT_STAGER_MAX_SIZE",
    "DEFAULT_STOCK_BASE",
    "DEFAULT_TARGET_IMAGE",
    "DU_IS_PLANE_VIS_VA",
    "DU_SET_DISP_DIM_VA",
    "DU_SET_PLANE_POS_VA",
    "DU_SET_PLANE_VIS_VA",
    "DU_SET_PLANE_WIN_VA",
    "ERR_ARG",
    "ERR_CMD",
    "ERR_CRC",
    "ERR_LEN",
    "EXPECTED_APP_SIZE",
    "EXPECTED_MINILOADER_SHA256",
    "EXPECTED_MINILOADER_SIZE",
    "EXPECTED_STAGER_SHA256",
    "EXPECTED_STAGER_SIZE",
    "MAX_READ_CHUNK",
    "MAX_WRITE_CHUNK",
    "MINILOADER_OFFSET_IN_ALLOC",
    "MINILOADER_READY_TOKEN",
    "OSM_FREE_VA",
    "OSM_MALLOC_VA",
    "PROBE_TARGET_BAK",
    "PROBE_TARGET_BIN",
    "PROBE_TARGET_TMP",
    "PROMOTE_COMMIT_MAGIC",
    "PROTOCOL_VERSION",
    "REQ_HDR_SIZE",
    "RESP_SIZE",
    "ROOT",
    "SFL1_MAGIC_BYTES",
    "SFL1_MAGIC_U32",
    "SFR1_MAGIC_BYTES",
    "SFR1_MAGIC_U32",
    "SRAM_SET_REBOOT_MODE_VA",
    "STATUS_NAMES",
    "SYS_REBOOT_VA",
    "VX_CLOSE_VA",
    "VX_IOCTL_VA",
    "VX_LSEEK_VA",
    "VX_OPEN_VA",
    "VX_READ_VA",
    "VX_RENAME_VA",
    "VX_TASK_DELAY_VA",
    "VX_UNLINK_VA",
    "VX_WRITE_VA",
    "XGL_SWAP_LAYER_POS_VA",
    "CopyOp",
    "DeltaOp",
    "NorVerificationPlan",
    "SerialFlashError",
    "Sfl1Client",
    "Sfr1Response",
    "WriteOp",
    "_call_u32",
    "_make_valid_eac_image",
    "apply_delta_ops",
    "assemble_serial_flasher",
    "build_arg_parser",
    "build_delta_ops",
    "build_full_write_ops",
    "crc32_u32",
    "decode_response",
    "dump_base_app",
    "dump_memory_region",
    "encode_request",
    "execute_flash_session",
    "exit_and_free_sfl1",
    "find_default_device",
    "hex32",
    "load_miniloader_blob",
    "load_nor_sector_crc_map",
    "load_serial_flasher_blob",
    "main",
    "parse_nor_range_spec",
    "plan_nor_verification_runs",
    "resolve_dump_mem_range",
    "resolve_nor_map_contiguous_range",
    "select_matching_base",
    "sha256_bytes",
    "stage_and_enter_sfl1",
    "status_label",
    "summarize_ops",
    "validate_nor_sector_verification_args",
    "validate_target_app_image",
    "verify_nor_map_runs",
    "verify_serial_flasher_in_qemu",
]


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Persistent APP.BIN serial flasher for 08IT (X2J92044) over USB CDC-ACM."
    )
    parser.add_argument(
        "image",
        nargs="?",
        type=Path,
        default=DEFAULT_TARGET_IMAGE,
        help=f"Target APP.BIN / APP0001 image to flash (default: {DEFAULT_TARGET_IMAGE})",
    )
    parser.add_argument(
        "--port", help="Serial device path (default: auto-detect 08IT USB CDC)"
    )
    parser.add_argument(
        "--base", type=Path, help="Explicit local base APP.BIN for delta mode"
    )
    parser.add_argument(
        "--blobs-dir",
        type=Path,
        default=None,
        help="Directory or prebuilt sh4-blobs.zip containing SFL1/MRL1 binaries (skips Ghidra)",
    )
    parser.add_argument(
        "--assemble",
        action="store_true",
        help="Assemble SH-4 stager via Ghidra and exit",
    )
    parser.add_argument(
        "--verify-qemu",
        action="store_true",
        help="Run live QEMU SH-4 verification and exit",
    )
    parser.add_argument(
        "--probe",
        action="store_true",
        help="Read-only probe of APP.BIN & APP.BAK on target",
    )
    parser.add_argument(
        "--dump-base",
        type=Path,
        default=None,
        help="Read-only download of live /dev1/X2J/APP/APP.BIN over USB CDC to the given path",
    )
    parser.add_argument(
        "--dump-chunk",
        type=int,
        default=DEFAULT_DUMP_CHUNK,
        help=f"Chunk size for --dump-base/--dump-mem in bytes (1..{MAX_READ_CHUNK}, default: {DEFAULT_DUMP_CHUNK})",
    )
    parser.add_argument(
        "--dump-mem",
        type=Path,
        default=None,
        help="Read-only download of raw target address space (e.g. NOR Flash) over USB CDC",
    )
    parser.add_argument(
        "--mem-addr",
        type=lambda s: int(s, 0),
        default=None,
        help="Start virtual address for --dump-mem / --verify-nor-map (default: map start for standalone --verify-nor-map, 0xa0000000 for --dump-mem)",
    )
    parser.add_argument(
        "--mem-size",
        type=lambda s: int(s, 0),
        default=None,
        help="Byte length for --dump-mem / --verify-nor-map (default: full contiguous map span for standalone --verify-nor-map, 0x180000 for --dump-mem)",
    )
    parser.add_argument(
        "--verify-nor-map",
        type=Path,
        default=None,
        help="JSON per-sector CRC-32 map (e.g. work/x2j-nor-crc32-map.json) to verify during --dump-mem or standalone",
    )
    parser.add_argument(
        "--skip-nor-range",
        action="append",
        default=[],
        metavar="ADDR:SIZE",
        help=(
            "Repeatable sector-aligned ADDR:SIZE range to exclude during standalone "
            "--verify-nor-map (e.g. 0xa0380000:0x40000 for rotating SRAM backup)"
        ),
    )
    parser.add_argument(
        "--stage-only",
        action="store_true",
        help="Write & verify APP.TMP without promoting",
    )
    parser.add_argument(
        "--full", action="store_true", help="Force full upload (skip delta mode)"
    )
    parser.add_argument(
        "--delta-only",
        action="store_true",
        help="Abort if no local base matches live APP.BIN",
    )
    parser.add_argument(
        "--force",
        action="store_true",
        help="Flash even if live APP.BIN already matches CRC-32",
    )
    parser.add_argument(
        "--allow-any-size",
        action="store_true",
        help="Allow image size != 35,443,668 bytes",
    )
    parser.add_argument(
        "--reboot",
        action="store_true",
        help="Trigger clean normal reboot (`0x082bdd5c(0)` + `0x082be0e4()`) after promote",
    )
    parser.add_argument(
        "--coalesce-gap",
        type=int,
        default=512,
        help="Max unchanged gap to coalesce in delta (default: 512)",
    )
    return parser


def _load_cli_blobs(blobs_dir: Path | None) -> tuple[bytes, bytes | None]:
    if blobs_dir is not None:
        from tools.build_firmware import resolved_blobs_context  # noqa: PLC0415

        with resolved_blobs_context(blobs_dir) as blobs:
            stager = load_serial_flasher_blob(
                blobs.path_for("serial_flasher"), auto_assemble=False
            )
            miniloader = load_miniloader_blob(
                blobs.path_for("serial_miniloader"), auto_assemble=False
            )
            return stager, miniloader
    return load_serial_flasher_blob(auto_assemble=True), None


def _run_probe(port: str, stager_blob: bytes, miniloader_blob: bytes | None) -> int:
    print(f"[open] {port} (read-only probe)")
    transport = open_serial_transport(port, error_cls=SerialFlashError)
    try:
        alloc_va, client, ready = stage_and_enter_sfl1(
            transport, stager_blob, miniloader_blob=miniloader_blob
        )
        print(
            f"[ready] SFL1 stager @ {hex32(alloc_va)} "
            f"(proto={hex32(ready.val0)}, max_chunk={ready.val1})"
        )
        bin_size, bin_crc = client.probe(PROBE_TARGET_BIN)
        print(f"  /dev1/X2J/APP/APP.BIN: {bin_size:,} B, CRC-32 {hex32(bin_crc)}")
        bak_resp = client.request(
            CMD_PROBE, PROBE_TARGET_BAK, 0, timeout_seconds=90.0, allow_error=True
        )
        if bak_resp.status == 0:
            print(
                f"  /dev1/X2J/APP/APP.BAK: {bak_resp.val0:,} B, CRC-32 {hex32(bak_resp.val1)}"
            )
        else:
            print(f"  /dev1/X2J/APP/APP.BAK: {status_label(bak_resp.status)}")
        rc = exit_and_free_sfl1(transport, client, alloc_va)
        print(f"[done] Clean exit (rc={rc}), RAM freed.")
    finally:
        transport.close()
    return 0


def _run_dump_base(
    port: str,
    args: argparse.Namespace,
    stager_blob: bytes,
    miniloader_blob: bytes | None,
) -> int:
    print(f"[open] {port} (read-only APP.BIN dump -> {args.dump_base})")
    transport = open_serial_transport(port, error_cls=SerialFlashError)
    try:
        alloc_va, client, ready = stage_and_enter_sfl1(
            transport, stager_blob, miniloader_blob=miniloader_blob
        )
        print(
            f"[ready] SFL1 stager @ {hex32(alloc_va)} "
            f"(proto={hex32(ready.val0)}, max_chunk={ready.val1})"
        )
        last_pct = -1

        def _prog(done: int, total: int) -> None:
            nonlocal last_pct
            pct = (done * 100) // total
            if pct >= last_pct + 5 or done == total:
                last_pct = pct
                print(f"  dump {pct:3d}% ({done:,}/{total:,} B)")

        report = dump_base_app(
            client,
            args.dump_base,
            chunk_size=args.dump_chunk,
            progress_cb=_prog,
        )
        rc = exit_and_free_sfl1(transport, client, alloc_va)
        print(f"[done] Clean exit (rc={rc}), RAM freed.")
        print(json.dumps(report, indent=2))
    finally:
        transport.close()
    return 0


def resolve_dump_mem_range(
    dump_mem: Path | None,
    mem_addr: int | None,
    mem_size: int | None,
    expected_crcs: dict[int, int] | None,
    *,
    sector_size: int = 0x10000,
) -> tuple[int, int]:
    """Resolve (start_va, total_size) for --dump-mem and standalone --verify-nor-map."""
    if (
        dump_mem is None
        and expected_crcs is not None
        and mem_addr is None
        and mem_size is None
    ):
        return resolve_nor_map_contiguous_range(expected_crcs, sector_size=sector_size)
    start = 0xA0000000 if mem_addr is None else mem_addr
    size = 0x00180000 if mem_size is None else mem_size
    return start, size


def _validate_skip_nor_flags(args: argparse.Namespace) -> list[str]:
    skip_specs = [str(spec) for spec in args.skip_nor_range]
    if skip_specs:
        if args.dump_mem is not None:
            raise SerialFlashError(
                "--skip-nor-range cannot be combined with --dump-mem"
            )
        if args.verify_nor_map is None:
            raise SerialFlashError("--skip-nor-range requires --verify-nor-map")
    return skip_specs


def _prepare_dump_mem_request(
    args: argparse.Namespace,
) -> tuple[int, int, dict[int, int] | None, NorVerificationPlan | None]:
    skip_specs = _validate_skip_nor_flags(args)
    expected_crcs = (
        load_nor_sector_crc_map(args.verify_nor_map)
        if args.verify_nor_map is not None
        else None
    )
    mem_addr, mem_size = resolve_dump_mem_range(
        args.dump_mem, args.mem_addr, args.mem_size, expected_crcs
    )
    if mem_size <= 0:
        raise SerialFlashError(f"--mem-size must be positive, got {mem_size}")
    if not (1 <= args.dump_chunk <= MAX_READ_CHUNK):
        raise SerialFlashError(
            f"--dump-chunk {args.dump_chunk} outside [1, {MAX_READ_CHUNK}]"
        )
    if skip_specs:
        if expected_crcs is None:
            raise SerialFlashError("--skip-nor-range requires --verify-nor-map")
        parsed_skips = [parse_nor_range_spec(spec) for spec in skip_specs]
        plan = plan_nor_verification_runs(
            mem_addr, mem_size, expected_crcs, parsed_skips
        )
        return mem_addr, mem_size, expected_crcs, plan
    validate_nor_sector_verification_args(
        mem_addr, mem_size, DEFAULT_NOR_SECTOR_SIZE, expected_crcs
    )
    return mem_addr, mem_size, expected_crcs, None


def _run_dump_mem(
    port: str,
    args: argparse.Namespace,
    stager_blob: bytes,
    miniloader_blob: bytes | None,
) -> int:
    mem_addr, mem_size, expected_crcs, plan = _prepare_dump_mem_request(args)

    if plan is not None:
        print(
            f"[open] {port} (read-only NOR verify {hex32(mem_addr)}+"
            f"{hex32(mem_size)}, {len(plan.runs)} run(s), "
            f"skipping {len(plan.skipped_sectors)} sector(s))"
        )
    else:
        dest_desc = str(args.dump_mem) if args.dump_mem is not None else "verify-only"
        print(
            f"[open] {port} (read-only memory dump {hex32(mem_addr)}+"
            f"{hex32(mem_size)} -> {dest_desc})"
        )
    transport = open_serial_transport(port, error_cls=SerialFlashError)
    try:
        alloc_va, client, ready = stage_and_enter_sfl1(
            transport, stager_blob, miniloader_blob=miniloader_blob
        )
        print(
            f"[ready] SFL1 stager @ {hex32(alloc_va)} "
            f"(proto={hex32(ready.val0)}, max_chunk={ready.val1})"
        )
        last_pct = -1

        def _prog(done: int, total: int) -> None:
            nonlocal last_pct
            pct = (done * 100) // total
            if pct >= last_pct + 10 or done == total:
                last_pct = pct
                print(f"  mem {pct:3d}% ({done:,}/{total:,} B)")

        try:
            if plan is not None and expected_crcs is not None:
                report = verify_nor_map_runs(
                    client,
                    plan,
                    expected_crcs,
                    chunk_size=args.dump_chunk,
                    progress_cb=_prog,
                )
            else:
                report = dump_memory_region(
                    client,
                    mem_addr,
                    mem_size,
                    args.dump_mem,
                    chunk_size=args.dump_chunk,
                    expected_sector_crcs=expected_crcs,
                    progress_cb=_prog,
                )
        except BaseException:
            with contextlib.suppress(
                SerialFlashError, SerialTransportError, OSError, RuntimeError
            ):
                exit_and_free_sfl1(transport, client, alloc_va)
            raise
        rc = exit_and_free_sfl1(transport, client, alloc_va)

        print(f"[done] Clean exit (rc={rc}), RAM freed.")
        print(json.dumps(report, indent=2))
    finally:
        transport.close()
    return 0


def _run_flash(
    port: str,
    args: argparse.Namespace,
    stager_blob: bytes,
    miniloader_blob: bytes | None,
) -> int:
    if not args.image.is_file():
        raise SerialFlashError(f"Target image not found: {args.image}")
    target_bytes = args.image.read_bytes()
    meta = validate_target_app_image(target_bytes, allow_any_size=args.allow_any_size)
    print(
        f"[target] {args.image}: {meta['size_bytes']:,} B, "
        f"CRC-32 {hex32(meta['crc32'])}, SHA-256 {meta['sha256'][:16]}..."
    )

    candidates: list[Path] = []
    if args.base:
        candidates.append(args.base)
    candidates.extend([DEFAULT_LAST_FLASHED_CACHE, DEFAULT_STOCK_BASE])

    print(f"[open] {port}")
    transport = open_serial_transport(port, error_cls=SerialFlashError)
    try:
        t_stage0 = time.monotonic()
        alloc_va, client, _ready = stage_and_enter_sfl1(
            transport, stager_blob, miniloader_blob=miniloader_blob
        )
        print(
            f"[ready] SFL1 stager staged @ {hex32(alloc_va)} "
            f"({len(stager_blob)} B in {time.monotonic() - t_stage0:.2f}s)"
        )
        promoted_for_reboot = False
        try:
            report = execute_flash_session(
                client,
                target_bytes,
                base_candidates=candidates,
                stage_only=args.stage_only,
                force_full=args.full,
                force_if_same=args.force,
                delta_only=args.delta_only,
                coalesce_gap=args.coalesce_gap,
            )
            promoted_for_reboot = bool(report.get("promoted") and args.reboot)
        finally:
            rc = exit_and_free_sfl1(
                transport, client, alloc_va, keep_ui=promoted_for_reboot
            )
            print(f"[exit] SFL1 exited cleanly (rc={rc}), stager RAM freed.")

        if report.get("promoted"):
            DEFAULT_LAST_FLASHED_CACHE.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(args.image, DEFAULT_LAST_FLASHED_CACHE)
            print(f"[cache] Saved base copy to {DEFAULT_LAST_FLASHED_CACHE}")
            if args.reboot:
                print(
                    "[reboot] Clearing SRAM boot mode (0) and triggering clean normal reboot..."
                )
                _call_u32(transport, SRAM_SET_REBOOT_MODE_VA, 0)
                transport.write(f"call {hex32(SYS_REBOOT_VA)}\r".encode("ascii"))
                time.sleep(0.2)
    finally:
        transport.close()
    return 0


def main(argv: list[str] | None = None) -> int:
    args = build_arg_parser().parse_args(argv)
    if args.assemble:
        print(json.dumps(assemble_serial_flasher(), indent=2))
        return 0
    if args.verify_qemu:
        print(json.dumps(verify_serial_flasher_in_qemu(), indent=2))
        return 0
    _validate_skip_nor_flags(args)

    stager_blob, miniloader_blob = _load_cli_blobs(args.blobs_dir)
    port = args.port or find_default_device()
    if args.probe:
        return _run_probe(port, stager_blob, miniloader_blob)
    if args.dump_base is not None:
        return _run_dump_base(port, args, stager_blob, miniloader_blob)
    if args.dump_mem is not None or args.verify_nor_map is not None:
        return _run_dump_mem(port, args, stager_blob, miniloader_blob)
    return _run_flash(port, args, stager_blob, miniloader_blob)


if __name__ == "__main__":
    raise SystemExit(main())
