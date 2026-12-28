"""Universal read-only dumper (URD1/UMRL) staging, session lifecycle, and receipts."""

from __future__ import annotations

import contextlib
from datetime import UTC, datetime
import json
import os
from pathlib import Path
import stat
import struct
import time
from typing import TYPE_CHECKING, Any

from tools._bench_dump.discovery import (
    DiscoveredTarget,
    UniversalDumpError,
    discover_target_primitives,
    make_console_reader,
)
from tools._bench_serial_flash.nor_verify import dump_memory_region
from tools._bench_serial_flash.protocol import (
    DEFAULT_DUMP_CHUNK,
    MAX_READ_CHUNK,
    MAX_WRITE_CHUNK,
    MINILOADER_READY_TOKEN,
    PROBE_TARGET_BAK,
    PROBE_TARGET_BIN,
    SerialFlashError,
    Sfl1Client,
    Sfr1Response,
    crc32_u32,
    sha256_bytes,
)
from tools._bench_serial_flash.session import (
    _read_until,
    _sync_root_prompt,
    _trim_call_response,
    _upload_blob_via_m,
    call_u32,
    dump_base_app,
)
from tools.app_console_serial_adapter import (
    ConsoleResponseSessionError,
    hex32,
    parse_call_result,
)
from tools.app_update_path import trailing_checksum_observation
from tools.serial_transport import SerialTransportError

if TYPE_CHECKING:
    from collections.abc import Callable, Generator

    from tools.serial_transport import ByteTransport

ROOT = Path(__file__).resolve().parents[2]

DEFAULT_UNIVERSAL_DUMPER_ASM = ROOT / "patches" / "app-universal-dumper.s"
DEFAULT_UNIVERSAL_DUMPER_BIN = (
    ROOT / "work" / "ghidra-exports" / "universal-dumper" / "app-universal-dumper.bin"
)
DEFAULT_UNIVERSAL_DUMPER_MAX_SIZE = 4096

DEFAULT_UNIVERSAL_MINILOADER_ASM = ROOT / "patches" / "app-universal-miniloader.s"
DEFAULT_UNIVERSAL_MINILOADER_BIN = (
    ROOT
    / "work"
    / "ghidra-exports"
    / "universal-dumper"
    / "app-universal-miniloader.bin"
)
DEFAULT_UNIVERSAL_MINILOADER_MAX_SIZE = 256

URD1_MAGIC_U32 = 0x31445255  # "URD1" LE
URD1_PROTO_VERSION = 0x00010001  # v1.0 strictly read-only profile
URD1_ALLOC_SIZE = 0x2000  # 8 KiB: URD1 code + UMRL + umrl_cfg + urd1_param
UMRL_OFFSET_IN_ALLOC = 0x1D00
UMRL_CFG_OFFSET_IN_ALLOC = 0x1E00
URD1_PARAM_OFFSET_IN_ALLOC = 0x1F00
URD1_PARAM_SIZE = 128

URD1_FLAG_CO_CF_ACTIVE = 0x01
URD1_FLAG_DELAY_ACTIVE = 0x02
URD1_FLAG_CO_SCANNED = 0x04
URD1_FLAG_CF_SCANNED = 0x08
URD1_FLAG_DELAY_SCANNED = 0x10

BOT_NOR_BASE = 0xA0000000
BOT_NOR_BANK0_SIZE = 0x00180000


def assemble_universal_dumper(
    dumper_out: Path = DEFAULT_UNIVERSAL_DUMPER_BIN,
    miniloader_out: Path = DEFAULT_UNIVERSAL_MINILOADER_BIN,
    *,
    force: bool = True,
    root: Path = ROOT,
) -> dict[str, Any]:
    """Assemble URD1 and UMRL via target-independent synthetic Ghidra project."""
    from tools import build_firmware as bf  # noqa: PLC0415

    result = bf.assemble_all(
        force=force,
        module_ids=bf.DUMPER_REQUIRED_IDS,
        synthetic_project=True,
        root=root,
    )
    built_dumper = root / DEFAULT_UNIVERSAL_DUMPER_BIN.relative_to(ROOT)
    built_mini = root / DEFAULT_UNIVERSAL_MINILOADER_BIN.relative_to(ROOT)
    if dumper_out.resolve() != built_dumper.resolve():
        dumper_out.parent.mkdir(parents=True, exist_ok=True)
        dumper_out.write_bytes(built_dumper.read_bytes())
    if miniloader_out.resolve() != built_mini.resolve():
        miniloader_out.parent.mkdir(parents=True, exist_ok=True)
        miniloader_out.write_bytes(built_mini.read_bytes())
    by_id = {m["id"]: m for m in result["modules"]}
    return {
        "dumper": by_id["universal_dumper"],
        "miniloader": by_id["universal_miniloader"],
    }


def load_universal_dumper_blob(
    path: Path = DEFAULT_UNIVERSAL_DUMPER_BIN,
    *,
    auto_assemble: bool = True,
) -> bytes:
    if not path.is_file():
        if not auto_assemble:
            raise UniversalDumpError(f"Missing assembled universal dumper blob: {path}")
        assemble_universal_dumper(dumper_out=path, force=False)
    blob = path.read_bytes()
    if (
        len(blob) == 0
        or len(blob) % 4 != 0
        or len(blob) > DEFAULT_UNIVERSAL_DUMPER_MAX_SIZE
    ):
        raise UniversalDumpError(f"Invalid universal dumper blob size: {len(blob)}")
    return blob


def load_universal_miniloader_blob(
    path: Path = DEFAULT_UNIVERSAL_MINILOADER_BIN,
    *,
    auto_assemble: bool = True,
) -> bytes:
    if not path.is_file():
        if not auto_assemble:
            raise UniversalDumpError(
                f"Missing assembled universal miniloader blob: {path}"
            )
        assemble_universal_dumper(miniloader_out=path, force=False)
    blob = path.read_bytes()
    if (
        len(blob) == 0
        or len(blob) % 4 != 0
        or len(blob) > DEFAULT_UNIVERSAL_MINILOADER_MAX_SIZE
    ):
        raise UniversalDumpError(f"Invalid universal miniloader blob size: {len(blob)}")
    return blob


def pack_umrl_cfg(ioctl_va: int, read_va: int, write_va: int) -> bytes:
    """Pack the 16-byte config struct passed to UMRL in r6."""
    return struct.pack(
        "<4I",
        ioctl_va & 0xFFFFFFFF,
        read_va & 0xFFFFFFFF,
        write_va & 0xFFFFFFFF,
        0,
    )


def _encode_fixed_cstr(text: str, size: int) -> bytes:
    raw = text.encode("ascii")
    if len(raw) >= size:
        raise UniversalDumpError(f"Path {text!r} exceeds {size - 1}-byte URD1 limit")
    return raw + b"\x00" * (size - len(raw))


def pack_urd1_param(
    target: DiscoveredTarget,
    *,
    self_base: int,
    path_bin_override: str | None = None,
    fn_co: int = 0,
    fn_cf: int = 0,
) -> bytes:
    """Pack the 128-byte `urd1_param` struct for `URD1` entry."""
    path_bin = path_bin_override if path_bin_override is not None else target.path_bin
    hdr = struct.pack(
        "<16I",
        URD1_MAGIC_U32,
        self_base & 0xFFFFFFFF,
        target.text_start & 0xFFFFFFFF,
        target.text_end & 0xFFFFFFFF,
        target.malloc_va & 0xFFFFFFFF,
        target.free_va & 0xFFFFFFFF,
        target.open_va & 0xFFFFFFFF,
        target.close_va & 0xFFFFFFFF,
        target.read_va & 0xFFFFFFFF,
        target.write_va & 0xFFFFFFFF,
        target.ioctl_va & 0xFFFFFFFF,
        target.lseek_va & 0xFFFFFFFF,
        target.task_delay_va & 0xFFFFFFFF,
        fn_co & 0xFFFFFFFF,
        fn_cf & 0xFFFFFFFF,
        0,
    )
    packed = (
        hdr + _encode_fixed_cstr(path_bin, 32) + _encode_fixed_cstr(target.path_bak, 32)
    )
    assert len(packed) == URD1_PARAM_SIZE
    return packed


def _upload_via_umrl(
    transport: ByteTransport,
    mini_va: int,
    cfg_va: int,
    dest_va: int,
    blob: bytes,
) -> None:
    """Stream arbitrary blob into RAM via UMRL with per-chunk inline CRC-32 check."""
    offset = 0
    while offset < len(blob):
        chunk = blob[offset : offset + MAX_WRITE_CHUNK]
        exp_crc = crc32_u32(chunk)
        cmd = (
            f"call {hex32(mini_va)},{hex32(dest_va + offset)},"
            f"{len(chunk)},{hex32(cfg_va)},{hex32(exp_crc)}\r"
        )
        transport.write(cmd.encode("ascii"))
        buf = bytearray()
        deadline = time.monotonic() + 5.0
        while True:
            idx = buf.find(MINILOADER_READY_TOKEN)
            if idx >= 0:
                leftover = bytes(buf[idx + len(MINILOADER_READY_TOKEN) :])
                break
            rem = deadline - time.monotonic()
            if rem <= 0:
                raise UniversalDumpError(
                    f"Timed out waiting for UMRL RDY1 at offset {offset} (tail={bytes(buf[-64:])!r})"
                )
            got = transport.read(1024, min(0.15, rem))
            if got:
                buf.extend(got)

        transport.write(chunk)
        raw = _read_until(
            transport,
            lambda b: b"value =" in b and b"xanavi>" in b[b.find(b"value =") :],
            timeout_seconds=10.0,
            seed=leftover,
        )
        rc = parse_call_result(_trim_call_response(b"\n" + raw))
        if rc != 0:
            raise UniversalDumpError(
                f"UMRL transfer/CRC check failed at offset {offset} "
                f"(len={len(chunk)}): rc={hex32(rc)}"
            )
        offset += len(chunk)


def _verify_ram_bytes_via_d(
    transport: ByteTransport,
    va: int,
    expected: bytes,
    label: str,
) -> None:
    reader = make_console_reader(transport)
    actual = reader(va, len(expected))
    if actual != expected:
        raise UniversalDumpError(
            f"{label} readback mismatch at {hex32(va)} "
            f"(expected CRC {hex32(crc32_u32(expected))}, got {hex32(crc32_u32(actual))})"
        )


def _sync_icache_checked(
    transport: ByteTransport, cache_text_update_va: int, va: int, size: int, label: str
) -> None:
    sync_rc = call_u32(transport, cache_text_update_va, va, size)
    if sync_rc != 0:
        raise UniversalDumpError(f"cacheTextUpdate({label}) failed: {sync_rc}")


def stage_and_enter_urd1(  # noqa: PLR0913
    transport: ByteTransport,
    target: DiscoveredTarget,
    dumper_blob: bytes,
    miniloader_blob: bytes,
    *,
    path_bin_override: str | None = None,
    progress_cb: Callable[[int, int], None] | None = None,
) -> tuple[int, Sfl1Client, Sfr1Response]:
    """Allocate 8 KiB via discovered malloc, stage UMRL+URD1, sync I-cache, enter RO session."""
    if len(dumper_blob) > UMRL_OFFSET_IN_ALLOC:
        raise UniversalDumpError(
            f"Universal dumper size {len(dumper_blob)} exceeds limit {UMRL_OFFSET_IN_ALLOC}"
        )
    if len(miniloader_blob) > DEFAULT_UNIVERSAL_MINILOADER_MAX_SIZE:
        raise UniversalDumpError(
            f"Universal miniloader size {len(miniloader_blob)} exceeds 256 B"
        )

    _sync_root_prompt(transport)
    alloc_va = call_u32(transport, target.malloc_va, URD1_ALLOC_SIZE)
    if alloc_va == 0 or (alloc_va & 3) != 0:
        raise UniversalDumpError(
            f"malloc({URD1_ALLOC_SIZE}) at {hex32(target.malloc_va)} failed: {hex32(alloc_va)}"
        )

    mini_va = alloc_va + UMRL_OFFSET_IN_ALLOC
    cfg_va = alloc_va + UMRL_CFG_OFFSET_IN_ALLOC
    param_va = alloc_va + URD1_PARAM_OFFSET_IN_ALLOC
    cfg_bytes = pack_umrl_cfg(target.ioctl_va, target.read_va, target.write_va)
    param_bytes = pack_urd1_param(
        target, self_base=alloc_va, path_bin_override=path_bin_override
    )

    try:
        _upload_blob_via_m(transport, mini_va, miniloader_blob, progress_cb=progress_cb)
        _upload_blob_via_m(transport, cfg_va, cfg_bytes)
        _verify_ram_bytes_via_d(transport, mini_va, miniloader_blob, "UMRL")
        _verify_ram_bytes_via_d(transport, cfg_va, cfg_bytes, "UMRL cfg")
        _sync_icache_checked(
            transport,
            target.cache_text_update_va,
            mini_va,
            len(miniloader_blob),
            "UMRL",
        )

        _upload_via_umrl(transport, mini_va, cfg_va, alloc_va, dumper_blob)
        _upload_via_umrl(transport, mini_va, cfg_va, param_va, param_bytes)
        _sync_icache_checked(
            transport, target.cache_text_update_va, alloc_va, len(dumper_blob), "URD1"
        )

        client = Sfl1Client(transport)
        cmd = f"call {hex32(alloc_va)},{hex32(URD1_MAGIC_U32)},{hex32(param_va)}\r"
        transport.write(cmd.encode("ascii"))
        ready = client.wait_ready(timeout_seconds=15.0)
    except Exception:
        with contextlib.suppress(
            UniversalDumpError,
            SerialFlashError,
            SerialTransportError,
            ConsoleResponseSessionError,
            OSError,
            RuntimeError,
        ):
            _sync_root_prompt(transport, timeout_seconds=2.0)
            call_u32(transport, target.free_va, alloc_va, timeout_seconds=2.0)
        raise

    return alloc_va, client, ready


def exit_and_free_urd1(
    transport: ByteTransport,
    client: Sfl1Client,
    alloc_va: int,
    free_va: int,
) -> int:
    """Cleanly quit URD1, wait for xanavi>, and free the 8 KiB staging buffer."""
    client.quit(keep_ui=False)
    leftover = client.drain_buffered()
    try:
        raw = _read_until(
            transport,
            lambda b: b"value =" in b and b"xanavi>" in b[b.find(b"value =") :],
            timeout_seconds=10.0,
            seed=leftover,
        )
        rc = parse_call_result(_trim_call_response(b"\n" + raw))
    except (ConsoleResponseSessionError, SerialFlashError):
        with contextlib.suppress(
            ConsoleResponseSessionError,
            SerialFlashError,
            SerialTransportError,
            OSError,
            RuntimeError,
        ):
            _sync_root_prompt(transport, timeout_seconds=2.0)
            call_u32(transport, free_va, alloc_va, timeout_seconds=2.0)
        raise
    call_u32(transport, free_va, alloc_va)
    return rc


@contextlib.contextmanager
def urd1_session(  # noqa: PLR0913
    transport: ByteTransport,
    target: DiscoveredTarget,
    dumper_blob: bytes,
    miniloader_blob: bytes,
    *,
    path_bin_override: str | None = None,
    progress_cb: Callable[[int, int], None] | None = None,
    log: Callable[[str], None] = print,
    stage_fn: Callable[..., tuple[int, Sfl1Client, Sfr1Response]] | None = None,
    exit_fn: Callable[..., int] | None = None,
) -> Generator[tuple[int, Sfl1Client, Sfr1Response], None, None]:
    """Manage URD1 lifecycle: suppress teardown errors only when unwinding an exception."""
    enter = stage_fn if stage_fn is not None else stage_and_enter_urd1
    leave = exit_fn if exit_fn is not None else exit_and_free_urd1
    alloc_va, client, ready = enter(
        transport,
        target,
        dumper_blob,
        miniloader_blob,
        path_bin_override=path_bin_override,
        progress_cb=progress_cb,
    )
    log(
        f"[ready] URD1 read-only dumper @ {hex32(alloc_va)} "
        f"(proto={hex32(ready.val0)}, flags={hex32(ready.val1)})"
    )
    try:
        yield alloc_va, client, ready
    except BaseException:
        with contextlib.suppress(
            UniversalDumpError,
            SerialFlashError,
            SerialTransportError,
            ConsoleResponseSessionError,
            OSError,
            RuntimeError,
        ):
            leave(transport, client, alloc_va, target.free_va)
        raise
    else:
        rc = leave(transport, client, alloc_va, target.free_va)
        log(f"[exit] URD1 exited cleanly (rc={rc}), RAM freed.")


def _make_readonly(path: Path) -> None:
    with contextlib.suppress(OSError):
        if os.name == "nt":
            path.chmod(stat.S_IREAD)
        else:
            path.chmod(stat.S_IRUSR | stat.S_IRGRP | stat.S_IROTH)


def write_universal_receipt(
    backup_path: Path,
    *,
    app_bytes: bytes,
    target: DiscoveredTarget,
    source_port: str,
    source_path_on_unit: str,
) -> Path:
    """Write a JSON SHA-256 + discovery receipt beside a dumped APP.BIN."""
    eac_valid = False
    if len(app_bytes) >= 8 and len(app_bytes) % 4 == 0:
        with contextlib.suppress(ValueError, TypeError, KeyError, struct.error):
            eac = trailing_checksum_observation(app_bytes)
            eac_valid = bool(eac["valid_as_complete_descriptor_region"])
    receipt_path = backup_path.with_name(backup_path.name + ".sha256.json")
    receipt = {
        "filename": backup_path.name,
        "path": str(backup_path),
        "size_bytes": len(app_bytes),
        "crc32": hex32(crc32_u32(app_bytes)),
        "sha256": sha256_bytes(app_bytes),
        "pld_family": target.family,
        "pld_version": target.release,
        "source_path_on_unit": source_path_on_unit,
        "trailing_checksum_valid": eac_valid,
        "source_port": source_port,
        "discovery": target.to_dict(),
        "saved_at_utc": datetime.now(UTC).isoformat(),
    }
    receipt_path.write_text(json.dumps(receipt, indent=2) + "\n", encoding="utf-8")
    return receipt_path


def _dump_or_reuse_file(  # noqa: PLR0913
    client: Sfl1Client,
    *,
    target: DiscoveredTarget,
    port: str,
    source_unit_path: str,
    dest_path: Path,
    bin_size: int,
    bin_crc: int,
    chunk_size: int,
    ready_flags: int,
    log: Callable[[str], None],
) -> dict[str, Any]:
    reused = False
    if (
        dest_path.is_file()
        and dest_path.stat().st_size == bin_size
        and crc32_u32(dest_path.read_bytes()) == bin_crc
    ):
        log(f"[backup] Reusing CRC-verified cached dump: {dest_path}")
        reused = True
        dump_report: dict[str, Any] = {
            "out_path": str(dest_path),
            "size_bytes": bin_size,
            "crc32": hex32(bin_crc),
            "sha256": sha256_bytes(dest_path.read_bytes()),
            "elapsed_seconds": 0.0,
        }
    else:
        log(f"[dump] Streaming {source_unit_path} -> {dest_path} (read-only)...")
        last_pct = -1

        def _prog(done: int, total: int) -> None:
            nonlocal last_pct
            pct = (done * 100) // max(1, total)
            if pct >= last_pct + 5 or done == total:
                last_pct = pct
                log(f"  [dump] {pct:3d}% ({done:,} / {total:,} B)")

        dump_report = dump_base_app(
            client,
            dest_path,
            chunk_size=chunk_size,
            progress_cb=_prog,
            preprobed=(bin_size, bin_crc),
        )
        _make_readonly(dest_path)

    app_bytes = dest_path.read_bytes()
    receipt_path = write_universal_receipt(
        dest_path,
        app_bytes=app_bytes,
        target=target,
        source_port=port,
        source_path_on_unit=source_unit_path,
    )
    log(
        f"[done] Saved read-only dump & receipt: {dest_path} "
        f"(SHA-256 {sha256_bytes(app_bytes)[:16]}...)"
    )
    return {
        "action": "dumped",
        "port": port,
        "discovery": target.to_dict(),
        "urd1_flags": hex32(ready_flags),
        "reused": reused,
        "backup_path": str(dest_path),
        "receipt_path": str(receipt_path),
        "dump": dump_report,
    }


def validate_dump_session_options(  # noqa: PLR0913
    *,
    chunk_size: int = DEFAULT_DUMP_CHUNK,
    dump_bak: bool = False,
    probe_only: bool = False,
    dump_mem_path: Path | None = None,
    mem_addr: int = BOT_NOR_BASE,
    mem_size: int = BOT_NOR_BANK0_SIZE,
) -> None:
    """Validate session flags and numeric bounds before opening hardware or staging."""
    if not (1 <= chunk_size <= MAX_READ_CHUNK):
        raise UniversalDumpError(
            f"chunk_size {chunk_size} outside [1, {MAX_READ_CHUNK}]"
        )
    if dump_mem_path is not None:
        if probe_only:
            raise UniversalDumpError(
                "Cannot combine --probe-only with --dump-bot / --dump-mem"
            )
        if dump_bak:
            raise UniversalDumpError(
                "Cannot combine --dump-bak with --dump-bot / --dump-mem"
            )
        if mem_size <= 0:
            raise UniversalDumpError(f"mem_size must be positive, got {mem_size}")
        if not (0 <= mem_addr < (1 << 32)) or mem_addr + mem_size > (1 << 32):
            raise UniversalDumpError(
                f"Memory range 0x{mem_addr:x}+{mem_size:#x} exceeds 32-bit address space"
            )
    elif probe_only and dump_bak:
        raise UniversalDumpError(
            "Cannot combine --probe-only with --dump-bak "
            "(--probe-only already probes both APP.BIN and APP.BAK)"
        )


def run_universal_dump_session(  # noqa: PLR0913
    transport: ByteTransport,
    *,
    port: str,
    dumper_blob: bytes,
    miniloader_blob: bytes,
    out_path: Path | None = None,
    backup_dir: Path | None = None,
    dump_bak: bool = False,
    probe_only: bool = False,
    dump_mem_path: Path | None = None,
    mem_addr: int = BOT_NOR_BASE,
    mem_size: int = BOT_NOR_BANK0_SIZE,
    chunk_size: int = DEFAULT_DUMP_CHUNK,
    log: Callable[[str], None] = print,
) -> dict[str, Any]:
    """End-to-end read-only discovery + URD1 probe/dump over an open transport."""
    validate_dump_session_options(
        chunk_size=chunk_size,
        dump_bak=dump_bak,
        probe_only=probe_only,
        dump_mem_path=dump_mem_path,
        mem_addr=mem_addr,
        mem_size=mem_size,
    )
    target = discover_target_primitives(transport)
    log(
        f"[discover] {target.release} (family={target.family}, "
        f"text={hex32(target.text_start)}..{hex32(target.text_end)}, "
        f"malloc={hex32(target.malloc_va)}, open={hex32(target.open_va)}, "
        f"cacheTextUpdate={hex32(target.cache_text_update_va)})"
    )
    source_unit_path = (
        target.path_bak if (dump_bak and not probe_only) else target.path_bin
    )

    with urd1_session(
        transport,
        target,
        dumper_blob,
        miniloader_blob,
        path_bin_override=source_unit_path if (dump_bak and not probe_only) else None,
        log=log,
    ) as (_alloc_va, client, ready):
        if dump_mem_path is not None:
            last_pct = -1

            def _mem_prog(done: int, total: int) -> None:
                nonlocal last_pct
                pct = (done * 100) // max(1, total)
                if pct >= last_pct + 10 or done == total:
                    last_pct = pct
                    log(f"  [mem] {pct:3d}% ({done:,} / {total:,} B)")

            mem_report = dump_memory_region(
                client,
                mem_addr,
                mem_size,
                dump_mem_path,
                chunk_size=chunk_size,
                progress_cb=_mem_prog,
            )
            return {
                "action": "dump_mem",
                "port": port,
                "discovery": target.to_dict(),
                "urd1_flags": hex32(ready.val1),
                "memory": mem_report,
            }

        bin_size, bin_crc = client.probe(PROBE_TARGET_BIN)
        log(f"[probe] {source_unit_path}: {bin_size:,} B, CRC-32 {hex32(bin_crc)}")
        if probe_only:
            bak_info: dict[str, Any] | None = None
            bak_resp = client.request(
                1, PROBE_TARGET_BAK, 0, timeout_seconds=90.0, allow_error=True
            )
            if bak_resp.status == 0:
                bak_info = {"size_bytes": bak_resp.val0, "crc32": hex32(bak_resp.val1)}
                log(
                    f"[probe] {target.path_bak}: "
                    f"{bak_resp.val0:,} B, CRC-32 {hex32(bak_resp.val1)}"
                )
            return {
                "action": "probe_only",
                "port": port,
                "discovery": target.to_dict(),
                "urd1_flags": hex32(ready.val1),
                "app_bin": {"size_bytes": bin_size, "crc32": hex32(bin_crc)},
                "app_bak": bak_info,
            }

        if out_path is not None:
            dest_path = out_path
        else:
            bdir = backup_dir if backup_dir is not None else ROOT / "work" / "backups"
            bdir.mkdir(parents=True, exist_ok=True)
            suffix = "BAK" if dump_bak else "APP"
            dest_path = bdir / f"{target.release}_{suffix}_{bin_crc:08x}.bin"

        return _dump_or_reuse_file(
            client,
            target=target,
            port=port,
            source_unit_path=source_unit_path,
            dest_path=dest_path,
            bin_size=bin_size,
            bin_crc=bin_crc,
            chunk_size=chunk_size,
            ready_flags=ready.val1,
            log=log,
        )
