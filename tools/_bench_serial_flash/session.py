"""Console staging, SFL1 session lifecycle, delta/full flash orchestration, and APP.BIN dump."""

from __future__ import annotations

import contextlib
import json
import re
import struct
import time
from typing import TYPE_CHECKING, Any

from tools._bench_serial_flash.delta import (
    apply_delta_ops,
    build_delta_ops,
    build_full_write_ops,
    select_matching_base,
    summarize_ops,
)
from tools._bench_serial_flash.protocol import (
    CACHE_TEXT_UPDATE_VA,
    CRC32_VA,
    DEFAULT_DUMP_CHUNK,
    MAX_READ_CHUNK,
    MAX_WRITE_CHUNK,
    MINILOADER_OFFSET_IN_ALLOC,
    MINILOADER_READY_TOKEN,
    OSM_FREE_VA,
    OSM_MALLOC_VA,
    PROBE_TARGET_BIN,
    SFL1_MAGIC_U32,
    CopyOp,
    DeltaOp,
    SerialFlashError,
    Sfl1Client,
    Sfr1Response,
    crc32_u32,
    load_miniloader_blob,
    sha256_bytes,
)
from tools.app_console_serial_adapter import (
    has_call_response,
    hex32,
    parse_call_result,
    parse_memory_prompt,
    trim_call_response,
)
from tools.app_update_path import trailing_checksum_observation
from tools.serial_transport import ByteTransport, find_default_08it_device

if TYPE_CHECKING:
    from collections.abc import Callable, Sequence
    from pathlib import Path


def find_default_device() -> str:
    return find_default_08it_device(SerialFlashError)


def _read_until(
    transport: ByteTransport,
    predicate: Callable[[bytes], bool],
    *,
    timeout_seconds: float = 10.0,
    seed: bytes = b"",
) -> bytes:
    buf = bytearray(seed)
    deadline = time.monotonic() + timeout_seconds
    while True:
        if predicate(bytes(buf)):
            return bytes(buf)
        rem = deadline - time.monotonic()
        if rem <= 0:
            raise SerialFlashError(
                f"Timed out waiting for console prompt (got {len(buf)} B, tail={bytes(buf[-80:])!r})"
            )
        chunk = transport.read(4096, min(0.15, rem))
        if chunk:
            buf.extend(chunk)


def _sync_root_prompt(transport: ByteTransport, timeout_seconds: float = 5.0) -> None:
    while transport.read(4096, 0.1):
        pass
    transport.write(b"\r")
    _read_until(
        transport, lambda b: b"xanavi>" in b[-64:], timeout_seconds=timeout_seconds
    )
    while transport.read(4096, 0.05):
        pass


def _trim_call_response(raw: bytes, cmd_prefix: bytes | None = None) -> bytes:
    """Isolate a single `call` response frame between command echo and `xanavi>`."""
    return trim_call_response(raw, cmd_prefix)


def call_u32(
    transport: ByteTransport,
    func_va: int,
    *args: int,
    timeout_seconds: float = 10.0,
) -> int:
    arg_str = ",".join(hex32(a) if a > 0xFFFF else str(a) for a in args)
    cmd = f"call {hex32(func_va)}" + (f",{arg_str}" if arg_str else "")
    cmd_bytes = cmd.encode("ascii")
    transport.write(cmd_bytes + b"\r")
    raw = _read_until(
        transport,
        lambda b: has_call_response(b, cmd_bytes),
        timeout_seconds=timeout_seconds,
    )
    return parse_call_result(_trim_call_response(raw, cmd_bytes))


def _upload_blob_via_m(
    transport: ByteTransport,
    dest_va: int,
    blob: bytes,
    *,
    progress_cb: Callable[[int, int], None] | None = None,
) -> None:
    """Write 4-byte-aligned blob to RAM via lockstep interactive `m <addr>,4`."""
    if len(blob) % 4 != 0:
        raise SerialFlashError("Blob length must be divisible by 4")
    word_count = len(blob) // 4
    words = struct.unpack(f"<{word_count}I", blob)

    transport.write(f"m {hex32(dest_va)},4\r".encode("ascii"))
    prompt_re = re.compile(rb"[0-9a-f]{8}:  [0-9a-f]{8}-\s*$")
    raw = _read_until(
        transport, lambda b: bool(prompt_re.search(b[-48:])), timeout_seconds=5.0
    )
    parse_memory_prompt(raw, dest_va, 4)

    for idx, word in enumerate(words):
        next_addr = dest_va + (idx + 1) * 4
        transport.write(f"{word:08x}\r".encode("ascii"))
        raw = _read_until(
            transport, lambda b: bool(prompt_re.search(b[-48:])), timeout_seconds=5.0
        )
        parse_memory_prompt(raw, next_addr, 4)
        if progress_cb and ((idx + 1) % 64 == 0 or idx + 1 == word_count):
            progress_cb(idx + 1, word_count)

    transport.write(b"q\r")
    _read_until(transport, lambda b: b"xanavi>" in b[-64:], timeout_seconds=5.0)


def _upload_blob_via_miniloader(
    transport: ByteTransport,
    mini_va: int,
    dest_va: int,
    blob: bytes,
) -> None:
    """Stream arbitrary blob into RAM at full USB 2.0 HS binary speed via MRL1."""
    offset = 0
    while offset < len(blob):
        chunk = blob[offset : offset + MAX_WRITE_CHUNK]
        cmd = f"call {hex32(mini_va)},{hex32(dest_va + offset)},{len(chunk)}\r"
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
                raise SerialFlashError(
                    f"Timed out waiting for MRL1 RDY1 at offset {offset} (tail={bytes(buf[-64:])!r})"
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
            raise SerialFlashError(
                f"MRL1 failed at offset {offset} (len={len(chunk)}): remaining={rc}"
            )
        offset += len(chunk)


def _verify_ram_blob_and_sync(
    transport: ByteTransport,
    va: int,
    blob: bytes,
    label: str,
    *,
    sync_icache: bool = True,
) -> None:
    hw_crc = call_u32(transport, CRC32_VA, 0, va, len(blob))
    exp_crc = crc32_u32(blob)
    if hw_crc != exp_crc:
        raise SerialFlashError(
            f"{label} RAM CRC mismatch at {hex32(va)}: "
            f"hw={hex32(hw_crc)} expected={hex32(exp_crc)}"
        )
    if sync_icache:
        sync_rc = call_u32(transport, CACHE_TEXT_UPDATE_VA, va, len(blob))
        if sync_rc != 0:
            raise SerialFlashError(f"cacheTextUpdate({label}) failed: {sync_rc}")


def stage_miniloader(
    transport: ByteTransport,
    *,
    miniloader_blob: bytes | None = None,
) -> int:
    """Allocate 256 B via OSM_Malloc, upload & CRC-verify MRL1, sync I-cache."""
    mini = (
        miniloader_blob
        if miniloader_blob is not None
        else load_miniloader_blob(auto_assemble=True)
    )
    if len(mini) > 256:
        raise SerialFlashError(f"Miniloader size {len(mini)} exceeds 256 B")
    _sync_root_prompt(transport)
    mini_va = call_u32(transport, OSM_MALLOC_VA, 256)
    if mini_va == 0 or (mini_va & 3) != 0:
        raise SerialFlashError(f"OSM_Malloc(256) failed for MRL1: {hex32(mini_va)}")
    try:
        _upload_blob_via_m(transport, mini_va, mini)
        _verify_ram_blob_and_sync(transport, mini_va, mini, "Miniloader")
    except Exception:
        with contextlib.suppress(SerialFlashError, OSError, RuntimeError):
            _sync_root_prompt(transport, timeout_seconds=2.0)
            call_u32(transport, OSM_FREE_VA, mini_va, timeout_seconds=2.0)
        raise
    return mini_va


def upload_ram_bytes(  # noqa: PLR0913
    transport: ByteTransport,
    dest_va: int,
    data: bytes,
    *,
    mini_va: int | None = None,
    verify_crc: bool = True,
    sync_icache: bool = False,
    label: str = "RAM",
) -> None:
    """Upload bytes into 08IT RAM via staged MRL1 (fast) or lockstep `m`."""
    if not data:
        return
    if mini_va is not None:
        _upload_blob_via_miniloader(transport, mini_va, dest_va, data)
    else:
        _upload_blob_via_m(transport, dest_va, data)
    if verify_crc:
        _verify_ram_blob_and_sync(
            transport, dest_va, data, label, sync_icache=sync_icache
        )
    elif sync_icache:
        sync_rc = call_u32(transport, CACHE_TEXT_UPDATE_VA, dest_va, len(data))
        if sync_rc != 0:
            raise SerialFlashError(f"cacheTextUpdate({label}) failed: {sync_rc}")


def _upload_and_enter_sfl1(
    transport: ByteTransport,
    alloc_va: int,
    stager_blob: bytes,
    *,
    miniloader_blob: bytes | None,
    progress_cb: Callable[[int, int], None] | None,
) -> tuple[Sfl1Client, Sfr1Response]:
    mini = (
        miniloader_blob
        if miniloader_blob is not None
        else load_miniloader_blob(auto_assemble=True)
    )
    if mini:
        mini_va = alloc_va + MINILOADER_OFFSET_IN_ALLOC
        _upload_blob_via_m(transport, mini_va, mini, progress_cb=progress_cb)
        _verify_ram_blob_and_sync(transport, mini_va, mini, "Miniloader")
        _upload_blob_via_miniloader(transport, mini_va, alloc_va, stager_blob)
    else:
        _upload_blob_via_m(transport, alloc_va, stager_blob, progress_cb=progress_cb)

    _verify_ram_blob_and_sync(transport, alloc_va, stager_blob, "Stager")
    client = Sfl1Client(transport)
    cmd = f"call {hex32(alloc_va)},{hex32(SFL1_MAGIC_U32)},{hex32(alloc_va)}\r"
    transport.write(cmd.encode("ascii"))
    ready = client.wait_ready(timeout_seconds=10.0)
    return client, ready


def stage_and_enter_sfl1(
    transport: ByteTransport,
    stager_blob: bytes,
    *,
    miniloader_blob: bytes | None = None,
    progress_cb: Callable[[int, int], None] | None = None,
) -> tuple[int, Sfl1Client, Sfr1Response]:
    """Allocate 16 KiB RAM, fast-upload & CRC-verify SFL1 stager, sync I-cache, enter session."""
    if len(stager_blob) > MINILOADER_OFFSET_IN_ALLOC:
        raise SerialFlashError(
            f"Stager size {len(stager_blob)} exceeds MRL1 offset {MINILOADER_OFFSET_IN_ALLOC}"
        )
    _sync_root_prompt(transport)
    alloc_size = 0x4000
    alloc_va = call_u32(transport, OSM_MALLOC_VA, alloc_size)
    if alloc_va == 0 or (alloc_va & 3) != 0:
        raise SerialFlashError(f"OSM_Malloc({alloc_size}) failed: {hex32(alloc_va)}")

    try:
        client, ready = _upload_and_enter_sfl1(
            transport,
            alloc_va,
            stager_blob,
            miniloader_blob=miniloader_blob,
            progress_cb=progress_cb,
        )
    except Exception:
        with contextlib.suppress(SerialFlashError, OSError, RuntimeError):
            _sync_root_prompt(transport, timeout_seconds=2.0)
            call_u32(transport, OSM_FREE_VA, alloc_va, timeout_seconds=2.0)
        raise
    else:
        return alloc_va, client, ready


def exit_and_free_sfl1(
    transport: ByteTransport,
    client: Sfl1Client,
    alloc_va: int,
    *,
    keep_ui: bool = False,
) -> int:
    """Cleanly terminate SFL1 session, return to xanavi>, and OSM_Free stager buffer."""
    client.quit(keep_ui=keep_ui)
    leftover = client.drain_buffered()
    raw = _read_until(
        transport,
        lambda b: b"xanavi>" in b[-64:],
        timeout_seconds=10.0,
        seed=leftover,
    )
    rc = parse_call_result(b"\n" + raw)
    call_u32(transport, OSM_FREE_VA, alloc_va)
    return rc


def _plan_flash_transfer(  # noqa: PLR0913
    target_bytes: bytes,
    *,
    live_size: int,
    live_crc: int,
    base_candidates: Sequence[Path],
    force_full: bool,
    delta_only: bool,
    coalesce_gap: int,
    log: Callable[[str], None],
) -> tuple[str, Path | None, Sequence[DeltaOp], dict[str, int]]:
    matched_base = (
        None
        if force_full
        else select_matching_base(live_size, live_crc, base_candidates)
    )
    if matched_base is not None:
        base_path, base_bytes = matched_base
        ops: Sequence[DeltaOp] = build_delta_ops(
            base_bytes, target_bytes, coalesce_gap=coalesce_gap
        )
        if apply_delta_ops(base_bytes, ops) != target_bytes:
            raise SerialFlashError(
                "Internal error: delta plan did not reconstruct target image"
            )
        summary = summarize_ops(ops)
        log(
            f"[plan] Delta from {base_path.name}: "
            f"{summary['copy_bytes']:,} B HDD copy ({summary['copy_ops']} ops) + "
            f"{summary['write_bytes']:,} B serial write ({summary['write_ops']} ops)"
        )
        return "delta", base_path, ops, summary

    if delta_only:
        raise SerialFlashError(
            f"No local base image matched live APP.BIN ({live_size} B, {hex32(live_crc)}) "
            "and --delta-only was set"
        )
    ops = build_full_write_ops(target_bytes)
    summary = summarize_ops(ops)
    log(
        f"[plan] Full upload (no local base matched {hex32(live_crc)}): "
        f"{summary['write_bytes']:,} B ({summary['write_ops']} ops)"
    )
    return "full", None, ops, summary


def _stream_flash_ops(
    client: Sfl1Client,
    ops: Sequence[DeltaOp],
    target_size: int,
    log: Callable[[str], None],
) -> float:
    t_xfer_start = time.monotonic()
    bytes_done = 0
    last_log = t_xfer_start
    for idx, op in enumerate(ops):
        if isinstance(op, CopyOp):
            client.copy_base(op.src_offset, op.length)
            bytes_done += op.length
        else:
            client.write_data(op.data)
            bytes_done += len(op.data)
        now = time.monotonic()
        if now - last_log >= 1.5 or idx + 1 == len(ops):
            pct = 100.0 * bytes_done / max(1, target_size)
            log(
                f"  [stage] {bytes_done:,} / {target_size:,} B ({pct:.1f}%) [{idx + 1}/{len(ops)} ops]"
            )
            last_log = now
    return time.monotonic() - t_xfer_start


def execute_flash_session(  # noqa: PLR0913
    client: Sfl1Client,
    target_bytes: bytes,
    *,
    base_candidates: Sequence[Path] = (),
    stage_only: bool = False,
    force_full: bool = False,
    force_if_same: bool = False,
    delta_only: bool = False,
    coalesce_gap: int = 512,
    log: Callable[[str], None] = print,
) -> dict[str, Any]:
    """Execute probe -> (delta or full) stage -> disk read-back verify -> optional promote."""
    target_crc = crc32_u32(target_bytes)
    target_size = len(target_bytes)

    t0 = time.monotonic()
    live_size, live_crc = client.probe(PROBE_TARGET_BIN)
    t_probe = time.monotonic() - t0
    log(
        f"[probe] /dev1/X2J/APP/APP.BIN: {live_size:,} B, CRC-32 {hex32(live_crc)} ({t_probe:.2f}s)"
    )

    if live_size == target_size and live_crc == target_crc and not force_if_same:
        log("[skip] Live APP.BIN already matches target CRC-32; nothing to write.")
        return {
            "action": "already_up_to_date",
            "live_size": live_size,
            "live_crc32": hex32(live_crc),
            "promoted": False,
        }

    mode, base_path, ops, summary = _plan_flash_transfer(
        target_bytes,
        live_size=live_size,
        live_crc=live_crc,
        base_candidates=base_candidates,
        force_full=force_full,
        delta_only=delta_only,
        coalesce_gap=coalesce_gap,
        log=log,
    )

    client.open_tmp(use_base_copy=(mode == "delta"), total_size=target_size)
    t_xfer = _stream_flash_ops(client, ops, target_size, log)

    t_ver_start = time.monotonic()
    ver = client.close_and_verify_tmp(target_size, target_crc)
    t_ver = time.monotonic() - t_ver_start
    log(
        f"[verify] APP.TMP read-back PASS: CRC-32 {hex32(ver.val0)}, "
        f"EAC validation {hex32(ver.val1)} ({t_ver:.2f}s)"
    )

    promoted = False
    t_prom = 0.0
    if not stage_only:
        t_prom_start = time.monotonic()
        pr = client.promote(target_crc)
        t_prom = time.monotonic() - t_prom_start
        promoted = True
        log(
            f"[promote] Atomic commit + APP.BAK sync PASS: steps={pr.val0}, "
            f"CRC-32 {hex32(pr.val1)} ({t_prom:.2f}s)"
        )
    else:
        log(
            "[stage-only] Skipping promote; verified image left at /dev1/X2J/APP/APP.TMP."
        )

    return {
        "action": "flashed" if promoted else "staged_only",
        "mode": mode,
        "base_path": str(base_path) if base_path is not None else None,
        "summary": summary,
        "live_before": {"size": live_size, "crc32": hex32(live_crc)},
        "target": {"size": target_size, "crc32": hex32(target_crc)},
        "promoted": promoted,
        "timings_s": {
            "probe": round(t_probe, 3),
            "stage": round(t_xfer, 3),
            "verify": round(t_ver, 3),
            "promote": round(t_prom, 3),
            "total": round(time.monotonic() - t0, 3),
        },
    }


def _prepare_part_resume_offset(part_path: Path, total_size: int) -> int:
    if not part_path.is_file():
        return 0
    existing = part_path.stat().st_size
    if 0 < existing < total_size:
        return existing
    part_path.unlink()
    return 0


def dump_base_app(
    client: Sfl1Client,
    out_path: Path,
    *,
    chunk_size: int = DEFAULT_DUMP_CHUNK,
    progress_cb: Callable[[int, int], None] | None = None,
) -> dict[str, Any]:
    """Stream live /dev1/X2J/APP/APP.BIN over CMD_READ_BASE with resume & dual checksum verification."""
    if not (1 <= chunk_size <= MAX_READ_CHUNK):
        raise SerialFlashError(f"chunk_size {chunk_size} outside [1, {MAX_READ_CHUNK}]")
    total_size, expected_crc = client.probe(PROBE_TARGET_BIN)
    if total_size == 0:
        raise SerialFlashError("Target APP.BIN reported size 0")
    out_path.parent.mkdir(parents=True, exist_ok=True)
    part_path = out_path.with_suffix(out_path.suffix + ".part")
    offset = _prepare_part_resume_offset(part_path, total_size)

    t0 = time.monotonic()
    mode = "r+b" if offset > 0 else "wb"
    with part_path.open(mode) as fh:
        if offset > 0:
            fh.seek(offset)
        while offset < total_size:
            want = min(chunk_size, total_size - offset)
            chunk = client.read_base(offset, want)
            if not chunk:
                raise SerialFlashError(
                    f"Unexpected EOF from target APP.BIN at {offset}/{total_size}"
                )
            fh.write(chunk)
            offset += len(chunk)
            if progress_cb is not None:
                progress_cb(offset, total_size)

    raw = part_path.read_bytes()
    actual_crc = crc32_u32(raw)
    if len(raw) != total_size or actual_crc != expected_crc:
        raise SerialFlashError(
            f"Dumped APP.BIN verification failed: size={len(raw)}/{total_size}, "
            f"crc32={hex32(actual_crc)}/{hex32(expected_crc)}"
        )
    eac = trailing_checksum_observation(raw)
    if out_path.exists():
        with contextlib.suppress(OSError):
            out_path.chmod(0o644)
    part_path.replace(out_path)
    return {
        "out_path": str(out_path),
        "size_bytes": len(raw),
        "crc32": hex32(actual_crc),
        "sha256": sha256_bytes(raw),
        "trailing_checksum_valid": bool(eac["valid_as_complete_descriptor_region"]),
        "elapsed_seconds": round(time.monotonic() - t0, 2),
    }


def load_nor_sector_crc_map(map_path: Path) -> dict[int, int]:
    """Load per-64-KiB-sector expected NOR CRC-32 values keyed by start address."""
    payload = json.loads(map_path.read_text(encoding="utf-8"))
    sectors = payload.get("sectors")
    if not isinstance(sectors, list) or not sectors:
        raise SerialFlashError(f"Invalid NOR sector CRC map: {map_path}")
    out: dict[int, int] = {}
    for entry in sectors:
        addr = int(str(entry["addr"]), 0)
        crc = int(str(entry["crc32"]), 0)
        out[addr] = crc
    return out


def resolve_nor_map_contiguous_range(
    expected_sector_crcs: dict[int, int],
    *,
    sector_size: int = 0x10000,
) -> tuple[int, int]:
    """Return (start_va, total_size) for a non-empty contiguous NOR sector map."""
    if sector_size <= 0:
        raise SerialFlashError(f"sector_size must be positive, got {sector_size}")
    if not expected_sector_crcs:
        raise SerialFlashError("NOR sector CRC map is empty")
    addrs = sorted(expected_sector_crcs)
    for addr in addrs:
        if addr % sector_size != 0:
            raise SerialFlashError(
                f"NOR map sector {hex32(addr)} is not aligned to {hex32(sector_size)}"
            )
    expected_span = [
        (addrs[0] + idx * sector_size) & 0xFFFFFFFF for idx in range(len(addrs))
    ]
    if addrs != expected_span:
        raise SerialFlashError(
            f"NOR sector CRC map is non-contiguous between {hex32(addrs[0])} "
            f"and {hex32(addrs[-1])}"
        )
    return addrs[0], len(addrs) * sector_size


def validate_nor_sector_verification_args(
    start_va: int,
    total_size: int,
    sector_size: int,
    expected_sector_crcs: dict[int, int] | None,
) -> None:
    """Fail-closed validation of range alignment and coverage against a NOR CRC map."""
    if expected_sector_crcs is None:
        return
    if not expected_sector_crcs:
        raise SerialFlashError("NOR sector CRC map is empty")
    if sector_size <= 0:
        raise SerialFlashError(
            f"sector_size must be positive for NOR verification, got {sector_size}"
        )
    if start_va % sector_size != 0:
        raise SerialFlashError(
            f"start_va {hex32(start_va)} is not aligned to sector size {hex32(sector_size)}"
        )
    if total_size <= 0 or total_size % sector_size != 0:
        raise SerialFlashError(
            f"read size {hex32(total_size)} must be a positive multiple of "
            f"sector size {hex32(sector_size)} for NOR map verification"
        )
    missing = [
        hex32((start_va + idx * sector_size) & 0xFFFFFFFF)
        for idx in range(total_size // sector_size)
        if ((start_va + idx * sector_size) & 0xFFFFFFFF) not in expected_sector_crcs
    ]
    if missing:
        raise SerialFlashError(
            f"NOR sector CRC map is missing {len(missing)} requested sector(s): "
            + ", ".join(missing[:4])
        )


def _verify_memory_sectors(
    raw: bytes,
    start_va: int,
    sector_size: int,
    expected_sector_crcs: dict[int, int] | None,
) -> list[dict[str, Any]]:
    if expected_sector_crcs is not None:
        validate_nor_sector_verification_args(
            start_va, len(raw), sector_size, expected_sector_crcs
        )
    elif sector_size <= 0 or len(raw) % sector_size != 0:
        return []
    sectors_report: list[dict[str, Any]] = []
    mismatches: list[dict[str, Any]] = []
    for sec_idx in range(len(raw) // sector_size):
        sec_addr = (start_va + sec_idx * sector_size) & 0xFFFFFFFF
        sec_bytes = raw[sec_idx * sector_size : (sec_idx + 1) * sector_size]
        sec_crc = crc32_u32(sec_bytes)
        sec_entry: dict[str, Any] = {
            "index": sec_idx,
            "addr": hex32(sec_addr),
            "crc32": hex32(sec_crc),
        }
        if expected_sector_crcs is not None:
            exp_crc = expected_sector_crcs[sec_addr]
            matched = sec_crc == exp_crc
            sec_entry["expected_crc32"] = hex32(exp_crc)
            sec_entry["matches_expected"] = matched
            if not matched:
                mismatches.append(sec_entry)
        sectors_report.append(sec_entry)
    if mismatches:
        raise SerialFlashError(
            f"NOR sector CRC-32 mismatch across {len(mismatches)} sector(s): "
            + ", ".join(
                f"{m['addr']} got {m['crc32']} != {m['expected_crc32']}"
                for m in mismatches[:4]
            )
        )
    return sectors_report


def dump_memory_region(  # noqa: PLR0913
    client: Sfl1Client,
    start_va: int,
    total_size: int,
    out_path: Path | None = None,
    *,
    chunk_size: int = DEFAULT_DUMP_CHUNK,
    expected_sector_crcs: dict[int, int] | None = None,
    sector_size: int = 0x10000,
    progress_cb: Callable[[int, int], None] | None = None,
) -> dict[str, Any]:
    """Read-only stream of [start_va, start_va + total_size) over SFL1 CMD_READ_MEM."""
    if total_size <= 0:
        raise SerialFlashError(f"total_size must be positive, got {total_size}")
    if not (1 <= chunk_size <= MAX_READ_CHUNK):
        raise SerialFlashError(f"chunk_size {chunk_size} outside [1, {MAX_READ_CHUNK}]")
    validate_nor_sector_verification_args(
        start_va, total_size, sector_size, expected_sector_crcs
    )

    t0 = time.monotonic()
    buf = bytearray()
    offset = 0
    while offset < total_size:
        want = min(chunk_size, total_size - offset)
        chunk = client.read_mem((start_va + offset) & 0xFFFFFFFF, want)
        buf.extend(chunk)
        offset += len(chunk)
        if progress_cb is not None:
            progress_cb(offset, total_size)

    raw = bytes(buf)
    sectors_report = _verify_memory_sectors(
        raw, start_va, sector_size, expected_sector_crcs
    )

    if out_path is not None:
        out_path.parent.mkdir(parents=True, exist_ok=True)
        part_path = out_path.with_suffix(out_path.suffix + ".part")
        part_path.write_bytes(raw)
        if out_path.exists():
            with contextlib.suppress(OSError):
                out_path.chmod(0o644)
        part_path.replace(out_path)

    return {
        "start_va": hex32(start_va),
        "size_bytes": len(raw),
        "out_path": str(out_path) if out_path is not None else None,
        "crc32": hex32(crc32_u32(raw)),
        "sha256": sha256_bytes(raw),
        "sector_count": len(sectors_report),
        "sectors_expected_in_map": (
            len(expected_sector_crcs) if expected_sector_crcs is not None else 0
        ),
        "sectors_verified": sum(
            1 for s in sectors_report if s.get("matches_expected") is True
        ),
        "sectors": sectors_report,
        "elapsed_seconds": round(time.monotonic() - t0, 2),
    }
