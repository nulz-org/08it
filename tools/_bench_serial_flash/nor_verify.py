"""Read-only NOR Flash dumping and fail-closed per-sector CRC-32 verification."""

from __future__ import annotations

import contextlib
from dataclasses import dataclass
import json
import time
from typing import TYPE_CHECKING, Any

from tools._bench_serial_flash.protocol import (
    DEFAULT_DUMP_CHUNK,
    MAX_READ_CHUNK,
    SerialFlashError,
    crc32_u32,
    sha256_bytes,
)
from tools.app_console_serial_adapter import hex32

if TYPE_CHECKING:
    from collections.abc import Callable, Sequence
    from pathlib import Path

    from tools._bench_serial_flash.protocol import Sfl1Client

DEFAULT_NOR_SECTOR_SIZE = 0x10000
_U32_LIMIT = 0x100000000


@dataclass(frozen=True)
class NorVerificationPlan:
    """Validated set of contiguous NOR runs and skipped sectors for one SFL1 session."""

    range_start_va: int
    range_total_size: int
    sector_size: int
    runs: tuple[tuple[int, int], ...]
    skipped_sectors: tuple[int, ...]
    skipped_ranges: tuple[tuple[int, int], ...]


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
    sector_size: int = DEFAULT_NOR_SECTOR_SIZE,
) -> tuple[int, int]:
    """Return (start_va, total_size) for a non-empty contiguous NOR sector map."""
    if sector_size <= 0:
        raise SerialFlashError(f"sector_size must be positive, got {sector_size}")
    if not expected_sector_crcs:
        raise SerialFlashError("NOR sector CRC map is empty")
    addrs = sorted(expected_sector_crcs)
    for addr in addrs:
        if addr < 0 or addr >= _U32_LIMIT:
            raise SerialFlashError(
                f"NOR map sector {addr:#x} is outside 32-bit address space"
            )
        if addr % sector_size != 0:
            raise SerialFlashError(
                f"NOR map sector {hex32(addr)} is not aligned to {hex32(sector_size)}"
            )
    expected_span = [addrs[0] + idx * sector_size for idx in range(len(addrs))]
    if expected_span[-1] + sector_size > _U32_LIMIT:
        raise SerialFlashError("NOR sector CRC map exceeds 32-bit address space")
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
    if start_va < 0 or start_va >= _U32_LIMIT:
        raise SerialFlashError(f"start_va {start_va:#x} is outside 32-bit space")
    if start_va % sector_size != 0:
        raise SerialFlashError(
            f"start_va {hex32(start_va)} is not aligned to sector size {hex32(sector_size)}"
        )
    if total_size <= 0 or total_size % sector_size != 0:
        raise SerialFlashError(
            f"read size {hex32(total_size)} must be a positive multiple of "
            f"sector size {hex32(sector_size)} for NOR map verification"
        )
    if start_va + total_size > _U32_LIMIT:
        raise SerialFlashError(
            f"NOR verification range {hex32(start_va)}+{hex32(total_size)} exceeds 32-bit space"
        )
    missing = [
        hex32(start_va + idx * sector_size)
        for idx in range(total_size // sector_size)
        if (start_va + idx * sector_size) not in expected_sector_crcs
    ]
    if missing:
        raise SerialFlashError(
            f"NOR sector CRC map is missing {len(missing)} requested sector(s): "
            + ", ".join(missing[:4])
        )


def parse_nor_range_spec(spec: str) -> tuple[int, int]:
    """Parse a sector range specification in ADDR:SIZE format (hex or decimal)."""
    parts = spec.split(":")
    if len(parts) != 2 or not parts[0].strip() or not parts[1].strip():
        raise SerialFlashError(
            f"Invalid --skip-nor-range {spec!r}; expected ADDR:SIZE "
            "(for example 0xa0380000:0x40000)"
        )
    try:
        start_va = int(parts[0].strip(), 0)
        size_bytes = int(parts[1].strip(), 0)
    except ValueError as exc:
        raise SerialFlashError(
            f"Invalid --skip-nor-range {spec!r}; expected integer ADDR:SIZE"
        ) from exc
    if start_va < 0 or start_va >= _U32_LIMIT:
        raise SerialFlashError(
            f"Invalid --skip-nor-range {spec!r}; start address outside 32-bit space"
        )
    if size_bytes <= 0:
        raise SerialFlashError(
            f"Invalid --skip-nor-range {spec!r}; size must be positive"
        )
    if start_va + size_bytes > _U32_LIMIT:
        raise SerialFlashError(
            f"Invalid --skip-nor-range {spec!r}; range exceeds 32-bit address space"
        )
    return start_va, size_bytes


def _group_contiguous_sectors(
    addrs: Sequence[int], sector_size: int
) -> tuple[tuple[int, int], ...]:
    if not addrs:
        return ()
    runs: list[tuple[int, int]] = []
    run_start = addrs[0]
    run_count = 1
    for addr in addrs[1:]:
        if addr == run_start + run_count * sector_size:
            run_count += 1
        else:
            runs.append((run_start, run_count * sector_size))
            run_start = addr
            run_count = 1
    runs.append((run_start, run_count * sector_size))
    return tuple(runs)


def _validate_skip_range_against_map(
    skip_range: tuple[int, int],
    active_range: tuple[int, int],
    sector_size: int,
    expected_sector_crcs: dict[int, int],
) -> list[int]:
    skip_start, skip_size = skip_range
    range_start, range_end = active_range
    if skip_start < 0 or skip_size <= 0 or skip_start + skip_size > _U32_LIMIT:
        raise SerialFlashError(f"Invalid skip range {skip_start:#x}:{skip_size:#x}")
    if skip_start % sector_size != 0 or skip_size % sector_size != 0:
        raise SerialFlashError(
            f"--skip-nor-range {hex32(skip_start)}:{hex32(skip_size)} is not "
            f"aligned to sector size {hex32(sector_size)}"
        )
    skip_end = skip_start + skip_size
    sector_addrs = list(range(skip_start, skip_end, sector_size))
    missing = [hex32(addr) for addr in sector_addrs if addr not in expected_sector_crcs]
    if missing:
        raise SerialFlashError(
            f"--skip-nor-range {hex32(skip_start)}:{hex32(skip_size)} "
            f"references sector(s) not in NOR map: " + ", ".join(missing[:4])
        )
    if skip_start < range_start or skip_end > range_end:
        raise SerialFlashError(
            f"--skip-nor-range {hex32(skip_start)}:{hex32(skip_size)} lies "
            f"outside requested NOR range {hex32(range_start)}+{hex32(range_end - range_start)}"
        )
    return sector_addrs


def plan_nor_verification_runs(
    start_va: int,
    total_size: int,
    expected_sector_crcs: dict[int, int],
    skip_ranges: Sequence[tuple[int, int]] = (),
    *,
    sector_size: int = DEFAULT_NOR_SECTOR_SIZE,
) -> NorVerificationPlan:
    """Validate skip ranges against a NOR CRC map and split remaining sectors into runs."""
    validate_nor_sector_verification_args(
        start_va, total_size, sector_size, expected_sector_crcs
    )
    active_range = (start_va, start_va + total_size)
    skipped_set: set[int] = set()
    for skip_range in skip_ranges:
        skipped_set.update(
            _validate_skip_range_against_map(
                skip_range,
                active_range,
                sector_size,
                expected_sector_crcs,
            )
        )

    all_addrs = [
        start_va + idx * sector_size for idx in range(total_size // sector_size)
    ]
    verify_addrs = [addr for addr in all_addrs if addr not in skipped_set]
    if not verify_addrs:
        raise SerialFlashError(
            "All sectors in the requested NOR range are excluded by --skip-nor-range"
        )
    sorted_skipped = tuple(sorted(skipped_set))
    return NorVerificationPlan(
        range_start_va=start_va,
        range_total_size=total_size,
        sector_size=sector_size,
        runs=_group_contiguous_sectors(verify_addrs, sector_size),
        skipped_sectors=sorted_skipped,
        skipped_ranges=_group_contiguous_sectors(sorted_skipped, sector_size),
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
    sector_size: int = DEFAULT_NOR_SECTOR_SIZE,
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


def verify_nor_map_runs(
    client: Sfl1Client,
    plan: NorVerificationPlan,
    expected_sector_crcs: dict[int, int],
    *,
    chunk_size: int = DEFAULT_DUMP_CHUNK,
    progress_cb: Callable[[int, int], None] | None = None,
) -> dict[str, Any]:
    """Verify all planned contiguous NOR runs in a single SFL1 session."""
    if not (1 <= chunk_size <= MAX_READ_CHUNK):
        raise SerialFlashError(f"chunk_size {chunk_size} outside [1, {MAX_READ_CHUNK}]")
    t0 = time.monotonic()
    total_verify_bytes = sum(run_size for _, run_size in plan.runs)
    completed_before = 0
    run_reports: list[dict[str, Any]] = []
    all_sectors: list[dict[str, Any]] = []

    for run_va, run_size in plan.runs:
        run_cb: Callable[[int, int], None] | None = None
        if progress_cb is not None:
            base_done = completed_before

            def _run_progress(
                done: int,
                _run_total: int,
                *,
                offset: int = base_done,
            ) -> None:
                progress_cb(offset + done, total_verify_bytes)

            run_cb = _run_progress

        run_report = dump_memory_region(
            client,
            run_va,
            run_size,
            None,
            chunk_size=chunk_size,
            expected_sector_crcs=expected_sector_crcs,
            sector_size=plan.sector_size,
            progress_cb=run_cb,
        )
        completed_before += run_size
        run_reports.append(
            {
                "start_va": run_report["start_va"],
                "size_bytes": run_report["size_bytes"],
                "crc32": run_report["crc32"],
                "sha256": run_report["sha256"],
                "sector_count": run_report["sector_count"],
            }
        )
        for sec in run_report["sectors"]:
            sec_addr = int(str(sec["addr"]), 0)
            all_sectors.append(
                {
                    **sec,
                    "index": (sec_addr - plan.range_start_va) // plan.sector_size,
                }
            )

    return {
        "start_va": hex32(plan.range_start_va),
        "size_bytes": plan.range_total_size,
        "verified_bytes": total_verify_bytes,
        "out_path": None,
        "runs": run_reports,
        "skipped_ranges": [
            {"start_va": hex32(s_va), "size_bytes": s_sz}
            for s_va, s_sz in plan.skipped_ranges
        ],
        "skipped_sectors": [hex32(addr) for addr in plan.skipped_sectors],
        "sectors_skipped": len(plan.skipped_sectors),
        "sector_count": len(all_sectors),
        "sectors_expected_in_map": len(expected_sector_crcs),
        "sectors_verified": sum(
            1 for sec in all_sectors if sec.get("matches_expected") is True
        ),
        "sectors": all_sectors,
        "elapsed_seconds": round(time.monotonic() - t0, 2),
    }
