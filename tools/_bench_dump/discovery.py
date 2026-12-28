"""Pure read-only `xanavi>` `d` bootstrap discovery for arbitrary 08IT APP.BIN builds.

Discovers firmware family/release, section bounds, and exact VxWorks kernel
primitives (`malloc`, `free`, `cacheSh7750TextUpdate`, `open`, `close`, `read`,
`write`, `ioctl`, `lseek`, and optional `taskDelay`) solely through read-only
`d` memory inspection starting from the architectural header at `0x08002000`,
verifying every single candidate against masked SH-4 opcode signatures before
returning. Zero RAM, HDD, NOR, or PROM writes occur during discovery.
"""

from __future__ import annotations

import contextlib
from dataclasses import dataclass
import re
import struct
from typing import TYPE_CHECKING, Any

from tools._bench_serial_flash.protocol import SerialFlashError
from tools._bench_serial_flash.session import _read_until, _sync_root_prompt
from tools._resolve_target.catalog import RUNTIME_BASE
from tools._resolve_target.signatures import load_signatures
from tools.app_console_serial_adapter import (
    ConsoleResponseSessionError,
    display_call_line,
    hex32,
    parse_display_words,
)

if TYPE_CHECKING:
    from collections.abc import Callable, Sequence

    from tools.serial_transport import ByteTransport

    MemReader = Callable[[int, int], bytes]
    MaskedSig = Sequence[Sequence[int]]

SDRAM_END_LIMIT = 0x14AE0000
DISPLAY_MAX_U32_PER_CALL = 64  # 256 B per `d` request
FAMILY_RE = re.compile(r"^X[1-9][A-Z]$")

# Exact 11-instruction VxWorks memLib malloc/free wrapper around memPartAlloc/memPartFree
_MALLOC_FREE_SIG: tuple[tuple[int, int], ...] = (
    (0x2FE6, 0xFFFF),  # mov.l r14,@-r15
    (0x6543, 0xFFFF),  # mov r4,r5
    (0xD100, 0xFF00),  # mov.l @(disp,pc),r1
    (0x4F22, 0xFFFF),  # sts.l PR,@-r15
    (0xD400, 0xFF00),  # mov.l @(disp,pc),r4
    (0x410B, 0xFFFF),  # jsr @r1
    (0x6EF3, 0xFFFF),  # mov r15,r14
    (0x6FE3, 0xFFFF),  # mov r14,r15
    (0x4F26, 0xFFFF),  # lds.l @r15+,PR
    (0x000B, 0xFFFF),  # rts
    (0x6EF6, 0xFFFF),  # mov.l @r15+,r14
)

# Exact 6-instruction VxWorks cacheEnable / cacheLib vtable wrapper prologue
_CACHE_ENABLE_SIG: tuple[tuple[int, int], ...] = (
    (0x2FE6, 0xFFFF),  # mov.l r14,@-r15
    (0xD100, 0xFF00),  # mov.l @(disp,pc),r1 (&cacheLib)
    (0x4F22, 0xFFFF),  # sts.l PR,@-r15
    (0x6112, 0xFFFF),  # mov.l @r1,r1
    (0x2118, 0xFFFF),  # tst r1,r1
    (0x8D00, 0xFF00),  # bt/s ...
)

# Fixed relative offsets inside VxWorks 5.5 ioLib.o (verified by opcode signature)
_IOLIB_CLOSE_DELTA = 0x3E0
_IOLIB_READ_DELTA = 0x4E0
_IOLIB_WRITE_DELTA = 0x540
_IOLIB_IOCTL_DELTA = 0x5A0
_IOLIB_LSEEK_DELTA = 0x5C0
_TASK_DELAY_HINT_DELTA = 0x30020


class UniversalDumpError(RuntimeError):
    """Raised when read-only discovery, universal staging, or dumping fails."""


@dataclass(frozen=True)
class LiveAppHeader:
    """Header identity and section bounds read from live RAM at 0x08002000."""

    family: str
    release: str
    entry_va: int
    text_start: int
    text_end: int
    data_start: int
    data_end: int
    bss_start: int
    bss_end: int


@dataclass(frozen=True)
class DiscoveredTarget:
    """Signature-verified runtime primitives and HDD paths for any 08IT firmware."""

    family: str
    release: str
    entry_va: int
    text_start: int
    text_end: int
    data_start: int
    data_end: int
    bss_start: int
    bss_end: int
    usr_init_va: int
    usr_root_va: int
    cache_lib_vtable_va: int
    malloc_va: int
    free_va: int
    cache_text_update_va: int
    open_va: int
    close_va: int
    read_va: int
    write_va: int
    ioctl_va: int
    lseek_va: int
    task_delay_va: int
    path_bin: str
    path_bak: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "family": self.family,
            "release": self.release,
            "entry_va": hex32(self.entry_va),
            "text_start": hex32(self.text_start),
            "text_end": hex32(self.text_end),
            "data_start": hex32(self.data_start),
            "data_end": hex32(self.data_end),
            "bss_start": hex32(self.bss_start),
            "bss_end": hex32(self.bss_end),
            "usr_init_va": hex32(self.usr_init_va),
            "usr_root_va": hex32(self.usr_root_va),
            "cache_lib_vtable_va": hex32(self.cache_lib_vtable_va),
            "primitives": {
                "malloc": hex32(self.malloc_va),
                "free": hex32(self.free_va),
                "cacheSh7750TextUpdate": hex32(self.cache_text_update_va),
                "open": hex32(self.open_va),
                "close": hex32(self.close_va),
                "read": hex32(self.read_va),
                "write": hex32(self.write_va),
                "ioctl": hex32(self.ioctl_va),
                "lseek": hex32(self.lseek_va),
                "taskDelay": hex32(self.task_delay_va)
                if self.task_delay_va
                else "on_device_scan",
            },
            "path_bin": self.path_bin,
            "path_bak": self.path_bak,
        }


def _trim_display_response(raw: bytes, cmd_prefix: bytes) -> bytes:
    """Isolate one `d` response frame, tolerating missing echo and trailing noise."""
    view = raw
    echo_idx = view.rfind(cmd_prefix)
    if echo_idx >= 0:
        view = view[echo_idx + len(cmd_prefix) :]
    prompt_idx = view.find(b"xanavi>")
    if prompt_idx >= 0:
        return view[: prompt_idx + len(b"xanavi>")]
    return view


def _read_display_chunk(
    transport: ByteTransport,
    va: int,
    chunk_words: int,
    *,
    timeout_seconds: float,
    max_retries: int,
) -> tuple[int, ...]:
    cmd_bytes = display_call_line(va, chunk_words, 4).encode("ascii")

    def _has_prompt(buf: bytes) -> bool:
        echo_idx = buf.rfind(cmd_bytes)
        start = echo_idx + len(cmd_bytes) if echo_idx >= 0 else 0
        return buf.find(b"xanavi>", start) >= 0

    attempts = max(1, max_retries)
    last_error: Exception | None = None
    for attempt in range(attempts):
        try:
            transport.write(cmd_bytes + b"\r")
            raw = _read_until(
                transport,
                _has_prompt,
                timeout_seconds=timeout_seconds,
            )
            framed = _trim_display_response(raw, cmd_bytes)
            return parse_display_words(framed, va, chunk_words, 4)
        except (ConsoleResponseSessionError, SerialFlashError) as exc:
            last_error = exc
            if attempt + 1 < attempts:
                with contextlib.suppress(ConsoleResponseSessionError, SerialFlashError):
                    _sync_root_prompt(
                        transport, timeout_seconds=min(5.0, timeout_seconds)
                    )
    raise UniversalDumpError(
        f"Failed to read {chunk_words * 4} B at {hex32(va)} via `d` "
        f"after {attempts} attempts: {last_error}"
    ) from last_error


def make_console_reader(
    transport: ByteTransport,
    *,
    timeout_seconds: float = 10.0,
    max_retries: int = 3,
) -> MemReader:
    """Create a read-only `d <va>,<n>,4` memory reader over a live `xanavi>` console."""

    def _read(va: int, size_bytes: int) -> bytes:
        if va % 4 != 0 or size_bytes <= 0 or size_bytes % 4 != 0:
            raise UniversalDumpError(
                f"Unaligned read request: va={hex32(va)} size={size_bytes}"
            )
        out = bytearray()
        cur = va
        rem_words = size_bytes // 4
        while rem_words > 0:
            chunk_words = min(rem_words, DISPLAY_MAX_U32_PER_CALL)
            words = _read_display_chunk(
                transport,
                cur,
                chunk_words,
                timeout_seconds=timeout_seconds,
                max_retries=max_retries,
            )
            out.extend(struct.pack(f"<{chunk_words}I", *words))
            cur += chunk_words * 4
            rem_words -= chunk_words
        return bytes(out)

    return _read


def _extract_movl_literals(
    buf: bytes, base_va: int, scan_bytes: int | None = None
) -> list[tuple[int, int, int]]:
    """Decode `(insn_va, reg_num, loaded_u32)` for SH-4 `mov.l @(disp,PC),Rn` in `buf`."""
    limit = len(buf) if scan_bytes is None else min(len(buf), scan_bytes)
    out: list[tuple[int, int, int]] = []
    for off in range(0, limit - 1, 2):
        hw = struct.unpack_from("<H", buf, off)[0]
        if (hw & 0xF000) != 0xD000:
            continue
        disp = hw & 0xFF
        rn = (hw >> 8) & 0xF
        va = base_va + off
        pool_off = ((va & ~3) + 4 + disp * 4) - base_va
        if 0 <= pool_off <= len(buf) - 4:
            val = struct.unpack_from("<I", buf, pool_off)[0]
            out.append((va, rn, val))
    return out


def _read_movl_literals(
    reader: MemReader, base_va: int, code_span: int
) -> list[tuple[int, int, int]]:
    """Read `code_span` bytes of SH-4 code and resolve all `mov.l @(disp,PC),Rn` literals."""
    code_aligned = (code_span + 3) & ~3
    code_buf = reader(base_va, code_aligned)
    refs: list[tuple[int, int, int]] = []
    for off in range(0, min(len(code_buf), code_span) - 1, 2):
        hw = struct.unpack_from("<H", code_buf, off)[0]
        if (hw & 0xF000) != 0xD000:
            continue
        disp = hw & 0xFF
        rn = (hw >> 8) & 0xF
        va = base_va + off
        pool_va = (va & ~3) + 4 + disp * 4
        refs.append((va, rn, pool_va))
    if not refs:
        return []
    min_pool = min(p for _va, _rn, p in refs)
    max_pool_end = max(p for _va, _rn, p in refs) + 4
    # Reuse code_buf when all literal pool words already fall inside it
    if base_va <= min_pool and max_pool_end <= base_va + len(code_buf):
        pool_base, pool_buf = base_va, code_buf
    else:
        pool_base = min_pool
        pool_buf = reader(pool_base, max_pool_end - pool_base)
    out: list[tuple[int, int, int]] = []
    for va, rn, pool_va in refs:
        poff = pool_va - pool_base
        if 0 <= poff <= len(pool_buf) - 4:
            out.append((va, rn, struct.unpack_from("<I", pool_buf, poff)[0]))
    return out


def _matches_masked_sig(raw: bytes, sig: MaskedSig) -> bool:
    need = len(sig) * 2
    if len(raw) < need:
        return False
    for idx, pair in enumerate(sig):
        hw = struct.unpack_from("<H", raw, idx * 2)[0]
        if (hw & int(pair[1])) != int(pair[0]):
            return False
    return True


def _verify_sig_at(reader: MemReader, va: int, sig: MaskedSig) -> bool:
    nbytes = ((len(sig) * 2) + 3) & ~3
    raw = reader(va, nbytes)
    return _matches_masked_sig(raw, sig)


def read_live_app_header_with_reader(reader: MemReader) -> LiveAppHeader:
    """Read and validate live APP.BIN header metadata and section bounds via `reader`."""
    hdr0 = reader(RUNTIME_BASE, 48)
    entry_va = struct.unpack_from("<I", hdr0, 0x04)[0]
    text_start, text_end, data_start, data_end, bss_start, bss_end = struct.unpack_from(
        "<6I", hdr0, 0x10
    )
    if text_start != RUNTIME_BASE:
        raise UniversalDumpError(
            f"Unexpected APP text_start {hex32(text_start)} (expected {hex32(RUNTIME_BASE)})"
        )
    if not (
        text_start
        < text_end
        <= data_start
        < data_end
        <= bss_start
        < bss_end
        <= SDRAM_END_LIMIT
    ):
        raise UniversalDumpError(
            f"Invalid APP section layout: text={hex32(text_start)}..{hex32(text_end)} "
            f"data={hex32(data_start)}..{hex32(data_end)} "
            f"bss={hex32(bss_start)}..{hex32(bss_end)}"
        )
    if not (text_start <= entry_va < text_end) or (entry_va & 3) != 0:
        raise UniversalDumpError(f"Invalid APP entry_va {hex32(entry_va)}")

    fam_raw = reader(RUNTIME_BASE + 0x110, 16)
    family = fam_raw[:3].decode("ascii", errors="replace")
    if not FAMILY_RE.fullmatch(family):
        raise UniversalDumpError(
            f"Invalid APP family bytes at 0x08002110: {fam_raw[:4]!r}"
        )

    rel_raw = reader(RUNTIME_BASE + 0x160, 32)
    release = rel_raw.split(b"\x00", 1)[0].decode("ascii", errors="replace").strip()
    if not release:
        release = f"{family}00000"

    return LiveAppHeader(
        family=family,
        release=release,
        entry_va=entry_va,
        text_start=text_start,
        text_end=text_end,
        data_start=data_start,
        data_end=data_end,
        bss_start=bss_start,
        bss_end=bss_end,
    )


def read_live_app_header(
    transport: ByteTransport, *, timeout_seconds: float = 10.0
) -> LiveAppHeader:
    """Sync `xanavi>` and read live APP.BIN header metadata strictly read-only."""
    _sync_root_prompt(transport, timeout_seconds=timeout_seconds)
    return read_live_app_header_with_reader(
        make_console_reader(transport, timeout_seconds=timeout_seconds)
    )


def _find_usr_init(reader: MemReader, hdr: LiveAppHeader) -> int:
    loads = _read_movl_literals(reader, hdr.entry_va, 16)
    cands = [
        val
        for _va, rn, val in loads
        if rn == 0 and hdr.text_start < val < hdr.text_end and (val & 3) == 0
    ]
    if not cands:
        cands = [
            val
            for _va, _rn, val in loads
            if hdr.text_start < val < hdr.text_end and (val & 3) == 0
        ]
    if not cands:
        raise UniversalDumpError(
            f"Could not locate usrInit target in entry point {hex32(hdr.entry_va)}"
        )
    return cands[-1]


def _find_cache_and_usr_root(
    reader: MemReader,
    hdr: LiveAppHeader,
    usr_init_va: int,
    ctxt_sig: MaskedSig,
) -> tuple[int, int, int]:
    loads = _read_movl_literals(reader, usr_init_va, 0xA0)

    r4_text = [
        val
        for _va, rn, val in loads
        if rn == 4 and hdr.text_start <= val < hdr.text_end and (val & 3) == 0
    ]
    if not r4_text:
        raise UniversalDumpError(
            f"Could not locate usrRoot pointer in usrInit ({hex32(usr_init_va)})"
        )
    usr_root_va = r4_text[-1]

    r9_text = [
        val
        for _va, rn, val in loads
        if rn == 9 and hdr.text_start <= val < hdr.text_end and (val & 3) == 0
    ]
    r10_text = [
        val
        for _va, rn, val in loads
        if rn == 10 and hdr.text_start <= val < hdr.text_end and (val & 3) == 0
    ]
    cache_cands: list[int] = [
        a for a in r9_text if any(a == b + 0x40 for b in r10_text)
    ]
    for val in r9_text + r10_text:
        if val not in cache_cands:
            cache_cands.append(val)

    for cand in cache_cands:
        cbuf = reader(cand, 64)
        if not _matches_masked_sig(cbuf, _CACHE_ENABLE_SIG):
            continue
        cloads = _extract_movl_literals(cbuf, cand, 32)
        vtables = [
            val
            for _va, rn, val in cloads
            if rn == 1 and hdr.data_start <= val < hdr.bss_end and (val & 3) == 0
        ]
        for vtable_va in vtables:
            vt_buf = reader(vtable_va, 32)
            ctxt_va = struct.unpack_from("<I", vt_buf, 0x1C)[0]
            if (
                hdr.text_start <= ctxt_va < hdr.text_end
                and (ctxt_va & 3) == 0
                and _verify_sig_at(reader, ctxt_va, ctxt_sig)
            ):
                return usr_root_va, vtable_va, ctxt_va

    raise UniversalDumpError(
        f"Failed to verify cacheSh7750TextUpdate from live cacheLib vtable via usrInit {hex32(usr_init_va)}"
    )


def _check_malloc_free_pair(
    reader: MemReader,
    hdr: LiveAppHeader,
    malloc_va: int,
    free_va: int,
) -> bool:
    if not (
        hdr.text_start <= malloc_va < hdr.text_end - 32
        and hdr.text_start <= free_va < hdr.text_end - 32
    ):
        return False
    mbuf = reader(malloc_va, 32)
    fbuf = reader(free_va, 32)
    if not (
        _matches_masked_sig(mbuf, _MALLOC_FREE_SIG)
        and _matches_masked_sig(fbuf, _MALLOC_FREE_SIG)
    ):
        return False
    ml = {rn: val for _va, rn, val in _extract_movl_literals(mbuf, malloc_va, 22)}
    fl = {rn: val for _va, rn, val in _extract_movl_literals(fbuf, free_va, 22)}
    m_callee, m_part = ml.get(1, 0), ml.get(4, 0)
    f_callee, f_part = fl.get(1, 0), fl.get(4, 0)
    return (
        m_part != 0
        and m_part == f_part
        and hdr.bss_start <= m_part < hdr.bss_end
        and hdr.text_start <= m_callee < f_callee < hdr.text_end
    )


def _find_malloc_free(
    reader: MemReader,
    hdr: LiveAppHeader,
    ur_text_ptrs: list[int],
) -> tuple[int, int]:
    # Fast path: in VxWorks memLib, malloc = memShowInit - 0x60, free = memShowInit - 0x40
    # and memShowInit is among the first calls in usrRoot.
    checked_anchors: list[int] = []
    for anchor in ur_text_ptrs[:6]:
        if anchor in checked_anchors:
            continue
        checked_anchors.append(anchor)
        if _check_malloc_free_pair(reader, hdr, anchor - 0x60, anchor - 0x40):
            return anchor - 0x60, anchor - 0x40

    # Fallback: bounded 512-byte window preceding the first few usrRoot anchors
    for anchor in checked_anchors[:3]:
        win_start = max(hdr.text_start, (anchor - 0x200) & ~3)
        win_size = anchor - win_start
        if win_size < 64:
            continue
        window = reader(win_start, win_size)
        for off in range(0, win_size - 60, 4):
            if _matches_masked_sig(
                window[off : off + 32], _MALLOC_FREE_SIG
            ) and _matches_masked_sig(window[off + 32 : off + 64], _MALLOC_FREE_SIG):
                m_va = win_start + off
                f_va = m_va + 0x20
                if _check_malloc_free_pair(reader, hdr, m_va, f_va):
                    return m_va, f_va

    raise UniversalDumpError(
        "Failed to locate signature-verified VxWorks malloc/free wrappers from usrRoot"
    )


def _find_iolib_and_delay(
    reader: MemReader,
    hdr: LiveAppHeader,
    ur_text_ptrs: list[int],
    func_sigs: dict[str, Any],
) -> tuple[int, int, int, int, int, int, int]:
    ur_set = set(ur_text_ptrs)
    open_cands: list[int] = [
        va for va in ur_text_ptrs if (va + _IOLIB_IOCTL_DELTA) in ur_set
    ]
    for va in ur_text_ptrs:
        if va not in open_cands:
            open_cands.append(va)

    open_sig = func_sigs["open"]["sig"]
    close_sig = func_sigs["close"]["sig"]
    read_sig = func_sigs["read"]["sig"]
    write_sig = func_sigs["write"]["sig"]
    ioctl_sig = func_sigs["ioctl"]["sig"]
    lseek_sig = func_sigs["lseek"]["sig"]
    delay_sig = func_sigs["taskDelay"]["sig"]

    seen: set[int] = set()
    for cand_open in open_cands:
        if cand_open in seen:
            continue
        seen.add(cand_open)
        cand_close = cand_open + _IOLIB_CLOSE_DELTA
        cand_read = cand_open + _IOLIB_READ_DELTA
        cand_write = cand_open + _IOLIB_WRITE_DELTA
        cand_ioctl = cand_open + _IOLIB_IOCTL_DELTA
        cand_lseek = cand_open + _IOLIB_LSEEK_DELTA
        if cand_lseek + 80 > hdr.text_end:
            continue
        if not _verify_sig_at(reader, cand_open, open_sig):
            continue
        if not (
            _verify_sig_at(reader, cand_ioctl, ioctl_sig)
            and _verify_sig_at(reader, cand_close, close_sig)
            and _verify_sig_at(reader, cand_read, read_sig)
            and _verify_sig_at(reader, cand_write, write_sig)
            and _verify_sig_at(reader, cand_lseek, lseek_sig)
        ):
            continue

        # Fast-path hint for taskDelay; 0 delegates unique scan to URD1 on-device.
        delay_cand = cand_open + _TASK_DELAY_HINT_DELTA
        task_delay_va = 0
        if delay_cand + 80 <= hdr.text_end and _verify_sig_at(
            reader, delay_cand, delay_sig
        ):
            task_delay_va = delay_cand
        return (
            cand_open,
            cand_close,
            cand_read,
            cand_write,
            cand_ioctl,
            cand_lseek,
            task_delay_va,
        )

    raise UniversalDumpError(
        "Failed to verify VxWorks ioLib primitives (open/close/read/write/ioctl/lseek) from usrRoot"
    )


def discover_target_primitives_with_reader(
    reader: MemReader,
    *,
    signatures: dict[str, Any] | None = None,
) -> DiscoveredTarget:
    """Run full pure-read-only discovery using an abstract aligned memory reader."""
    sigs = signatures if signatures is not None else load_signatures()
    func_sigs: dict[str, Any] = sigs["functions"]

    hdr = read_live_app_header_with_reader(reader)
    usr_init_va = _find_usr_init(reader, hdr)
    usr_root_va, cache_vtable_va, ctxt_va = _find_cache_and_usr_root(
        reader, hdr, usr_init_va, func_sigs["cacheSh7750TextUpdate"]["sig"]
    )

    ur_text_ptrs = [
        val
        for _va, _rn, val in _read_movl_literals(reader, usr_root_va, 0x100)
        if hdr.text_start <= val < hdr.text_end and (val & 3) == 0
    ]
    if not ur_text_ptrs:
        raise UniversalDumpError(
            f"No text pointers decoded from usrRoot ({hex32(usr_root_va)})"
        )

    malloc_va, free_va = _find_malloc_free(reader, hdr, ur_text_ptrs)
    (
        open_va,
        close_va,
        read_va,
        write_va,
        ioctl_va,
        lseek_va,
        task_delay_va,
    ) = _find_iolib_and_delay(reader, hdr, ur_text_ptrs, func_sigs)

    return DiscoveredTarget(
        family=hdr.family,
        release=hdr.release,
        entry_va=hdr.entry_va,
        text_start=hdr.text_start,
        text_end=hdr.text_end,
        data_start=hdr.data_start,
        data_end=hdr.data_end,
        bss_start=hdr.bss_start,
        bss_end=hdr.bss_end,
        usr_init_va=usr_init_va,
        usr_root_va=usr_root_va,
        cache_lib_vtable_va=cache_vtable_va,
        malloc_va=malloc_va,
        free_va=free_va,
        cache_text_update_va=ctxt_va,
        open_va=open_va,
        close_va=close_va,
        read_va=read_va,
        write_va=write_va,
        ioctl_va=ioctl_va,
        lseek_va=lseek_va,
        task_delay_va=task_delay_va,
        path_bin=f"/dev1/{hdr.family}/APP/APP.BIN",
        path_bak=f"/dev1/{hdr.family}/APP/APP.BAK",
    )


def discover_target_primitives(
    transport: ByteTransport,
    *,
    timeout_seconds: float = 10.0,
    signatures: dict[str, Any] | None = None,
) -> DiscoveredTarget:
    """Sync `xanavi>` and discover all read-only dumper primitives strictly via `d`."""
    _sync_root_prompt(transport, timeout_seconds=timeout_seconds)
    reader = make_console_reader(transport, timeout_seconds=timeout_seconds)
    return discover_target_primitives_with_reader(reader, signatures=signatures)


def _slice_app(app_bytes: bytes, va: int, n: int) -> bytes:
    off = va - RUNTIME_BASE
    return app_bytes[off : off + n] if off >= 0 and off + n <= len(app_bytes) else b""


def _find_sh7750_text_update_va(app_bytes: bytes, sh7750_init: int) -> int:
    init_buf = _slice_app(app_bytes, sh7750_init, 0x300)
    init_loads = {
        a: v for a, _r, v in _extract_movl_literals(init_buf, sh7750_init, 0x100)
    }
    for off in range(2, len(init_buf) - 1, 2):
        if struct.unpack_from("<H", init_buf, off)[0] == 0x1217:  # mov.l r1,@(0x1c,r2)
            return init_loads.get(sh7750_init + off - 2, 0)
    return 0


def _sim_live_cache_vtable_overrides(app_bytes: bytes) -> dict[int, bytes]:
    """Simulate boot-time `cacheSh7750LibInit` population of `cacheLib + 0x1c` in `.data`."""
    if len(app_bytes) < 0x100:
        return {}
    entry_va = struct.unpack_from("<I", app_bytes, 0x04)[0]
    ts, te, ds, de, _bs, be = struct.unpack_from("<6I", app_bytes, 0x10)
    if ts != RUNTIME_BASE or not (ts < entry_va < te):
        return {}

    el = _extract_movl_literals(_slice_app(app_bytes, entry_va, 32), entry_va, 16)
    usr_init = next((v for _a, r, v in el if r == 0 and ts < v < te), 0)
    if not usr_init:
        return {}
    uil = _extract_movl_literals(_slice_app(app_bytes, usr_init, 256), usr_init, 0xA0)
    r9s = [v for _a, r, v in uil if r == 9 and ts <= v < te]
    r10s = [v for _a, r, v in uil if r == 10 and ts <= v < te]
    pair = next(((a, b) for a in r9s for b in r10s if a == b + 0x40), None)
    if pair is None:
        return {}

    cache_enable, cache_lib_init = pair
    ce_lits = _extract_movl_literals(
        _slice_app(app_bytes, cache_enable, 64), cache_enable, 32
    )
    cli_lits = _extract_movl_literals(
        _slice_app(app_bytes, cache_lib_init, 64), cache_lib_init, 32
    )
    vtable_va = next((v for _a, r, v in ce_lits if r == 1 and ds <= v < be), 0)
    fn_ptr_va = next((v for _a, r, v in cli_lits if r == 1 and ds <= v < de), 0)
    sh7750_init = (
        struct.unpack_from("<I", app_bytes, fn_ptr_va - RUNTIME_BASE)[0]
        if vtable_va and fn_ptr_va
        else 0
    )
    ctxt_va = (
        _find_sh7750_text_update_va(app_bytes, sh7750_init)
        if ts <= sh7750_init < te
        else 0
    )
    if not ctxt_va:
        return {}
    vt = bytearray(32)
    struct.pack_into("<I", vt, 0x1C, ctxt_va)
    return {vtable_va: bytes(vt)}


def discover_target_primitives_from_image(
    app_bytes: bytes,
    *,
    signatures: dict[str, Any] | None = None,
) -> DiscoveredTarget:
    """Offline discovery over a raw APP.BIN file (simulating boot-populated cacheLib)."""
    overrides = _sim_live_cache_vtable_overrides(app_bytes)

    def _mem_reader(va: int, size_bytes: int) -> bytes:
        for ov_va, ov_data in overrides.items():
            if ov_va <= va and va + size_bytes <= ov_va + len(ov_data):
                s = va - ov_va
                return ov_data[s : s + size_bytes]
        off = va - RUNTIME_BASE
        if off < 0 or off + size_bytes > len(app_bytes):
            raise UniversalDumpError(
                f"Offline image read out of bounds: {hex32(va)}+{size_bytes}"
            )
        return app_bytes[off : off + size_bytes]

    return discover_target_primitives_with_reader(_mem_reader, signatures=signatures)
