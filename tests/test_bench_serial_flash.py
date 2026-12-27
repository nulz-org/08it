"""Unit and live QEMU SH7751R verification tests for tools/bench_serial_flash.py."""

from __future__ import annotations

import json
from pathlib import Path
import re
import shutil
import struct

import pytest

from tools.bench_serial_flash import (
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
    CRC32_VA,
    DEFAULT_MINILOADER_BIN,
    DEFAULT_STAGER_BIN,
    ERR_CRC,
    EXPECTED_MINILOADER_SHA256,
    EXPECTED_MINILOADER_SIZE,
    EXPECTED_STAGER_SHA256,
    EXPECTED_STAGER_SIZE,
    MAX_WRITE_CHUNK,
    MINILOADER_OFFSET_IN_ALLOC,
    MINILOADER_READY_TOKEN,
    OSM_FREE_VA,
    OSM_MALLOC_VA,
    PROMOTE_COMMIT_MAGIC,
    PROTOCOL_VERSION,
    SFL1_MAGIC_BYTES,
    SFL1_MAGIC_U32,
    SFR1_MAGIC_BYTES,
    CopyOp,
    SerialFlashError,
    WriteOp,
    _make_valid_eac_image,
    apply_delta_ops,
    build_delta_ops,
    build_full_write_ops,
    crc32_u32,
    decode_response,
    dump_base_app,
    dump_memory_region,
    encode_request,
    execute_flash_session,
    exit_and_free_sfl1,
    load_miniloader_blob,
    load_nor_sector_crc_map,
    load_serial_flasher_blob,
    sha256_bytes,
    stage_and_enter_sfl1,
    summarize_ops,
    validate_target_app_image,
    verify_serial_flasher_in_qemu,
)


class _MockTargetTransport:
    """In-memory mock of both the xanavi> console and the SFL1/SFR1 binary session."""

    def __init__(
        self,
        *,
        files: dict[str, bytes],
        mem_regions: dict[int, bytes] | None = None,
        inject_crc_error_once_on_cmd: int | None = None,
    ) -> None:
        self.files: dict[str, bytearray] = {k: bytearray(v) for k, v in files.items()}
        self.mem_regions: dict[int, bytes] = dict(mem_regions or {})
        self.ram: dict[int, bytearray] = {}
        self.alloc_va = 0x0E200000
        self.freed: list[int] = []
        self.cache_synced: list[tuple[int, int]] = []
        self.mode = "console"  # "console" | "mem" | "mrl1" | "sfl1"
        self.mem_cursor = 0
        self.mrl_dst = 0
        self.mrl_rem = 0
        self.rx_out = bytearray()
        self.console_in = bytearray()
        self.sfl_in = bytearray()
        self.dst_buf: bytearray | None = None
        self.src_data: bytes | None = None
        self.verified_crc: int | None = None
        self.inject_crc_once = inject_crc_error_once_on_cmd

    def _emit_sfr1(self, cmd: int, seq: int, status: int, val0: int, val1: int) -> None:
        body = struct.pack(
            "<4sHHiII",
            SFR1_MAGIC_BYTES,
            cmd & 0xFFFF,
            seq & 0xFFFF,
            status,
            val0 & 0xFFFFFFFF,
            val1 & 0xFFFFFFFF,
        )
        self.rx_out.extend(body + struct.pack("<I", crc32_u32(body)))

    def write(self, data: bytes) -> int:
        if self.mode == "mrl1":
            take = min(len(data), self.mrl_rem)
            off = self.mrl_dst - self.alloc_va
            self.ram[self.alloc_va][off : off + take] = data[:take]
            self.mrl_dst += take
            self.mrl_rem -= take
            if self.mrl_rem == 0:
                self.mode = "console"
                self.rx_out.extend(b"\r\nvalue = 0, = 0x0\r\nxanavi>")
            return len(data)
        if self.mode == "sfl1":
            self.sfl_in.extend(data)
            self._process_sfl1()
            return len(data)

        self.console_in.extend(data)
        while b"\r" in self.console_in:
            idx = self.console_in.index(b"\r")
            line = bytes(self.console_in[:idx]).decode("ascii")
            del self.console_in[: idx + 1]
            self._handle_console_line(line)
        return len(data)

    def read(self, max_bytes: int, timeout_seconds: float) -> bytes:
        if not self.rx_out:
            return b""
        n = min(max_bytes, len(self.rx_out))
        chunk = bytes(self.rx_out[:n])
        del self.rx_out[:n]
        return chunk

    def close(self) -> None:
        return None

    def _handle_mem_line(self, s: str) -> None:
        if s == "q":
            self.mode = "console"
            self.rx_out.extend(b"q\r\nxanavi>")
            return
        val = int(s, 16)
        off = self.mem_cursor - self.alloc_va
        struct.pack_into("<I", self.ram[self.alloc_va], off, val)
        self.mem_cursor += 4
        self.rx_out.extend(f"{s}\r\n{self.mem_cursor:08x}:  00000000-".encode("ascii"))

    def _handle_call_line(self, s: str) -> bool:
        parts = [int(tok, 0) for tok in s[5:].split(",")]
        fn, args = parts[0], parts[1:]
        if fn == OSM_MALLOC_VA:
            self.ram[self.alloc_va] = bytearray(args[0])
            ret = self.alloc_va
            self.rx_out.extend(
                f"{s}\r\nvalue = {ret}, = 0x{ret:x}\r\nxanavi>".encode("ascii")
            )
        elif fn == OSM_FREE_VA:
            self.freed.append(args[0])
            self.rx_out.extend(f"{s}\r\nvalue = 0, = 0x0\r\nxanavi>".encode("ascii"))
        elif fn == CRC32_VA:
            seed, addr, length = args[0], args[1], args[2]
            off = addr - self.alloc_va
            crc = crc32_u32(bytes(self.ram[self.alloc_va][off : off + length]), seed)
            signed_crc = crc if crc < 0x80000000 else crc - (1 << 32)
            self.rx_out.extend(
                f"{s}\r\nvalue = {signed_crc}, = 0x{crc:x}\r\nxanavi>".encode("ascii")
            )
        elif fn == CACHE_TEXT_UPDATE_VA:
            self.cache_synced.append((args[0], args[1]))
            self.rx_out.extend(f"{s}\r\nvalue = 0, = 0x0\r\nxanavi>".encode("ascii"))
        elif fn == self.alloc_va + MINILOADER_OFFSET_IN_ALLOC:
            self.mrl_dst, self.mrl_rem = args[0], args[1]
            self.mode = "mrl1"
            self.rx_out.extend(f"{s}\r\n".encode("ascii") + MINILOADER_READY_TOKEN)
        elif (
            fn == self.alloc_va
            and args[0] == SFL1_MAGIC_U32
            and args[1] == self.alloc_va
        ):
            self.mode = "sfl1"
            self.rx_out.extend(f"{s}\r\n".encode("ascii"))
            self._emit_sfr1(CMD_READY, 0, 0, PROTOCOL_VERSION, MAX_WRITE_CHUNK)
        else:
            return False
        return True

    def _handle_console_line(self, line: str) -> None:
        s = line.strip()
        if self.mode == "mem":
            self._handle_mem_line(s)
            return
        if s == "":
            self.rx_out.extend(b"\r\nxanavi>")
            return
        m_match = re.match(r"^m 0x([0-9a-f]+),4$", s)
        if m_match:
            addr = int(m_match.group(1), 16)
            self.mode = "mem"
            self.mem_cursor = addr
            self.rx_out.extend(f"{s}\r\n{addr:08x}:  00000000-".encode("ascii"))
            return
        if s.startswith("call ") and self._handle_call_line(s):
            return
        raise AssertionError(f"Unexpected console line: {line!r}")

    def _handle_read_mem(self, cmd: int, seq: int, arg0: int, arg1: int) -> None:
        for base, blob in self.mem_regions.items():
            if base <= arg0 and arg0 + arg1 <= base + len(blob):
                off = arg0 - base
                chunk = blob[off : off + arg1]
                self._emit_sfr1(cmd, seq, 0, len(chunk), crc32_u32(chunk))
                self.rx_out.extend(chunk)
                return
        raise AssertionError(f"CMD_READ_MEM out of mocked regions: 0x{arg0:08x}+{arg1}")

    def _handle_sfl1_write_cmd(
        self, cmd: int, seq: int, arg0: int, arg1: int, payload: bytes
    ) -> None:
        if cmd == CMD_OPEN_TMP:
            self.dst_buf = bytearray()
            self.src_data = bytes(self.files["/dev1/X2J/APP/APP.BIN"]) if arg0 else None
            self.verified_crc = None
            self._emit_sfr1(cmd, seq, 0, 10, 11 if arg0 else 0xFFFFFFFF)
        elif cmd == CMD_COPY_BASE:
            assert self.dst_buf is not None and self.src_data is not None
            self.dst_buf.extend(self.src_data[arg0 : arg0 + arg1])
            self._emit_sfr1(cmd, seq, 0, len(self.dst_buf), arg0 + arg1)
        elif cmd == CMD_WRITE_DATA:
            assert self.dst_buf is not None
            self.dst_buf.extend(payload)
            self._emit_sfr1(cmd, seq, 0, len(self.dst_buf), len(payload))
        elif cmd == CMD_CLOSE_AND_VERIFY_TMP:
            assert self.dst_buf is not None
            self.files["/dev1/X2J/APP/APP.TMP"] = bytearray(self.dst_buf)
            tmp = bytes(self.dst_buf)
            self.dst_buf = None
            self.src_data = None
            assert len(tmp) == arg0 and crc32_u32(tmp) == arg1
            self.verified_crc = crc32_u32(tmp)
            self._emit_sfr1(cmd, seq, 0, self.verified_crc, 0)
        else:
            assert cmd == CMD_PROMOTE
            assert arg0 == self.verified_crc and arg1 == PROMOTE_COMMIT_MAGIC
            tmp = self.files.pop("/dev1/X2J/APP/APP.TMP")
            self.files["/dev1/X2J/APP/APP.BIN"] = bytearray(tmp)
            self.files["/dev1/X2J/APP/APP.BAK"] = bytearray(tmp)
            self.verified_crc = None
            self._emit_sfr1(cmd, seq, 0, 6, arg0)

    def _handle_sfl1_cmd(
        self, cmd: int, seq: int, arg0: int, arg1: int, payload: bytes
    ) -> None:
        if cmd in (
            CMD_OPEN_TMP,
            CMD_COPY_BASE,
            CMD_WRITE_DATA,
            CMD_CLOSE_AND_VERIFY_TMP,
            CMD_PROMOTE,
        ):
            self._handle_sfl1_write_cmd(cmd, seq, arg0, arg1, payload)
        elif cmd == CMD_PROBE:
            path = {
                0: "/dev1/X2J/APP/APP.BIN",
                1: "/dev1/X2J/APP/APP.BAK",
                2: "/dev1/X2J/APP/APP.TMP",
            }[arg0]
            data = bytes(self.files[path])
            self._emit_sfr1(cmd, seq, 0, len(data), crc32_u32(data))
        elif cmd == CMD_READ_BASE:
            data = bytes(self.files["/dev1/X2J/APP/APP.BIN"])
            chunk = data[arg0 : arg0 + arg1]
            self._emit_sfr1(cmd, seq, 0, len(chunk), crc32_u32(chunk))
            self.rx_out.extend(chunk)
        elif cmd == CMD_READ_MEM:
            self._handle_read_mem(cmd, seq, arg0, arg1)
        elif cmd == CMD_QUIT:
            self._emit_sfr1(cmd, seq, 0, 0, 0)
            self.mode = "console"
            self.rx_out.extend(b"value = 0, = 0x0\r\nxanavi>")
        else:
            raise AssertionError(f"Unhandled mock SFL1 cmd={cmd}")

    def _process_sfl1(self) -> None:
        while len(self.sfl_in) >= 24:
            magic, cmd, seq, arg0, arg1, plen, wcrc = struct.unpack_from(
                "<4sHHIIII", self.sfl_in, 0
            )
            assert magic == SFL1_MAGIC_BYTES
            if len(self.sfl_in) < 24 + plen:
                return
            hdr = bytes(self.sfl_in[:20])
            payload = bytes(self.sfl_in[24 : 24 + plen])
            del self.sfl_in[: 24 + plen]
            assert crc32_u32(payload, crc32_u32(hdr, 0)) == wcrc

            if self.inject_crc_once == cmd:
                self.inject_crc_once = None
                self._emit_sfr1(cmd, seq, ERR_CRC, 0, wcrc)
                continue
            self._handle_sfl1_cmd(cmd, seq, arg0, arg1, payload)


def test_stager_blob_identity() -> None:
    if not DEFAULT_STAGER_BIN.is_file() or not DEFAULT_MINILOADER_BIN.is_file():
        pytest.skip("assembled stager/miniloader blobs not present in work/")
    blob = load_serial_flasher_blob(DEFAULT_STAGER_BIN, auto_assemble=False)
    assert len(blob) == EXPECTED_STAGER_SIZE
    assert len(blob) % 4 == 0
    assert sha256_bytes(blob) == EXPECTED_STAGER_SHA256
    mini = load_miniloader_blob(DEFAULT_MINILOADER_BIN, auto_assemble=False)
    assert len(mini) == EXPECTED_MINILOADER_SIZE
    assert len(mini) % 4 == 0
    assert sha256_bytes(mini) == EXPECTED_MINILOADER_SHA256


def test_wire_codec_roundtrip_and_errors() -> None:
    pkt = encode_request(CMD_WRITE_DATA, 42, 0x11223344, 0x55667788, b"hello-08it")
    assert len(pkt) == 24 + 10
    assert pkt[:4] == SFL1_MAGIC_BYTES

    with pytest.raises(SerialFlashError):
        encode_request(CMD_WRITE_DATA, 1, 0, 0, b"x" * (MAX_WRITE_CHUNK + 1))

    body = struct.pack("<4sHHiII", SFR1_MAGIC_BYTES, CMD_PROBE, 7, 0, 1234, 0xCAFEBABE)
    frame = body + struct.pack("<I", crc32_u32(body))
    resp = decode_response(frame)
    assert (resp.cmd, resp.seq, resp.status, resp.val0, resp.val1) == (
        CMD_PROBE,
        7,
        0,
        1234,
        0xCAFEBABE,
    )

    bad = bytearray(frame)
    bad[10] ^= 0x01
    with pytest.raises(SerialFlashError, match="CRC mismatch"):
        decode_response(bytes(bad))


def test_delta_planner_coalescing_and_roundtrip() -> None:
    base = bytes((i * 19 + 3) & 0xFF for i in range(40000))
    # Identical -> single CopyOp
    same_ops = build_delta_ops(base, base)
    assert same_ops == [CopyOp(0, len(base))]
    assert apply_delta_ops(base, same_ops) == base

    # Two nearby edits (gap 100 <= 512) + one far multi-chunk edit (2500 B)
    target = bytearray(base)
    target[500:520] = b"A" * 20
    target[620:640] = b"B" * 20
    target[20000:22500] = bytes((i * 7) & 0xFF for i in range(2500))
    target_bytes = bytes(target)

    ops = build_delta_ops(base, target_bytes, coalesce_gap=512)
    assert apply_delta_ops(base, ops) == target_bytes
    summary = summarize_ops(ops)
    assert summary["copy_ops"] == 3  # prefix, middle, suffix (first two edits merged!)
    assert summary["write_bytes"] == (640 - 500) + 2500
    assert all(len(o.data) <= MAX_WRITE_CHUNK for o in ops if isinstance(o, WriteOp))

    full_ops = build_full_write_ops(target_bytes)
    assert apply_delta_ops(None, full_ops) == target_bytes


def test_validate_target_app_image() -> None:
    good = _make_valid_eac_image(bytes(range(252)))
    meta = validate_target_app_image(good, allow_any_size=True)
    assert meta["size_bytes"] == 256
    assert meta["crc32"] == crc32_u32(good)

    with pytest.raises(SerialFlashError, match="Target image size"):
        validate_target_app_image(good, allow_any_size=False)

    corrupt = bytearray(good)
    corrupt[10] ^= 0x80
    with pytest.raises(SerialFlashError, match="trailing checksum is INVALID"):
        validate_target_app_image(bytes(corrupt), allow_any_size=True)


def _test_stager_and_miniloader_blobs() -> tuple[bytes, bytes]:
    if DEFAULT_STAGER_BIN.is_file() and DEFAULT_MINILOADER_BIN.is_file():
        return (
            load_serial_flasher_blob(DEFAULT_STAGER_BIN, auto_assemble=False),
            load_miniloader_blob(DEFAULT_MINILOADER_BIN, auto_assemble=False),
        )
    stager = bytes((i * 37 + 1) & 0xFF for i in range(512))
    mini = bytes((i * 17 + 3) & 0xFF for i in range(EXPECTED_MINILOADER_SIZE))
    return stager, mini


def test_end_to_end_host_stage_delta_retry_promote_and_free(tmp_path: Path) -> None:
    stager_blob, mini_blob = _test_stager_and_miniloader_blobs()
    base_body = bytes((i * 29 + 5) & 0xFF for i in range(16380))
    base_img = _make_valid_eac_image(base_body)
    target_body = bytearray(base_body)
    target_body[128:192] = (
        b"SERIAL_PERSISTENT_FLASH_TEST_PAYLOAD____________________________"
    )
    target_img = _make_valid_eac_image(bytes(target_body))

    base_file = tmp_path / "base.bin"
    base_file.write_bytes(base_img)

    transport = _MockTargetTransport(
        files={
            "/dev1/X2J/APP/APP.BIN": base_img,
            "/dev1/X2J/APP/APP.BAK": base_img,
        },
        inject_crc_error_once_on_cmd=CMD_WRITE_DATA,
    )

    alloc_va, client, ready = stage_and_enter_sfl1(
        transport, stager_blob, miniloader_blob=mini_blob
    )
    assert alloc_va == transport.alloc_va
    assert ready.val0 == PROTOCOL_VERSION
    assert transport.cache_synced == [
        (alloc_va + MINILOADER_OFFSET_IN_ALLOC, len(mini_blob)),
        (alloc_va, len(stager_blob)),
    ]
    assert bytes(transport.ram[alloc_va][: len(stager_blob)]) == stager_blob

    logs: list[str] = []
    report = execute_flash_session(
        client,
        target_img,
        base_candidates=[base_file],
        log=logs.append,
    )
    rc = exit_and_free_sfl1(transport, client, alloc_va)

    assert rc == 0
    assert transport.freed == [alloc_va]
    assert report["action"] == "flashed"
    assert report["mode"] == "delta"
    assert report["promoted"] is True
    assert bytes(transport.files["/dev1/X2J/APP/APP.BIN"]) == target_img
    assert bytes(transport.files["/dev1/X2J/APP/APP.BAK"]) == target_img
    assert "/dev1/X2J/APP/APP.TMP" not in transport.files

    # Second run against same image skips cleanly as already_up_to_date
    alloc_va2, client2, _ = stage_and_enter_sfl1(
        transport, stager_blob, miniloader_blob=mini_blob
    )
    report2 = execute_flash_session(
        client2, target_img, base_candidates=[base_file], log=lambda _: None
    )
    assert exit_and_free_sfl1(transport, client2, alloc_va2) == 0
    assert report2["action"] == "already_up_to_date"
    assert report2["promoted"] is False


def test_stage_only_and_full_fallback(tmp_path: Path) -> None:
    stager_blob, mini_blob = _test_stager_and_miniloader_blobs()
    base_img = _make_valid_eac_image(bytes((i * 11) & 0xFF for i in range(4092)))
    target_img = _make_valid_eac_image(bytes((i * 13 + 1) & 0xFF for i in range(4092)))

    transport = _MockTargetTransport(
        files={"/dev1/X2J/APP/APP.BIN": base_img, "/dev1/X2J/APP/APP.BAK": base_img}
    )
    alloc_va, client, _ = stage_and_enter_sfl1(
        transport, stager_blob, miniloader_blob=mini_blob
    )
    # No matching local base + delta_only -> raises cleanly
    with pytest.raises(SerialFlashError, match="--delta-only"):
        execute_flash_session(
            client, target_img, base_candidates=[], delta_only=True, log=lambda _: None
        )

    # Full fallback with stage_only=True -> APP.TMP written & verified, APP.BIN untouched
    report = execute_flash_session(
        client,
        target_img,
        base_candidates=[],
        stage_only=True,
        log=lambda _: None,
    )
    assert exit_and_free_sfl1(transport, client, alloc_va) == 0
    assert report["action"] == "staged_only"
    assert report["mode"] == "full"
    assert bytes(transport.files["/dev1/X2J/APP/APP.BIN"]) == base_img
    assert bytes(transport.files["/dev1/X2J/APP/APP.TMP"]) == target_img


def test_reboot_never_invokes_usbrb_maprenew() -> None:
    src = (
        Path(__file__).resolve().parents[1] / "tools" / "bench_serial_flash.py"
    ).read_text(encoding="utf-8")
    assert 'b"usbrb' not in src and "'usbrb" not in src
    assert "SRAM_SET_REBOOT_MODE_VA = 0x082BDD5C" in src
    assert "SYS_REBOOT_VA = 0x082BE0E4" in src


def test_host_read_base_and_dump_base_app_with_resume_and_crc_retry(
    tmp_path: Path,
) -> None:
    stager_blob, mini_blob = _test_stager_and_miniloader_blobs()
    app_img = _make_valid_eac_image(bytes((i * 41 + 7) & 0xFF for i in range(4092)))
    transport = _MockTargetTransport(
        files={"/dev1/X2J/APP/APP.BIN": app_img, "/dev1/X2J/APP/APP.BAK": app_img},
        inject_crc_error_once_on_cmd=CMD_READ_BASE,
    )
    alloc_va, client, _ = stage_and_enter_sfl1(
        transport, stager_blob, miniloader_blob=mini_blob
    )

    out_file = tmp_path / "dumped_app.bin"
    # Pre-seed a partial .part file to exercise resume path
    part_file = out_file.with_suffix(out_file.suffix + ".part")
    part_file.write_bytes(app_img[:1024])

    progress: list[tuple[int, int]] = []
    report = dump_base_app(
        client,
        out_file,
        chunk_size=1024,
        progress_cb=lambda done, total: progress.append((done, total)),
    )
    assert exit_and_free_sfl1(transport, client, alloc_va) == 0
    assert out_file.read_bytes() == app_img
    assert not part_file.exists()
    assert report["size_bytes"] == len(app_img)
    assert report["trailing_checksum_valid"] is True
    assert progress[-1] == (len(app_img), len(app_img))


def test_host_read_mem_and_nor_sector_verification(tmp_path: Path) -> None:
    stager_blob, mini_blob = _test_stager_and_miniloader_blobs()
    sec0 = bytes(((i * 17 + 3) & 0xFF) for i in range(0x10000))
    sec1 = bytes(((i * 29 + 9) & 0xFF) for i in range(0x10000))
    nor_blob = sec0 + sec1
    nor_base = 0xA0000000

    map_path = tmp_path / "nor-map.json"
    map_path.write_text(
        json.dumps(
            {
                "sectors": [
                    {
                        "index": 0,
                        "addr": "0xa0000000",
                        "crc32": f"0x{crc32_u32(sec0):08x}",
                    },
                    {
                        "index": 1,
                        "addr": "0xa0010000",
                        "crc32": f"0x{crc32_u32(sec1):08x}",
                    },
                ]
            }
        ),
        encoding="utf-8",
    )
    crc_map = load_nor_sector_crc_map(map_path)

    transport = _MockTargetTransport(
        files={},
        mem_regions={nor_base: nor_blob},
        inject_crc_error_once_on_cmd=CMD_READ_MEM,
    )
    alloc_va, client, _ = stage_and_enter_sfl1(
        transport, stager_blob, miniloader_blob=mini_blob
    )
    out_file = tmp_path / "nor-bank0.bin"
    report = dump_memory_region(
        client,
        nor_base,
        len(nor_blob),
        out_file,
        chunk_size=16384,
        expected_sector_crcs=crc_map,
    )
    assert out_file.read_bytes() == nor_blob
    assert report["sector_count"] == 2
    assert report["sectors_expected_in_map"] == 2
    assert report["sectors_verified"] == 2
    assert report["sha256"] == sha256_bytes(nor_blob)

    bad_map = {**crc_map, 0xA0010000: crc_map[0xA0010000] ^ 1}
    with pytest.raises(SerialFlashError, match="NOR sector CRC-32 mismatch"):
        dump_memory_region(
            client,
            nor_base,
            len(nor_blob),
            None,
            chunk_size=32768,
            expected_sector_crcs=bad_map,
        )
    assert exit_and_free_sfl1(transport, client, alloc_va) == 0


def test_verify_memory_sectors_and_dump_mem_range_are_fail_closed(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from tools import bench_serial_flash as bsf  # noqa: PLC0415
    from tools._bench_serial_flash.session import _verify_memory_sectors  # noqa: PLC0415

    sec_map = {
        0xA0000000: crc32_u32(b"\x00" * 0x10000),
        0xA0010000: crc32_u32(b"\x00" * 0x10000),
        0xA0020000: crc32_u32(b"\x00" * 0x10000),
    }

    # Fail-closed checks in _verify_memory_sectors
    with pytest.raises(SerialFlashError, match="NOR sector CRC map is empty"):
        _verify_memory_sectors(b"\x00" * 0x10000, 0xA0000000, 0x10000, {})
    with pytest.raises(SerialFlashError, match="sector_size must be positive"):
        _verify_memory_sectors(b"\x00" * 0x10000, 0xA0000000, 0, sec_map)
    with pytest.raises(SerialFlashError, match="not aligned"):
        _verify_memory_sectors(b"\x00" * 0x10000, 0xA0001000, 0x10000, sec_map)
    with pytest.raises(SerialFlashError, match="positive multiple"):
        _verify_memory_sectors(b"\x00" * 0x1000, 0xA0000000, 0x10000, sec_map)
    with pytest.raises(SerialFlashError, match="missing 1 requested sector"):
        _verify_memory_sectors(b"\x00" * 0x10000, 0x80000000, 0x10000, sec_map)

    # Standalone --verify-nor-map covers entire contiguous map (not just 24 sectors)
    assert bsf.resolve_dump_mem_range(None, None, None, sec_map) == (
        0xA0000000,
        0x30000,
    )
    # Non-contiguous map rejected for standalone --verify-nor-map
    gap_map = {0xA0000000: 1, 0xA0020000: 2}
    with pytest.raises(SerialFlashError, match="non-contiguous"):
        bsf.resolve_dump_mem_range(None, None, None, gap_map)
    # --dump-mem without explicit range preserves 0xa0000000 / 0x180000 defaults
    assert bsf.resolve_dump_mem_range(tmp_path / "out.bin", None, None, sec_map) == (
        0xA0000000,
        0x00180000,
    )

    # _run_dump_mem validates parameters BEFORE open_serial_transport
    open_calls = {"n": 0}

    def _boom_open(*_a: object, **_kw: object) -> object:
        open_calls["n"] += 1
        raise AssertionError("open_serial_transport must not be called")

    monkeypatch.setattr(bsf, "open_serial_transport", _boom_open)
    bad_args = bsf.build_arg_parser().parse_args(
        ["--dump-mem", str(tmp_path / "x.bin"), "--mem-size", "0"]
    )
    with pytest.raises(SerialFlashError, match="--mem-size must be positive"):
        bsf._run_dump_mem("/dev/null", bad_args, b"S", None)
    assert open_calls["n"] == 0

    bad_chunk_args = bsf.build_arg_parser().parse_args(
        ["--dump-mem", str(tmp_path / "x.bin"), "--dump-chunk", "0"]
    )
    with pytest.raises(SerialFlashError, match="--dump-chunk"):
        bsf._run_dump_mem("/dev/null", bad_chunk_args, b"S", None)
    assert open_calls["n"] == 0

    # On failure inside dump_memory_region, _run_dump_mem MUST call exit_and_free_sfl1 and close transport
    closed = {"n": 0}
    exited = {"n": 0}

    class _DummyTransport:
        def close(self) -> None:
            closed["n"] += 1

    monkeypatch.setattr(
        bsf, "open_serial_transport", lambda *_a, **_kw: _DummyTransport()
    )
    monkeypatch.setattr(
        bsf,
        "stage_and_enter_sfl1",
        lambda *_a, **_kw: (
            0x0E100000,
            object(),
            bsf.Sfr1Response(0, 0, 0, 0x10000, 1024),
        ),
    )
    monkeypatch.setattr(
        bsf,
        "dump_memory_region",
        lambda *_a, **_kw: (_ for _ in ()).throw(
            SerialFlashError("simulated read failure")
        ),
    )

    def _fake_exit(*_a: object, **_kw: object) -> int:
        exited["n"] += 1
        return 0

    monkeypatch.setattr(bsf, "exit_and_free_sfl1", _fake_exit)
    ok_args = bsf.build_arg_parser().parse_args(
        ["--dump-mem", str(tmp_path / "x.bin"), "--mem-size", "0x1000"]
    )
    with pytest.raises(SerialFlashError, match="simulated read failure"):
        bsf._run_dump_mem("/dev/null", ok_args, b"S", None)
    assert exited["n"] == 1
    assert closed["n"] == 1


def test_skip_nor_range_parsing_and_planning() -> None:
    from tools import bench_serial_flash as bsf  # noqa: PLC0415

    assert bsf.parse_nor_range_spec("0xa0380000:0x40000") == (0xA0380000, 0x40000)
    assert bsf.parse_nor_range_spec(" 0xa0380000 : 262144 ") == (0xA0380000, 0x40000)
    for bad_spec in (
        "",
        "0xa0380000",
        "0xa0380000:0x10000:0x10000",
        "nothex:0x10000",
        "-0x10000:0x10000",
        "0xa0380000:0",
        "0xa0380000:-0x10000",
        "0xffff0000:0x20000",
    ):
        with pytest.raises(SerialFlashError, match="--skip-nor-range"):
            bsf.parse_nor_range_spec(bad_spec)

    nor_base = 0xA0000000
    crc_map = {nor_base + idx * 0x10000: 0x1000 + idx for idx in range(6)}

    # Adjacent and unordered skip ranges merge cleanly and split verification into two runs
    plan = bsf.plan_nor_verification_runs(
        nor_base,
        6 * 0x10000,
        crc_map,
        [(0xA0030000, 0x10000), (0xA0020000, 0x10000)],
    )
    assert plan.runs == ((0xA0000000, 0x20000), (0xA0040000, 0x20000))
    assert plan.skipped_sectors == (0xA0020000, 0xA0030000)
    assert plan.skipped_ranges == ((0xA0020000, 0x20000),)

    # Fail-closed plan errors: misalignment, out-of-map, out-of-slice, excluding all
    with pytest.raises(SerialFlashError, match="not aligned"):
        bsf.plan_nor_verification_runs(
            nor_base, 6 * 0x10000, crc_map, [(0xA0021000, 0x10000)]
        )
    with pytest.raises(SerialFlashError, match="not aligned"):
        bsf.plan_nor_verification_runs(
            nor_base, 6 * 0x10000, crc_map, [(0xA0020000, 0x1000)]
        )
    with pytest.raises(SerialFlashError, match="not in NOR map"):
        bsf.plan_nor_verification_runs(
            nor_base, 6 * 0x10000, crc_map, [(0xA0060000, 0x10000)]
        )
    with pytest.raises(SerialFlashError, match="outside requested NOR range"):
        bsf.plan_nor_verification_runs(
            nor_base, 2 * 0x10000, crc_map, [(0xA0020000, 0x10000)]
        )
    with pytest.raises(SerialFlashError, match="All sectors"):
        bsf.plan_nor_verification_runs(
            nor_base, 6 * 0x10000, crc_map, [(0xA0000000, 6 * 0x10000)]
        )


def _make_six_sector_nor_fixture(
    tmp_path: Path,
) -> tuple[int, list[bytes], dict[int, int], Path]:
    nor_base = 0xA0000000
    expected_secs = [
        bytes(((i * (13 + idx * 7) + idx) & 0xFF) for i in range(0x10000))
        for idx in range(6)
    ]
    live_secs = list(expected_secs)
    live_secs[2] = bytes((b ^ 0x5A) for b in expected_secs[2])
    live_secs[3] = bytes((b ^ 0xA5) for b in expected_secs[3])
    crc_map = {
        nor_base + idx * 0x10000: crc32_u32(sec)
        for idx, sec in enumerate(expected_secs)
    }
    map_path = tmp_path / "nor-6sec-map.json"
    map_path.write_text(
        json.dumps(
            {
                "sectors": [
                    {
                        "index": idx,
                        "addr": f"0x{nor_base + idx * 0x10000:08x}",
                        "crc32": f"0x{crc32_u32(sec):08x}",
                    }
                    for idx, sec in enumerate(expected_secs)
                ]
            }
        ),
        encoding="utf-8",
    )
    return nor_base, live_secs, crc_map, map_path


def test_skip_nor_range_single_session_verify(tmp_path: Path) -> None:
    from tools import bench_serial_flash as bsf  # noqa: PLC0415

    nor_base, live_secs, crc_map, _map_path = _make_six_sector_nor_fixture(tmp_path)
    plan = bsf.plan_nor_verification_runs(
        nor_base, 6 * 0x10000, crc_map, [(0xA0020000, 0x20000)]
    )
    stager_blob, mini_blob = _test_stager_and_miniloader_blobs()
    transport = _MockTargetTransport(
        files={},
        mem_regions={nor_base: b"".join(live_secs)},
    )
    alloc_va, client, _ = stage_and_enter_sfl1(
        transport, stager_blob, miniloader_blob=mini_blob
    )
    progress: list[tuple[int, int]] = []
    report = bsf.verify_nor_map_runs(
        client,
        plan,
        crc_map,
        chunk_size=32768,
        progress_cb=lambda done, total: progress.append((done, total)),
    )
    assert report["sectors_expected_in_map"] == 6
    assert report["sectors_verified"] == 4
    assert report["sectors_skipped"] == 2
    assert report["sector_count"] == 4
    assert report["verified_bytes"] == 4 * 0x10000
    assert report["skipped_sectors"] == ["0xa0020000", "0xa0030000"]
    assert report["skipped_ranges"] == [
        {"start_va": "0xa0020000", "size_bytes": 0x20000}
    ]
    assert len(report["runs"]) == 2
    assert [sec["index"] for sec in report["sectors"]] == [0, 1, 4, 5]
    assert progress[-1] == (4 * 0x10000, 4 * 0x10000)

    # Corruption in a non-skipped sector on the second run must fail closed
    bad_map = {**crc_map, 0xA0050000: crc_map[0xA0050000] ^ 1}
    with pytest.raises(SerialFlashError, match="NOR sector CRC-32 mismatch"):
        bsf.verify_nor_map_runs(client, plan, bad_map, chunk_size=32768)
    assert exit_and_free_sfl1(transport, client, alloc_va) == 0


def test_skip_nor_range_cli_guards_and_run_dump_mem(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from tools import bench_serial_flash as bsf  # noqa: PLC0415

    nor_base, live_secs, _crc_map, map_path = _make_six_sector_nor_fixture(tmp_path)
    open_calls = {"n": 0}

    def _no_open(*_a: object, **_kw: object) -> object:
        open_calls["n"] += 1
        raise AssertionError("open_serial_transport must not be called")

    monkeypatch.setattr(bsf, "open_serial_transport", _no_open)
    with pytest.raises(SerialFlashError, match="cannot be combined with --dump-mem"):
        bsf.main(
            [
                "--dump-mem",
                str(tmp_path / "dump.bin"),
                "--verify-nor-map",
                str(map_path),
                "--skip-nor-range",
                "0xa0020000:0x20000",
            ]
        )
    with pytest.raises(SerialFlashError, match="requires --verify-nor-map"):
        bsf.main(["--skip-nor-range", "0xa0020000:0x20000"])

    gap_path = tmp_path / "nor-gap.json"
    gap_path.write_text(
        json.dumps(
            {
                "sectors": [
                    {"index": 0, "addr": "0xa0000000", "crc32": "0x11111111"},
                    {"index": 2, "addr": "0xa0020000", "crc32": "0x22222222"},
                ]
            }
        ),
        encoding="utf-8",
    )
    gap_args = bsf.build_arg_parser().parse_args(
        ["--verify-nor-map", str(gap_path), "--skip-nor-range", "0xa0020000:0x10000"]
    )
    with pytest.raises(SerialFlashError, match="non-contiguous"):
        bsf._run_dump_mem("/dev/null", gap_args, b"S", None)
    assert open_calls["n"] == 0

    # End-to-end _run_dump_mem executes both runs in one SFL1 session and exits cleanly
    stager_blob, mini_blob = _test_stager_and_miniloader_blobs()
    stage_calls = {"n": 0}
    real_stage = bsf.stage_and_enter_sfl1

    def _counting_stage(
        transport: _MockTargetTransport,
        stager: bytes,
        *,
        miniloader_blob: bytes | None = None,
    ) -> tuple[int, bsf.Sfl1Client, bsf.Sfr1Response]:
        stage_calls["n"] += 1
        return real_stage(transport, stager, miniloader_blob=miniloader_blob)

    monkeypatch.setattr(bsf, "stage_and_enter_sfl1", _counting_stage)
    monkeypatch.setattr(
        bsf,
        "open_serial_transport",
        lambda *_a, **_kw: _MockTargetTransport(
            files={}, mem_regions={nor_base: b"".join(live_secs)}
        ),
    )
    cli_args = bsf.build_arg_parser().parse_args(
        [
            "--verify-nor-map",
            str(map_path),
            "--skip-nor-range",
            "0xa0020000:0x20000",
            "--dump-chunk",
            "32768",
        ]
    )
    assert bsf._run_dump_mem("/dev/null", cli_args, stager_blob, mini_blob) == 0
    assert stage_calls["n"] == 1


def test_live_qemu_sh4_serial_flasher_all_scenarios() -> None:
    if not DEFAULT_STAGER_BIN.is_file() or not DEFAULT_MINILOADER_BIN.is_file():
        pytest.skip("assembled stager/miniloader blobs not present in work/")
    qemu = shutil.which("qemu-system-sh4")
    if qemu is None:
        pytest.skip("qemu-system-sh4 not installed")
    report = verify_serial_flasher_in_qemu(qemu_executable=qemu)
    assert report["stager_size_bytes"] == EXPECTED_STAGER_SIZE
    assert report["stager_sha256"] == EXPECTED_STAGER_SHA256
    assert report["scenarios"]["bad_magic"] == "PASS"
    assert report["scenarios"]["zero_base"] == "PASS"
    assert report["scenarios"]["malloc_fail"] == "PASS"
    assert report["scenarios"]["delta_full_session"]["status"] == "PASS"
    assert report["scenarios"]["bad_eac_rejected"] == "PASS"
    assert report["scenarios"]["step4_rollback"] == "PASS"
    assert report["scenarios"]["pic_relocation"] == "PASS"
    assert report["scenarios"]["miniloader"] == "PASS"
    assert report["scenarios"]["cmd_read_base"] == "PASS"
    assert report["scenarios"]["cmd_read_mem"] == "PASS"
    assert report["miniloader_size_bytes"] == EXPECTED_MINILOADER_SIZE
    assert report["miniloader_sha256"] == EXPECTED_MINILOADER_SHA256
