"""Live QEMU SH7751R verification scenarios for assembled SFL1 and MRL1 binaries."""

from __future__ import annotations

import struct
from typing import Any

from tools._bench_serial_flash.delta import (
    apply_delta_ops,
    build_delta_ops,
    make_valid_eac_image,
)
from tools._bench_serial_flash.protocol import (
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
    ERR_ARG,
    ERR_CMD,
    ERR_CRC,
    ERR_LEN,
    MAX_READ_CHUNK,
    MAX_WRITE_CHUNK,
    MINILOADER_OFFSET_IN_ALLOC,
    MINILOADER_READY_TOKEN,
    PROBE_TARGET_BIN,
    PROMOTE_COMMIT_MAGIC,
    PROTOCOL_VERSION,
    RESP_SIZE,
    SFL1_MAGIC_BYTES,
    SFL1_MAGIC_U32,
    CopyOp,
    Sfr1Response,
    crc32_u32,
    decode_response,
    encode_request,
    load_miniloader_blob,
    load_serial_flasher_blob,
    sha256_bytes,
)
from tools._bench_serial_flash.qemu_mock import (
    HOOK_ADDRESSES,
    STAGER_VA,
    MockVxWorksEnv,
)
from tools.app_console_serial_adapter import hex32
from tools.qemu_sh4_execution import (
    RETURN_SENTINEL,
    GdbRemote,
    QemuProcess,
    require_registers_preserved,
    run_with_hooks,
    seed_registers,
)


def _parse_all_tx(tx: bytes) -> list[Sfr1Response]:
    assert len(tx) % RESP_SIZE == 0, f"Unaligned TX length {len(tx)}"
    return [
        decode_response(tx[i : i + RESP_SIZE]) for i in range(0, len(tx), RESP_SIZE)
    ]


def _run_guard_scenarios(rem: GdbRemote) -> dict[str, Any]:
    results: dict[str, Any] = {}
    for name, r4, r5, mfail, exp_r0 in [
        ("bad_magic", 0xDEADBEEF, STAGER_VA, False, 0xFFFFFFFF),
        ("zero_base", SFL1_MAGIC_U32, 0, False, 0xFFFFFFFF),
        ("malloc_fail", SFL1_MAGIC_U32, STAGER_VA, True, 0xFFFFFFFE),
    ]:
        env = MockVxWorksEnv(files={}, rx_stream=b"", malloc_fail=mfail)
        seed_registers(rem, pc=STAGER_VA, arguments={4: r4, 5: r5})
        _stop, regs = run_with_hooks(rem, env, name)
        require_registers_preserved(regs, special=False, scenario=name)
        assert regs[0] == exp_r0, f"{name}: r0={hex32(regs[0])} != {hex32(exp_r0)}"
        assert env.ioctls == [], f"{name}: unexpected ioctls {env.ioctls}"
        results[name] = "PASS"
    return results


def _build_delta_session_stream(
    base_img: bytes, target_img: bytes
) -> tuple[bytes, dict[str, int], int]:
    ops = build_delta_ops(base_img, target_img, coalesce_gap=64)
    assert apply_delta_ops(base_img, ops) == target_img
    stream = bytearray(b"\r\nSFSFL")
    seq = 0

    def push(cmd: int, arg0: int = 0, arg1: int = 0, payload: bytes = b"") -> int:
        nonlocal seq
        seq += 1
        stream.extend(encode_request(cmd, seq, arg0, arg1, payload))
        return seq

    seqs: dict[str, int] = {}
    seqs["probe"] = push(CMD_PROBE, PROBE_TARGET_BIN)
    seq += 1
    bad_pkt = bytearray(encode_request(CMD_PROBE, seq, PROBE_TARGET_BIN))
    bad_pkt[20] ^= 0xFF
    stream.extend(bad_pkt)
    seqs["bad_crc"] = seq

    seq += 1
    hdr_oversize = struct.pack(
        "<4sHHIII", SFL1_MAGIC_BYTES, CMD_WRITE_DATA, seq, 0, 0, 2048
    )
    stream.extend(hdr_oversize + struct.pack("<I", crc32_u32(hdr_oversize)))
    seqs["bad_len"] = seq

    seqs["bad_cmd"] = push(99, 0, 0)
    seqs["premature_promote"] = push(
        CMD_PROMOTE, crc32_u32(target_img), PROMOTE_COMMIT_MAGIC
    )
    seqs["open"] = push(CMD_OPEN_TMP, 1, len(target_img))
    for op in ops:
        if isinstance(op, CopyOp):
            push(CMD_COPY_BASE, op.src_offset, op.length)
        else:
            push(CMD_WRITE_DATA, 0, 0, op.data)
    seqs["bad_ver"] = push(
        CMD_CLOSE_AND_VERIFY_TMP, len(target_img), crc32_u32(target_img) ^ 1
    )
    seqs["ok_ver"] = push(
        CMD_CLOSE_AND_VERIFY_TMP, len(target_img), crc32_u32(target_img)
    )
    seqs["promote"] = push(CMD_PROMOTE, crc32_u32(target_img), PROMOTE_COMMIT_MAGIC)
    seqs["replay_promote"] = push(
        CMD_PROMOTE, crc32_u32(target_img), PROMOTE_COMMIT_MAGIC
    )
    seqs["quit"] = push(CMD_QUIT, 0, 0)
    return bytes(stream), seqs, len(ops)


def _assert_delta_responses(
    resps: list[Sfr1Response],
    seqs: dict[str, int],
    base_img: bytes,
    target_img: bytes,
) -> None:
    by_seq = {(r.cmd, r.seq): r for r in resps}
    assert by_seq[(CMD_READY, 0)].status == 0
    assert by_seq[(CMD_READY, 0)].val0 == PROTOCOL_VERSION
    assert by_seq[(CMD_PROBE, seqs["probe"])].status == 0
    assert by_seq[(CMD_PROBE, seqs["probe"])].val0 == len(base_img)
    assert by_seq[(CMD_PROBE, seqs["probe"])].val1 == crc32_u32(base_img)
    assert by_seq[(CMD_PROBE, seqs["bad_crc"])].status == ERR_CRC
    assert by_seq[(CMD_WRITE_DATA, seqs["bad_len"])].status == ERR_LEN
    assert by_seq[(99, seqs["bad_cmd"])].status == ERR_CMD
    assert by_seq[(CMD_PROMOTE, seqs["premature_promote"])].status == -30
    assert by_seq[(CMD_OPEN_TMP, seqs["open"])].status == 0
    assert by_seq[(CMD_CLOSE_AND_VERIFY_TMP, seqs["bad_ver"])].status == -20
    assert by_seq[(CMD_CLOSE_AND_VERIFY_TMP, seqs["ok_ver"])].status == 0
    assert by_seq[(CMD_CLOSE_AND_VERIFY_TMP, seqs["ok_ver"])].val0 == crc32_u32(
        target_img
    )
    assert by_seq[(CMD_CLOSE_AND_VERIFY_TMP, seqs["ok_ver"])].val1 == 0
    assert by_seq[(CMD_PROMOTE, seqs["promote"])].status == 0
    assert by_seq[(CMD_PROMOTE, seqs["promote"])].val0 == 6
    assert by_seq[(CMD_PROMOTE, seqs["replay_promote"])].status == -30
    assert by_seq[(CMD_QUIT, seqs["quit"])].status == 0


def _run_delta_full_session(
    rem: GdbRemote, base_img: bytes, target_img: bytes
) -> dict[str, Any]:
    stream, seqs, op_count = _build_delta_session_stream(base_img, target_img)
    env2 = MockVxWorksEnv(
        files={"/dev1/X2J/APP/APP.BIN": base_img, "/dev1/X2J/APP/APP.BAK": base_img},
        rx_stream=stream,
        capture_fb=True,
    )
    seed_registers(rem, pc=STAGER_VA, arguments={4: SFL1_MAGIC_U32, 5: STAGER_VA})
    _stop, regs = run_with_hooks(rem, env2, "delta_full_session")
    require_registers_preserved(regs, special=False, scenario="delta_full_session")
    assert regs[0] == 0, f"Expected r0=0, got {hex32(regs[0])}"
    assert env2.ioctls == [(0, 3, 0), (0, 3, 0x7F)], f"Bad ioctls: {env2.ioctls}"
    assert env2.delays == [10], f"Expected taskDelay(10), got {env2.delays}"
    assert env2.co_calls == [0x1E]
    assert env2.cf_calls == 1
    assert len(env2.allocs) == 2
    assert set(env2.freed) == set(env2.allocs.keys())
    assert env2.open_fds == {}, f"Leaked fds: {env2.open_fds}"

    du_ops = [op for op, _ in env2.du_calls]
    assert du_ops == ["isv", "dim", "pos", "win", "swap", "vis", "vis", "swap"]
    assert env2.du_calls[1][1][0:3] == (3, 0, 2)
    assert env2.du_calls[1][1][5:8] == (0, 800, 480)
    assert env2.du_calls[2][1] == (3, 0, 0)
    assert env2.du_calls[3][1] == (3, 0, 0, 800, 480)
    assert env2.du_calls[4][1] == (1, 3)
    assert env2.du_calls[5][1] == (3, 1)
    assert env2.du_calls[6][1] == (3, 0)
    assert env2.du_calls[7][1] == (1, 3)
    assert len(env2.fb_snapshots) >= 5
    assert struct.pack("<H", 0x77BD) in env2.fb_snapshots[-1]

    resps = _parse_all_tx(bytes(env2.tx))
    _assert_delta_responses(resps, seqs, base_img, target_img)
    assert bytes(env2.files["/dev1/X2J/APP/APP.BIN"]) == target_img
    assert bytes(env2.files["/dev1/X2J/APP/APP.BAK"]) == target_img
    assert "/dev1/X2J/APP/APP.TMP" not in env2.files
    return {
        "status": "PASS",
        "responses": len(resps),
        "ops": op_count,
        "renames": len(env2.rename_log),
    }


def _run_bad_eac_and_rollback(
    rem: GdbRemote, base_img: bytes, target_img: bytes
) -> dict[str, str]:
    bad_eac_img = bytearray(target_img)
    bad_eac_img[-1] ^= 0x01
    s3 = bytearray(encode_request(CMD_OPEN_TMP, 1, 0, 0))
    seq3 = 1
    for chunk_off in range(0, len(bad_eac_img), MAX_WRITE_CHUNK):
        seq3 += 1
        s3.extend(
            encode_request(
                CMD_WRITE_DATA,
                seq3,
                0,
                0,
                bytes(bad_eac_img[chunk_off : chunk_off + MAX_WRITE_CHUNK]),
            )
        )
    seq3 += 1
    s3_ver = seq3
    s3.extend(
        encode_request(
            CMD_CLOSE_AND_VERIFY_TMP,
            seq3,
            len(bad_eac_img),
            crc32_u32(bytes(bad_eac_img)),
        )
    )
    seq3 += 1
    s3.extend(encode_request(CMD_QUIT, seq3, 0, 0))
    env3 = MockVxWorksEnv(
        files={"/dev1/X2J/APP/APP.BIN": base_img},
        rx_stream=bytes(s3),
        max_tty_read_chunk=1024,
    )
    seed_registers(rem, pc=STAGER_VA, arguments={4: SFL1_MAGIC_U32, 5: STAGER_VA})
    _stop, regs = run_with_hooks(rem, env3, "bad_eac_rejected")
    require_registers_preserved(regs, special=False, scenario="bad_eac_rejected")
    assert regs[0] == 0
    ver3 = next(r for r in _parse_all_tx(bytes(env3.tx)) if r.seq == s3_ver)
    assert ver3.status == -21, f"Expected -21 (ERR_VERIFY_EAC), got {ver3}"
    assert bytes(env3.files["/dev1/X2J/APP/APP.BIN"]) == base_img

    s4 = bytearray()
    s4.extend(encode_request(CMD_OPEN_TMP, 1, 1, 0))
    s4.extend(encode_request(CMD_COPY_BASE, 2, 0, len(base_img)))
    s4.extend(
        encode_request(CMD_CLOSE_AND_VERIFY_TMP, 3, len(base_img), crc32_u32(base_img))
    )
    s4.extend(encode_request(CMD_PROMOTE, 4, crc32_u32(base_img), PROMOTE_COMMIT_MAGIC))
    s4.extend(encode_request(CMD_QUIT, 5, 0, 0))
    env4 = MockVxWorksEnv(
        files={"/dev1/X2J/APP/APP.BIN": base_img, "/dev1/X2J/APP/APP.BAK": base_img},
        rx_stream=bytes(s4),
        fail_rename_pair=("/dev1/X2J/APP/APP.BAK", "/dev1/X2J/APP/APP.BIN"),
        max_tty_read_chunk=1024,
    )
    seed_registers(rem, pc=STAGER_VA, arguments={4: SFL1_MAGIC_U32, 5: STAGER_VA})
    _stop, regs = run_with_hooks(rem, env4, "step4_rollback")
    require_registers_preserved(regs, special=False, scenario="step4_rollback")
    assert regs[0] == 0
    prom4 = next(r for r in _parse_all_tx(bytes(env4.tx)) if r.cmd == CMD_PROMOTE)
    assert prom4.status == -33, f"Expected -33 rollback, got {prom4}"
    assert bytes(env4.files["/dev1/X2J/APP/APP.BIN"]) == base_img
    return {"bad_eac_rejected": "PASS", "step4_rollback": "PASS"}


def _run_pic_and_miniloader(
    rem: GdbRemote, blob: bytes, mini_blob: bytes, target_img: bytes
) -> dict[str, str]:
    pic_va = 0x0E345678
    rem.write_memory(pic_va, blob)
    s5 = encode_request(CMD_PROBE, 1, PROBE_TARGET_BIN, 0) + encode_request(
        CMD_QUIT, 2, 0, 0
    )
    env5 = MockVxWorksEnv(
        files={"/dev1/X2J/APP/APP.BIN": target_img},
        rx_stream=s5,
        max_tty_read_chunk=64,
    )
    seed_registers(rem, pc=pic_va, arguments={4: SFL1_MAGIC_U32, 5: pic_va})
    _stop, regs = run_with_hooks(rem, env5, "pic_relocation")
    require_registers_preserved(regs, special=False, scenario="pic_relocation")
    assert regs[0] == 0
    probe5 = next(r for r in _parse_all_tx(bytes(env5.tx)) if r.cmd == CMD_PROBE)
    assert probe5.status == 0
    assert probe5.val0 == len(target_img)
    assert probe5.val1 == crc32_u32(target_img)

    mini_va = STAGER_VA + MINILOADER_OFFSET_IN_ALLOC
    dst_va = STAGER_VA + 0x8000
    rem.write_memory(mini_va, mini_blob)
    sample_payload = bytes(((i * 43 + 9) & 0xFF) for i in range(1024))
    env6 = MockVxWorksEnv(files={}, rx_stream=sample_payload, max_tty_read_chunk=13)
    seed_registers(rem, pc=mini_va, arguments={4: dst_va, 5: len(sample_payload)})
    _stop, regs = run_with_hooks(rem, env6, "miniloader_happy")
    require_registers_preserved(regs, special=False, scenario="miniloader_happy")
    assert regs[0] == 0
    assert bytes(env6.tx) == MINILOADER_READY_TOKEN
    assert env6.ioctls == [(0, 3, 0), (0, 3, 0x7F)]
    assert rem.read_memory(dst_va, len(sample_payload)) == sample_payload

    env6_eof = MockVxWorksEnv(
        files={}, rx_stream=sample_payload[:100], max_tty_read_chunk=37
    )
    seed_registers(rem, pc=mini_va, arguments={4: dst_va, 5: 256})
    _stop, regs = run_with_hooks(rem, env6_eof, "miniloader_eof")
    require_registers_preserved(regs, special=False, scenario="miniloader_eof")
    assert regs[0] == 156
    assert env6_eof.ioctls == [(0, 3, 0), (0, 3, 0x7F)]
    return {"pic_relocation": "PASS", "miniloader": "PASS"}


def _run_cmd_read_base_scenario(rem: GdbRemote, base_img: bytes) -> None:
    s7 = b"".join(
        (
            encode_request(CMD_READ_BASE, 1, 0, 0),
            encode_request(CMD_READ_BASE, 2, 0, MAX_READ_CHUNK + 1),
            encode_request(CMD_READ_BASE, 3, 512, 700),
            encode_request(CMD_READ_BASE, 4, 1212, 800),
            encode_request(CMD_READ_BASE, 5, len(base_img) - 100, 500),
            encode_request(CMD_READ_BASE, 6, len(base_img), 64),
            encode_request(CMD_QUIT, 7, 0, 0),
        )
    )
    env7 = MockVxWorksEnv(
        files={"/dev1/X2J/APP/APP.BIN": base_img},
        rx_stream=s7,
        max_tty_read_chunk=64,
    )
    seed_registers(rem, pc=STAGER_VA, arguments={4: SFL1_MAGIC_U32, 5: STAGER_VA})
    _stop, regs = run_with_hooks(rem, env7, "cmd_read_base")
    require_registers_preserved(regs, special=False, scenario="cmd_read_base")
    assert regs[0] == 0
    assert env7.open_fds == {}, f"Leaked fds after CMD_READ_BASE: {env7.open_fds}"
    tx7 = bytes(env7.tx)
    pos = 0
    r_ready7 = decode_response(tx7[pos : pos + RESP_SIZE])
    pos += RESP_SIZE
    assert r_ready7.cmd == CMD_READY
    assert r_ready7.status == 0
    for expected_seq in (1, 2):
        r_err = decode_response(tx7[pos : pos + RESP_SIZE])
        pos += RESP_SIZE
        assert r_err.cmd == CMD_READ_BASE
        assert r_err.seq == expected_seq
        assert r_err.status == ERR_ARG
    for exp_seq, exp_off, exp_len in (
        (3, 512, 700),
        (4, 1212, 800),
        (5, len(base_img) - 100, 100),
        (6, len(base_img), 0),
    ):
        rr = decode_response(tx7[pos : pos + RESP_SIZE])
        pos += RESP_SIZE
        assert rr.cmd == CMD_READ_BASE
        assert rr.seq == exp_seq
        assert rr.status == 0
        assert rr.val0 == exp_len
        chunk = tx7[pos : pos + exp_len]
        pos += exp_len
        expected_slice = base_img[exp_off : exp_off + exp_len]
        assert chunk == expected_slice
        assert rr.val1 == (crc32_u32(expected_slice) if exp_len else 0)
    r_quit7 = decode_response(tx7[pos : pos + RESP_SIZE])
    pos += RESP_SIZE
    assert r_quit7.cmd == CMD_QUIT
    assert r_quit7.status == 0
    assert pos == len(tx7)
    assert env7.du_calls == []


def _run_cmd_read_mem_scenario(rem: GdbRemote) -> None:
    mem_va = STAGER_VA + 0xA000
    sample = bytes(((i * 53 + 17) & 0xFF) for i in range(4096))
    rem.write_memory(mem_va, sample)
    s_mem = b"".join(
        (
            encode_request(CMD_READ_MEM, 1, mem_va, 0),
            encode_request(CMD_READ_MEM, 2, mem_va, MAX_READ_CHUNK + 1),
            encode_request(CMD_READ_MEM, 3, mem_va, 512),
            encode_request(CMD_READ_MEM, 4, mem_va + 513, 777),
            encode_request(CMD_QUIT, 5, 0, 0),
        )
    )
    env_mem = MockVxWorksEnv(files={}, rx_stream=s_mem, max_tty_read_chunk=64)
    seed_registers(rem, pc=STAGER_VA, arguments={4: SFL1_MAGIC_U32, 5: STAGER_VA})
    _stop, regs = run_with_hooks(rem, env_mem, "cmd_read_mem")
    require_registers_preserved(regs, special=False, scenario="cmd_read_mem")
    assert regs[0] == 0
    assert env_mem.open_fds == {}
    assert env_mem.du_calls == []
    tx = bytes(env_mem.tx)
    pos = 0
    r_ready = decode_response(tx[pos : pos + RESP_SIZE])
    pos += RESP_SIZE
    assert r_ready.cmd == CMD_READY
    assert r_ready.status == 0
    for expected_seq in (1, 2):
        r_err = decode_response(tx[pos : pos + RESP_SIZE])
        pos += RESP_SIZE
        assert r_err.cmd == CMD_READ_MEM
        assert r_err.seq == expected_seq
        assert r_err.status == ERR_ARG
    for exp_seq, exp_off, exp_len in ((3, 0, 512), (4, 513, 777)):
        rr = decode_response(tx[pos : pos + RESP_SIZE])
        pos += RESP_SIZE
        assert rr.cmd == CMD_READ_MEM
        assert rr.seq == exp_seq
        assert rr.status == 0
        assert rr.val0 == exp_len
        chunk = tx[pos : pos + exp_len]
        pos += exp_len
        expected_slice = sample[exp_off : exp_off + exp_len]
        assert chunk == expected_slice
        assert rr.val1 == crc32_u32(expected_slice)
    r_quit = decode_response(tx[pos : pos + RESP_SIZE])
    pos += RESP_SIZE
    assert r_quit.cmd == CMD_QUIT
    assert r_quit.status == 0
    assert pos == len(tx)


def _run_read_base_and_hud_scenarios(rem: GdbRemote, base_img: bytes) -> dict[str, str]:
    _run_cmd_read_base_scenario(rem, base_img)
    _run_cmd_read_mem_scenario(rem)

    s8a = encode_request(CMD_OPEN_TMP, 1, 1, len(base_img)) + encode_request(
        CMD_QUIT, 2, 1, 0
    )
    env8a = MockVxWorksEnv(
        files={"/dev1/X2J/APP/APP.BIN": base_img},
        rx_stream=s8a,
        capture_fb=True,
        max_tty_read_chunk=64,
    )
    seed_registers(rem, pc=STAGER_VA, arguments={4: SFL1_MAGIC_U32, 5: STAGER_VA})
    _stop, regs8a = run_with_hooks(rem, env8a, "hud_keep_on_reboot")
    require_registers_preserved(regs8a, special=False, scenario="hud_keep_on_reboot")
    assert regs8a[0] == 0
    assert [op for op, _ in env8a.du_calls] == [
        "isv",
        "dim",
        "pos",
        "win",
        "swap",
        "vis",
    ]
    assert struct.pack("<H", 0x77BD) in env8a.fb_snapshots[-1]
    assert len(env8a.allocs) == 2
    assert len(env8a.freed) == 1

    s8b = b"".join(
        (
            encode_request(CMD_OPEN_TMP, 1, 1, len(base_img)),
            encode_request(CMD_COPY_BASE, 2, 0, len(base_img)),
            encode_request(
                CMD_CLOSE_AND_VERIFY_TMP, 3, len(base_img), crc32_u32(base_img)
            ),
            encode_request(CMD_QUIT, 4, 0, 0),
        )
    )
    env8b = MockVxWorksEnv(
        files={"/dev1/X2J/APP/APP.BIN": base_img},
        rx_stream=s8b,
        du_fail_dim=True,
        max_tty_read_chunk=64,
    )
    seed_registers(rem, pc=STAGER_VA, arguments={4: SFL1_MAGIC_U32, 5: STAGER_VA})
    _stop, regs8b = run_with_hooks(rem, env8b, "hud_fail_open")
    require_registers_preserved(regs8b, special=False, scenario="hud_fail_open")
    assert regs8b[0] == 0
    assert [op for op, _ in env8b.du_calls] == ["isv", "dim"]
    assert len(env8b.allocs) == 2
    assert set(env8b.freed) == set(env8b.allocs.keys())
    assert all(r.status == 0 for r in _parse_all_tx(bytes(env8b.tx)))
    return {
        "cmd_read_base": "PASS",
        "cmd_read_mem": "PASS",
        "hud_keep_on_reboot": "PASS",
        "hud_fail_open": "PASS",
    }


def verify_serial_flasher_in_qemu(
    stager_blob: bytes | None = None,
    *,
    qemu_executable: str = "qemu-system-sh4",
) -> dict[str, Any]:
    """Execute the exact assembled SFL1 SH-4 stager under live QEMU SH7751R."""
    blob = stager_blob if stager_blob is not None else load_serial_flasher_blob()
    mini_blob = load_miniloader_blob()

    base_body = bytes(((i * 37 + 11) & 0xFF) for i in range(69996))
    base_img = make_valid_eac_image(base_body)
    target_body = bytearray(base_body)
    target_body[100:140] = b"V36MFD_DELTA_SPAN_ONE___________________"
    target_body[66000:67200] = bytes(((i * 13 + 7) & 0xFF) for i in range(1200))
    target_img = make_valid_eac_image(bytes(target_body))
    assert len(base_img) == 70000
    assert len(target_img) == 70000

    results: dict[str, Any] = {}
    with QemuProcess(qemu_executable) as (rem, _supported):
        rem.write_memory(STAGER_VA, blob)
        rem.write_memory(RETURN_SENTINEL, b"\x09\x00\x09\x00")
        rem.insert_breakpoint(RETURN_SENTINEL)
        for va in HOOK_ADDRESSES:
            rem.write_memory(va, b"\x09\x00\x09\x00")
            rem.insert_breakpoint(va)

        results.update(_run_guard_scenarios(rem))
        results["delta_full_session"] = _run_delta_full_session(
            rem, base_img, target_img
        )
        results.update(_run_bad_eac_and_rollback(rem, base_img, target_img))
        results.update(_run_pic_and_miniloader(rem, blob, mini_blob, target_img))
        results.update(_run_read_base_and_hud_scenarios(rem, base_img))

    return {
        "stager_size_bytes": len(blob),
        "stager_sha256": sha256_bytes(blob),
        "miniloader_size_bytes": len(mini_blob),
        "miniloader_sha256": sha256_bytes(mini_blob),
        "scenarios": results,
    }
