"""Live QEMU SH7751R verification for assembled universal UMRL and URD1 binaries."""

from __future__ import annotations

import struct
from typing import Any

from tools._bench_dump.qemu_mock import (
    ALL_HOOK_ADDRESSES,
    HOOK_CF,
    HOOK_CO,
    HOOK_IOCTL,
    HOOK_READ,
    HOOK_WRITE,
    SCANNED_CF_VA,
    SCANNED_CO_VA,
    SCANNED_DELAY_VA,
    SIG_CF_WORDS,
    SIG_CO_WORDS,
    SIG_DELAY_WORDS,
    SYNTH_TEXT_END,
    SYNTH_TEXT_START,
    URD_DST_VA,
    URD_PARAM_VA,
    URD_PIC_ALT_VA,
    URD_STAGER_VA,
    URD_UMRL_CFG_VA,
    URD_UMRL_VA,
    MockUniversalEnv,
    make_mock_target,
    pack_words,
)
from tools._bench_dump.session import (
    URD1_FLAG_CF_SCANNED,
    URD1_FLAG_CO_CF_ACTIVE,
    URD1_FLAG_CO_SCANNED,
    URD1_FLAG_DELAY_ACTIVE,
    URD1_FLAG_DELAY_SCANNED,
    URD1_MAGIC_U32,
    URD1_PROTO_VERSION,
    load_universal_dumper_blob,
    load_universal_miniloader_blob,
    pack_umrl_cfg,
    pack_urd1_param,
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
    MINILOADER_READY_TOKEN,
    PROBE_TARGET_BAK,
    PROBE_TARGET_BIN,
    RESP_SIZE,
    SFL1_MAGIC_BYTES,
    Sfr1Response,
    crc32_u32,
    decode_response,
    encode_request,
    sha256_bytes,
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


def _run_umrl_scenarios(rem: GdbRemote, mini_blob: bytes) -> dict[str, str]:
    rem.write_memory(URD_UMRL_VA, mini_blob)
    good_cfg = pack_umrl_cfg(HOOK_IOCTL, HOOK_READ, HOOK_WRITE)
    rem.write_memory(URD_UMRL_CFG_VA, good_cfg)

    bad_cases: list[tuple[str, int, int, int, bytes | None]] = [
        ("zero_dst", 0, 16, URD_UMRL_CFG_VA, None),
        ("zero_len", URD_DST_VA, 0, URD_UMRL_CFG_VA, None),
        ("zero_cfg", URD_DST_VA, 16, 0, None),
        ("unaligned_cfg", URD_DST_VA, 16, URD_UMRL_CFG_VA + 2, None),
        (
            "zero_ioctl",
            URD_DST_VA,
            16,
            URD_UMRL_CFG_VA,
            pack_umrl_cfg(0, HOOK_READ, HOOK_WRITE),
        ),
        (
            "zero_read",
            URD_DST_VA,
            16,
            URD_UMRL_CFG_VA,
            pack_umrl_cfg(HOOK_IOCTL, 0, HOOK_WRITE),
        ),
        (
            "zero_write",
            URD_DST_VA,
            16,
            URD_UMRL_CFG_VA,
            pack_umrl_cfg(HOOK_IOCTL, HOOK_READ, 0),
        ),
    ]
    for name, dst, length, cfg_va, cfg_override in bad_cases:
        rem.write_memory(URD_UMRL_CFG_VA, cfg_override or good_cfg)
        env = MockUniversalEnv(files={}, rx_stream=b"")
        seed_registers(
            rem, pc=URD_UMRL_VA, arguments={4: dst, 5: length, 6: cfg_va, 7: 0}
        )
        _stop, regs = run_with_hooks(rem, env, f"umrl_{name}")
        require_registers_preserved(regs, special=False, scenario=f"umrl_{name}")
        assert regs[0] == 0xFFFFFFFE, f"umrl_{name}: r0={hex32(regs[0])}"
        assert env.ioctls == []

    rem.write_memory(URD_UMRL_CFG_VA, good_cfg)

    payload = bytes(((i * 73 + 29) & 0xFF) for i in range(1024))
    env_ok = MockUniversalEnv(files={}, rx_stream=payload, max_tty_read_chunk=17)
    seed_registers(
        rem,
        pc=URD_UMRL_VA,
        arguments={
            4: URD_DST_VA,
            5: len(payload),
            6: URD_UMRL_CFG_VA,
            7: crc32_u32(payload),
        },
    )
    _stop, regs = run_with_hooks(rem, env_ok, "umrl_happy")
    require_registers_preserved(regs, special=False, scenario="umrl_happy")
    assert regs[0] == 0
    assert bytes(env_ok.tx) == MINILOADER_READY_TOKEN
    assert env_ok.ioctls == [(0, 3, 0), (0, 3, 0x7F)]
    assert rem.read_memory(URD_DST_VA, len(payload)) == payload

    env_crc = MockUniversalEnv(files={}, rx_stream=payload[:128], max_tty_read_chunk=31)
    seed_registers(
        rem,
        pc=URD_UMRL_VA,
        arguments={
            4: URD_DST_VA,
            5: 128,
            6: URD_UMRL_CFG_VA,
            7: crc32_u32(payload[:128]) ^ 1,
        },
    )
    _stop, regs = run_with_hooks(rem, env_crc, "umrl_bad_crc")
    require_registers_preserved(regs, special=False, scenario="umrl_bad_crc")
    assert regs[0] == 0xFFFFFFFF
    assert env_crc.ioctls == [(0, 3, 0), (0, 3, 0x7F)]

    env_eof = MockUniversalEnv(files={}, rx_stream=payload[:100], max_tty_read_chunk=37)
    seed_registers(
        rem,
        pc=URD_UMRL_VA,
        arguments={4: URD_DST_VA, 5: 256, 6: URD_UMRL_CFG_VA, 7: 0},
    )
    _stop, regs = run_with_hooks(rem, env_eof, "umrl_eof")
    require_registers_preserved(regs, special=False, scenario="umrl_eof")
    assert regs[0] == 156
    assert env_eof.ioctls == [(0, 3, 0), (0, 3, 0x7F)]

    return {
        "umrl_guards": "PASS",
        "umrl_happy": "PASS",
        "umrl_bad_crc": "PASS",
        "umrl_eof": "PASS",
    }


def _run_urd1_guard_and_alloc_scenarios(rem: GdbRemote) -> dict[str, str]:
    base_param = bytearray(
        pack_urd1_param(
            make_mock_target(), self_base=URD_STAGER_VA, fn_co=HOOK_CO, fn_cf=HOOK_CF
        )
    )
    rem.write_memory(URD_PARAM_VA, bytes(base_param))

    for name, r4, r5, patch_off, patch_val in [
        ("bad_magic", 0xDEADBEEF, URD_PARAM_VA, None, None),
        ("zero_param", URD1_MAGIC_U32, 0, None, None),
        ("unaligned_param", URD1_MAGIC_U32, URD_PARAM_VA + 2, None, None),
        ("bad_param_magic", URD1_MAGIC_U32, URD_PARAM_VA, 0x00, 0x11223344),
        ("zero_self_base", URD1_MAGIC_U32, URD_PARAM_VA, 0x04, 0),
        ("zero_malloc", URD1_MAGIC_U32, URD_PARAM_VA, 0x10, 0),
        ("zero_free", URD1_MAGIC_U32, URD_PARAM_VA, 0x14, 0),
        ("zero_open", URD1_MAGIC_U32, URD_PARAM_VA, 0x18, 0),
        ("zero_close", URD1_MAGIC_U32, URD_PARAM_VA, 0x1C, 0),
        ("zero_read", URD1_MAGIC_U32, URD_PARAM_VA, 0x20, 0),
        ("zero_write", URD1_MAGIC_U32, URD_PARAM_VA, 0x24, 0),
        ("zero_ioctl", URD1_MAGIC_U32, URD_PARAM_VA, 0x28, 0),
        ("zero_lseek", URD1_MAGIC_U32, URD_PARAM_VA, 0x2C, 0),
        ("empty_path_bin", URD1_MAGIC_U32, URD_PARAM_VA, 0x40, 0),
    ]:
        p = bytearray(base_param)
        if patch_off is not None and patch_val is not None:
            struct.pack_into("<I", p, patch_off, patch_val)
        rem.write_memory(URD_PARAM_VA, bytes(p))
        env = MockUniversalEnv(files={}, rx_stream=b"")
        seed_registers(rem, pc=URD_STAGER_VA, arguments={4: r4, 5: r5})
        _stop, regs = run_with_hooks(rem, env, f"urd_guard_{name}")
        require_registers_preserved(regs, special=False, scenario=f"urd_guard_{name}")
        assert regs[0] == 0xFFFFFFFF, f"{name}: r0={hex32(regs[0])}"
        assert env.allocs == {}
        assert env.ioctls == []

    rem.write_memory(URD_PARAM_VA, bytes(base_param))
    env_oom = MockUniversalEnv(files={}, rx_stream=b"", malloc_fail=True)
    seed_registers(
        rem, pc=URD_STAGER_VA, arguments={4: URD1_MAGIC_U32, 5: URD_PARAM_VA}
    )
    _stop, regs = run_with_hooks(rem, env_oom, "urd_malloc_fail")
    require_registers_preserved(regs, special=False, scenario="urd_malloc_fail")
    assert regs[0] == 0xFFFFFFFE
    assert env_oom.ioctls == []
    return {"urd1_guards": "PASS", "urd1_malloc_fail": "PASS"}


def _seed_synth_text(
    rem: GdbRemote,
    *,
    place_co: bool = True,
    duplicate_co: bool = False,
    place_cf: bool = True,
    place_delay: bool = True,
) -> None:
    buf = bytearray(b"\x09\x00" * ((SYNTH_TEXT_END - SYNTH_TEXT_START) // 2))
    if place_co:
        off = SCANNED_CO_VA - SYNTH_TEXT_START
        buf[off : off + 32] = pack_words(SIG_CO_WORDS)
        if duplicate_co:
            buf[off + 0x40 : off + 0x60] = pack_words(SIG_CO_WORDS)
    if place_cf:
        off = SCANNED_CF_VA - SYNTH_TEXT_START
        buf[off : off + 32] = pack_words(SIG_CF_WORDS)
    if place_delay:
        off = SCANNED_DELAY_VA - SYNTH_TEXT_START
        buf[off : off + 32] = pack_words(SIG_DELAY_WORDS)
    rem.write_memory(SYNTH_TEXT_START, bytes(buf))


def _run_scanner_scenarios(rem: GdbRemote) -> dict[str, str]:
    quit_pkt = encode_request(CMD_QUIT, 1, 0, 0)

    _seed_synth_text(rem, place_co=True, place_cf=True, place_delay=True)
    rem.write_memory(
        URD_PARAM_VA,
        pack_urd1_param(
            make_mock_target(task_delay_va=0),
            self_base=URD_STAGER_VA,
            fn_co=0,
            fn_cf=0,
        ),
    )
    env1 = MockUniversalEnv(files={}, rx_stream=quit_pkt)
    seed_registers(
        rem, pc=URD_STAGER_VA, arguments={4: URD1_MAGIC_U32, 5: URD_PARAM_VA}
    )
    _stop, regs = run_with_hooks(rem, env1, "scan_all_unique")
    require_registers_preserved(regs, special=False, scenario="scan_all_unique")
    assert regs[0] == 0
    expected_flags = (
        URD1_FLAG_CO_CF_ACTIVE
        | URD1_FLAG_DELAY_ACTIVE
        | URD1_FLAG_CO_SCANNED
        | URD1_FLAG_CF_SCANNED
        | URD1_FLAG_DELAY_SCANNED
    )
    ready = decode_response(bytes(env1.tx[:RESP_SIZE]))
    assert ready.cmd == CMD_READY
    assert ready.val0 == URD1_PROTO_VERSION
    assert ready.val1 == expected_flags
    assert env1.co_calls == [0x1E]
    assert env1.cf_calls == 1
    assert env1.delays == [10]
    param_after = rem.read_memory(URD_PARAM_VA, 64)
    assert struct.unpack_from("<4I", param_after, 0x30) == (
        SCANNED_DELAY_VA,
        SCANNED_CO_VA,
        SCANNED_CF_VA,
        expected_flags,
    )

    _seed_synth_text(
        rem, place_co=True, duplicate_co=True, place_cf=True, place_delay=False
    )
    rem.write_memory(
        URD_PARAM_VA,
        pack_urd1_param(
            make_mock_target(task_delay_va=0),
            self_base=URD_STAGER_VA,
            fn_co=0,
            fn_cf=0,
        ),
    )
    env2 = MockUniversalEnv(files={}, rx_stream=quit_pkt)
    seed_registers(
        rem, pc=URD_STAGER_VA, arguments={4: URD1_MAGIC_U32, 5: URD_PARAM_VA}
    )
    _stop, regs = run_with_hooks(rem, env2, "scan_ambiguous_co")
    require_registers_preserved(regs, special=False, scenario="scan_ambiguous_co")
    assert regs[0] == 0
    assert decode_response(bytes(env2.tx[:RESP_SIZE])).val1 == 0
    assert env2.co_calls == []
    assert env2.cf_calls == 0
    assert env2.delays == []

    _seed_synth_text(rem, place_co=True, place_cf=False, place_delay=True)
    rem.write_memory(
        URD_PARAM_VA,
        pack_urd1_param(
            make_mock_target(task_delay_va=0),
            self_base=URD_STAGER_VA,
            fn_co=0,
            fn_cf=0,
        ),
    )
    env3 = MockUniversalEnv(files={}, rx_stream=quit_pkt)
    seed_registers(
        rem, pc=URD_STAGER_VA, arguments={4: URD1_MAGIC_U32, 5: URD_PARAM_VA}
    )
    _stop, regs = run_with_hooks(rem, env3, "scan_missing_cf")
    require_registers_preserved(regs, special=False, scenario="scan_missing_cf")
    assert regs[0] == 0
    assert decode_response(bytes(env3.tx[:RESP_SIZE])).val1 == (
        URD1_FLAG_DELAY_ACTIVE | URD1_FLAG_DELAY_SCANNED
    )
    assert env3.co_calls == []
    assert env3.cf_calls == 0
    assert env3.delays == [10]

    # 4. Tiny / inverted text range -> safe 0-hit return without OOB read
    for tag, t_end in (
        ("scan_short_range", SYNTH_TEXT_START + 16),
        ("scan_inverted_range", SYNTH_TEXT_START),
    ):
        rem.write_memory(
            URD_PARAM_VA,
            pack_urd1_param(
                make_mock_target(
                    text_start=SYNTH_TEXT_START,
                    text_end=t_end,
                    task_delay_va=0,
                ),
                self_base=URD_STAGER_VA,
                fn_co=0,
                fn_cf=0,
            ),
        )
        env_rng = MockUniversalEnv(files={}, rx_stream=quit_pkt)
        seed_registers(
            rem, pc=URD_STAGER_VA, arguments={4: URD1_MAGIC_U32, 5: URD_PARAM_VA}
        )
        _stop, regs = run_with_hooks(rem, env_rng, tag)
        require_registers_preserved(regs, special=False, scenario=tag)
        assert regs[0] == 0
        assert decode_response(bytes(env_rng.tx[:RESP_SIZE])).val1 == 0

    return {
        "scan_all_unique": "PASS",
        "scan_ambiguous_co": "PASS",
        "scan_missing_cf": "PASS",
        "scan_short_and_inverted_range": "PASS",
    }


def _build_full_ro_stream(app_bin: bytes, mem_va: int) -> tuple[bytes, dict[str, Any]]:
    stream = bytearray(b"\r\nSFSFL")
    seq = 0

    def push(cmd: int, arg0: int = 0, arg1: int = 0, payload: bytes = b"") -> int:
        nonlocal seq
        seq += 1
        stream.extend(encode_request(cmd, seq, arg0, arg1, payload))
        return seq

    seqs: dict[str, Any] = {
        "probe_bin": push(CMD_PROBE, PROBE_TARGET_BIN),
        "probe_bak": push(CMD_PROBE, PROBE_TARGET_BAK),
        "probe_bad": push(CMD_PROBE, 2),
    }

    seq += 1
    bad_crc_pkt = bytearray(encode_request(CMD_PROBE, seq, 0))
    bad_crc_pkt[20] ^= 0xFF
    stream.extend(bad_crc_pkt)
    seqs["bad_crc"] = seq

    seq += 1
    hdr_big = struct.pack("<4sHHIII", SFL1_MAGIC_BYTES, CMD_PROBE, seq, 0, 0, 2048)
    stream.extend(hdr_big + struct.pack("<I", crc32_u32(hdr_big)))
    seqs["bad_len"] = seq

    seqs["write_rejects"] = [
        (cmd, push(cmd, 0, 0, b"ABCD" if cmd == CMD_WRITE_DATA else b""))
        for cmd in (
            CMD_OPEN_TMP,
            CMD_COPY_BASE,
            CMD_WRITE_DATA,
            CMD_CLOSE_AND_VERIFY_TMP,
            CMD_PROMOTE,
            99,
        )
    ]

    seqs["rb_zero"] = push(CMD_READ_BASE, 0, 0)
    seqs["rb_over"] = push(CMD_READ_BASE, 0, MAX_READ_CHUNK + 1)
    seqs["rb_mid"] = push(CMD_READ_BASE, 512, 700)
    seqs["rb_tail"] = push(CMD_READ_BASE, len(app_bin) - 100, 500)
    seqs["rb_eof"] = push(CMD_READ_BASE, len(app_bin), 64)
    seqs["rm_zero"] = push(CMD_READ_MEM, mem_va, 0)
    seqs["rm_over"] = push(CMD_READ_MEM, mem_va, MAX_READ_CHUNK + 1)
    seqs["rm_al"] = push(CMD_READ_MEM, mem_va, 512)
    seqs["rm_unal"] = push(CMD_READ_MEM, mem_va + 513, 333)
    seqs["quit"] = push(CMD_QUIT, 0, 0)
    return bytes(stream), seqs


def _assert_full_ro_tx(
    tx: bytes,
    seqs: dict[str, Any],
    app_bin: bytes,
    app_bak: bytes,
    mem_sample: bytes,
) -> None:
    pos = 0

    def next_resp() -> Sfr1Response:
        nonlocal pos
        r = decode_response(tx[pos : pos + RESP_SIZE])
        pos += RESP_SIZE
        return r

    r_ready = next_resp()
    assert r_ready.cmd == CMD_READY
    assert r_ready.val0 == URD1_PROTO_VERSION
    assert r_ready.val1 == (URD1_FLAG_CO_CF_ACTIVE | URD1_FLAG_DELAY_ACTIVE)

    r_pb = next_resp()
    assert (r_pb.cmd, r_pb.seq, r_pb.status, r_pb.val0, r_pb.val1) == (
        CMD_PROBE,
        seqs["probe_bin"],
        0,
        len(app_bin),
        crc32_u32(app_bin),
    )
    r_pk = next_resp()
    assert (r_pk.cmd, r_pk.seq, r_pk.status, r_pk.val0, r_pk.val1) == (
        CMD_PROBE,
        seqs["probe_bak"],
        0,
        len(app_bak),
        crc32_u32(app_bak),
    )
    assert (next_resp().status, next_resp().status, next_resp().status) == (
        ERR_ARG,
        ERR_CRC,
        ERR_LEN,
    )

    for cmd, wseq in seqs["write_rejects"]:
        rw = next_resp()
        assert (rw.cmd, rw.seq, rw.status) == (cmd, wseq, ERR_CMD)

    for s_bad in (seqs["rb_zero"], seqs["rb_over"]):
        rr = next_resp()
        assert (rr.cmd, rr.seq, rr.status) == (CMD_READ_BASE, s_bad, ERR_ARG)

    for exp_seq, exp_off, exp_len in (
        (seqs["rb_mid"], 512, 700),
        (seqs["rb_tail"], len(app_bin) - 100, 100),
        (seqs["rb_eof"], len(app_bin), 0),
    ):
        rr = next_resp()
        assert (rr.cmd, rr.seq, rr.status, rr.val0) == (
            CMD_READ_BASE,
            exp_seq,
            0,
            exp_len,
        )
        chunk = tx[pos : pos + exp_len]
        pos += exp_len
        expected = app_bin[exp_off : exp_off + exp_len]
        assert chunk == expected
        assert rr.val1 == (crc32_u32(expected) if exp_len else 0)

    for s_bad in (seqs["rm_zero"], seqs["rm_over"]):
        rr = next_resp()
        assert (rr.cmd, rr.seq, rr.status) == (CMD_READ_MEM, s_bad, ERR_ARG)

    for exp_seq, exp_off, exp_len in (
        (seqs["rm_al"], 0, 512),
        (seqs["rm_unal"], 513, 333),
    ):
        rr = next_resp()
        assert (rr.cmd, rr.seq, rr.status, rr.val0) == (
            CMD_READ_MEM,
            exp_seq,
            0,
            exp_len,
        )
        chunk = tx[pos : pos + exp_len]
        pos += exp_len
        expected = mem_sample[exp_off : exp_off + exp_len]
        assert chunk == expected
        assert rr.val1 == crc32_u32(expected)

    r_q = next_resp()
    assert (r_q.cmd, r_q.seq, r_q.status) == (CMD_QUIT, seqs["quit"], 0)
    assert pos == len(tx)


def _run_pic_and_teardown_scenarios(
    rem: GdbRemote, dumper_blob: bytes, app_bin: bytes
) -> dict[str, str]:
    env_eof = MockUniversalEnv(files={}, rx_stream=b"")
    seed_registers(
        rem, pc=URD_STAGER_VA, arguments={4: URD1_MAGIC_U32, 5: URD_PARAM_VA}
    )
    _stop, regs = run_with_hooks(rem, env_eof, "urd1_eof_cleanup")
    assert regs[0] == 0xFFFFFFFD
    assert env_eof.ioctls == [(0, 3, 0), (0, 3, 0x7F)]
    assert env_eof.cf_calls == 1
    assert set(env_eof.freed) == set(env_eof.allocs.keys())

    env_co_fail = MockUniversalEnv(
        files={}, rx_stream=encode_request(CMD_QUIT, 1, 0), co_rc=-1
    )
    seed_registers(
        rem, pc=URD_STAGER_VA, arguments={4: URD1_MAGIC_U32, 5: URD_PARAM_VA}
    )
    _stop, regs = run_with_hooks(rem, env_co_fail, "urd1_co_nonzero")
    assert regs[0] == 0
    assert env_co_fail.co_calls == [0x1E]
    assert env_co_fail.cf_calls == 0

    env_tx_fail = MockUniversalEnv(files={}, rx_stream=b"", fail_tty_write=True)
    seed_registers(
        rem, pc=URD_STAGER_VA, arguments={4: URD1_MAGIC_U32, 5: URD_PARAM_VA}
    )
    _stop, regs = run_with_hooks(rem, env_tx_fail, "urd1_tty_write_fail")
    assert regs[0] == 0xFFFFFFFD
    assert env_tx_fail.ioctls == [(0, 3, 0), (0, 3, 0x7F)]
    assert env_tx_fail.cf_calls == 1
    assert set(env_tx_fail.freed) == set(env_tx_fail.allocs.keys())

    empty_bak_param = bytearray(
        pack_urd1_param(
            make_mock_target(), self_base=URD_STAGER_VA, fn_co=HOOK_CO, fn_cf=HOOK_CF
        )
    )
    empty_bak_param[0x60:0x80] = b"\x00" * 32
    rem.write_memory(URD_PARAM_VA, bytes(empty_bak_param))
    env_ebak = MockUniversalEnv(
        files={},
        rx_stream=encode_request(CMD_PROBE, 1, PROBE_TARGET_BAK)
        + encode_request(CMD_QUIT, 2, 0),
    )
    seed_registers(
        rem, pc=URD_STAGER_VA, arguments={4: URD1_MAGIC_U32, 5: URD_PARAM_VA}
    )
    _stop, regs = run_with_hooks(rem, env_ebak, "urd1_empty_bak")
    assert regs[0] == 0
    assert decode_response(bytes(env_ebak.tx[RESP_SIZE : 2 * RESP_SIZE])).status == -11

    rem.write_memory(URD_PIC_ALT_VA, dumper_blob)
    _seed_synth_text(rem, place_co=True, place_cf=True, place_delay=True)
    rem.write_memory(
        URD_PARAM_VA,
        pack_urd1_param(
            make_mock_target(family="X2U", release="X2U10001", task_delay_va=0),
            self_base=URD_PIC_ALT_VA,
            fn_co=0,
            fn_cf=0,
        ),
    )
    env_pic = MockUniversalEnv(
        files={"/dev1/X2U/APP/APP.BIN": app_bin},
        rx_stream=encode_request(CMD_PROBE, 1, 0) + encode_request(CMD_QUIT, 2, 0),
    )
    seed_registers(
        rem, pc=URD_PIC_ALT_VA, arguments={4: URD1_MAGIC_U32, 5: URD_PARAM_VA}
    )
    _stop, regs = run_with_hooks(rem, env_pic, "urd1_pic_relocation")
    require_registers_preserved(regs, special=False, scenario="urd1_pic_relocation")
    assert regs[0] == 0
    pic_probe = decode_response(bytes(env_pic.tx[RESP_SIZE : 2 * RESP_SIZE]))
    assert (pic_probe.status, pic_probe.val0, pic_probe.val1) == (
        0,
        len(app_bin),
        crc32_u32(app_bin),
    )
    return {
        "urd1_eof_cleanup": "PASS",
        "urd1_pic_relocation": "PASS",
    }


def _run_error_and_pic_scenarios(
    rem: GdbRemote, dumper_blob: bytes, app_bin: bytes
) -> dict[str, str]:
    s_errs = (
        encode_request(CMD_PROBE, 1, 0)
        + encode_request(CMD_READ_BASE, 2, 0, 64)
        + encode_request(CMD_QUIT, 3, 0)
    )
    env_miss = MockUniversalEnv(files={}, rx_stream=s_errs)
    seed_registers(
        rem, pc=URD_STAGER_VA, arguments={4: URD1_MAGIC_U32, 5: URD_PARAM_VA}
    )
    _stop, regs = run_with_hooks(rem, env_miss, "urd1_missing_file")
    assert regs[0] == 0
    miss_resps = [
        decode_response(bytes(env_miss.tx[i : i + RESP_SIZE]))
        for i in range(0, len(env_miss.tx), RESP_SIZE)
    ]
    assert [r.status for r in miss_resps] == [0, -11, -11, 0]

    s_io = encode_request(CMD_READ_BASE, 1, 0, 64) + encode_request(CMD_QUIT, 2, 0)
    env_seek = MockUniversalEnv(
        files={"/dev1/X1G/APP/APP.BIN": app_bin}, rx_stream=s_io, fail_lseek=True
    )
    seed_registers(
        rem, pc=URD_STAGER_VA, arguments={4: URD1_MAGIC_U32, 5: URD_PARAM_VA}
    )
    _stop, regs = run_with_hooks(rem, env_seek, "urd1_seek_err")
    assert regs[0] == 0
    assert env_seek.open_fds == {}
    assert decode_response(bytes(env_seek.tx[RESP_SIZE : 2 * RESP_SIZE])).status == -13

    s_rderr = (
        encode_request(CMD_PROBE, 1, 0)
        + encode_request(CMD_READ_BASE, 2, 0, 64)
        + encode_request(CMD_QUIT, 3, 0)
    )
    env_rderr = MockUniversalEnv(
        files={"/dev1/X1G/APP/APP.BIN": app_bin},
        rx_stream=s_rderr,
        fail_file_read=True,
    )
    seed_registers(
        rem, pc=URD_STAGER_VA, arguments={4: URD1_MAGIC_U32, 5: URD_PARAM_VA}
    )
    _stop, regs = run_with_hooks(rem, env_rderr, "urd1_read_err")
    assert regs[0] == 0
    assert env_rderr.open_fds == {}
    rd_resps = [
        decode_response(bytes(env_rderr.tx[i : i + RESP_SIZE]))
        for i in range(0, len(env_rderr.tx), RESP_SIZE)
    ]
    assert [r.status for r in rd_resps] == [0, -14, -14, 0]

    out = {"urd1_error_paths": "PASS"}
    out.update(_run_pic_and_teardown_scenarios(rem, dumper_blob, app_bin))
    return out


def _run_protocol_and_read_scenarios(
    rem: GdbRemote, dumper_blob: bytes
) -> dict[str, str]:
    app_bin = bytes(((i * 41 + 7) & 0xFF) for i in range(4096))
    app_bak = bytes(((i * 19 + 3) & 0xFF) for i in range(2048))
    mem_va = URD_STAGER_VA + 0xA000
    mem_sample = bytes(((i * 53 + 17) & 0xFF) for i in range(2048))
    rem.write_memory(mem_va, mem_sample)

    stream, seqs = _build_full_ro_stream(app_bin, mem_va)
    rem.write_memory(
        URD_PARAM_VA,
        pack_urd1_param(
            make_mock_target(), self_base=URD_STAGER_VA, fn_co=HOOK_CO, fn_cf=HOOK_CF
        ),
    )
    env = MockUniversalEnv(
        files={"/dev1/X1G/APP/APP.BIN": app_bin, "/dev1/X1G/APP/APP.BAK": app_bak},
        rx_stream=stream,
        max_tty_read_chunk=23,
        max_file_read_chunk=300,
    )
    seed_registers(
        rem, pc=URD_STAGER_VA, arguments={4: URD1_MAGIC_U32, 5: URD_PARAM_VA}
    )
    _stop, regs = run_with_hooks(rem, env, "urd1_full_ro_session")
    require_registers_preserved(regs, special=False, scenario="urd1_full_ro_session")
    assert regs[0] == 0
    assert env.ioctls == [(0, 3, 0), (0, 3, 0x7F)]
    assert env.delays == [10]
    assert env.co_calls == [0x1E]
    assert env.cf_calls == 1
    assert set(env.freed) == set(env.allocs.keys())
    assert env.open_fds == {}
    assert all(flags == 0 for _path, flags in env.open_log)
    _assert_full_ro_tx(bytes(env.tx), seqs, app_bin, app_bak, mem_sample)

    out = {"urd1_full_ro_session": "PASS"}
    out.update(_run_error_and_pic_scenarios(rem, dumper_blob, app_bin))
    return out


def verify_universal_dumper_in_qemu(
    *,
    dumper_blob: bytes | None = None,
    miniloader_blob: bytes | None = None,
    qemu_executable: str = "qemu-system-sh4",
) -> dict[str, Any]:
    """Execute assembled UMRL and URD1 SH-4 binaries under live QEMU SH7751R."""
    d_blob = (
        dumper_blob
        if dumper_blob is not None
        else load_universal_dumper_blob(auto_assemble=True)
    )
    m_blob = (
        miniloader_blob
        if miniloader_blob is not None
        else load_universal_miniloader_blob(auto_assemble=True)
    )

    results: dict[str, Any] = {}
    with QemuProcess(qemu_executable) as (rem, _supported):
        rem.write_memory(URD_STAGER_VA, d_blob)
        rem.write_memory(RETURN_SENTINEL, b"\x09\x00\x09\x00")
        rem.insert_breakpoint(RETURN_SENTINEL)
        for va in ALL_HOOK_ADDRESSES:
            rem.write_memory(va, b"\x09\x00\x09\x00")
            rem.insert_breakpoint(va)

        results.update(_run_umrl_scenarios(rem, m_blob))
        results.update(_run_urd1_guard_and_alloc_scenarios(rem))
        results.update(_run_scanner_scenarios(rem))
        results.update(_run_protocol_and_read_scenarios(rem, d_blob))

    return {
        "dumper_size_bytes": len(d_blob),
        "dumper_sha256": sha256_bytes(d_blob),
        "miniloader_size_bytes": len(m_blob),
        "miniloader_sha256": sha256_bytes(m_blob),
        "scenarios": results,
    }
