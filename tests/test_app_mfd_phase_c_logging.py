"""QEMU SH-4 verification suite for 08IT Phase C (44-ch MLG, ring rotation, guards, PCFG)."""

from __future__ import annotations

import struct
from typing import TYPE_CHECKING
import zlib

from tests._mfd_phase_c_harness import (
    DEV4_READY_VA,
    HDLMFD_CURR_VA,
    HMI_LAPLOG_VA,
    HOOK_FW_VA,
    HOOK_L2_VA,
    INPUT_VAL_VA,
    LAP_REC_VA,
    LAPLOG_SW_VA,
    MAILBOXES_VA,
    MFS1_VA,
    STK_FW_VA,
    OpenFd,
    PhaseCHooks,
    build_pcfg_v3,
    call_sh4,
    dispatch_file_msg,
    drain_file_queue,
    require_qemu,
    set_usb_ready,
    setup_qemu_phase_c,
    write_can_mailbox,
)
from tools.app_mfd_phase_c import (
    PHASE_C_BUF_A_VA,
    PHASE_C_STATE_VA,
    PHASE_C_VA,
    parse_and_validate_mlg,
)
from tools.qemu_sh4_execution import QemuProcess

if TYPE_CHECKING:
    from tools.qemu_sh4_execution import GdbRemote


def _seed_all_13_can_mailboxes(remote: GdbRemote, tick: int) -> None:
    write_can_mailbox(remote, 0, struct.pack("<h6x", -155), tick)
    write_can_mailbox(remote, 1, struct.pack(">H3xB2x", 32000, 255), tick)
    write_can_mailbox(remote, 2, struct.pack(">4H", 0, 0, 10525, 0), tick)
    write_can_mailbox(remote, 3, struct.pack(">BHH3x", 0, 32668, 32808), tick)
    write_can_mailbox(remote, 4, struct.pack(">H6x", 1250), tick)
    write_can_mailbox(remote, 5, struct.pack(">B7x", 132), tick)
    write_can_mailbox(
        remote, 6, struct.pack(">BHBBbh", 0, 16384, 128, 86, 22, -384), tick
    )
    write_can_mailbox(remote, 7, struct.pack(">HHBBBx", 18050, 1000, 204, 0, 2), tick)
    write_can_mailbox(remote, 8, struct.pack(">HH4x", 1234, 1240), tick)
    write_can_mailbox(remote, 9, struct.pack(">HHHxB", 6400, 6450, 16384, 2), tick)
    write_can_mailbox(
        remote, 10, struct.pack(">BBB2xBBB", 168, 167, 169, 108, 109, 107), tick
    )
    write_can_mailbox(remote, 11, struct.pack(">HHhh", 820, 830, 26240, 25216), tick)
    write_can_mailbox(
        remote, 12, struct.pack(">BBBxhh", 85, 154, 175, 25856, 25728), tick
    )
    remote.write_memory(INPUT_VAL_VA + 20 * 12, struct.pack("<III", 2, (0x43 << 6), 0))
    lat_raw = round(35.681236 * 1843200)
    lon_raw = round(139.767125 * 1843200)
    remote.write_memory(HDLMFD_CURR_VA + 0x90, struct.pack("<ii", lat_raw, lon_raw))


def _assert_parsed_44ch_record(parsed: dict[str, object]) -> None:
    records = parsed["records"]
    assert isinstance(records, list)
    markers = parsed["markers"]
    assert isinstance(markers, list)
    assert len(records) == 195
    assert [m[2] for m in markers] == ["LAP START", "LAP MARKER", "LAP STOP"]

    r0 = records[0]
    expected = (
        ("Time", 0.0, 1e-6),
        ("Speed", 105.25, 0.01),
        ("RPM", 4000.0, 0.5),
        ("AccelPedal", 100.0, 0.2),
        ("CoolantTemp", 92.0, 0.1),
        ("OilTemp", 104.0, 0.1),
        ("IAT", 35.0, 0.1),
        ("Battery", 14.0, 0.05),
        ("BFS", 8.0, 0.01),
        ("EngineLoad", 100.0, 0.1),
        ("APCTiming", 24.0, 0.1),
        ("IgnTiming", 22.0, 0.1),
        ("KnockTiming", -1.5, 0.01),
        ("MAF", 180.5, 0.05),
        ("KnockCount", 2.0, 0.1),
        ("InjPW_B1", 12.34, 0.01),
        ("InjPW_B2", 12.40, 0.01),
        ("AFR_B1", 12.80, 0.01),
        ("AFR_B2", 12.90, 0.01),
        ("ActiveMap", 3.0, 0.1),
        ("CVTC_In_B1", 19.5, 0.1),
        ("CVTC_Ex_B2", -10.5, 0.1),
        ("STFT_B1", 2.5, 0.02),
        ("STFT_B2", -1.5, 0.02),
        ("LTFT_B1", 1.0, 0.02),
        ("BrakePress", 25.0, 0.1),
        ("SteerAngle", -15.5, 0.1),
        ("LatG", 0.40, 0.01),
        ("YawRate", -10.0, 0.1),
        ("Gear", 3.0, 0.1),
        ("GPS_Lat", 35.681236, 1e-4),
        ("GPS_Lon", 139.767125, 1e-4),
    )
    for field, target, tol in expected:
        assert abs(r0[field] - target) < tol, f"{field}: {r0[field]} vs {target}"
    assert abs(records[7]["LongG"] - 0.65) < 0.03


def test_phase_c_mlg_full_44ch_stream_and_markers_end_to_end() -> None:
    qemu_bin = require_qemu()
    with QemuProcess(qemu_bin) as (remote, _caps):
        hooks = PhaseCHooks()
        fn = setup_qemu_phase_c(remote, hooks)
        call_sh4(remote, hooks, fn["install"], (0,))
        remote.write_memory(PHASE_C_STATE_VA + 0xE0, struct.pack("<III", 1, 0, 1))

        remote.write_memory(LAPLOG_SW_VA, struct.pack("<I", 1))
        set_usb_ready(remote, False)

        tick = 500
        _seed_all_13_can_mailboxes(remote, tick)

        flushes = 0
        for i in range(195):
            if i == 10:
                remote.write_memory(LAP_REC_VA, struct.pack("<H", 1))
            elif i == 25:
                remote.write_memory(HDLMFD_CURR_VA + 0xF74, struct.pack("<H", 1))
            elif i == 40:
                remote.write_memory(LAP_REC_VA, struct.pack("<H", 0))
            spd_tick = 10525 + (i * 46 if i < 10 else 10 * 46)
            write_can_mailbox(
                remote, 2, struct.pack(">4H", 0, 0, spd_tick, 0), tick, (i % 2) + 1
            )
            call_sh4(remote, hooks, fn["tick"], (tick, MFS1_VA), check_preserved=False)
            while hooks.osm_queue:
                task_id, msg = hooks.osm_queue.pop(0)
                assert task_id == 0x42
                assert struct.unpack_from("<H", msg, 8)[0] == 0x11D2
                assert struct.unpack_from("<I", msg, 16)[0] == 0x56
                dispatch_file_msg(remote, hooks, msg)
                flushes += 1
            tick += 2

        assert flushes >= 1, "expected at least one 14 KB async flush"

        remote.write_memory(LAPLOG_SW_VA, struct.pack("<I", 0))
        call_sh4(remote, hooks, fn["tick"], (tick, MFS1_VA))
        assert len(hooks.osm_queue) == 1
        _tid, msg = hooks.osm_queue.pop(0)
        dispatch_file_msg(remote, hooks, msg)

        assert hooks.mkdir_calls == ["/dev4/USER/MFD", "/dev4/USER/MFD/MLOG"]
        assert "/dev4/USER/MFD/MLOG/MFD_0001.mlg" in hooks.files
        assert "/dev4/USER/MFD/MLOG/MLGIDX.dat" in hooks.files
        assert not hooks.open_fds
        assert struct.unpack("<H", remote.read_memory(HMI_LAPLOG_VA, 2))[0] == 0

        set_usb_ready(remote, True)
        for _ in range(60):
            call_sh4(remote, hooks, fn["tick"], (tick, MFS1_VA), check_preserved=False)
            while hooks.osm_queue:
                _tid, msg = hooks.osm_queue.pop(0)
                dispatch_file_msg(remote, hooks, msg)
            tick += 2
        assert "/x/MFD/MLOG/MFD_0001.mlg" in hooks.files
        assert (
            hooks.files["/x/MFD/MLOG/MFD_0001.mlg"]
            == hooks.files["/dev4/USER/MFD/MLOG/MFD_0001.mlg"]
        )
        assert not hooks.open_fds

        mlg_bytes = bytes(hooks.files["/dev4/USER/MFD/MLOG/MFD_0001.mlg"])
        _assert_parsed_44ch_record(parse_and_validate_mlg(mlg_bytes))


def test_phase_c_hdd_ring_eviction_16mb_rotation_and_rolling_100_200_abort() -> None:
    qemu_bin = require_qemu()
    with QemuProcess(qemu_bin) as (remote, _caps):
        hooks = PhaseCHooks()
        fn = setup_qemu_phase_c(remote, hooks)
        call_sh4(remote, hooks, fn["install"], (0,))
        remote.write_memory(PHASE_C_STATE_VA + 0xE0, struct.pack("<III", 1, 0, 1))

        hooks.files["/dev4/USER/MFD/MLOG/MLGIDX.dat"] = bytearray(
            struct.pack("<5I", 0x31494C4D, 33, 1, 32, 0)
        )
        hooks.files["/dev4/USER/MFD/MLOG/MFD_0001.mlg"] = bytearray(b"OLD_SEGMENT")
        remote.write_memory(LAPLOG_SW_VA, struct.pack("<I", 1))
        set_usb_ready(remote, False)

        tick = 100
        gen = 1
        for spd in (8000, 9900, 10200, 12000, 14000, 9000):
            write_can_mailbox(remote, 2, struct.pack(">4H", 0, 0, spd, 0), tick, gen)
            call_sh4(remote, hooks, fn["tick"], (tick, MFS1_VA), check_preserved=False)
            tick += 2
            gen += 1
        assert (
            struct.unpack("<I", remote.read_memory(PHASE_C_STATE_VA + 0x28, 4))[0] == 1
        )
        assert (
            struct.unpack("<I", remote.read_memory(PHASE_C_STATE_VA + 0x44, 4))[0] == 0
        )

        for step in range(1, 630):
            spd_u16 = 9500 + step * 18
            write_can_mailbox(
                remote, 2, struct.pack(">4H", 0, 0, min(spd_u16, 22000), 0), tick, gen
            )
            call_sh4(remote, hooks, fn["tick"], (tick, MFS1_VA), check_preserved=False)
            while hooks.osm_queue:
                _tid, msg = hooks.osm_queue.pop(0)
                dispatch_file_msg(remote, hooks, msg)
            tick += 2
            gen += 1

        assert "/dev4/USER/MFD/MLOG/MFD_0001.mlg" in hooks.unlink_calls
        assert "/dev4/USER/MFD/MLOG/MFD_0001.mlg" not in hooks.files
        assert "/dev4/USER/MFD/MLOG/MFD_0033.mlg" in hooks.files
        idx = struct.unpack("<5I", bytes(hooks.files["/dev4/USER/MFD/MLOG/MLGIDX.dat"]))
        assert idx[:4] == (0x31494C4D, 34, 2, 32)

        remote.write_memory(PHASE_C_STATE_VA + 0x114, struct.pack("<I", 0x01000000))
        call_sh4(remote, hooks, fn["tick"], (tick, MFS1_VA), check_preserved=False)
        assert (
            struct.unpack("<I", remote.read_memory(PHASE_C_STATE_VA + 0x100, 4))[0] == 0
        )
        while hooks.osm_queue:
            _tid, msg = hooks.osm_queue.pop(0)
            dispatch_file_msg(remote, hooks, msg)

        last_100_200 = struct.unpack(
            "<I", remote.read_memory(PHASE_C_STATE_VA + 0x44, 4)
        )[0]
        assert abs(last_100_200 - 1111) <= 2, f"100-200 got {last_100_200}"
        parsed = parse_and_validate_mlg(
            bytes(hooks.files["/dev4/USER/MFD/MLOG/MFD_0033.mlg"])
        )
        assert any(m[2].startswith("100-200: 11.1") for m in parsed["markers"]), parsed[
            "markers"
        ]


def _verify_speed_steer_and_osm_retry(
    remote: GdbRemote, hooks: PhaseCHooks, fn: dict[str, int]
) -> None:
    remote.write_memory(INPUT_VAL_VA + 8 * 12, struct.pack("<III", 0, 0, 0))
    call_sh4(remote, hooks, fn["tick"], (200, MFS1_VA))
    assert struct.unpack("<I", remote.read_memory(PHASE_C_STATE_VA + 0x64, 4))[0] == 0
    remote.write_memory(INPUT_VAL_VA + 8 * 12, struct.pack("<III", 2, 0, 12345))
    call_sh4(remote, hooks, fn["tick"], (202, MFS1_VA))
    assert struct.unpack("<I", remote.read_memory(PHASE_C_STATE_VA + 0x64, 4))[0] == 1
    assert (
        struct.unpack("<I", remote.read_memory(PHASE_C_STATE_VA + 0x0C, 4))[0] == 12345
    )

    remote.write_memory(MAILBOXES_VA + 0x20, struct.pack("<I", 0))
    remote.write_memory(HDLMFD_CURR_VA + 0x0E, struct.pack("<h", -245))
    remote.write_memory(PHASE_C_STATE_VA + 0x08, struct.pack("<I", 1))
    remote.write_memory(PHASE_C_STATE_VA + 0x104, struct.pack("<i", -1))
    remote.write_memory(LAPLOG_SW_VA, struct.pack("<I", 1))
    set_usb_ready(remote, True)
    call_sh4(remote, hooks, fn["tick"], (204, MFS1_VA))
    hooks.fail_osm_send = True
    remote.write_memory(LAPLOG_SW_VA, struct.pack("<I", 0))
    call_sh4(remote, hooks, fn["tick"], (206, MFS1_VA))
    assert struct.unpack("<I", remote.read_memory(PHASE_C_STATE_VA + 0x120, 4))[0] == 0
    assert struct.unpack("<I", remote.read_memory(PHASE_C_STATE_VA + 0x100, 4))[0] == 1
    assert struct.unpack("<I", remote.read_memory(PHASE_C_STATE_VA + 0x11C, 4))[0] == 80
    hooks.fail_osm_send = False
    call_sh4(remote, hooks, fn["tick"], (208, MFS1_VA))
    assert struct.unpack("<I", remote.read_memory(PHASE_C_STATE_VA + 0x100, 4))[0] == 0
    assert len(hooks.osm_queue) == 1
    _tid, msg = hooks.osm_queue.pop(0)
    dispatch_file_msg(remote, hooks, msg)
    steer_raw = struct.unpack(">h", remote.read_memory(PHASE_C_BUF_A_VA + 4 + 0x3A, 2))[
        0
    ]
    assert steer_raw == -245

    write_can_mailbox(
        remote, 2, bytes([0, 0, 0, 0, 0x27, 0x10, 0, 0]), tick=1001, gen=50
    )
    remote.write_memory(INPUT_VAL_VA + 8 * 12, struct.pack("<III", 0, 0, 0))
    call_sh4(remote, hooks, fn["tick"], (1000, MFS1_VA))
    assert struct.unpack("<I", remote.read_memory(PHASE_C_STATE_VA + 0x64, 4))[0] == 1
    assert (
        struct.unpack("<I", remote.read_memory(PHASE_C_STATE_VA + 0x0C, 4))[0] == 10000
    )

    remote.write_memory(PHASE_C_STATE_VA + 0x14, struct.pack("<I", 2))
    remote.write_memory(PHASE_C_STATE_VA + 0x28, struct.pack("<I", 2))
    remote.write_memory(PHASE_C_STATE_VA + 0x6C, struct.pack("<i", 55))
    call_sh4(remote, hooks, fn["tick"], (1300, MFS1_VA))
    assert struct.unpack("<I", remote.read_memory(PHASE_C_STATE_VA + 0x14, 4))[0] == 0
    assert struct.unpack("<I", remote.read_memory(PHASE_C_STATE_VA + 0x28, 4))[0] == 0
    assert struct.unpack("<i", remote.read_memory(PHASE_C_STATE_VA + 0x6C, 4))[0] == 0


def _verify_deferred_restore_and_usb_abort(
    remote: GdbRemote, hooks: PhaseCHooks, fn: dict[str, int]
) -> None:
    open_fd = 10
    hooks.open_fds[open_fd] = OpenFd("/dev4/USER/MFD/MLOG/MFD_0999.mlg", writable=True)
    hooks.files["/dev4/USER/MFD/MLOG/MFD_0999.mlg"] = bytearray()
    remote.write_memory(PHASE_C_STATE_VA + 0x104, struct.pack("<i", open_fd))
    remote.write_memory(PHASE_C_STATE_VA + 0x120, struct.pack("<I", 1))
    remote.write_memory(
        PHASE_C_STATE_VA + 0x124, struct.pack("<III", PHASE_C_BUF_A_VA, 80, 1)
    )
    fw_va = struct.unpack("<I", remote.read_memory(HOOK_FW_VA, 4))[0]
    assert PHASE_C_VA <= fw_va < PHASE_C_VA + 0x10000
    hooks.osm_queue.clear()
    call_sh4(remote, hooks, fn["restore"], (0,))
    assert struct.unpack("<H", remote.read_memory(HMI_LAPLOG_VA, 2))[0] == 0
    assert struct.unpack("<I", remote.read_memory(HOOK_FW_VA, 4))[0] == fw_va
    assert any(struct.unpack_from("<I", m, 16)[0] == 0x57 for _t, m in hooks.osm_queue)

    call_sh4(remote, hooks, fn["install"], (0,))
    remote.write_memory(PHASE_C_STATE_VA + 0xE0, struct.pack("<III", 1, 0, 1))
    assert (
        struct.unpack("<i", remote.read_memory(PHASE_C_STATE_VA + 0x104, 4))[0]
        == open_fd
    )
    assert struct.unpack("<I", remote.read_memory(PHASE_C_STATE_VA + 0x120, 4))[0] == 1
    msg_57 = bytearray(32)
    struct.pack_into("<H", msg_57, 8, 0x11D2)
    struct.pack_into("<I", msg_57, 16, 0x57)
    dispatch_file_msg(remote, hooks, bytes(msg_57))
    assert open_fd in hooks.open_fds
    assert struct.unpack("<I", remote.read_memory(HOOK_FW_VA, 4))[0] == fw_va

    hooks.osm_queue.clear()
    call_sh4(remote, hooks, fn["restore"], (0,))
    assert any(struct.unpack_from("<I", m, 16)[0] == 0x57 for _t, m in hooks.osm_queue)
    msg_11d2 = bytearray(32)
    struct.pack_into("<H", msg_11d2, 8, 0x11D2)
    struct.pack_into("<I", msg_11d2, 16, 0x56)
    dispatch_file_msg(remote, hooks, bytes(msg_11d2))
    dispatch_file_msg(remote, hooks, bytes(msg_57))
    assert open_fd not in hooks.open_fds
    assert struct.unpack("<i", remote.read_memory(PHASE_C_STATE_VA + 0x104, 4))[0] == -1
    assert struct.unpack("<I", remote.read_memory(PHASE_C_STATE_VA + 0x120, 4))[0] == 0
    assert struct.unpack("<I", remote.read_memory(HOOK_FW_VA, 4))[0] == STK_FW_VA


def _verify_hero_hold_disarm_and_usb_unplug(
    remote: GdbRemote, hooks: PhaseCHooks, fn: dict[str, int]
) -> None:
    call_sh4(remote, hooks, fn["install"], (0,))
    remote.write_memory(PHASE_C_STATE_VA + 0xE0, struct.pack("<III", 1, 0, 1))
    remote.write_memory(PHASE_C_STATE_VA + 0x04, struct.pack("<I", 1))
    remote.write_memory(PHASE_C_STATE_VA + 0x14, struct.pack("<I", 2))
    remote.write_memory(PHASE_C_STATE_VA + 0x1C, struct.pack("<I", 3))
    remote.write_memory(PHASE_C_STATE_VA + 0x28, struct.pack("<I", 2))
    hooks.drawn_texts.clear()
    call_sh4(
        remote,
        hooks,
        struct.unpack("<I", remote.read_memory(HOOK_L2_VA, 4))[0],
        (0x0E001000, 14, 67),
    )
    assert "RUN 0-400M" in hooks.drawn_texts

    remote.write_memory(PHASE_C_STATE_VA + 0x10, struct.pack("<I", 2000))
    remote.write_memory(PHASE_C_STATE_VA + 0x14, struct.pack("<I", 1))
    remote.write_memory(PHASE_C_STATE_VA + 0x28, struct.pack("<I", 1))
    remote.write_memory(PHASE_C_STATE_VA + 0x38, struct.pack("<I", 0))
    write_can_mailbox(remote, 2, bytes(8), tick=1000, gen=52)
    call_sh4(remote, hooks, fn["tick"], (2250, MFS1_VA))
    assert struct.unpack("<I", remote.read_memory(PHASE_C_STATE_VA + 0x14, 4))[0] == 0
    assert struct.unpack("<I", remote.read_memory(PHASE_C_STATE_VA + 0x28, 4))[0] == 0
    assert struct.unpack("<I", remote.read_memory(PHASE_C_STATE_VA + 0x10, 4))[0] == 0

    remote.write_memory(PHASE_C_STATE_VA + 0x244, struct.pack("<I", 1))
    hooks.open_fds[40] = OpenFd("/dev4/USER/MFD/MLOG/MFD_0002.mlg", writable=False)
    hooks.open_fds[41] = OpenFd("/x/MFD/MLOG/MFD_0002.mlg", writable=True)
    remote.write_memory(PHASE_C_STATE_VA + 0x250, struct.pack("<ii", 40, 41))
    set_usb_ready(remote, False)
    hooks.osm_queue.clear()
    call_sh4(remote, hooks, fn["tick"], (2252, MFS1_VA))
    assert len(hooks.osm_queue) == 1
    assert struct.unpack("<I", remote.read_memory(PHASE_C_STATE_VA + 0x12C, 4))[0] == 6
    _tid, msg = hooks.osm_queue.pop(0)
    dispatch_file_msg(remote, hooks, msg)
    assert 40 not in hooks.open_fds and 41 not in hooks.open_fds
    assert struct.unpack("<I", remote.read_memory(PHASE_C_STATE_VA + 0x244, 4))[0] == 0


def test_phase_c_idempotent_install_and_regression_guards() -> None:
    """Verify hot-reload idempotency, Steering/Speed fallbacks, Hero hold, and OSM_SendMsg error recovery."""
    qemu_bin = require_qemu()
    with QemuProcess(qemu_bin) as (remote, _caps):
        hooks = PhaseCHooks()
        fn = setup_qemu_phase_c(remote, hooks)
        call_sh4(remote, hooks, fn["install"], (0,))
        remote.write_memory(PHASE_C_STATE_VA + 0xE0, struct.pack("<III", 1, 0, 1))

        remote.write_memory(PHASE_C_STATE_VA + 0x04, struct.pack("<II", 1, 0))
        remote.write_memory(PHASE_C_STATE_VA + 0x40, struct.pack("<I", 518))
        remote.write_memory(PHASE_C_STATE_VA + 0x104, struct.pack("<I", 15))
        remote.write_memory(PHASE_C_STATE_VA + 0x130, struct.pack("<I", 7))

        assert call_sh4(remote, hooks, fn["install"], (1,)) == 0
        assert struct.unpack("<II", remote.read_memory(PHASE_C_STATE_VA + 0x04, 8)) == (
            1,
            0,
        )
        assert (
            struct.unpack("<I", remote.read_memory(PHASE_C_STATE_VA + 0x40, 4))[0]
            == 518
        )
        assert (
            struct.unpack("<I", remote.read_memory(PHASE_C_STATE_VA + 0x104, 4))[0]
            == 15
        )
        assert (
            struct.unpack("<I", remote.read_memory(PHASE_C_STATE_VA + 0x130, 4))[0] == 7
        )
        remote.write_memory(PHASE_C_STATE_VA + 0x104, struct.pack("<i", -1))
        remote.write_memory(PHASE_C_STATE_VA + 0x130, struct.pack("<I", 1))

        _verify_speed_steer_and_osm_retry(remote, hooks, fn)

        remote.write_memory(LAPLOG_SW_VA, struct.pack("<I", 1))
        for sess in range(2):
            remote.write_memory(LAPLOG_SW_VA, struct.pack("<I", 1))
            remote.write_memory(LAP_REC_VA, struct.pack("<H", 1))
            call_sh4(remote, hooks, fn["tick"], (1400 + sess * 20, MFS1_VA))
            remote.write_memory(LAP_REC_VA, struct.pack("<H", 0))
            call_sh4(remote, hooks, fn["tick"], (1402 + sess * 20, MFS1_VA))
            remote.write_memory(LAPLOG_SW_VA, struct.pack("<I", 0))
            call_sh4(remote, hooks, fn["tick"], (1404 + sess * 20, MFS1_VA))
            while hooks.osm_queue:
                _tid, msg = hooks.osm_queue.pop(0)
                dispatch_file_msg(remote, hooks, msg)
        p2 = parse_and_validate_mlg(
            bytes(hooks.files["/dev4/USER/MFD/MLOG/MFD_0002.mlg"])
        )
        p3 = parse_and_validate_mlg(
            bytes(hooks.files["/dev4/USER/MFD/MLOG/MFD_0003.mlg"])
        )
        assert [m[2] for m in p2["markers"]] == ["LAP START", "LAP STOP"]
        assert [m[2] for m in p3["markers"]] == ["LAP START", "LAP STOP"]

        remote.write_memory(LAPLOG_SW_VA, struct.pack("<I", 1))
        call_sh4(remote, hooks, fn["tick"], (1500, MFS1_VA))
        assert struct.unpack("<H", remote.read_memory(HMI_LAPLOG_VA, 2))[0] == 0
        _verify_deferred_restore_and_usb_abort(remote, hooks, fn)
        _verify_hero_hold_disarm_and_usb_unplug(remote, hooks, fn)


def _verify_pcfg_ab_and_c10_c12(remote: GdbRemote) -> None:
    hooks = PhaseCHooks()
    fn = setup_qemu_phase_c(remote, hooks)

    hooks.files["/dev4/USER/MFD/MTR/PCFG.A"] = bytearray(build_pcfg_v3(2, (1, 0, 0, 1)))
    hooks.files["/dev4/USER/MFD/MTR/PCFG.B"] = bytearray(
        build_pcfg_v3(3, (0, 1, 1, 0), corrupt_crc=True)
    )

    assert call_sh4(remote, hooks, fn["install"], (0,)) == 0
    assert not hooks.osm_queue
    assert call_sh4(remote, hooks, fn["ctrl"], (9, 0, 0)) == 0x02

    call_sh4(remote, hooks, fn["tick"], (100, MFS1_VA))
    assert len(hooks.osm_queue) == 1
    assert struct.unpack("<I", remote.read_memory(PHASE_C_STATE_VA + 0x12C, 4))[0] == 7
    drain_file_queue(remote, hooks)

    assert call_sh4(remote, hooks, fn["ctrl"], (9, 0, 0)) == 0x11
    assert call_sh4(remote, hooks, fn["ctrl"], (1, 0, 0)) == 1
    assert call_sh4(remote, hooks, fn["ctrl"], (4, 0, 0)) == 0

    call_sh4(remote, hooks, fn["tick"], (102, MFS1_VA))
    assert (2, 0, 0) in hooks.ecu_ctrl_calls

    assert call_sh4(remote, hooks, fn["ctrl"], (10, 0, 0)) == 0
    call_sh4(remote, hooks, fn["tick"], (104, MFS1_VA))
    assert struct.unpack("<I", remote.read_memory(PHASE_C_STATE_VA + 0x12C, 4))[0] == 8
    drain_file_queue(remote, hooks)
    saved_b = bytes(hooks.files["/dev4/USER/MFD/MTR/PCFG.B"])
    assert len(saved_b) == 32
    mag, ver, crc, seq, acc, uauto, ecu, usbser = struct.unpack("<8I", saved_b)
    assert (mag, ver, seq, acc, uauto, ecu, usbser) == (0x33464350, 3, 3, 1, 0, 0, 0)
    assert crc == (zlib.crc32(saved_b[12:]) & 0xFFFFFFFF)

    remote.write_memory(LAPLOG_SW_VA, struct.pack("<I", 1))
    call_sh4(remote, hooks, fn["tick"], (106, MFS1_VA))
    assert struct.unpack("<I", remote.read_memory(PHASE_C_STATE_VA + 0x100, 4))[0] == 1
    hooks.osm_queue.clear()
    assert call_sh4(remote, hooks, fn["ctrl"], (6, 0, 0)) == 1
    assert hooks.osm_queue == []
    call_sh4(remote, hooks, fn["tick"], (108, MFS1_VA))
    assert len(hooks.osm_queue) == 1
    assert struct.unpack("<I", remote.read_memory(PHASE_C_STATE_VA + 0x12C, 4))[0] == 3
    assert struct.unpack("<I", remote.read_memory(PHASE_C_STATE_VA + 0x100, 4))[0] == 0
    drain_file_queue(remote, hooks)

    hooks2 = PhaseCHooks()
    fn2 = setup_qemu_phase_c(remote, hooks2)
    remote.write_memory(DEV4_READY_VA, struct.pack("<I", 0))
    call_sh4(remote, hooks2, fn2["install"], (0,))
    remote.write_memory(PHASE_C_STATE_VA + 0xE0, struct.pack("<III", 1, 0, 1))
    remote.write_memory(LAPLOG_SW_VA, struct.pack("<I", 1))
    call_sh4(remote, hooks2, fn2["tick"], (200, MFS1_VA))
    call_sh4(remote, hooks2, fn2["ctrl"], (6, 0, 0))
    call_sh4(remote, hooks2, fn2["tick"], (202, MFS1_VA))
    drain_file_queue(remote, hooks2)
    assert struct.unpack("<I", remote.read_memory(PHASE_C_STATE_VA + 0x220, 4))[0] == 0


def _verify_early_toggle_and_legacy_pcfg(remote: GdbRemote) -> None:
    hooks3 = PhaseCHooks()
    fn3 = setup_qemu_phase_c(remote, hooks3)
    hooks3.files["/dev4/USER/MFD/MTR/PCFG.A"] = bytearray(
        build_pcfg_v3(10, (0, 1, 1, 0))
    )
    remote.write_memory(DEV4_READY_VA, struct.pack("<I", 0))
    call_sh4(remote, hooks3, fn3["install"], (0,))
    assert call_sh4(remote, hooks3, fn3["ctrl"], (10, 1, 0)) == 0
    call_sh4(remote, hooks3, fn3["tick"], (300, MFS1_VA))
    assert hooks3.osm_queue == []
    remote.write_memory(DEV4_READY_VA, struct.pack("<I", 1))
    call_sh4(remote, hooks3, fn3["tick"], (302, MFS1_VA))
    assert struct.unpack("<I", remote.read_memory(PHASE_C_STATE_VA + 0x12C, 4))[0] == 7
    drain_file_queue(remote, hooks3)
    assert call_sh4(remote, hooks3, fn3["ctrl"], (9, 0, 0)) == 0x10
    call_sh4(remote, hooks3, fn3["tick"], (304, MFS1_VA))
    assert struct.unpack("<I", remote.read_memory(PHASE_C_STATE_VA + 0x12C, 4))[0] == 8
    drain_file_queue(remote, hooks3)
    saved_early = bytes(hooks3.files["/dev4/USER/MFD/MTR/PCFG.B"])
    assert struct.unpack("<8I", saved_early)[3] == 11
    assert struct.unpack("<8I", saved_early)[6] == 0

    hooks4 = PhaseCHooks()
    fn4 = setup_qemu_phase_c(remote, hooks4)
    hooks4.files["/dev4/USER/MFD/MTR/PCFG.dat"] = bytearray(
        struct.pack("<5I", 0x32464350, 1, 0, 0, 1)
    )
    call_sh4(remote, hooks4, fn4["install"], (0,))
    call_sh4(remote, hooks4, fn4["tick"], (400, MFS1_VA))
    drain_file_queue(remote, hooks4)
    assert call_sh4(remote, hooks4, fn4["ctrl"], (9, 0, 0)) == 0x11
    assert call_sh4(remote, hooks4, fn4["ctrl"], (1, 0, 0)) == 1


def _verify_cold_log_restore(remote: GdbRemote) -> None:
    hooks5 = PhaseCHooks()
    fn5 = setup_qemu_phase_c(remote, hooks5)
    remote.write_memory(DEV4_READY_VA, struct.pack("<I", 0))
    call_sh4(remote, hooks5, fn5["install"], (0,))
    assert call_sh4(remote, hooks5, fn5["ctrl"], (10, 2, 1)) == 1
    assert (call_sh4(remote, hooks5, fn5["ctrl"], (9, 0, 0)) & 0x60) == 0x60
    call_sh4(remote, hooks5, fn5["tick"], (500, MFS1_VA))
    assert struct.unpack("<I", remote.read_memory(PHASE_C_STATE_VA + 0x12C, 4))[0] == 7
    drain_file_queue(remote, hooks5)
    call_sh4(remote, hooks5, fn5["tick"], (502, MFS1_VA))
    assert struct.unpack("<I", remote.read_memory(PHASE_C_STATE_VA + 0x12C, 4))[0] == 8
    drain_file_queue(remote, hooks5)
    saved_log_b = bytes(hooks5.files["/dev4/USER/MFD/MTR/PCFG.B"])
    assert struct.unpack("<8I", saved_log_b)[7] == 0x6

    hooks6 = PhaseCHooks()
    fn6 = setup_qemu_phase_c(remote, hooks6)
    hooks6.files["/dev4/USER/MFD/MTR/PCFG.B"] = bytearray(saved_log_b)
    remote.write_memory(DEV4_READY_VA, struct.pack("<I", 0))
    remote.write_memory(0x0A171C40, struct.pack("<II", 0, 0))
    call_sh4(remote, hooks6, fn6["install"], (0,))
    assert call_sh4(remote, hooks6, fn6["ctrl"], (10, 3, 1)) == 1
    call_sh4(remote, hooks6, fn6["tick"], (600, MFS1_VA))
    drain_file_queue(remote, hooks6)
    assert struct.unpack("<II", remote.read_memory(0x0A171C40, 8)) == (1, 1)
    assert (call_sh4(remote, hooks6, fn6["ctrl"], (9, 0, 0)) & 0x70) == 0x70


def test_mfd_log_atomic_ab_pcfg_ecu_sync_and_c10_c12_guards() -> None:
    """Verify async A/B PCFG.A/B on HDLMFD_File, ECU RPC sync, C10 atomic sync/rotate, and C12 /dev4 mount guard."""
    qemu_bin = require_qemu()
    with QemuProcess(qemu_bin) as (remote, _caps):
        _verify_pcfg_ab_and_c10_c12(remote)
        _verify_early_toggle_and_legacy_pcfg(remote)
        _verify_cold_log_restore(remote)
