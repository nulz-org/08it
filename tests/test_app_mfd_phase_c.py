"""QEMU SH-4 verification suite for 08IT Phase C (header, lifecycle, accel timer, render)."""

from __future__ import annotations

import math
import struct
from typing import TYPE_CHECKING

import pytest

from tests._mfd_phase_c_harness import (
    HOOK_C27_VA,
    HOOK_FW_VA,
    HOOK_L1_VA,
    HOOK_L2_VA,
    LAPLOG_SW_VA,
    MFS1_VA,
    SPD_A_VA,
    SPD_W_VA,
    SPD_X_VA,
    STK_C27_VA,
    STK_FW_VA,
    STK_L1_VA,
    STK_L2_VA,
    OpenFd,
    PhaseCHooks,
    call_sh4,
    dispatch_file_msg,
    require_qemu,
    setup_qemu_phase_c,
    write_can_mailbox,
)
from tools.app_mfd_phase_c import (
    DEFAULT_PHASE_C_BIN,
    MLG_HEADER_BLOB_SIZE,
    MLG_NUM_FIELDS,
    MLG_RECORD_LENGTH,
    PHASE_C_ABI_VERSION,
    PHASE_C_BUF_A_VA,
    PHASE_C_MAGIC,
    PHASE_C_STATE_VA,
    PHASE_C_VA,
    build_mlg_header_blob,
    load_phase_c_blob,
    parse_and_validate_mlg,
    parse_mfd_log_header,
)
from tools.qemu_sh4_execution import QemuProcess

if TYPE_CHECKING:
    from tools.qemu_sh4_execution import GdbRemote


def test_phase_c_mlg_header_matches_external_reference() -> None:
    if not DEFAULT_PHASE_C_BIN.is_file():
        pytest.skip(f"{DEFAULT_PHASE_C_BIN} not built")
    blob = load_phase_c_blob()
    hdr_info = parse_mfd_log_header(blob)
    assert hdr_info["magic"] == PHASE_C_MAGIC
    assert hdr_info["abi_ver"] == PHASE_C_ABI_VERSION
    assert hdr_info["state_va"] == PHASE_C_STATE_VA
    hdr = build_mlg_header_blob()
    assert len(hdr) == MLG_HEADER_BLOB_SIZE
    parsed = parse_and_validate_mlg(hdr)
    assert len(parsed["fields"]) == MLG_NUM_FIELDS
    assert parsed["record_length"] == MLG_RECORD_LENGTH


def _verify_ctrl_cmd_and_off_status(
    remote: GdbRemote, hooks: PhaseCHooks, fn: dict[str, int]
) -> None:
    assert call_sh4(remote, hooks, fn["ctrl"], (1, 0, 0)) == 0
    assert call_sh4(remote, hooks, fn["ctrl"], (8, 0, 0)) == 0
    assert call_sh4(remote, hooks, fn["ctrl"], (2, 1, 0)) == 1
    assert call_sh4(remote, hooks, fn["ctrl"], (1, 0, 0)) == 1
    h_idle = call_sh4(remote, hooks, fn["ctrl"], (8, 0, 0))
    assert (h_idle & 0xC0000000) == 0x40000000
    remote.write_memory(PHASE_C_STATE_VA + 0x14, struct.pack("<I", 2))
    h_run = call_sh4(remote, hooks, fn["ctrl"], (8, 0, 0))
    assert (h_run & 0xC0000000) == 0xC0000000
    remote.write_memory(PHASE_C_STATE_VA + 0x48, struct.pack("<I", 1234))
    h_run2 = call_sh4(remote, hooks, fn["ctrl"], (8, 0, 0))
    assert h_run2 != h_run

    assert call_sh4(remote, hooks, fn["ctrl"], (4, 0, 0)) == 1
    assert call_sh4(remote, hooks, fn["ctrl"], (5, 0, 0)) == 0
    assert call_sh4(remote, hooks, fn["ctrl"], (4, 0, 0)) == 0

    remote.write_memory(LAPLOG_SW_VA, struct.pack("<I", 0))
    remote.write_memory(PHASE_C_STATE_VA + 0x22C, struct.pack("<I", 3))
    remote.write_memory(PHASE_C_STATE_VA + 0x244, struct.pack("<I", 1))
    st_va = call_sh4(remote, hooks, fn["ctrl"], (7, 0, 0))
    assert st_va == call_sh4(remote, hooks, fn["ctrl"], (11, 0, 0))
    assert hooks.read_cstr(remote, st_va) == "Status: OFF (HDD 3/32 | Syncing)"
    remote.write_memory(PHASE_C_STATE_VA + 0x244, struct.pack("<I", 0))
    remote.write_memory(PHASE_C_STATE_VA + 0x24C, struct.pack("<I", 1))
    call_sh4(remote, hooks, fn["ctrl"], (7, 0, 0))
    assert hooks.read_cstr(remote, st_va) == "Status: OFF (HDD 3/32 | USB Full)"
    remote.write_memory(PHASE_C_STATE_VA + 0x24C, struct.pack("<I", 0))
    call_sh4(remote, hooks, fn["ctrl"], (7, 0, 0))
    assert hooks.read_cstr(remote, st_va) == "Status: OFF (HDD 3/32)"


def _verify_warm_reload_and_c11_dispatch(
    remote: GdbRemote, hooks: PhaseCHooks, fn: dict[str, int], fw_va: int
) -> None:
    hooks.open_fds[12] = OpenFd("/dev4/USER/MFD/MLOG/MFD_0001.mlg", writable=True)
    hooks.files["/dev4/USER/MFD/MLOG/MFD_0001.mlg"] = bytearray()
    remote.write_memory(PHASE_C_STATE_VA + 0x104, struct.pack("<i", 12))
    assert call_sh4(remote, hooks, fn["restore"], (1,)) == 0
    assert struct.unpack("<I", remote.read_memory(HOOK_FW_VA, 4))[0] == fw_va
    assert 12 in hooks.open_fds
    assert call_sh4(remote, hooks, fn["install"], (1,)) == 0
    assert struct.unpack("<i", remote.read_memory(PHASE_C_STATE_VA + 0x104, 4))[0] == 12

    hooks.open_fds[20] = OpenFd("/dev4/USER/MFD/MLOG/MFD_0001.mlg", writable=False)
    hooks.open_fds[21] = OpenFd("/x/MFD/MLOG/MFD_0001.mlg", writable=True)
    remote.write_memory(PHASE_C_STATE_VA + 0x250, struct.pack("<ii", 20, 21))
    remote.write_memory(PHASE_C_STATE_VA + 0x120, struct.pack("<I", 1))
    remote.write_memory(
        PHASE_C_STATE_VA + 0x124, struct.pack("<III", PHASE_C_BUF_A_VA, 80, 1)
    )
    hooks.osm_queue.clear()
    assert call_sh4(remote, hooks, fn["restore"], (0,)) == 0
    assert len(hooks.osm_queue) == 1
    _, msg_57 = hooks.osm_queue.pop(0)
    assert struct.unpack_from("<I", msg_57, 16)[0] == 0x57
    msg_56 = bytearray(32)
    struct.pack_into("<H", msg_56, 8, 0x11D2)
    struct.pack_into("<I", msg_56, 16, 0x56)
    dispatch_file_msg(remote, hooks, bytes(msg_56))
    assert struct.unpack("<I", remote.read_memory(HOOK_FW_VA, 4))[0] == fw_va
    dispatch_file_msg(remote, hooks, msg_57)
    assert (
        12 not in hooks.open_fds
        and 20 not in hooks.open_fds
        and 21 not in hooks.open_fds
    )
    assert struct.unpack("<I", remote.read_memory(HOOK_FW_VA, 4))[0] == STK_FW_VA
    assert struct.unpack("<I", remote.read_memory(HOOK_L1_VA, 4))[0] == STK_L1_VA
    assert struct.unpack("<I", remote.read_memory(HOOK_L2_VA, 4))[0] == STK_L2_VA
    assert struct.unpack("<I", remote.read_memory(HOOK_C27_VA, 4))[0] == STK_C27_VA
    assert struct.unpack("<H", remote.read_memory(SPD_X_VA, 2))[0] == 0x751F
    assert struct.unpack("<H", remote.read_memory(SPD_A_VA, 2))[0] == 0xE124
    assert struct.unpack("<H", remote.read_memory(SPD_W_VA, 2))[0] == 0x008C


def test_mfd_log_install_warm_reload_ctrl_cmd_and_c11_real_dispatch() -> None:
    """Verify ABI v2.0 install/warm-reload/restore, all 11 ctrl_cmd opcodes, OFF status & C11 dispatch."""
    qemu_bin = require_qemu()
    with QemuProcess(qemu_bin) as (remote, _caps):
        hooks = PhaseCHooks()
        fn = setup_qemu_phase_c(remote, hooks)

        assert call_sh4(remote, hooks, fn["install"], (0,)) == 0
        l1_va = struct.unpack("<I", remote.read_memory(HOOK_L1_VA, 4))[0]
        l2_va = struct.unpack("<I", remote.read_memory(HOOK_L2_VA, 4))[0]
        c27_va = struct.unpack("<I", remote.read_memory(HOOK_C27_VA, 4))[0]
        fw_va = struct.unpack("<I", remote.read_memory(HOOK_FW_VA, 4))[0]
        for h_va in (l1_va, l2_va, c27_va, fw_va):
            assert PHASE_C_VA <= h_va < PHASE_C_VA + 0x10000
        assert struct.unpack("<H", remote.read_memory(SPD_X_VA, 2))[0] == 0x750A
        assert struct.unpack("<H", remote.read_memory(SPD_A_VA, 2))[0] == 0xE122
        assert struct.unpack("<H", remote.read_memory(SPD_W_VA, 2))[0] == 0x00F0

        _verify_ctrl_cmd_and_off_status(remote, hooks, fn)
        _verify_warm_reload_and_c11_dispatch(remote, hooks, fn, fw_va)


def test_phase_c_accel_timer_0_to_200_and_400m_interpolated() -> None:
    qemu_bin = require_qemu()
    with QemuProcess(qemu_bin) as (remote, _caps):
        hooks = PhaseCHooks()
        fn = setup_qemu_phase_c(remote, hooks)
        call_sh4(remote, hooks, fn["install"], (0,))
        remote.write_memory(PHASE_C_STATE_VA + 0xE0, struct.pack("<III", 1, 0, 1))

        tick = 1000
        gen = 1
        for _ in range(4):
            write_can_mailbox(
                remote, 2, struct.pack(">HHHB", 0, 0, 0, 0) + b"\x00", tick, gen
            )
            call_sh4(remote, hooks, fn["tick"], (tick, MFS1_VA))
            tick += 2
            gen += 1
        assert (
            struct.unpack("<I", remote.read_memory(PHASE_C_STATE_VA + 0x14, 4))[0] == 1
        )

        t_launch_sec = 0.0
        for step in range(1, 660):
            t_sec = step * 0.02
            spd_kmh = 18.0 * t_sec
            spd_u16 = min(34000, round(spd_kmh * 100.0))
            write_can_mailbox(
                remote, 2, struct.pack(">4H", 0, 0, spd_u16, 0), tick, gen
            )
            call_sh4(remote, hooks, fn["tick"], (tick, MFS1_VA), check_preserved=False)
            if step == 6:
                t_launch_sec = 5 * 0.02
            tick += 2
            gen += 1

        st = struct.unpack("<26I", remote.read_memory(PHASE_C_STATE_VA, 104))
        stand_state, roll_state = st[5], st[10]
        last_0_60, best_0_60 = st[13], st[14]
        last_0_100, best_0_100 = st[15], st[16]
        last_100_200, best_100_200 = st[17], st[18]
        last_400m, best_400m, last_trap = st[19], st[20], st[21]

        assert stand_state == 3
        assert roll_state == 3
        exp_0_60 = round((60.0 / 18.0 - t_launch_sec) * 100)
        exp_0_100 = round((100.0 / 18.0 - t_launch_sec) * 100)
        exp_100_200 = round((100.0 / 18.0) * 100)
        exp_400m = round((math.sqrt(2.0 * 400.0 / 5.0) - t_launch_sec) * 100)

        assert abs(last_0_60 - exp_0_60) <= 3, f"0-60 got {last_0_60} vs {exp_0_60}"
        assert abs(last_0_100 - exp_0_100) <= 3, (
            f"0-100 got {last_0_100} vs {exp_0_100}"
        )
        assert abs(last_100_200 - exp_100_200) <= 2, (
            f"100-200 got {last_100_200} vs {exp_100_200}"
        )
        assert abs(last_400m - exp_400m) <= 5, f"0-400m got {last_400m} vs {exp_400m}"
        assert 224 <= last_trap <= 232, f"trap got {last_trap}"
        assert (best_0_60, best_0_100, best_100_200, best_400m) == (
            last_0_60,
            last_0_100,
            last_100_200,
            last_400m,
        )

        call_sh4(remote, hooks, fn["ctrl"], (3, 0, 0))
        call_sh4(remote, hooks, fn["tick"], (tick, MFS1_VA))
        st2 = struct.unpack("<26I", remote.read_memory(PHASE_C_STATE_VA, 104))
        assert st2[13:22] == (0,) * 9


def test_phase_c_l1_l2_stock_passthrough_and_accel_render() -> None:
    qemu_bin = require_qemu()
    with QemuProcess(qemu_bin) as (remote, _caps):
        hooks = PhaseCHooks()
        fn = setup_qemu_phase_c(remote, hooks)
        call_sh4(remote, hooks, fn["install"], (0,))
        remote.write_memory(PHASE_C_STATE_VA + 0xE0, struct.pack("<III", 1, 0, 1))

        call_sh4(
            remote,
            hooks,
            struct.unpack("<I", remote.read_memory(HOOK_L1_VA, 4))[0],
            (0x0E001000, 14, 67),
        )
        call_sh4(
            remote,
            hooks,
            struct.unpack("<I", remote.read_memory(HOOK_L2_VA, 4))[0],
            (0x0E001000, 14, 67),
        )
        assert hooks.stock_passthrough == ["l1_cid25", "l2_cid25"]

        remote.write_memory(0x0F010000, struct.pack("<5I", 0, 0, 0x11D2, 0, 12))
        call_sh4(
            remote,
            hooks,
            struct.unpack("<I", remote.read_memory(HOOK_FW_VA, 4))[0],
            (0x0F010000,),
        )
        assert "file_write" in hooks.stock_passthrough

        remote.write_memory(PHASE_C_STATE_VA + 0x04, struct.pack("<I", 1))
        remote.write_memory(PHASE_C_STATE_VA + 0x14, struct.pack("<I", 1))
        remote.write_memory(
            PHASE_C_STATE_VA + 0x34,
            struct.pack("<8I", 261, 248, 542, 518, 1284, 1215, 1362, 1341),
        )
        remote.write_memory(PHASE_C_STATE_VA + 0x5C, struct.pack("<I", 542))
        remote.write_memory(PHASE_C_STATE_VA + 0x134, struct.pack("<I", 1))

        hooks.drawn_colors.clear()
        call_sh4(
            remote,
            hooks,
            struct.unpack("<I", remote.read_memory(HOOK_L1_VA, 4))[0],
            (0x0E001000, 14, 67),
        )
        call_sh4(
            remote,
            hooks,
            struct.unpack("<I", remote.read_memory(HOOK_L2_VA, 4))[0],
            (0x0E001000, 14, 67),
        )

        assert 0x00800001 in hooks.drawn_imgs
        for expected in (
            "SPLIT",
            "LAST",
            "BEST",
            "0-60 km/h",
            "0-100 km/h",
            "100-200",
            "0-400 m",
            "ACCEL TIMER",
            "READY",
            "5.42 s",
            "2.61",
            "2.48",
            "5.42",
            "5.18",
            "12.84",
            "12.15",
            "13.62",
            "13.41",
        ):
            assert expected in hooks.drawn_texts, (
                f"missing {expected!r} in {hooks.drawn_texts}"
            )
        for forbidden in ("MLG REC", "MLG READY", "NO USB", "USB FULL"):
            assert forbidden not in hooks.drawn_texts
        flat_cols = {c for pair in hooks.drawn_colors for c in pair}
        assert 0x0020E060 not in flat_cols
        assert 0x00FFB000 not in flat_cols
        assert 0x00080808 in flat_cols
        assert 0x007BAED6 in flat_cols
