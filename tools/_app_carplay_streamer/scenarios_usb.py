"""USB/worker/uninstall/Layer-2 QEMU scenarios (11-15) and evidence report builder."""

from __future__ import annotations

import hashlib
import json
import struct
from typing import TYPE_CHECKING
import zlib

from tools._app_carplay_streamer.constants import (
    ADDR_CHAIN_SW,
    ADDR_CHAIN_TOUCH,
    ADDR_IMPOSE_MGR_PTR,
    ADDR_STOCK_SW,
    ADDR_STOCK_TOUCH,
    ADDR_SW_LITERAL,
    ADDR_TOUCH_LITERAL,
    CARPLAY_CODE_MAX_SIZE,
    CARPLAY_STATE_VA,
    CARPLAY_VA,
    CTX_PTR_SLOT_OFF,
    DEFAULT_BIN_10,
    DEFAULT_BIN_11,
    DEFAULT_CARPLAY_BIN,
    DEFAULT_EVIDENCE_PATH,
    ENTRY_SW_HOOK,
    ENTRY_TOUCH_HOOK,
    ENTRY_UNINSTALL,
    ENTRY_USB_CB,
    ENTRY_USB_INIT,
    ENTRY_USB_INSERT,
    ENTRY_USB_REMOVE,
    ENTRY_WORKER_LOOP,
    ENTRY_WORKER_STEP,
    EXPECTED_BLOB_SHA256,
    EXPECTED_BLOB_SIZE,
    LOAD_BASE,
    ROOT,
    SCHEMA_VERSION,
    SCRATCH_CTX,
    SCRATCH_EP0_PIPE,
    SCRATCH_HEAP_BASE,
    SCRATCH_IFACE,
    SCRATCH_OUT_EVT,
    SCRATCH_RAW_MSG,
    SOURCE_PATH,
    find_conditional_branches,
    hex32,
    parse_carplay_header,
    parse_instruction_map_from_source,
)
from tools._app_carplay_streamer.hooks import CarplayQemuHooks
from tools._app_carplay_streamer.runner import (
    TracedRunner,
    pop_tx_ring_packets,
    read_u32,
    write_raw_sw_msg,
    write_u32,
)
from tools._app_carplay_streamer.scenarios_core import (
    send_raw_packet,
    verify_ctrl_touch_and_sw,
    verify_impose_and_visibility,
    verify_install_and_rollback,
    verify_video_and_audio,
)
from tools.carplay_protocol import (
    AUDIO_FMT_PCM48,
    CTRL_PING,
    CTRL_SHOW,
    KEY_ENTER,
    STATE_PUSH,
    encode_audio_pcm,
    encode_ctrl,
)
from tools.qemu_sh4_execution import RETURN_SENTINEL, GdbRemote, QemuProcess

if TYPE_CHECKING:
    from pathlib import Path


def _verify_usb_callbacks(
    runner: TracedRunner, pcm_a: bytes, scenarios: list[str]
) -> None:
    gdb = runner.gdb
    hooks = runner.hooks

    assert runner.call(ENTRY_USB_INIT, 0) == 0xFFFFFFFF
    write_u32(gdb, SCRATCH_EP0_PIPE + 4, 0)
    assert runner.call(ENTRY_USB_INIT, SCRATCH_EP0_PIPE) == 0xFFFFFFFF
    write_u32(gdb, SCRATCH_EP0_PIPE + 4, SCRATCH_IFACE)
    write_u32(gdb, LOAD_BASE + CTX_PTR_SLOT_OFF, 0)
    assert runner.call(ENTRY_USB_INIT, SCRATCH_EP0_PIPE) == 0xFFFFFFFF
    assert runner.call(ENTRY_USB_INSERT, 7) == 0
    assert runner.call(ENTRY_USB_REMOVE, 7) == 0
    write_u32(gdb, LOAD_BASE + CTX_PTR_SLOT_OFF, SCRATCH_CTX)

    assert runner.call(ENTRY_USB_INIT, SCRATCH_EP0_PIPE) == 0
    assert read_u32(gdb, SCRATCH_CTX + 0x44) == SCRATCH_IFACE
    saved_usem = read_u32(gdb, SCRATCH_CTX + 0x78)
    write_u32(gdb, SCRATCH_CTX + 0x78, 0)
    assert runner.call(ENTRY_USB_INSERT, 7) == 0
    write_u32(gdb, SCRATCH_CTX + 0x78, saved_usem)
    assert runner.call(ENTRY_USB_INSERT, 7) == 0
    assert read_u32(gdb, SCRATCH_CTX + 0x40) == 1

    assert send_raw_packet(runner, encode_audio_pcm(AUDIO_FMT_PCM48, pcm_a)) == 0
    assert send_raw_packet(runner, encode_ctrl(CTRL_PING)) == 0
    write_u32(gdb, SCRATCH_CTX + 0xE8, 1)
    write_u32(gdb, SCRATCH_CTX + 0xEC, 77)
    assert read_u32(gdb, SCRATCH_CTX + 0x38) != read_u32(gdb, SCRATCH_CTX + 0x3C)
    hooks.reset_calls()
    assert runner.call(ENTRY_USB_REMOVE, 7) == 0
    assert read_u32(gdb, SCRATCH_CTX + 0x40) == 0
    assert read_u32(gdb, SCRATCH_CTX + 0x04) == 0
    assert read_u32(gdb, SCRATCH_CTX + 0xE8) == 0
    assert read_u32(gdb, SCRATCH_CTX + 0xEC) == 0
    assert read_u32(gdb, SCRATCH_CTX + 0x38) == read_u32(gdb, SCRATCH_CTX + 0x3C)
    assert [c for c in hooks.calls if c["fn"] == "IOM_Dsp_stopDecode"]
    assert runner.call(ENTRY_USB_REMOVE, 7) == 0

    hooks.reset_calls()
    assert runner.call(ENTRY_USB_CB, 0x50001000, 0, 42, 64024) == 0
    mq = next(c for c in hooks.calls if c["fn"] == "msgQSend")
    assert mq["words"] == [0, 42, 64024]
    scenarios.append("usb_callbacks_synchronized")


def _verify_worker_step_tx(runner: TracedRunner) -> None:
    gdb = runner.gdb
    hooks = runner.hooks

    assert runner.call(ENTRY_WORKER_STEP, SCRATCH_CTX) == 0
    write_u32(gdb, SCRATCH_CTX + 0x40, 1)
    assert runner.call(ENTRY_WORKER_STEP, SCRATCH_CTX) == 0
    write_u32(gdb, SCRATCH_CTX + 0x44, SCRATCH_IFACE)
    hooks.create_pipe_rcs = [1]
    assert runner.call(ENTRY_WORKER_STEP, SCRATCH_CTX) == 0xFFFFFFFF
    hooks.create_pipe_rcs = [0, 1]
    assert runner.call(ENTRY_WORKER_STEP, SCRATCH_CTX) == 0xFFFFFFFF
    assert read_u32(gdb, SCRATCH_CTX + 0x48) != 0
    assert read_u32(gdb, SCRATCH_CTX + 0x4C) == 0

    hooks.create_pipe_rcs = [0]
    hooks.usbd_xfer_rcs = [1]
    hooks.msgq_recv_replies = [(0xFFFFFFFF, None)]
    hooks.reset_calls()
    assert runner.call(ENTRY_WORKER_STEP, SCRATCH_CTX) == 0xFFFFFFFF
    cp_calls = [c for c in hooks.calls if c["fn"] == "usbdCreatePipe"]
    assert len(cp_calls) == 1
    assert cp_calls[0]["mode"] == 1
    assert read_u32(gdb, SCRATCH_CTX + 0xE8) == 0

    for _ in range(7):
        assert send_raw_packet(runner, encode_ctrl(CTRL_PING)) == 0
    hooks.next_req_id = 100
    hooks.usbd_xfer_rcs = [0, 0, 0]
    hooks.usbd_abort_rcs = [0]
    hooks.msgq_recv_replies = [
        (12, struct.pack("<3I", 9, 99, 0)),
        (0xFFFFFFFF, None),
        (12, struct.pack("<3I", 0, 100, 32)),
        (0xFFFFFFFF, None),
        (0xFFFFFFFF, None),
        (12, struct.pack("<3I", 0, 101, 32)),
        (0xFFFFFFFF, None),
        (12, struct.pack("<3I", 5, 102, 0)),
    ]
    hooks.reset_calls()
    assert runner.call(ENTRY_WORKER_STEP, SCRATCH_CTX) == 0xFFFFFFFF
    assert len([c for c in hooks.calls if c["fn"] == "cacheSh7750Flush"]) == 3

    for xfer_rcs, abort_rcs, replies in (
        ([0], [], [(0xFFFFFFFF, None), (12, struct.pack("<3I", 0, 999, 32))]),
        (
            [0],
            [0],
            [
                (0xFFFFFFFF, None),
                (0xFFFFFFFF, None),
                (12, struct.pack("<3I", 1, 104, 0)),
            ],
        ),
        (
            [0],
            [0],
            [(0xFFFFFFFF, None), (0xFFFFFFFF, None), (0xFFFFFFFF, None)],
        ),
        ([0], [1], [(0xFFFFFFFF, None), (0xFFFFFFFF, None)]),
    ):
        hooks.usbd_xfer_rcs = list(xfer_rcs)
        hooks.usbd_abort_rcs = list(abort_rcs)
        hooks.msgq_recv_replies = list(replies)
        assert runner.call(ENTRY_WORKER_STEP, SCRATCH_CTX) == 0xFFFFFFFF

    assert send_raw_packet(runner, encode_ctrl(CTRL_PING)) == 0
    hooks.usbd_xfer_rcs = [1]
    hooks.msgq_recv_replies = [(0xFFFFFFFF, None)]
    assert runner.call(ENTRY_WORKER_STEP, SCRATCH_CTX) == 0xFFFFFFFF
    assert read_u32(gdb, SCRATCH_CTX + 0x38) == read_u32(gdb, SCRATCH_CTX + 0x3C)


def _verify_worker_step_rx_errors(runner: TracedRunner, rx_buf: int) -> None:
    gdb = runner.gdb
    hooks = runner.hooks

    hooks.msgq_recv_replies = [(12, struct.pack("<3I", 5, 200, 0))]
    assert runner.call(ENTRY_WORKER_STEP, SCRATCH_CTX) == 0xFFFFFFFF
    assert read_u32(gdb, SCRATCH_CTX + 0xE8) == 0

    hooks.next_req_id = 210
    hooks.usbd_xfer_rcs = [0]
    hooks.msgq_recv_replies = [
        (0xFFFFFFFF, None),
        (12, struct.pack("<3I", 0, 999, 16)),
    ]
    assert runner.call(ENTRY_WORKER_STEP, SCRATCH_CTX) == 0xFFFFFFFF

    hooks.next_req_id = 211
    hooks.usbd_xfer_rcs = [0]
    hooks.msgq_recv_replies = [
        (0xFFFFFFFF, None),
        (12, struct.pack("<3I", 0, 211, 0)),
    ]
    hooks.reset_calls()
    assert runner.call(ENTRY_WORKER_STEP, SCRATCH_CTX) == 0xFFFFFFFF
    assert not [c for c in hooks.calls if c["fn"] == "cacheSh7750Invalidate"]

    gdb.write_memory(rx_buf, b"\x00" * 16)
    hooks.next_req_id = 212
    hooks.usbd_xfer_rcs = [0]
    hooks.msgq_recv_replies = [
        (0xFFFFFFFF, None),
        (12, struct.pack("<3I", 0, 212, 16)),
    ]
    hooks.reset_calls()
    assert runner.call(ENTRY_WORKER_STEP, SCRATCH_CTX) == 0xFFFFFFFF
    assert next(c for c in hooks.calls if c["fn"] == "cacheSh7750Invalidate")[
        "addr"
    ] == hex32(rx_buf)


def _verify_worker_step_rx(
    runner: TracedRunner, rx_buf: int, scenarios: list[str]
) -> bytes:
    gdb = runner.gdb
    hooks = runner.hooks

    hooks.next_req_id = 200
    hooks.usbd_xfer_rcs = [0]
    hooks.msgq_recv_replies = [(0xFFFFFFFF, None), (0xFFFFFFFF, None)]
    hooks.reset_calls()
    assert runner.call(ENTRY_WORKER_STEP, SCRATCH_CTX) == 0
    assert read_u32(gdb, SCRATCH_CTX + 0xE8) == 1
    assert read_u32(gdb, SCRATCH_CTX + 0xEC) == 200
    assert not [c for c in hooks.calls if c["fn"] == "usbdAbortRequest"]
    rx_sub = next(c for c in hooks.calls if c["fn"] == "usbdDataTransfer")
    assert rx_sub["len"] == 0xFE00
    rx_wait = [c for c in hooks.calls if c["fn"] == "msgQReceive"][-1]
    assert rx_wait["timeout"] == 2
    fn_order_idle = [c["fn"] for c in hooks.calls]
    assert fn_order_idle.index("semGive") < len(fn_order_idle) - 1

    assert send_raw_packet(runner, encode_ctrl(CTRL_PING)) == 0
    hooks.usbd_xfer_rcs = [0]
    hooks.msgq_recv_replies = [
        (0xFFFFFFFF, None),
        (12, struct.pack("<3I", 0, 201, 32)),
        (12, struct.pack("<3I", 1, 200, 0)),
    ]
    err_before = read_u32(gdb, SCRATCH_CTX + 0x74)

    def on_rx_disconnect(g: GdbRemote, _qid: int, timeout: int) -> None:
        if timeout == 2:
            write_u32(g, SCRATCH_CTX + 0x40, 0)

    hooks.on_msgq_recv = on_rx_disconnect
    hooks.reset_calls()
    assert runner.call(ENTRY_WORKER_STEP, SCRATCH_CTX) == 0
    hooks.on_msgq_recv = None
    assert read_u32(gdb, SCRATCH_CTX + 0x74) == err_before
    assert len([c for c in hooks.calls if c["fn"] == "usbdDataTransfer"]) == 1
    write_u32(gdb, SCRATCH_CTX + 0x40, 1)

    _verify_worker_step_rx_errors(runner, rx_buf)

    valid_show = encode_ctrl(CTRL_SHOW, seq=99)
    gdb.write_memory(rx_buf, valid_show)
    hooks.next_req_id = 213
    hooks.usbd_xfer_rcs = [0]
    hooks.msgq_recv_replies = [
        (0xFFFFFFFF, None),
        (12, struct.pack("<3I", 0, 213, len(valid_show))),
    ]
    hooks.reset_calls()
    assert runner.call(ENTRY_WORKER_STEP, SCRATCH_CTX) == 1
    assert read_u32(gdb, SCRATCH_CTX + 0x04) == 1
    assert read_u32(gdb, SCRATCH_CTX + 0xE8) == 0
    fn_order = [c["fn"] for c in hooks.calls]
    assert fn_order.index("semGive") < fn_order.index("cacheSh7750Invalidate")
    scenarios.append("worker_step_persistent_rx_and_tx_recovery")
    return valid_show


def _verify_worker_loop_abort_exits(runner: TracedRunner) -> None:
    gdb = runner.gdb
    hooks = runner.hooks

    write_u32(gdb, SCRATCH_CTX + 0x40, 1)
    write_u32(gdb, SCRATCH_CTX + 0x5C, 0)
    write_u32(gdb, SCRATCH_CTX + 0x7C, 0)
    rx_waits = 0

    def on_rx_wait_stop(g: GdbRemote, _qid: int, timeout: int) -> None:
        nonlocal rx_waits
        if timeout == 2:
            rx_waits += 1
            if rx_waits == 2:
                write_u32(g, SCRATCH_CTX + 0x5C, 1)

    hooks.on_sleep = None
    hooks.on_msgq_recv = on_rx_wait_stop
    hooks.next_req_id = 310
    hooks.usbd_xfer_rcs = [0]
    hooks.usbd_abort_rcs = [0]
    hooks.msgq_recv_replies = [
        (0xFFFFFFFF, None),
        (0xFFFFFFFF, None),
        (0xFFFFFFFF, None),
        (12, struct.pack("<3I", 1, 310, 0)),
    ]
    hooks.reset_calls()
    assert runner.call(ENTRY_WORKER_LOOP, SCRATCH_CTX) == 0
    hooks.on_msgq_recv = None
    assert rx_waits == 2
    assert not [c for c in hooks.calls if c["fn"] == "OSM_Sleep"]
    ab_calls = [c for c in hooks.calls if c["fn"] == "usbdAbortRequest"]
    assert len(ab_calls) == 1
    assert ab_calls[0]["req_id"] == 310
    assert read_u32(gdb, SCRATCH_CTX + 0xE8) == 0
    assert read_u32(gdb, SCRATCH_CTX + 0x7C) == 1

    write_u32(gdb, SCRATCH_CTX + 0x5C, 1)
    write_u32(gdb, SCRATCH_CTX + 0x7C, 0)
    write_u32(gdb, SCRATCH_CTX + 0xE8, 1)
    write_u32(gdb, SCRATCH_CTX + 0xEC, 311)
    hooks.usbd_abort_rcs = [1]
    hooks.reset_calls()
    assert runner.call(ENTRY_WORKER_LOOP, SCRATCH_CTX) == 0
    assert not [c for c in hooks.calls if c["fn"] == "msgQReceive"]
    assert read_u32(gdb, SCRATCH_CTX + 0xE8) == 0
    assert read_u32(gdb, SCRATCH_CTX + 0x7C) == 1


def _verify_worker_loop(
    runner: TracedRunner, rx_buf: int, valid_show: bytes, scenarios: list[str]
) -> None:
    gdb = runner.gdb
    hooks = runner.hooks

    sleep_calls = 0

    def on_sleep_pass1(g: GdbRemote, _ms: int) -> None:
        nonlocal sleep_calls
        sleep_calls += 1
        if sleep_calls == 1:
            write_u32(g, SCRATCH_CTX + 0x40, 0)
        elif sleep_calls == 2:
            write_u32(g, SCRATCH_CTX + 0x5C, 1)

    hooks.on_sleep = on_sleep_pass1
    gdb.write_memory(rx_buf, valid_show)
    hooks.next_req_id = 300
    hooks.usbd_xfer_rcs = [0, 1]
    hooks.msgq_recv_replies = [
        (0xFFFFFFFF, None),
        (12, struct.pack("<3I", 0, 300, len(valid_show))),
        (0xFFFFFFFF, None),
    ]
    hooks.reset_calls()
    assert runner.call(ENTRY_WORKER_LOOP, SCRATCH_CTX) == 0
    assert sleep_calls == 2
    assert not [c for c in hooks.calls if c["fn"] == "usbdAbortRequest"]
    assert read_u32(gdb, SCRATCH_CTX + 0x7C) == 1

    _verify_worker_loop_abort_exits(runner)
    scenarios.append("worker_loop_persistent_rx_and_clean_abort_exit")


def _verify_uninstall(
    runner: TracedRunner,
    pcm_a: bytes,
    raw_ptrs: tuple[int, int, int],
    scenarios: list[str],
) -> None:
    gdb = runner.gdb
    hooks = runner.hooks
    fb0_raw, fb1_raw, rx_buf_raw = raw_ptrs

    assert runner.call(ENTRY_UNINSTALL, 0) == 0
    assert send_raw_packet(runner, encode_audio_pcm(AUDIO_FMT_PCM48, pcm_a)) == 0
    write_u32(gdb, SCRATCH_CTX + 0x5C, 0)
    write_u32(gdb, SCRATCH_CTX + 0x7C, 0)
    hooks.reset_calls()
    assert runner.call(ENTRY_UNINSTALL, SCRATCH_CTX) == 0xFFFFFFFF
    assert read_u32(gdb, SCRATCH_CTX + 0x5C) == 0
    assert not [
        c
        for c in hooks.calls
        if c["fn"] in ("OSM_Sleep", "usbClassDrvUninstall", "OSM_Free")
    ]
    assert [c for c in hooks.calls if c["fn"] == "IOM_Dsp_stopDecode"]

    write_u32(gdb, SCRATCH_CTX + 0x40, 0)
    hooks.reset_calls()
    assert runner.call(ENTRY_UNINSTALL, SCRATCH_CTX) == 0xFFFFFFFF
    assert read_u32(gdb, SCRATCH_CTX + 0x5C) == 1
    assert not [
        c for c in hooks.calls if c["fn"] in ("usbClassDrvUninstall", "OSM_Free")
    ]

    write_u32(gdb, SCRATCH_CTX + 0x7C, 0)
    wait_sleeps = 0

    def on_uninst_sleep_replug(g: GdbRemote, _ms: int) -> None:
        nonlocal wait_sleeps
        wait_sleeps += 1
        if wait_sleeps == 2:
            write_u32(g, SCRATCH_CTX + 0x7C, 1)
            write_u32(g, SCRATCH_CTX + 0x40, 1)

    hooks.on_sleep = on_uninst_sleep_replug
    hooks.reset_calls()
    assert runner.call(ENTRY_UNINSTALL, SCRATCH_CTX) == 0xFFFFFFFF
    hooks.on_sleep = None
    assert wait_sleeps == 2
    assert not [
        c for c in hooks.calls if c["fn"] in ("usbClassDrvUninstall", "OSM_Free")
    ]

    write_u32(gdb, SCRATCH_CTX + 0x68, ADDR_STOCK_TOUCH)
    write_u32(gdb, SCRATCH_CTX + 0x40, 0)
    hooks.reset_calls()
    assert runner.call(ENTRY_UNINSTALL, SCRATCH_CTX) == 0
    assert read_u32(gdb, ADDR_TOUCH_LITERAL) == ADDR_STOCK_TOUCH
    assert read_u32(gdb, ADDR_SW_LITERAL) == ADDR_STOCK_SW
    assert read_u32(gdb, LOAD_BASE + CTX_PTR_SLOT_OFF) == 0
    assert [c for c in hooks.calls if c["fn"] == "OSM_Sleep"]
    assert (
        next(c for c in hooks.calls if c["fn"] == "usbClassDrvUninstall")["drv_num"]
        == 7
    )
    assert len([c for c in hooks.calls if c["fn"] == "msgQDelete"]) == 2
    assert len([c for c in hooks.calls if c["fn"] == "semDelete"]) == 2
    freed = [c["ptr"] for c in hooks.calls if c["fn"] == "OSM_Free"]
    assert freed == [hex32(fb0_raw), hex32(fb1_raw), hex32(rx_buf_raw)]

    write_u32(gdb, SCRATCH_CTX + 0x64, 0)
    hooks.reset_calls()
    assert runner.call(ENTRY_UNINSTALL, SCRATCH_CTX) == 0
    assert not [c for c in hooks.calls if c["fn"] == "OSM_Sleep"]
    scenarios.append("uninstall_busy_guards_and_full_cleanup")


def _verify_layer2_warm_and_cold_restore(
    runner: TracedRunner, l2_inst_off: int, l2_rest_off: int
) -> None:
    gdb = runner.gdb
    hooks = runner.hooks

    hooks.reset_calls()
    assert runner.call(l2_rest_off, 1) == 0
    assert read_u32(gdb, ADDR_TOUCH_LITERAL) == ADDR_CHAIN_TOUCH
    assert read_u32(gdb, ADDR_SW_LITERAL) == ADDR_CHAIN_SW
    assert read_u32(gdb, CARPLAY_STATE_VA + 0x5C) == 0
    assert not [
        c for c in hooks.calls if c["fn"] in ("OSM_Free", "usbClassDrvUninstall")
    ]
    assert runner.call(l2_rest_off, 1) == 0
    hooks.reset_calls()
    assert runner.call(l2_inst_off, 1) == 0
    assert not [
        c
        for c in hooks.calls
        if c["fn"] in ("OSM_Malloc", "taskSpawn", "usbClassDrvInstall")
    ]
    assert read_u32(gdb, ADDR_TOUCH_LITERAL) == LOAD_BASE + ENTRY_TOUCH_HOOK
    assert read_u32(gdb, ADDR_SW_LITERAL) == LOAD_BASE + ENTRY_SW_HOOK
    assert read_u32(gdb, CARPLAY_STATE_VA + 0x68) == ADDR_CHAIN_TOUCH
    assert read_u32(gdb, CARPLAY_STATE_VA + 0x6C) == ADDR_CHAIN_SW

    write_u32(gdb, CARPLAY_STATE_VA + 0x40, 0)
    write_u32(gdb, CARPLAY_STATE_VA + 0x7C, 1)
    hooks.reset_calls()
    assert runner.call(l2_rest_off, 0) == 0
    assert read_u32(gdb, ADDR_TOUCH_LITERAL) == ADDR_CHAIN_TOUCH
    assert read_u32(gdb, ADDR_SW_LITERAL) == ADDR_CHAIN_SW
    assert read_u32(gdb, LOAD_BASE + CTX_PTR_SLOT_OFF) == 0
    assert (
        next(c for c in hooks.calls if c["fn"] == "usbClassDrvUninstall")["drv_num"]
        == 7
    )
    assert len([c for c in hooks.calls if c["fn"] == "OSM_Free"]) == 3


def _verify_layer2_lifecycle(
    runner: TracedRunner, blob: bytes, scenarios: list[str]
) -> None:
    gdb = runner.gdb
    hooks = runner.hooks

    hdr = parse_carplay_header(blob)
    assert hdr["tick_va"] == 0
    assert hdr["state_va"] == CARPLAY_STATE_VA
    l2_inst_off = hdr["install_va"] - LOAD_BASE
    l2_rest_off = hdr["restore_va"] - LOAD_BASE
    l2_cmd_off = hdr["ctrl_va"] - LOAD_BASE

    assert read_u32(gdb, LOAD_BASE + CTX_PTR_SLOT_OFF) == 0
    for off, arg_list, expected in (
        (l2_rest_off, (0,), 0),
        (l2_rest_off, (1,), 0),
        (l2_cmd_off, (1,), 0),
        (l2_cmd_off, (2, 1), 0xFFFFFFFF),
        (l2_cmd_off, (3,), 0),
        (l2_cmd_off, (4,), 0),
        (l2_cmd_off, (99,), 0xFFFFFFFF),
    ):
        assert runner.call(off, *arg_list) == expected

    write_u32(gdb, ADDR_TOUCH_LITERAL, ADDR_CHAIN_TOUCH)
    write_u32(gdb, ADDR_SW_LITERAL, ADDR_CHAIN_SW)
    hooks.reset_calls()
    hooks.heap_cursor = SCRATCH_HEAP_BASE
    assert runner.call(l2_inst_off, 0) == 0
    assert runner.call(l2_cmd_off, 4) == CARPLAY_STATE_VA
    assert read_u32(gdb, ADDR_TOUCH_LITERAL) == LOAD_BASE + ENTRY_TOUCH_HOOK
    assert read_u32(gdb, ADDR_SW_LITERAL) == LOAD_BASE + ENTRY_SW_HOOK
    assert read_u32(gdb, CARPLAY_STATE_VA + 0x68) == ADDR_CHAIN_TOUCH
    assert read_u32(gdb, CARPLAY_STATE_VA + 0x6C) == ADDR_CHAIN_SW
    assert runner.call(ENTRY_TOUCH_HOOK, STATE_PUSH, 50, 50) == 0x33330003
    write_raw_sw_msg(gdb, 0x4A38, KEY_ENTER, STATE_PUSH)
    assert runner.call(ENTRY_SW_HOOK, SCRATCH_RAW_MSG, SCRATCH_OUT_EVT) == 0x44440004

    hooks.reset_calls()
    assert runner.call(l2_inst_off, 0) == 0
    assert not [c for c in hooks.calls if c["fn"] == "OSM_Malloc"]
    assert read_u32(gdb, CARPLAY_STATE_VA + 0x68) == ADDR_CHAIN_TOUCH
    assert read_u32(gdb, CARPLAY_STATE_VA + 0x6C) == ADDR_CHAIN_SW

    assert runner.call(l2_cmd_off, 1) == 0x01
    assert runner.call(l2_cmd_off, 2, 1) == 0xFFFFFFFF
    write_u32(gdb, CARPLAY_STATE_VA + 0x40, 1)
    assert runner.call(l2_cmd_off, 1) == 0x03
    assert runner.call(l2_cmd_off, 2, 1) == 0
    assert runner.call(l2_cmd_off, 1) == 0x07
    write_u32(gdb, CARPLAY_STATE_VA + 0x20, AUDIO_FMT_PCM48)
    write_u32(gdb, CARPLAY_STATE_VA + 0x08, 1)
    assert runner.call(l2_cmd_off, 1) == 0x1F
    write_u32(gdb, CARPLAY_STATE_VA + 0x1C, 77)
    assert runner.call(l2_cmd_off, 3) == 77
    assert runner.call(l2_cmd_off, 2, 0) == 0
    assert read_u32(gdb, CARPLAY_STATE_VA + 0x04) == 0
    write_u32(gdb, CARPLAY_STATE_VA + 0x20, 0)
    write_u32(gdb, CARPLAY_STATE_VA + 0x08, 0)
    pop_tx_ring_packets(gdb, CARPLAY_STATE_VA)

    _verify_layer2_warm_and_cold_restore(runner, l2_inst_off, l2_rest_off)
    scenarios.append("layer2_abi_lifecycle_and_ctrl_cmd")


def run_qemu_verification(
    blob: bytes,
    *,
    source_path: Path = ROOT / SOURCE_PATH,
    qemu_executable: str = "qemu-system-sh4",
) -> dict[str, object]:
    insn_pcs = parse_instruction_map_from_source(source_path, LOAD_BASE)
    branches = find_conditional_branches(blob, insn_pcs, LOAD_BASE)
    visited_pcs: set[int] = set()
    branch_outcomes: dict[int, set[str]] = {pc: set() for pc in branches}
    hooks = CarplayQemuHooks()
    scenarios: list[str] = []

    with QemuProcess(qemu_executable) as (gdb, _supported):
        qemu_version = QemuProcess(qemu_executable).version()
        gdb.write_memory(LOAD_BASE, blob)
        gdb.write_memory(RETURN_SENTINEL, b"\x09\x00\x09\x00")
        write_u32(gdb, ADDR_TOUCH_LITERAL, ADDR_STOCK_TOUCH)
        write_u32(gdb, ADDR_SW_LITERAL, ADDR_STOCK_SW)
        write_u32(gdb, ADDR_IMPOSE_MGR_PTR, 0)

        runner = TracedRunner(
            gdb=gdb,
            hooks=hooks,
            blob=blob,
            insn_pcs=insn_pcs,
            branches=branches,
            visited_pcs=visited_pcs,
            branch_outcomes=branch_outcomes,
        )
        fb0, fb1, rx_buf, fb0_raw, fb1_raw, rx_buf_raw = verify_install_and_rollback(
            runner, scenarios
        )
        verify_impose_and_visibility(runner, fb0, scenarios)
        pcm_a = verify_video_and_audio(runner, fb0, fb1, scenarios)
        verify_ctrl_touch_and_sw(runner, scenarios)
        _verify_usb_callbacks(runner, pcm_a, scenarios)
        _verify_worker_step_tx(runner)
        valid_show = _verify_worker_step_rx(runner, rx_buf, scenarios)
        _verify_worker_loop(runner, rx_buf, valid_show, scenarios)
        _verify_uninstall(runner, pcm_a, (fb0_raw, fb1_raw, rx_buf_raw), scenarios)
        _verify_layer2_lifecycle(runner, blob, scenarios)

    missing_insns = sorted(insn_pcs - visited_pcs)
    missing_branches = {
        hex32(pc): sorted({"taken", "not_taken"} - outcomes)
        for pc, outcomes in sorted(branch_outcomes.items())
        if len(outcomes) != 2
    }
    if missing_insns or missing_branches:
        raise RuntimeError(
            f"Incomplete QEMU coverage: missing_insns={[hex(x) for x in missing_insns[:10]]} "
            f"(total {len(missing_insns)}), missing_branches={missing_branches}"
        )

    return {
        "qemu_version": qemu_version,
        "cpu": "sh7751r",
        "scenario_count": len(scenarios),
        "instructions_covered": len(visited_pcs),
        "instructions_total": len(insn_pcs),
        "conditional_branches": len(branches),
        "branch_outcomes_covered": sum(len(v) for v in branch_outcomes.values()),
        "branch_outcomes_total": len(branches) * 2,
        "coverage_complete": True,
        "scenarios": scenarios,
    }


def build_report(
    root: Path = ROOT,
    *,
    qemu_executable: str = "qemu-system-sh4",
) -> dict[str, object]:
    source_path = root / SOURCE_PATH
    source_bytes = source_path.read_bytes()
    bin_l2 = (
        DEFAULT_CARPLAY_BIN
        if root == ROOT
        else (root / DEFAULT_CARPLAY_BIN.relative_to(ROOT))
    )
    bin10 = root / DEFAULT_BIN_10
    bin11 = root / DEFAULT_BIN_11
    if bin_l2.is_file():
        blob = bin_l2.read_bytes()
        pic_verified = (
            bin10.is_file()
            and bin11.is_file()
            and bin10.read_bytes()[0x20:] == blob[0x20:]
            and bin11.read_bytes()[0x20:] == blob[0x20:]
        )
    else:
        existing = json.loads(
            (root / DEFAULT_EVIDENCE_PATH).read_text(encoding="utf-8")
        )
        blob = bytes.fromhex(existing["assembled_blob"]["hex"])
        pic_verified = existing["assembled_blob"]["pic_body_identical_across_bases"]

    blob_sha256 = hashlib.sha256(blob).hexdigest()
    if len(blob) != EXPECTED_BLOB_SIZE:
        raise ValueError(f"blob size mismatch: {len(blob)} != {EXPECTED_BLOB_SIZE}")
    if blob_sha256 != EXPECTED_BLOB_SHA256:
        raise ValueError(
            f"blob sha256 mismatch: {blob_sha256} != {EXPECTED_BLOB_SHA256}"
        )

    hdr = parse_carplay_header(blob)
    qemu_report = run_qemu_verification(
        blob, source_path=source_path, qemu_executable=qemu_executable
    )
    return {
        "schema_version": SCHEMA_VERSION,
        "status": (
            "verified Layer 2 ABI v2.0 SH-4 CP08 v1 CarPlay USB 2.0 HS Bulk "
            "plugin targeting X2J92044 APP.BIN (0x0A0EEC00 / BSS 0x0A00E500) "
            "with chained touch/switch hooks, warm hot-reload preservation, "
            "PIC body [0x20:], and 100% QEMU SH7751R instruction and branch coverage"
        ),
        "source": {
            "path": str(SOURCE_PATH),
            "size_bytes": len(source_bytes),
            "sha256": hashlib.sha256(source_bytes).hexdigest(),
        },
        "layer2_header": {k: hex32(v) for k, v in hdr.items()},
        "assembled_blob": {
            "va": hex32(CARPLAY_VA),
            "size_bytes": len(blob),
            "headroom_bytes": CARPLAY_CODE_MAX_SIZE - len(blob),
            "sha256": blob_sha256,
            "crc32": f"0x{zlib.crc32(blob) & 0xFFFFFFFF:08x}",
            "pic_body_identical_across_bases": pic_verified,
            "hex": blob.hex(),
        },
        "qemu_execution": qemu_report,
        "deployable": True,
    }
