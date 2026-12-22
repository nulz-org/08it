"""Core QEMU verification scenarios (1-10): install, visibility, video, audio, hooks."""

from __future__ import annotations

import struct
from typing import TYPE_CHECKING

from tools._app_carplay_streamer.constants import (
    ADDR_CHAIN_SW,
    ADDR_CHAIN_TOUCH,
    ADDR_DSP_BUF0,
    ADDR_DSP_BUF1,
    ADDR_DSP_REPLY_TID,
    ADDR_IMPOSE_MGR_PTR,
    ADDR_STOCK_SW,
    ADDR_STOCK_TOUCH,
    ADDR_SW_LITERAL,
    ADDR_TOUCH_LITERAL,
    CTX_PTR_SLOT_OFF,
    ENTRY_APPLY_PACKET,
    ENTRY_INSTALL,
    ENTRY_NOOP,
    ENTRY_SET_VISIBLE,
    ENTRY_SW_HOOK,
    ENTRY_SYNC_IMPOSE,
    ENTRY_TOUCH_HOOK,
    LOAD_BASE,
    SCRATCH_CTX,
    SCRATCH_HEAP_BASE,
    SCRATCH_IMPOSE_MGR,
    SCRATCH_OUT_EVT,
    SCRATCH_PKT,
    SCRATCH_RAW_MSG,
    hex32,
)
from tools._app_carplay_streamer.runner import (
    pop_tx_ring_packets,
    read_u32,
    write_raw_sw_msg,
    write_u32,
)
from tools.carplay_protocol import (
    AUDIO_FMT_PCM44,
    AUDIO_FMT_PCM48,
    CP08_MAGIC,
    CTRL_AUDIO_STOP,
    CTRL_HIDE,
    CTRL_PING,
    CTRL_SHOW,
    ENC_MENU,
    ENC_VOLUME,
    KEY_BACK,
    KEY_ENTER,
    STATE_PUSH,
    STATE_RELEASE,
    STATE_REPEAT,
    USB_IFACE_CLASS,
    USB_IFACE_SUBCLASS,
    USB_PID,
    USB_VID,
    EncoderPacket,
    KeyPacket,
    StatusPacket,
    TouchPacket,
    decode_packet,
    encode_audio_pcm,
    encode_ctrl,
    encode_video_rect,
)

if TYPE_CHECKING:
    from tools._app_carplay_streamer.runner import TracedRunner


def send_raw_packet(runner: TracedRunner, pkt: bytes) -> int:
    runner.gdb.write_memory(SCRATCH_PKT, pkt)
    return runner.call(ENTRY_APPLY_PACKET, SCRATCH_CTX, SCRATCH_PKT, len(pkt))


def _verify_install_rollbacks(runner: TracedRunner, scenarios: list[str]) -> None:
    gdb = runner.gdb
    hooks = runner.hooks

    assert runner.call(ENTRY_NOOP) == 0
    scenarios.append("noop")

    assert runner.call(ENTRY_INSTALL, 0) == 0xFFFFFFFF
    for fail_idx in (1, 2, 3):
        hooks.reset_calls()
        hooks.malloc_count, hooks.msgq_count, hooks.sem_count = 0, 0, 0
        hooks.malloc_fail_at, hooks.msgq_fail_at, hooks.sem_fail_at = (
            fail_idx,
            None,
            None,
        )
        assert runner.call(ENTRY_INSTALL, SCRATCH_CTX) == 0xFFFFFFFF
        assert read_u32(gdb, LOAD_BASE + CTX_PTR_SLOT_OFF) == 0
        assert len([c for c in hooks.calls if c["fn"] == "OSM_Free"]) == fail_idx - 1
    hooks.malloc_fail_at = None
    for fail_q in (1, 2):
        hooks.reset_calls()
        hooks.malloc_count, hooks.msgq_count, hooks.msgq_fail_at = 0, 0, fail_q
        assert runner.call(ENTRY_INSTALL, SCRATCH_CTX) == 0xFFFFFFFF
        assert len([c for c in hooks.calls if c["fn"] == "OSM_Free"]) == 3
        assert len([c for c in hooks.calls if c["fn"] == "msgQDelete"]) == fail_q - 1
    hooks.msgq_fail_at = None
    for fail_s in (1, 2):
        hooks.reset_calls()
        hooks.malloc_count, hooks.msgq_count, hooks.sem_count = 0, 0, 0
        hooks.sem_fail_at = fail_s
        assert runner.call(ENTRY_INSTALL, SCRATCH_CTX) == 0xFFFFFFFF
        assert len([c for c in hooks.calls if c["fn"] == "msgQDelete"]) == 2
        assert len([c for c in hooks.calls if c["fn"] == "semDelete"]) == fail_s - 1
    hooks.sem_fail_at = None
    hooks.reset_calls()
    hooks.task_spawn_rc = 0xFFFFFFFF
    assert runner.call(ENTRY_INSTALL, SCRATCH_CTX) == 0xFFFFFFFF
    assert not [c for c in hooks.calls if c["fn"] == "usbClassDrvInstall"]
    assert not [c for c in hooks.calls if c["fn"] == "usbClassDrvUninstall"]
    assert len([c for c in hooks.calls if c["fn"] == "semDelete"]) == 2
    hooks.task_spawn_rc = 0x70001234
    hooks.reset_calls()
    hooks.usb_drv_install_rc = 0xFFFFFFFF
    hooks.on_sleep = lambda g, _ms: write_u32(g, SCRATCH_CTX + 0x7C, 1)
    assert runner.call(ENTRY_INSTALL, SCRATCH_CTX) == 0xFFFFFFFF
    hooks.on_sleep = None
    assert read_u32(gdb, ADDR_TOUCH_LITERAL) == ADDR_STOCK_TOUCH
    assert read_u32(gdb, ADDR_SW_LITERAL) == ADDR_STOCK_SW
    assert not [c for c in hooks.calls if c["fn"] == "usbClassDrvUninstall"]
    assert len([c for c in hooks.calls if c["fn"] == "OSM_Free"]) == 3
    hooks.usb_drv_install_rc = 7
    scenarios.append("install_rollback_all_paths")


def verify_install_and_rollback(
    runner: TracedRunner, scenarios: list[str]
) -> tuple[int, int, int, int, int, int]:
    _verify_install_rollbacks(runner, scenarios)
    gdb = runner.gdb
    hooks = runner.hooks

    # 3. cp08_install full success
    hooks.reset_calls()
    hooks.heap_cursor = SCRATCH_HEAP_BASE
    hooks.du_active_buf = 0
    assert runner.call(ENTRY_INSTALL, SCRATCH_CTX) == 0
    assert read_u32(gdb, SCRATCH_CTX + 0x00) == CP08_MAGIC
    assert read_u32(gdb, SCRATCH_CTX + 0x0C) == 1
    assert read_u32(gdb, LOAD_BASE + CTX_PTR_SLOT_OFF) == SCRATCH_CTX
    assert read_u32(gdb, ADDR_TOUCH_LITERAL) == LOAD_BASE + ENTRY_TOUCH_HOOK
    assert read_u32(gdb, ADDR_SW_LITERAL) == LOAD_BASE + ENTRY_SW_HOOK
    assert not [c for c in hooks.calls if str(c["fn"]).startswith("DU_")]
    sem_creates = [c for c in hooks.calls if c["fn"] == "semMCreate"]
    assert len(sem_creates) == 2
    assert all(c["opts"] == 0x09 for c in sem_creates)
    fb0 = read_u32(gdb, SCRATCH_CTX + 0x10)
    fb1 = read_u32(gdb, SCRATCH_CTX + 0x14)
    rx_buf = read_u32(gdb, SCRATCH_CTX + 0x18)
    fb0_raw = read_u32(gdb, SCRATCH_CTX + 0xB4)
    fb1_raw = read_u32(gdb, SCRATCH_CTX + 0xB8)
    rx_buf_raw = read_u32(gdb, SCRATCH_CTX + 0xBC)
    assert (fb0 & 0x1F) == 0
    assert (fb1 & 0x1F) == 0
    assert (rx_buf & 0x1F) == 0
    assert fb0 > fb0_raw
    assert fb1 > fb1_raw
    assert rx_buf > rx_buf_raw
    clear_call = next(c for c in hooks.calls if c["fn"] == "cacheSh7750Clear")
    assert clear_call["addr"] == hex32(rx_buf)
    usb_inst = next(c for c in hooks.calls if c["fn"] == "usbClassDrvInstall")
    assert (
        usb_inst["class"],
        usb_inst["subclass"],
        usb_inst["vid"],
        usb_inst["pid"],
    ) == (USB_IFACE_CLASS, USB_IFACE_SUBCLASS, USB_VID, USB_PID)
    assert usb_inst["pInit"] == hex32(LOAD_BASE + 0x30)
    assert usb_inst["open"] == hex32(LOAD_BASE + ENTRY_NOOP)
    assert usb_inst["close"] == hex32(LOAD_BASE + ENTRY_NOOP)
    assert usb_inst["ioctl"] == hex32(LOAD_BASE + ENTRY_NOOP)
    spawn = next(c for c in hooks.calls if c["fn"] == "taskSpawn")
    assert spawn["name"] == "CP08_RX"
    assert spawn["opts"] == 0
    assert spawn["entry"] == hex32(LOAD_BASE + 0x48)
    assert spawn["arg0"] == hex32(SCRATCH_CTX)
    hooks.reset_calls()
    assert runner.call(ENTRY_INSTALL, SCRATCH_CTX) == 0xFFFFFFFF
    assert not hooks.calls
    assert read_u32(gdb, SCRATCH_CTX + 0x00) == CP08_MAGIC
    scenarios.append("install_success_aligned_and_reinstall_guard")
    return fb0, fb1, rx_buf, fb0_raw, fb1_raw, rx_buf_raw


def verify_impose_and_visibility(
    runner: TracedRunner, fb0: int, scenarios: list[str]
) -> None:
    gdb = runner.gdb
    hooks = runner.hooks

    saved_ssem = read_u32(gdb, SCRATCH_CTX + 0xE0)
    write_u32(gdb, SCRATCH_CTX + 0xE0, 0)
    assert runner.call(ENTRY_SYNC_IMPOSE, SCRATCH_CTX) == 0
    write_u32(gdb, SCRATCH_CTX + 0xE0, saved_ssem)

    write_u32(gdb, ADDR_IMPOSE_MGR_PTR, SCRATCH_IMPOSE_MGR)
    write_u32(gdb, SCRATCH_IMPOSE_MGR + 0x14, 0)
    assert runner.call(ENTRY_SYNC_IMPOSE, SCRATCH_CTX) == 0
    write_u32(gdb, SCRATCH_IMPOSE_MGR + 0x14, 1)
    assert runner.call(ENTRY_SYNC_IMPOSE, SCRATCH_CTX) == 0
    assert read_u32(gdb, SCRATCH_CTX + 0x08) == 1
    assert runner.call(ENTRY_SET_VISIBLE, SCRATCH_CTX, 0) == 0

    write_u32(gdb, SCRATCH_CTX + 0x40, 0)
    hooks.reset_calls()
    assert runner.call(ENTRY_SET_VISIBLE, SCRATCH_CTX, 1) == 0
    assert read_u32(gdb, SCRATCH_CTX + 0x04) == 0
    assert not [c for c in hooks.calls if c["fn"] == "xglDispLayer"]

    write_u32(gdb, SCRATCH_CTX + 0x40, 1)
    hooks.du_p3_visible = 1
    hooks.reset_calls()
    assert runner.call(ENTRY_SET_VISIBLE, SCRATCH_CTX, 1) == 0
    assert read_u32(gdb, SCRATCH_CTX + 0x04) == 0
    assert not [
        c
        for c in hooks.calls
        if c["fn"] in ("xglSwapLayerPosition", "xglDispLayer", "DU_setBufAddrs")
    ]
    hooks.du_p3_visible = 0

    write_u32(gdb, SCRATCH_CTX + 0x08, 0)
    hooks.reset_calls()
    assert runner.call(ENTRY_SET_VISIBLE, SCRATCH_CTX, 1) == 0
    assert [c for c in hooks.calls if c["fn"] == "DU_setColorMode"][-1]["mode"] == 2
    assert [c for c in hooks.calls if c["fn"] == "DU_setBufAddrs"][-1]["fb0"] == hex32(
        fb0
    )
    assert [c for c in hooks.calls if c["fn"] == "DU_setStride"][-1]["w"] == 800
    assert [c for c in hooks.calls if c["fn"] == "DU_setPlaneWindow"][-1]["h"] == 400
    assert [c for c in hooks.calls if c["fn"] == "xglDispLayer"][-1]["vis"] == 1
    assert read_u32(gdb, SCRATCH_CTX + 0x08) == 1

    hooks.reset_calls()
    write_u32(gdb, SCRATCH_IMPOSE_MGR + 0x14, 0)
    assert runner.call(ENTRY_SYNC_IMPOSE, SCRATCH_CTX) == 0
    assert [c for c in hooks.calls if c["fn"] == "DU_setPlaneWindow"][-1]["h"] == 480

    hooks.reset_calls()
    write_u32(gdb, SCRATCH_IMPOSE_MGR + 0x14, 2)
    assert runner.call(ENTRY_SYNC_IMPOSE, SCRATCH_CTX) == 0
    assert [c for c in hooks.calls if c["fn"] == "DU_setPlaneWindow"][-1]["h"] == 400

    write_u32(gdb, SCRATCH_IMPOSE_MGR + 0x14, 0)
    assert runner.call(ENTRY_SYNC_IMPOSE, SCRATCH_CTX) == 0
    assert runner.call(ENTRY_SET_VISIBLE, SCRATCH_CTX, 0) == 0
    hooks.reset_calls()
    assert runner.call(ENTRY_SET_VISIBLE, SCRATCH_CTX, 1) == 0
    assert [c for c in hooks.calls if c["fn"] == "DU_setPlaneWindow"][-1]["h"] == 480
    scenarios.append("impose_and_visibility_mutex_safe")


def _verify_video_packets(
    runner: TracedRunner, fb0: int, fb1: int, scenarios: list[str]
) -> None:
    gdb = runner.gdb
    hooks = runner.hooks

    # 5. cp08_apply_packet validation errors
    assert runner.call(ENTRY_APPLY_PACKET, 0, SCRATCH_PKT, 16) == 0xFFFFFFFF
    assert runner.call(ENTRY_APPLY_PACKET, SCRATCH_CTX, 0, 16) == 0xFFFFFFFF
    assert runner.call(ENTRY_APPLY_PACKET, SCRATCH_CTX, SCRATCH_PKT, 15) == 0xFFFFFFFF
    assert (
        runner.call(ENTRY_APPLY_PACKET, SCRATCH_CTX, SCRATCH_PKT, 65025) == 0xFFFFFFFF
    )
    gdb.write_memory(SCRATCH_PKT, struct.pack("<IHHII", 0xDEADBEEF, 1, 0, 0, 0))
    assert runner.call(ENTRY_APPLY_PACKET, SCRATCH_CTX, SCRATCH_PKT, 16) == 0xFFFFFFFF
    gdb.write_memory(SCRATCH_PKT, struct.pack("<IHHII", CP08_MAGIC, 1, 0, 0, 8))
    assert runner.call(ENTRY_APPLY_PACKET, SCRATCH_CTX, SCRATCH_PKT, 16) == 0xFFFFFFFF
    gdb.write_memory(SCRATCH_PKT, struct.pack("<IHHII", CP08_MAGIC, 0x99, 0, 0, 0))
    assert runner.call(ENTRY_APPLY_PACKET, SCRATCH_CTX, SCRATCH_PKT, 16) == 0xFFFFFFFF
    scenarios.append("packet_header_validation")

    # 6. VIDEO_RECT
    assert (
        send_raw_packet(
            runner, struct.pack("<IHHIIHHHH", CP08_MAGIC, 1, 0, 0, 8, 0, 0, 0, 0)
        )
        == 0xFFFFFFFF
    )
    for x, y, w, h, pbytes in (
        (0, 0, 0, 1, 2),
        (0, 0, 1, 0, 2),
        (799, 0, 2, 1, 4),
        (0, 479, 1, 2, 4),
        (0, 0, 2, 2, 4),
    ):
        raw = (
            struct.pack("<IHHIIHHHH", CP08_MAGIC, 1, 0, 0, 8 + pbytes, x, y, w, h)
            + b"\x00" * pbytes
        )
        assert send_raw_packet(runner, raw) == 0xFFFFFFFF

    write_u32(gdb, SCRATCH_CTX + 0x14, 0)
    assert (
        send_raw_packet(runner, encode_video_rect(0, 0, 2, 1, b"\x11\x22\x33\x44"))
        == 0xFFFFFFFF
    )
    write_u32(gdb, SCRATCH_CTX + 0x14, fb1)
    write_u32(gdb, SCRATCH_CTX + 0xE4, 0)

    row_pixels = bytes([0x5A, 0xA5]) * 800
    hooks.reset_calls()
    assert (
        send_raw_packet(
            runner, encode_video_rect(0, 2, 800, 1, row_pixels, seq=1, eof=False)
        )
        == 0
    )
    assert len([c for c in hooks.calls if c["fn"] == "DU_getActiveBufIdx"]) == 1
    assert read_u32(gdb, SCRATCH_CTX + 0xE4) == 1
    assert gdb.read_memory(fb1 + 2 * 1600, 16) == row_pixels[:16]
    assert not [c for c in hooks.calls if c["fn"] == "DU_swapBuffer"]

    hooks.reset_calls()
    assert (
        send_raw_packet(
            runner, encode_video_rect(0, 3, 800, 1, row_pixels, seq=2, eof=True)
        )
        == 0
    )
    assert not [c for c in hooks.calls if c["fn"] == "DU_getActiveBufIdx"]
    assert next(c for c in hooks.calls if c["fn"] == "cacheSh7750Flush")[
        "addr"
    ] == hex32(fb1)
    assert next(c for c in hooks.calls if c["fn"] == "DU_swapBuffer")["plane"] == 3
    assert read_u32(gdb, SCRATCH_CTX + 0x0C) == 0
    assert read_u32(gdb, SCRATCH_CTX + 0xE4) == 0
    assert read_u32(gdb, SCRATCH_CTX + 0x1C) == 1

    sub_px = b"\x01\x02\x03\x04\x05\x06\x07\x08" + b"\x11\x12\x13\x14\x15\x16\x17\x18"
    hooks.reset_calls()
    assert (
        send_raw_packet(
            runner, encode_video_rect(10, 5, 4, 2, sub_px, seq=3, eof=False)
        )
        == 0
    )
    assert len([c for c in hooks.calls if c["fn"] == "DU_getActiveBufIdx"]) == 1
    assert gdb.read_memory(fb0 + 5 * 1600 + 20, 8) == sub_px[:8]
    assert gdb.read_memory(fb0 + 6 * 1600 + 20, 8) == sub_px[8:]
    assert (
        send_raw_packet(
            runner, encode_video_rect(0, 7, 4, 1, sub_px[:8], seq=4, eof=False)
        )
        == 0
    )
    assert gdb.read_memory(fb0 + 7 * 1600, 8) == sub_px[:8]
    scenarios.append("video_rect_hw_synced_double_buffering")


def verify_video_and_audio(
    runner: TracedRunner, fb0: int, fb1: int, scenarios: list[str]
) -> bytes:
    _verify_video_packets(runner, fb0, fb1, scenarios)
    gdb = runner.gdb
    hooks = runner.hooks

    # 7. AUDIO_PCM
    for bad_audio in (
        struct.pack("<IHHIIHH", CP08_MAGIC, 2, 0, 0, 4, 9, 0),
        struct.pack("<IHHIIHH", CP08_MAGIC, 2, 0, 0, 4 + 32772, 9, 0) + b"\x00" * 32772,
        struct.pack("<IHHIIHH", CP08_MAGIC, 2, 0, 0, 10, 9, 0) + b"\x00" * 6,
        struct.pack("<IHHIIHH", CP08_MAGIC, 2, 0, 0, 8, 6, 0) + b"\x00" * 4,
        struct.pack("<IHHIIHH", CP08_MAGIC, 2, 0, 0, 8, 10, 0) + b"\x00" * 4,
    ):
        assert send_raw_packet(runner, bad_audio) == 0xFFFFFFFF

    pcm_a = b"\x10\x20\x30\x40\x50\x60\x70\x80"
    write_u32(gdb, SCRATCH_CTX + 0x40, 0)
    assert (
        send_raw_packet(runner, encode_audio_pcm(AUDIO_FMT_PCM48, pcm_a)) == 0xFFFFFFFF
    )
    write_u32(gdb, SCRATCH_CTX + 0x40, 1)
    hooks.dsp_start_rc = 0xFFFFFF9B
    assert (
        send_raw_packet(runner, encode_audio_pcm(AUDIO_FMT_PCM48, pcm_a)) == 0xFFFFFFFF
    )
    hooks.dsp_start_rc = 0

    hooks.reset_calls()
    assert send_raw_packet(runner, encode_audio_pcm(AUDIO_FMT_PCM48, pcm_a)) == 0
    assert gdb.read_memory(ADDR_DSP_BUF0, 8) == pcm_a
    assert read_u32(gdb, ADDR_DSP_REPLY_TID) == 0
    assert next(c for c in hooks.calls if c["fn"] == "cacheSh7750Flush")[
        "addr"
    ] == hex32(ADDR_DSP_BUF0)
    assert next(c for c in hooks.calls if c["fn"] == "IOM_Dsp_startDecode")["fmt"] == 9
    assert (
        next(c for c in hooks.calls if c["fn"] == "IOM_Dsp_requestWriteStream")["idx"]
        == 0
    )
    assert read_u32(gdb, SCRATCH_CTX + 0x24) == 1

    pcm_b = b"\xaa\xbb\xcc\xdd\xee\xff\x01\x02"
    hooks.reset_calls()
    assert send_raw_packet(runner, encode_audio_pcm(AUDIO_FMT_PCM48, pcm_b)) == 0
    assert gdb.read_memory(ADDR_DSP_BUF1, 8) == pcm_b
    assert next(c for c in hooks.calls if c["fn"] == "cacheSh7750Flush")[
        "addr"
    ] == hex32(ADDR_DSP_BUF1)
    assert not [c for c in hooks.calls if c["fn"] == "IOM_Dsp_startDecode"]
    assert (
        next(c for c in hooks.calls if c["fn"] == "IOM_Dsp_requestWriteStream")["idx"]
        == 1
    )

    hooks.dsp_write_rc = 0xFFFFFF9A
    assert (
        send_raw_packet(runner, encode_audio_pcm(AUDIO_FMT_PCM48, pcm_a)) == 0xFFFFFFFF
    )
    hooks.dsp_write_rc = 0

    hooks.reset_calls()
    assert send_raw_packet(runner, encode_audio_pcm(AUDIO_FMT_PCM44, pcm_a)) == 0
    assert [c for c in hooks.calls if c["fn"] == "IOM_Dsp_stopDecode"]
    assert next(c for c in hooks.calls if c["fn"] == "IOM_Dsp_startDecode")["fmt"] == 8
    assert read_u32(gdb, ADDR_DSP_REPLY_TID) == 0
    scenarios.append("audio_pcm_flush_and_reply_tid_clear")
    return pcm_a


def _verify_ctrl_and_touch(runner: TracedRunner, scenarios: list[str]) -> None:
    gdb = runner.gdb

    # 8. CTRL packets
    assert (
        send_raw_packet(runner, struct.pack("<IHHIII", CP08_MAGIC, 3, 0, 0, 4, 1))
        == 0xFFFFFFFF
    )
    assert send_raw_packet(runner, encode_ctrl(99, 0)) == 0xFFFFFFFF
    assert send_raw_packet(runner, encode_ctrl(CTRL_HIDE)) == 0
    assert read_u32(gdb, SCRATCH_CTX + 0x04) == 0
    assert send_raw_packet(runner, encode_ctrl(CTRL_SHOW)) == 0
    assert read_u32(gdb, SCRATCH_CTX + 0x04) == 1
    assert send_raw_packet(runner, encode_ctrl(CTRL_AUDIO_STOP)) == 0
    assert read_u32(gdb, SCRATCH_CTX + 0x20) == 0
    assert send_raw_packet(runner, encode_ctrl(CTRL_AUDIO_STOP)) == 0
    assert send_raw_packet(runner, encode_ctrl(CTRL_PING)) == 0
    pkts = pop_tx_ring_packets(gdb, SCRATCH_CTX)
    assert len(pkts) == 1
    st = decode_packet(pkts[0])
    assert isinstance(st, StatusPacket)
    assert st.visible == 1
    assert st.rx_frames == 1

    for _ in range(16):
        assert send_raw_packet(runner, encode_ctrl(CTRL_PING)) == 0
    assert len(pop_tx_ring_packets(gdb, SCRATCH_CTX)) == 15
    scenarios.append("ctrl_and_ring_overflow")

    # 9. cp08_touch_hook
    write_u32(gdb, LOAD_BASE + CTX_PTR_SLOT_OFF, 0)
    assert runner.call(ENTRY_TOUCH_HOOK, STATE_PUSH, 100, 200) == 0x11110001
    write_u32(gdb, LOAD_BASE + CTX_PTR_SLOT_OFF, SCRATCH_CTX)
    assert runner.call(ENTRY_SET_VISIBLE, SCRATCH_CTX, 0) == 0
    assert runner.call(ENTRY_TOUCH_HOOK, STATE_PUSH, 100, 200) == 0x11110001
    write_u32(gdb, SCRATCH_CTX + 0x68, ADDR_CHAIN_TOUCH)
    assert runner.call(ENTRY_TOUCH_HOOK, STATE_PUSH, 100, 200) == 0x33330003
    write_u32(gdb, SCRATCH_CTX + 0x68, 0)
    assert runner.call(ENTRY_TOUCH_HOOK, STATE_PUSH, 100, 200) == 0x11110001
    write_u32(gdb, SCRATCH_CTX + 0x68, ADDR_STOCK_TOUCH)

    assert runner.call(ENTRY_SET_VISIBLE, SCRATCH_CTX, 1) == 0
    assert runner.call(ENTRY_TOUCH_HOOK, STATE_PUSH, 120, 456) == 0
    assert runner.call(ENTRY_TOUCH_HOOK, STATE_REPEAT, 950, 600) == 0
    assert runner.call(ENTRY_TOUCH_HOOK, STATE_RELEASE, 0, 0) == 0
    t_pkts = [decode_packet(p) for p in pop_tx_ring_packets(gdb, SCRATCH_CTX)]
    assert len(t_pkts) == 3
    assert isinstance(t_pkts[0], TouchPacket)
    assert (t_pkts[0].state, t_pkts[0].x, t_pkts[0].y) == (0, 120, 23)
    assert isinstance(t_pkts[1], TouchPacket)
    assert (t_pkts[1].state, t_pkts[1].x, t_pkts[1].y) == (1, 799, 0)
    assert isinstance(t_pkts[2], TouchPacket)
    assert (t_pkts[2].state, t_pkts[2].x, t_pkts[2].y) == (2, 799, 0)
    scenarios.append("touch_hook_all_paths")


def _verify_sw_disconnected_and_short_back(runner: TracedRunner) -> None:
    gdb = runner.gdb
    hooks = runner.hooks

    write_u32(gdb, LOAD_BASE + CTX_PTR_SLOT_OFF, 0)
    write_raw_sw_msg(gdb, 0x4A38, KEY_BACK, STATE_PUSH)
    assert runner.call(ENTRY_SW_HOOK, SCRATCH_RAW_MSG, SCRATCH_OUT_EVT) == 0x22220002
    write_u32(gdb, LOAD_BASE + CTX_PTR_SLOT_OFF, SCRATCH_CTX)

    write_raw_sw_msg(gdb, 0x9999, 0, 0)
    assert runner.call(ENTRY_SW_HOOK, SCRATCH_RAW_MSG, SCRATCH_OUT_EVT) == 0x22220002
    write_u32(gdb, SCRATCH_CTX + 0x6C, ADDR_CHAIN_SW)
    assert runner.call(ENTRY_SW_HOOK, SCRATCH_RAW_MSG, SCRATCH_OUT_EVT) == 0x44440004
    write_u32(gdb, SCRATCH_CTX + 0x6C, 0)
    assert runner.call(ENTRY_SW_HOOK, SCRATCH_RAW_MSG, SCRATCH_OUT_EVT) == 0x22220002
    write_u32(gdb, SCRATCH_CTX + 0x6C, ADDR_STOCK_SW)

    assert runner.call(ENTRY_SET_VISIBLE, SCRATCH_CTX, 0) == 0
    write_u32(gdb, SCRATCH_CTX + 0x40, 0)
    for ev, code, w10, extra in (
        (0x4A39, ENC_MENU, 0, (-1, 1)),
        (0x4A38, KEY_ENTER, STATE_PUSH, (0, 0)),
        (0x4A38, KEY_BACK, 3, (0, 0)),
        (0x4A38, KEY_BACK, STATE_PUSH, (0, 0)),
        (0x4A38, KEY_BACK, STATE_REPEAT, (0, 0)),
        (0x4A38, KEY_BACK, STATE_REPEAT, (0, 0)),
    ):
        write_raw_sw_msg(gdb, ev, code, w10, extra)
        assert (
            runner.call(ENTRY_SW_HOOK, SCRATCH_RAW_MSG, SCRATCH_OUT_EVT) == 0x22220002
        )
    assert read_u32(gdb, SCRATCH_CTX + 0x04) == 0
    write_raw_sw_msg(gdb, 0x4A38, KEY_BACK, STATE_RELEASE)
    assert runner.call(ENTRY_SW_HOOK, SCRATCH_RAW_MSG, SCRATCH_OUT_EVT) == 0x22220002

    write_u32(gdb, SCRATCH_CTX + 0x40, 1)
    write_u32(gdb, SCRATCH_CTX + 0x6C, ADDR_CHAIN_SW)
    write_raw_sw_msg(gdb, 0x4A38, KEY_BACK, STATE_PUSH)
    assert runner.call(ENTRY_SW_HOOK, SCRATCH_RAW_MSG, SCRATCH_OUT_EVT) == 0
    assert read_u32(gdb, SCRATCH_CTX + 0x34) == 2
    hooks.reset_calls()
    write_raw_sw_msg(gdb, 0x4A38, KEY_BACK, STATE_RELEASE)
    assert runner.call(ENTRY_SW_HOOK, SCRATCH_RAW_MSG, SCRATCH_OUT_EVT) == 0x44440004
    assert [c for c in hooks.calls if c["fn"] == "chained_sw_hook"][-1]["state"] == 0
    assert read_u32(gdb, SCRATCH_RAW_MSG + 0x10) == STATE_RELEASE

    write_u32(gdb, SCRATCH_CTX + 0x6C, 0)
    write_raw_sw_msg(gdb, 0x4A38, KEY_BACK, STATE_PUSH)
    assert runner.call(ENTRY_SW_HOOK, SCRATCH_RAW_MSG, SCRATCH_OUT_EVT) == 0
    hooks.reset_calls()
    write_raw_sw_msg(gdb, 0x4A38, KEY_BACK, STATE_RELEASE)
    assert runner.call(ENTRY_SW_HOOK, SCRATCH_RAW_MSG, SCRATCH_OUT_EVT) == 0x22220002
    assert [c for c in hooks.calls if c["fn"] == "stock_hmi_sw"][-1]["state"] == 0
    write_u32(gdb, SCRATCH_CTX + 0x6C, ADDR_STOCK_SW)


def verify_ctrl_touch_and_sw(runner: TracedRunner, scenarios: list[str]) -> None:
    _verify_ctrl_and_touch(runner, scenarios)
    _verify_sw_disconnected_and_short_back(runner)
    gdb = runner.gdb

    # Long-press BACK to show, then long-press BACK to hide
    for expected_vis in (1, 0):
        write_raw_sw_msg(gdb, 0x4A38, KEY_BACK, STATE_PUSH)
        assert runner.call(ENTRY_SW_HOOK, SCRATCH_RAW_MSG, SCRATCH_OUT_EVT) == 0
        for _ in range(3 if expected_vis == 1 else 2):
            write_raw_sw_msg(gdb, 0x4A38, KEY_BACK, STATE_REPEAT)
            assert runner.call(ENTRY_SW_HOOK, SCRATCH_RAW_MSG, SCRATCH_OUT_EVT) == 0
        assert read_u32(gdb, SCRATCH_CTX + 0x04) == expected_vis
        write_raw_sw_msg(gdb, 0x4A38, KEY_BACK, STATE_RELEASE)
        assert runner.call(ENTRY_SW_HOOK, SCRATCH_RAW_MSG, SCRATCH_OUT_EVT) == 0
        st_list = [decode_packet(p) for p in pop_tx_ring_packets(gdb, SCRATCH_CTX)]
        assert len(st_list) == 1
        assert isinstance(st_list[0], StatusPacket)
        assert st_list[0].visible == expected_vis

    assert runner.call(ENTRY_SET_VISIBLE, SCRATCH_CTX, 1) == 0
    for code, state, expected_rc in (
        (KEY_BACK, STATE_PUSH, 0),
        (KEY_BACK, STATE_REPEAT, 0),
        (KEY_BACK, STATE_RELEASE, 0),
        (KEY_ENTER, STATE_PUSH, 0),
        (0x01020204, STATE_PUSH, 0),
        (0x01020201, STATE_PUSH, 0),
        (0x01020207, STATE_PUSH, 0),
        (0x01020999, STATE_PUSH, 0x22220002),
    ):
        write_raw_sw_msg(gdb, 0x4A38, code, state)
        assert (
            runner.call(ENTRY_SW_HOOK, SCRATCH_RAW_MSG, SCRATCH_OUT_EVT) == expected_rc
        )
    write_raw_sw_msg(gdb, 0x4A39, ENC_VOLUME, 0, (1, 1))
    assert runner.call(ENTRY_SW_HOOK, SCRATCH_RAW_MSG, SCRATCH_OUT_EVT) == 0x22220002
    write_raw_sw_msg(gdb, 0x4A39, ENC_MENU, 0, (-1, 2))
    assert runner.call(ENTRY_SW_HOOK, SCRATCH_RAW_MSG, SCRATCH_OUT_EVT) == 0

    sw_pkts = [decode_packet(p) for p in pop_tx_ring_packets(gdb, SCRATCH_CTX)]
    assert len(sw_pkts) == 5
    assert isinstance(sw_pkts[0], KeyPacket)
    assert sw_pkts[0].code == KEY_BACK
    assert sw_pkts[0].state == STATE_PUSH
    assert isinstance(sw_pkts[1], KeyPacket)
    assert sw_pkts[1].code == KEY_BACK
    assert sw_pkts[1].state == STATE_RELEASE
    assert isinstance(sw_pkts[2], KeyPacket)
    assert sw_pkts[2].code == KEY_ENTER
    assert isinstance(sw_pkts[3], KeyPacket)
    assert sw_pkts[3].code == 0x01020204
    assert isinstance(sw_pkts[4], EncoderPacket)
    assert (sw_pkts[4].code, sw_pkts[4].direct, sw_pkts[4].pulse) == (ENC_MENU, -1, 2)
    scenarios.append("sw_hook_all_paths")
