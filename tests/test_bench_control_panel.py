"""Unit tests for the standalone realistic 08IT serial control panel."""

from __future__ import annotations

import os
import sys
import threading
import time
import pytest

if sys.platform != "win32":
    import pty
    import select

from tools.bench_control_panel import (
    TABLE7_KEYS,
    TABLE11_EXTRA_KEYS,
    CommandStep,
    HoldSession,
    RawTtyHandle,
    SerialBurstError,
    cmd_audio_power,
    cmd_center_push,
    cmd_dpad,
    cmd_mfd_event,
    cmd_push_release,
    cmd_rotary,
    cmd_steering_push,
    cmd_touch_press,
    cmd_touch_release,
    cmd_touch_tap,
    encode_console_line,
    estimate_step_timeout,
    execute_hold_session,
    send_serial_burst,
    sw_code_center,
    sw_code_dpad,
    sw_code_steering,
)


def test_command_builders_match_verified_swm_and_mfd_syntax() -> None:
    assert cmd_center_push(0x00) == "swm 101 0x200 0x00 0"
    assert cmd_center_push(0x3F, hold=15) == "swm 101 0x200 0x3f 15"
    assert cmd_dpad(0) == "swm 101 0x202 0 0"
    assert cmd_dpad(6, hold=5) == "swm 101 0x202 6 5"
    assert cmd_audio_power() == "swm 101 0x100 0 0"
    assert cmd_steering_push(0x10) == "swm 103 0x100 0x10 0"
    assert cmd_rotary(0, clockwise=True, steps=1) == "swm 107 0 0 1"
    assert cmd_rotary(1, clockwise=False, steps=3) == "swm 107 1 1 3"
    assert cmd_mfd_event(0) == "mfd 2 0"
    assert cmd_mfd_event(3) == "mfd 2 3"

    assert sw_code_center(0x0C) == 0x0102000C
    assert sw_code_dpad(2) == 0x01020202
    assert sw_code_steering(0x10) == 0x03010010
    assert cmd_push_release(0x0102000C) == "call 0x083382fc,10,5,0x0102000c"

    tap = cmd_touch_tap(400, 240, hold_s=0.05)
    assert [s.line for s in tap] == [
        "swm 105 81 400 240 49",
        "swm 105 81 0 0 48",
    ]
    assert tap[0].delay_after_s == pytest.approx(0.05)


def test_command_builder_bounds_and_line_encoding() -> None:
    with pytest.raises(ValueError):
        cmd_center_push(0x64)
    with pytest.raises(ValueError):
        cmd_dpad(8)
    with pytest.raises(ValueError):
        cmd_rotary(8, True, 1)
    with pytest.raises(ValueError):
        cmd_rotary(0, True, 16)
    with pytest.raises(SerialBurstError):
        encode_console_line("   ")
    with pytest.raises(SerialBurstError):
        encode_console_line("ver\nver")
    with pytest.raises(SerialBurstError):
        encode_console_line("x" * 80)

    assert encode_console_line("ver") == b"ver\r"
    assert estimate_step_timeout("swm 101 0x200 0x0c 30") > 4.0
    assert estimate_step_timeout("swm 107 0 0 1") >= 0.55


def test_key_tables_have_unique_key_numbers() -> None:
    t7_codes = [k for k, *_ in TABLE7_KEYS]
    t11_codes = [k for k, _ in TABLE11_EXTRA_KEYS]
    assert len(t7_codes) == len(set(t7_codes))
    assert len(t11_codes) == len(set(t11_codes))
    assert set(t7_codes).isdisjoint(set(t11_codes))
    assert 0x3F in t7_codes


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX PTY test")
def test_send_serial_burst_opens_sends_reads_and_immediately_closes_pty() -> None:
    master_fd, slave_fd = pty.openpty()
    slave_name = os.ttyname(slave_fd)
    received = bytearray()

    def peer() -> None:
        buf = bytearray()
        while b"\r" not in buf:
            chunk = os.read(master_fd, 256)
            if not chunk:
                break
            buf.extend(chunk)
        received.extend(buf)
        os.write(master_fd, b"EmulateSwEvent_SW_Pri\r\nxanavi> ")

    t = threading.Thread(target=peer, daemon=True)
    t.start()

    opened_handles: list[RawTtyHandle] = []

    def tracking_open(port: str, baud: int) -> RawTtyHandle:
        h = RawTtyHandle.open_path(port, baud_rate=baud)
        opened_handles.append(h)
        return h

    try:
        res = send_serial_burst(
            slave_name,
            [CommandStep(cmd_center_push(0x0C))],
            wait_reply=True,
            base_timeout_s=1.5,
            open_fn=tracking_open,
        )
        t.join(timeout=2.0)
        assert res.ok is True
        assert res.error is None
        assert received == b"swm 101 0x200 0x0c 0\r"
        assert "EmulateSwEvent_SW_Pri" in res.response
        assert len(opened_handles) == 1
        assert opened_handles[0]._closed is True
    finally:
        os.close(master_fd)
        os.close(slave_fd)


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX PTY test")
def test_native_hold_session_pulses_during_hold_then_releases_and_closes_pty() -> None:
    master_fd, slave_fd = pty.openpty()
    slave_name = os.ttyname(slave_fd)
    received_lines: list[str] = []
    stop_peer = threading.Event()

    def peer() -> None:
        buf = bytearray()
        while not stop_peer.is_set():
            r, _, _ = select.select([master_fd], [], [], 0.05)
            if not r:
                continue
            chunk = os.read(master_fd, 512)
            if not chunk:
                break
            buf.extend(chunk)
            while b"\r" in buf:
                line, _, rest = buf.partition(b"\r")
                buf = bytearray(rest)
                received_lines.append(line.decode("ascii"))
                os.write(master_fd, b"xanavi> ")

    peer_t = threading.Thread(target=peer, daemon=True)
    peer_t.start()

    opened_handles: list[RawTtyHandle] = []

    def tracking_open(port: str, baud: int) -> RawTtyHandle:
        h = RawTtyHandle.open_path(port, baud_rate=baud)
        opened_handles.append(h)
        return h

    sess = HoldSession(
        label="DISP",
        port=slave_name,
        baud_rate=115200,
        wait_reply=True,
        press_cmd_fn=lambda: cmd_center_push(0x10, 0),
        release_cmd=cmd_push_release(sw_code_center(0x10)),
        repeat_interval_s=0.04,
        max_duration_s=2.0,
    )

    def release_later() -> None:
        time.sleep(0.14)
        sess.release()

    rel_t = threading.Thread(target=release_later, daemon=True)
    rel_t.start()

    try:
        res = execute_hold_session(sess, open_fn=tracking_open)
        rel_t.join(timeout=1.0)
        stop_peer.set()
        peer_t.join(timeout=1.0)

        assert res.ok is True
        assert res.pulses >= 2
        assert received_lines[0] == "swm 101 0x200 0x10 0"
        assert received_lines[-1] == "call 0x083382fc,10,5,0x01020010"
        # Port must be opened once for the hold and immediately closed on release
        assert len(opened_handles) == 1
        assert opened_handles[0]._closed is True
    finally:
        os.close(master_fd)
        os.close(slave_fd)


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX PTY test")
def test_native_touch_hold_and_drag_updates_coordinates_and_closes_pty() -> None:
    master_fd, slave_fd = pty.openpty()
    slave_name = os.ttyname(slave_fd)
    received_lines: list[str] = []
    stop_peer = threading.Event()

    def peer() -> None:
        buf = bytearray()
        while not stop_peer.is_set():
            r, _, _ = select.select([master_fd], [], [], 0.05)
            if not r:
                continue
            chunk = os.read(master_fd, 512)
            if not chunk:
                break
            buf.extend(chunk)
            while b"\r" in buf:
                line, _, rest = buf.partition(b"\r")
                buf = bytearray(rest)
                received_lines.append(line.decode("ascii"))
                os.write(master_fd, b"xanavi> ")

    peer_t = threading.Thread(target=peer, daemon=True)
    peer_t.start()

    coords = [100, 120]
    sess = HoldSession(
        label="TP",
        port=slave_name,
        baud_rate=115200,
        wait_reply=True,
        press_cmd_fn=lambda: cmd_touch_press(coords[0], coords[1]),
        release_cmd=cmd_touch_release(),
        repeat_interval_s=0.1,
        max_duration_s=2.0,
    )

    def drag_and_release() -> None:
        time.sleep(0.05)
        coords[0], coords[1] = 320, 240
        sess.notify_update()
        time.sleep(0.05)
        sess.release()

    drag_t = threading.Thread(target=drag_and_release, daemon=True)
    drag_t.start()

    try:
        res = execute_hold_session(sess)
        drag_t.join(timeout=1.0)
        stop_peer.set()
        peer_t.join(timeout=1.0)

        assert res.ok is True
        assert "swm 105 81 100 120 49" in received_lines
        assert "swm 105 81 320 240 49" in received_lines
        assert received_lines[-1] == "swm 105 81 0 0 48"
    finally:
        os.close(master_fd)
        os.close(slave_fd)


def test_send_serial_burst_closes_handle_on_write_error() -> None:
    closed_flag = {"closed": False}

    class FailingHandle:
        def write_all(self, _data: bytes, timeout_s: float = 1.5) -> None:
            raise SerialBurstError("simulated write error")

        def read_chunk(self, _max_bytes: int, _timeout_s: float) -> bytes:
            return b""

        def close(self) -> None:
            closed_flag["closed"] = True

    res = send_serial_burst(
        "/dev/null",
        [CommandStep("ver")],
        open_fn=lambda _p, _b: FailingHandle(),  # type: ignore[arg-type,return-value]
    )
    assert res.ok is False
    assert "simulated write error" in (res.error or "")
    assert closed_flag["closed"] is True


def test_gui_builds_cleanly_with_no_overlap_and_valid_tk_bindings(monkeypatch: pytest.MonkeyPatch) -> None:
    import math
    tk = pytest.importorskip("tkinter")
    from tools import bench_control_panel as panel

    audit: dict[str, object] = {}
    sent_bursts: list[tuple[str, ...]] = []

    def fake_burst(port: str, steps, **_kwargs):
        cmds = tuple(s.line for s in steps)
        sent_bursts.append(cmds)
        return panel.BurstResult(port=port, commands=cmds, response="", elapsed_ms=1.0, ok=True)

    monkeypatch.setattr(panel, "send_serial_burst", fake_burst)

    def _poly_overlaps_rect(coords: list[float], b: tuple[int, int, int, int]) -> bool:
        xs = coords[0::2]
        ys = coords[1::2]
        if max(xs) <= b[0] or min(xs) >= b[2] or max(ys) <= b[1] or min(ys) >= b[3]:
            return False
        # Sample interior point (shrink toward bbox center to avoid shared borders)
        cx = (min(xs) + max(xs)) / 2.0
        cy = (min(ys) + max(ys)) / 2.0
        return b[0] < cx < b[2] and b[1] < cy < b[3]

    def fake_mainloop(self: tk.Tk, _n: int = 0) -> None:
        self.update_idletasks()
        self.update()

        def walk(widget: tk.Misc):
            yield widget
            for child in widget.winfo_children():
                yield from walk(child)

        canvases = [
            w for w in walk(self)
            if isinstance(w, tk.Canvas) and str(w["width"]) == str(panel.CANVAS_WIDTH)
        ]
        assert len(canvases) == 1
        cv = canvases[0]
        audit["items"] = len(cv.find_all())
        audit["canvas_w"] = cv.winfo_width()
        audit["canvas_h"] = cv.winfo_height()

        # Verify zero out-of-bounds visible items and English-only text legends
        oob = []
        non_ascii_jp = []
        for item in cv.find_all():
            bb = cv.bbox(item)
            if bb and bb[0] >= 0 and (
                bb[2] > panel.CANVAS_WIDTH + 2 or bb[3] > panel.CANVAS_HEIGHT + 2 or bb[1] < -1
            ):
                oob.append((item, cv.gettags(item), bb))
            if cv.type(item) == "text":
                txt = str(cv.itemcget(item, "text"))
                if any("\u3000" <= ch <= "\u9fff" for ch in txt):
                    non_ascii_jp.append(txt)
        audit["oob"] = oob
        audit["non_ascii_jp"] = non_ascii_jp

        btn_tags = sorted({
            t for i in cv.find_all() for t in cv.gettags(i)
            if t.startswith(("mfs_k_", "mfs_disp", "mfs_back", "mfs_hazard", "aud_", "pre_", "mfd_ev_", "hvac_", "cd_eject"))
        })
        boxes = [(t, cv.bbox(t)) for t in btn_tags]
        overlaps = []
        for i in range(len(boxes)):
            t1, b1 = boxes[i]
            for j in range(i + 1, len(boxes)):
                t2, b2 = boxes[j]
                if b1[0] < b2[2] and b2[0] < b1[2] and b1[1] < b2[3] and b2[1] < b1[3]:
                    # Adjacent slanted OEM keys may share bbox corners without polygon overlap
                    poly1 = [it for it in cv.find_withtag(t1) if cv.type(it) == "polygon"]
                    if poly1 and not _poly_overlaps_rect(cv.coords(poly1[0]), b2):
                        continue
                    overlaps.append((t1, t2))

        # Verify no button polygon intrudes inside the central Menu Dial circle
        dcx, dcy = panel.DIAL_CENTER
        dial_hits = []
        for t in btn_tags:
            for it in cv.find_withtag(t):
                if cv.type(it) == "polygon":
                    coords = cv.coords(it)
                    for vx, vy in zip(coords[0::2], coords[1::2]):
                        if math.hypot(vx - dcx, vy - dcy) < panel.DIAL_OUTER_RADIUS + 4.0:
                            dial_hits.append((t, round(vx, 1), round(vy, 1)))
                            break

        audit["btn_count"] = len(btn_tags)
        audit["overlaps"] = overlaps
        audit["dial_hits"] = dial_hits

        # Regression guard for Tk 9.0 DisplayCanvas -> PickCurrentItem livelock:
        # hovering across D-pad wedge seams and button edges must never change item
        # outline width or trap TclServiceIdle in an Enter/Leave oscillation loop.
        dpad0_w_before = float(cv.itemcget("dpad_0", "width"))
        mfs_w_before = float(cv.itemcget("mfs_k_0c", "width"))
        t_hover0 = time.monotonic()
        for hx, hy in (
            (int(dcx), int(dcy - 42)),
            (int(dcx + 24), int(dcy - 51)),  # exact seam between dpad_0 (65 deg) and dpad_1
            (int(dcx + 24), int(dcy - 52)),
            (int(dcx + 120), int(dcy + 36)),  # MAP button interior & edge
            (int(dcx + 87), int(dcy + 36)),
        ):
            cv.event_generate("<Motion>", x=hx, y=hy)
            self.update()
        audit["hover_elapsed_s"] = time.monotonic() - t_hover0
        audit["dpad0_width_same"] = float(cv.itemcget("dpad_0", "width")) == dpad0_w_before
        audit["mfs_width_same"] = float(cv.itemcget("mfs_k_0c", "width")) == mfs_w_before

        # Exercise mouse wheel on all 5 physical rotary encoders (RHD: TUNE left=2, VOL right=1)
        for cx, cy in (
            panel.DIAL_CENTER,
            panel.TUNE_KNOB_CENTER,
            panel.VOL_KNOB_CENTER,
            panel.HVAC_LH_KNOB_CENTER,
            panel.HVAC_RH_KNOB_CENTER,
        ):
            cv.event_generate("<MouseWheel>", x=int(cx), y=int(cy), delta=1)
        self.update()
        # Wait briefly so worker thread processes the 5 wheel bursts
        deadline = time.monotonic() + 1.0
        while len(sent_bursts) < 5 and time.monotonic() < deadline:
            time.sleep(0.01)
            self.update()
        self.destroy()

    monkeypatch.setattr(tk.Tk, "mainloop", fake_mainloop)
    try:
        rc = panel.launch_gui(initial_port="/dev/null")
    except tk.TclError as exc:
        msg = str(exc).lower()
        if "no display" in msg or "couldn't connect to display" in msg or "display" in msg:
            pytest.skip(f"headless environment: {exc}")
        raise

    assert rc == 0
    assert int(audit["items"]) > 200  # type: ignore[arg-type]
    assert int(audit["btn_count"]) >= 42  # type: ignore[arg-type]
    assert int(audit["canvas_w"]) == panel.CANVAS_WIDTH  # type: ignore[arg-type]
    assert audit["oob"] == []
    assert audit["non_ascii_jp"] == []
    assert audit["overlaps"] == []
    assert audit["dial_hits"] == []
    assert audit["dpad0_width_same"] is True
    assert audit["mfs_width_same"] is True
    assert float(audit["hover_elapsed_s"]) < 1.5  # type: ignore[arg-type]
    assert ("swm 107 0 0 1",) in sent_bursts  # Menu Dial CW
    assert ("swm 107 0 2 1",) in sent_bursts  # Left Knob: TUNE/FOLDER CW
    assert ("swm 107 0 1 1",) in sent_bursts  # Right Knob: VOL CW
    assert ("swm 107 0 5 1",) in sent_bursts  # HVAC Temp LH CW
    assert ("swm 107 0 6 1",) in sent_bursts  # HVAC Temp RH CW
