"""Shared Tkinter state, serial worker queue, and OEM polygon button builder."""

from __future__ import annotations

from dataclasses import dataclass
import math
import queue
import sys
import threading
import time
import tkinter as tk
from typing import TYPE_CHECKING, Protocol

from tools._bench_control_panel.geometry import (
    PAL_BG,
    PAL_HAZARD_FLASH,
    PAL_HAZARD_OFF,
    PAL_HAZARD_ON,
    PAL_LEGEND_AMBER,
    PAL_LEGEND_WHITE,
    PAL_OEM_KEY,
    PAL_OEM_KEY_EDGE,
    PAL_OEM_KEY_HOVER,
    PAL_OEM_KEY_PRESS,
    PAL_OEM_KEY_PRESS_EDGE,
    poly_centroid,
)
from tools._bench_control_panel.protocol import (
    CANVAS_HEIGHT,
    CANVAS_WIDTH,
    DEFAULT_BAUD_RATE,
    DIAL_CENTER,
    DIAL_OUTER_RADIUS,
    HVAC_LH_KNOB_CENTER,
    HVAC_RH_KNOB_CENTER,
    TUNE_KNOB_CENTER,
    VOL_KNOB_CENTER,
    BurstResult,
    CommandStep,
    HoldSession,
    cmd_center_push,
    cmd_dpad,
    cmd_push_release,
    cmd_rotary,
    cmd_steering_push,
    discover_serial_ports,
    sw_code_center,
    sw_code_dpad,
    sw_code_steering,
)
from tools._bench_control_panel.serial_io import execute_hold_session

if TYPE_CHECKING:
    from collections.abc import Callable, Sequence
    from tkinter import ttk

DEFAULT_HINT = (
    "Hover any button or knob for code details  |  "
    "Hold buttons for native long press  |  Scroll wheel on dials"
)


class BurstSender(Protocol):
    def __call__(
        self,
        port: str,
        steps: Sequence[CommandStep],
        *,
        baud_rate: int = DEFAULT_BAUD_RATE,
        wait_reply: bool = True,
        label: str = "",
    ) -> BurstResult: ...


@dataclass(frozen=True)
class BurstWorkItem:
    port: str
    baud: int
    wait_reply: bool
    label: str
    steps: list[CommandStep]


@dataclass(frozen=True)
class OemButtonSpec:
    points: list[float]
    tag: str
    hint: str
    label: str = ""
    font_size: int = 10
    text_pos: tuple[float, float] | None = None
    text_offset: tuple[float, float] = (0.0, 0.0)
    accent: str = PAL_LEGEND_WHITE
    fill_norm: str = PAL_OEM_KEY
    outline_norm: str = PAL_OEM_KEY_EDGE
    on_press: Callable[[], HoldSession | None] | None = None
    on_click: Callable[[], None] | None = None
    extra_draw: Callable[[float, float, str], list[int]] | None = None


class PanelState:
    """Shared controller state for the standalone V36 08IT Tkinter panel."""

    def __init__(
        self,
        root: tk.Tk,
        *,
        initial_port: str | None,
        initial_baud: int,
        burst_fn: BurstSender,
    ) -> None:
        self.root = root
        self.initial_port = initial_port
        self.burst_fn = burst_fn
        self.ui_font = "Helvetica Neue" if sys.platform == "darwin" else "Helvetica"
        self.mono_font = "Menlo" if sys.platform == "darwin" else "Courier"

        self.work_q: queue.Queue[HoldSession | BurstWorkItem | None] = queue.Queue()
        self.result_q: queue.Queue[BurstResult] = queue.Queue()
        self.busy_flag = threading.Event()
        self.active_hold_lock = threading.Lock()
        self.active_hold: HoldSession | None = None

        self.port_var = tk.StringVar()
        self.baud_var = tk.StringVar(value=str(initial_baud))
        self.wait_reply_var = tk.BooleanVar(value=True)
        self.fast_release_var = tk.BooleanVar(value=True)
        self.backlight_var = tk.BooleanVar(value=True)
        self.custom_cmd_var = tk.StringVar()
        self.cmd_history: list[str] = []
        self.history_idx = -1

        self.dial_angles: dict[int, float] = {0: 0.0, 1: 0.0, 2: 0.0, 5: 0.0, 6: 0.0}
        self.last_wheel_ts: dict[int, float] = {0: 0.0, 1: 0.0, 2: 0.0, 5: 0.0, 6: 0.0}
        self.knob_indicator_ids: dict[int, list[int]] = {
            0: [],
            1: [],
            2: [],
            5: [],
            6: [],
        }
        self.knob_pip_geom: dict[int, tuple[float, float, float]] = {
            2: (TUNE_KNOB_CENTER[0], TUNE_KNOB_CENTER[1], 14.0),
            1: (VOL_KNOB_CENTER[0], VOL_KNOB_CENTER[1], 14.0),
            5: (HVAC_LH_KNOB_CENTER[0], HVAC_LH_KNOB_CENTER[1], 13.5),
            6: (HVAC_RH_KNOB_CENTER[0], HVAC_RH_KNOB_CENTER[1], 13.5),
        }
        self.blue_halo_items: list[tuple[int, str, str]] = []
        self.cd_led_items: list[tuple[int, str, str]] = []
        self.hazard_tri_ids: list[int] = []
        self.recirc_led_ids: list[int] = []
        self.hazard_blinking = False
        self.hazard_phase = False
        self.hvac_led_state = {"recirc": True, "ac": True, "clean": False, "auto": True}

        self.touch_pos = [400, 240]
        self.touch_active = False
        self.touch_reset_cb: Callable[[], None] | None = None
        self.active_visual_reset: Callable[[], None] | None = None
        self.last_hint = (DEFAULT_HINT, "#94a3b8")

        self.port_combo: ttk.Combobox | None = None
        self.status_lbl: tk.Label | None = None
        self.hint_lbl: tk.Label | None = None
        self.log_text: tk.Text | None = None
        self.canvas: tk.Canvas | None = None
        self.dial_marker_id: int | None = None

        self._worker = threading.Thread(target=self._worker_loop, daemon=True)
        self._worker.start()

    def _worker_loop(self) -> None:
        while True:
            item = self.work_q.get()
            if item is None:
                return
            self.busy_flag.set()
            try:
                if isinstance(item, HoldSession):
                    res = execute_hold_session(item)
                else:
                    res = self.burst_fn(
                        item.port,
                        item.steps,
                        baud_rate=item.baud,
                        wait_reply=item.wait_reply,
                        label=item.label,
                    )
            finally:
                self.busy_flag.clear()
            self.result_q.put(res)

    def create_console_canvas(self, parent: ttk.Frame) -> tk.Canvas:
        canvas = tk.Canvas(
            parent,
            width=CANVAS_WIDTH,
            height=CANVAS_HEIGHT,
            bg=PAL_BG,
            highlightthickness=0,
        )
        canvas.pack(anchor="center", pady=(2, 0))
        canvas.create_rectangle(
            0, 0, CANVAS_WIDTH, CANVAS_HEIGHT, fill=PAL_BG, outline=""
        )
        self.canvas = canvas
        return canvas

    def require_canvas(self) -> tk.Canvas:
        assert self.canvas is not None
        return self.canvas

    def get_port_and_baud(self) -> tuple[str, int]:
        port = self.port_var.get().strip()
        try:
            baud = int(self.baud_var.get())
        except ValueError:
            baud = DEFAULT_BAUD_RATE
        return port, baud

    def refresh_ports(self) -> None:
        ports = discover_serial_ports()
        if self.port_combo is not None:
            self.port_combo["values"] = ports
        cur = self.port_var.get().strip()
        if self.initial_port is not None and self.initial_port and not cur:
            self.port_var.set(self.initial_port)
        elif cur and cur in ports:
            pass
        elif ports:
            self.port_var.set(ports[0])

    def set_status(self, text: str, color: str) -> None:
        if self.status_lbl is not None:
            self.status_lbl.configure(text=text, fg=color)

    def append_log(self, text: str) -> None:
        if self.log_text is None:
            return
        self.log_text.configure(state="normal")
        self.log_text.insert("end", text + "\n")
        self.log_text.see("end")
        self.log_text.configure(state="disabled")

    def set_hint(self, text: str, color: str = "#cbd5e1") -> None:
        if self.last_hint == (text, color):
            return
        self.last_hint = (text, color)
        if self.hint_lbl is not None:
            self.hint_lbl.configure(text=text, fg=color)

    def clear_hint(self) -> None:
        self.set_hint(DEFAULT_HINT, "#94a3b8")

    def reset_active_visual(self) -> None:
        fn = self.active_visual_reset
        if fn is not None:
            self.active_visual_reset = None
            fn()

    def enqueue_burst(self, steps: list[CommandStep], label: str = "") -> None:
        port, baud = self.get_port_and_baud()
        if not port:
            self.set_status("NO PORT", "#dc2626")
            self.append_log("[ERR] Select or enter a serial port first")
            return
        self.set_status(f"TX {label}".strip(), "#d97706")
        self.work_q.put(
            BurstWorkItem(
                port=port,
                baud=baud,
                wait_reply=self.wait_reply_var.get(),
                label=label,
                steps=steps,
            )
        )

    def send_line(self, line: str, label: str = "") -> None:
        self.enqueue_burst([CommandStep(line)], label=label or line)

    def start_native_hold(
        self,
        label: str,
        press_cmd_fn: Callable[[], str],
        release_cmd: str | None,
    ) -> HoldSession | None:
        port, baud = self.get_port_and_baud()
        if not port:
            self.set_status("NO PORT", "#dc2626")
            self.append_log("[ERR] Select or enter a serial port first")
            return None
        with self.active_hold_lock:
            if self.active_hold is not None:
                self.active_hold.release()
            sess = HoldSession(
                label=label,
                port=port,
                baud_rate=baud,
                wait_reply=self.wait_reply_var.get(),
                press_cmd_fn=press_cmd_fn,
                release_cmd=release_cmd,
            )
            self.active_hold = sess
        self.set_status(f"HOLD {label} 0.0s", "#f59e0b")
        self.work_q.put(sess)
        return sess

    def end_native_hold(self, sess: HoldSession | None = None) -> None:
        with self.active_hold_lock:
            cur = self.active_hold
            if cur is None:
                return
            if sess is not None and cur is not sess:
                return
            cur.release()
            self.active_hold = None

    def start_center_hold(self, key_no: int, label: str) -> HoldSession | None:
        cmd = cmd_center_push(key_no, 0)
        rel = (
            cmd_push_release(sw_code_center(key_no))
            if self.fast_release_var.get()
            else None
        )
        return self.start_native_hold(label, lambda: cmd, rel)

    def start_dpad_hold(self, direction: int, label: str) -> HoldSession | None:
        cmd = cmd_dpad(direction, 0)
        rel = (
            cmd_push_release(sw_code_dpad(direction))
            if self.fast_release_var.get()
            else None
        )
        return self.start_native_hold(label, lambda: cmd, rel)

    def start_steering_hold(self, key_no: int, label: str) -> HoldSession | None:
        cmd = cmd_steering_push(key_no, 0)
        rel = (
            cmd_push_release(sw_code_steering(key_no))
            if self.fast_release_var.get()
            else None
        )
        return self.start_native_hold(label, lambda: cmd, rel)

    def update_knob_indicator(self, code: int) -> None:
        canvas = self.canvas
        if canvas is None:
            return
        if code == 0 and self.dial_marker_id is not None:
            dcx, dcy = DIAL_CENTER
            a = math.radians(self.dial_angles[0])
            ca, sa = math.cos(a), math.sin(a)
            canvas.coords(
                self.dial_marker_id,
                dcx + 58.0 * ca,
                dcy + 58.0 * sa,
                dcx + 64.2 * ca,
                dcy + 64.2 * sa,
            )
        elif code in self.knob_pip_geom and self.knob_indicator_ids[code]:
            cx, cy, r_pip = self.knob_pip_geom[code]
            a = math.radians(self.dial_angles[code] - 90.0)
            px = cx + r_pip * math.cos(a)
            py = cy + r_pip * math.sin(a)
            canvas.coords(
                self.knob_indicator_ids[code][0],
                px - 2.0,
                py - 2.0,
                px + 2.0,
                py + 2.0,
            )

    def send_rotary_tick(
        self, code: int, *, cw: bool, steps: int = 1, label: str = ""
    ) -> None:
        if code in self.dial_angles:
            self.dial_angles[code] = (
                self.dial_angles[code] + (18.0 if cw else -18.0) * steps
            ) % 360.0
            self.update_knob_indicator(code)
        if self.work_q.qsize() >= 6:
            return
        self.send_line(
            cmd_rotary(code, cw, steps),
            label=label or f"ENC{code} {'+' if cw else '-'}{steps}",
        )

    def on_knob_wheel(self, code: int, name: str, *, cw: bool) -> None:
        now = time.monotonic()
        if now - self.last_wheel_ts[code] < 0.055:
            return
        self.last_wheel_ts[code] = now
        self.send_rotary_tick(
            code, cw=cw, steps=1, label=f"{name} {'+' if cw else '-'}"
        )

    def dispatch_wheel(self, x: float, y: float, *, cw: bool) -> None:
        dcx, dcy = DIAL_CENTER
        if math.hypot(x - dcx, y - dcy) <= DIAL_OUTER_RADIUS + 8:
            self.on_knob_wheel(0, "DIAL", cw=cw)
        elif math.hypot(x - TUNE_KNOB_CENTER[0], y - TUNE_KNOB_CENTER[1]) <= 36.0:
            self.on_knob_wheel(2, "TUNE", cw=cw)
        elif math.hypot(x - VOL_KNOB_CENTER[0], y - VOL_KNOB_CENTER[1]) <= 36.0:
            self.on_knob_wheel(1, "VOL", cw=cw)
        elif math.hypot(x - HVAC_LH_KNOB_CENTER[0], y - HVAC_LH_KNOB_CENTER[1]) <= 35.0:
            self.on_knob_wheel(5, "TEMP LH", cw=cw)
        elif math.hypot(x - HVAC_RH_KNOB_CENTER[0], y - HVAC_RH_KNOB_CENTER[1]) <= 35.0:
            self.on_knob_wheel(6, "TEMP RH", cw=cw)

    def apply_backlight(self) -> None:
        canvas = self.canvas
        if canvas is None:
            return
        lit = self.backlight_var.get()
        for item_id, on_col, off_col in self.blue_halo_items:
            canvas.itemconfigure(item_id, outline=on_col if lit else off_col)
        for item_id, on_col, off_col in self.cd_led_items:
            canvas.itemconfigure(item_id, fill=on_col if lit else off_col)
        if not self.hazard_blinking:
            h_col = PAL_HAZARD_ON if lit else PAL_HAZARD_OFF
            for tid in self.hazard_tri_ids:
                canvas.itemconfigure(tid, outline=h_col)

    def tick_hazard_blink(self) -> None:
        if not self.hazard_blinking or self.canvas is None:
            return
        self.hazard_phase = not self.hazard_phase
        col = PAL_HAZARD_FLASH if self.hazard_phase else PAL_HAZARD_OFF
        for tid in self.hazard_tri_ids:
            self.canvas.itemconfigure(tid, outline=col)
        self.root.after(450, self.tick_hazard_blink)

    def _handle_result(self, res: BurstResult) -> None:
        cmd_str = " ; ".join(res.commands)
        tag = f"[{res.label}] " if res.label else ""
        pulse_info = f", {res.pulses}x" if res.pulses > 1 else ""
        if not res.ok:
            self.set_status("ERROR (PORT FREE)", "#dc2626")
            self.append_log(f"! {tag}{cmd_str} -> {res.error}")
            return
        with self.active_hold_lock:
            still_holding = self.active_hold is not None
        if not still_holding and not self.busy_flag.is_set() and self.work_q.empty():
            self.set_status(f"PORT FREE ({res.elapsed_ms:.0f} ms)", "#16a34a")
        self.append_log(f"> {tag}{cmd_str}  ({res.elapsed_ms:.0f} ms{pulse_info})")
        if res.response:
            lines = [
                ln
                for ln in res.response.splitlines()
                if ln.strip()
                and ln.strip() != "xanavi>"
                and ln.strip() not in res.commands
                and not ln.strip().startswith("EmulateSwEvent")
            ]
            for ln in lines[:16]:
                self.append_log(f"  {ln}")
            if len(lines) > 16:
                self.append_log(f"  ... ({len(lines) - 16} more lines)")

    def poll_results(self) -> None:
        with self.active_hold_lock:
            cur_hold = self.active_hold
        if cur_hold is not None:
            held_s = time.monotonic() - cur_hold.started_at
            prefix = "LONG HOLD" if held_s >= 0.8 else "HOLD"
            color = "#ef4444" if held_s >= 1.5 else "#f59e0b"
            self.set_status(f"{prefix} {cur_hold.label} {held_s:.1f}s", color)

        try:
            while True:
                self._handle_result(self.result_q.get_nowait())
        except queue.Empty:
            pass
        delay_ms = 40 if (cur_hold is not None or self.busy_flag.is_set()) else 90
        self.root.after(delay_ms, self.poll_results)

    def make_oem_poly_button(self, spec: OemButtonSpec) -> tuple[int, int | None]:
        canvas = self.require_canvas()
        shadow_pts = [
            v + (1.2 if i % 2 == 0 else 1.8) for i, v in enumerate(spec.points)
        ]
        canvas.create_polygon(shadow_pts, fill="#050608", outline="")
        body = canvas.create_polygon(
            spec.points,
            fill=spec.fill_norm,
            outline=spec.outline_norm,
            width=1.4,
            tags=spec.tag,
        )
        cx, cy = (
            spec.text_pos if spec.text_pos is not None else poly_centroid(spec.points)
        )
        tx = cx + spec.text_offset[0]
        ty = cy + spec.text_offset[1]

        txt_id: int | None = None
        if spec.label:
            txt_id = canvas.create_text(
                tx,
                ty,
                text=spec.label,
                fill=spec.accent,
                font=(self.ui_font, spec.font_size, "bold"),
                justify="center",
                tags=spec.tag,
            )

        extra_ids = (
            spec.extra_draw(cx, cy, spec.tag) if spec.extra_draw is not None else []
        )
        _OemButtonBinder(self, canvas, body, txt_id, spec).bind()
        for eid in extra_ids:
            canvas.addtag_withtag(spec.tag, eid)
        return body, txt_id


class _OemButtonBinder:
    def __init__(
        self,
        app: PanelState,
        canvas: tk.Canvas,
        body: int,
        txt_id: int | None,
        spec: OemButtonSpec,
    ) -> None:
        self._app = app
        self._canvas = canvas
        self._body = body
        self._txt_id = txt_id
        self._spec = spec
        self._sess: HoldSession | None = None
        self._hovered = False

    def visual_normal(self) -> None:
        self._hovered = False
        self._canvas.itemconfigure(
            self._body, fill=self._spec.fill_norm, outline=self._spec.outline_norm
        )
        if self._txt_id is not None:
            self._canvas.itemconfigure(self._txt_id, fill=self._spec.accent)

    def _on_enter(self, _e: tk.Event) -> None:
        self._app.set_hint(self._spec.hint)
        if self._sess is None and not self._hovered:
            self._hovered = True
            self._canvas.itemconfigure(
                self._body, fill=PAL_OEM_KEY_HOVER, outline="#64748b"
            )

    def _on_leave(self, _e: tk.Event) -> None:
        if self._sess is None:
            self._app.clear_hint()
            self.visual_normal()

    def _on_press(self, _e: tk.Event) -> None:
        self._app.reset_active_visual()
        self._hovered = False
        self._canvas.itemconfigure(
            self._body, fill=PAL_OEM_KEY_PRESS, outline=PAL_OEM_KEY_PRESS_EDGE
        )
        if self._txt_id is not None:
            self._canvas.itemconfigure(self._txt_id, fill=PAL_LEGEND_AMBER)
        self._app.set_hint(f"ACTIVE: {self._spec.hint}", PAL_LEGEND_AMBER)
        if self._spec.on_press is not None:
            self._sess = self._spec.on_press()
            self._app.active_visual_reset = self.visual_normal
        elif self._spec.on_click is not None:
            self._spec.on_click()

    def _on_release(self, _e: tk.Event) -> None:
        if self._sess is not None:
            self._app.end_native_hold(self._sess)
            self._sess = None
        self.visual_normal()
        if self._app.active_visual_reset == self.visual_normal:
            self._app.active_visual_reset = None

    def bind(self) -> None:
        tag = self._spec.tag
        self._canvas.tag_bind(tag, "<Enter>", self._on_enter)
        self._canvas.tag_bind(tag, "<Leave>", self._on_leave)
        self._canvas.tag_bind(tag, "<ButtonPress-1>", self._on_press)
        self._canvas.tag_bind(tag, "<ButtonRelease-1>", self._on_release)
