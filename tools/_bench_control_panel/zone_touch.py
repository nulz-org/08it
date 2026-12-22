"""Zone A: hooded 800x480 touchscreen and compact bench MFD/diagnostic rails."""

from __future__ import annotations

from typing import TYPE_CHECKING

from tools._bench_control_panel.geometry import (
    PAL_HOOD,
    PAL_HOOD_RIM,
    PAL_LEGEND_AMBER,
    PAL_LEGEND_CYAN,
    PAL_LEGEND_GTR,
    rounded_rect_points,
)
from tools._bench_control_panel.gui_state import OemButtonSpec, PanelState
from tools._bench_control_panel.protocol import (
    SCREEN_HEIGHT,
    SCREEN_WIDTH,
    HoldSession,
    cmd_mfd_event,
    cmd_touch_press,
    cmd_touch_release,
)

if TYPE_CHECKING:
    import tkinter as tk


_TP_X0 = 290
_TP_Y0 = 11
_TP_W = 160
_TP_H = 96


class _TouchpadController:
    def __init__(self, app: PanelState, tp_items: tuple[int, int, int, int]) -> None:
        self._app = app
        self._canvas = app.require_canvas()
        self._bg, self._label_id, self._ripple, self._dot = tp_items
        self._hold: HoldSession | None = None

    @staticmethod
    def _coords(event: tk.Event) -> tuple[int, int, float, float]:
        lx = max(0.0, min(float(_TP_W - 1), event.x - _TP_X0))
        ly = max(0.0, min(float(_TP_H - 1), event.y - _TP_Y0))
        sx = max(0, min(SCREEN_WIDTH - 1, round(lx * SCREEN_WIDTH / _TP_W)))
        sy = max(0, min(SCREEN_HEIGHT - 1, round(ly * SCREEN_HEIGHT / _TP_H)))
        return sx, sy, _TP_X0 + lx, _TP_Y0 + ly

    def reset_visual(self) -> None:
        if self._app.touch_active:
            self._app.touch_active = False
            self._canvas.itemconfigure(self._bg, fill="#0b1220")
            self._canvas.coords(self._ripple, -20, -20, -20, -20)
            self._canvas.coords(self._dot, -20, -20, -20, -20)
            self._canvas.itemconfigure(
                self._label_id, text="800x480 TOUCH", fill="#64748b"
            )

    def _on_press(self, event: tk.Event) -> None:
        sx, sy, px, py = self._coords(event)
        self._app.touch_pos[0], self._app.touch_pos[1] = sx, sy
        self._app.touch_active = True
        self._canvas.itemconfigure(self._bg, fill="#11223b")
        self._canvas.coords(self._ripple, px - 8, py - 8, px + 8, py + 8)
        self._canvas.coords(self._dot, px - 2.5, py - 2.5, px + 2.5, py + 2.5)
        self._canvas.itemconfigure(
            self._label_id, text=f"PRESS ({sx},{sy})", fill=PAL_LEGEND_AMBER
        )
        self._app.set_hint(
            f"Touchscreen PRESS ({sx}, {sy})  |  swm 105 81 {sx} {sy} 49",
            PAL_LEGEND_AMBER,
        )
        self._hold = self._app.start_native_hold(
            f"TP({sx},{sy})",
            lambda: cmd_touch_press(self._app.touch_pos[0], self._app.touch_pos[1]),
            cmd_touch_release(),
        )

    def _on_drag(self, event: tk.Event) -> None:
        if not self._app.touch_active:
            return
        sx, sy, px, py = self._coords(event)
        if (
            abs(sx - self._app.touch_pos[0]) >= 4
            or abs(sy - self._app.touch_pos[1]) >= 4
        ):
            self._app.touch_pos[0], self._app.touch_pos[1] = sx, sy
            self._canvas.coords(self._ripple, px - 8, py - 8, px + 8, py + 8)
            self._canvas.coords(self._dot, px - 2.5, py - 2.5, px + 2.5, py + 2.5)
            self._canvas.itemconfigure(
                self._label_id, text=f"DRAG ({sx},{sy})", fill=PAL_LEGEND_AMBER
            )
            self._app.set_hint(
                f"Touchscreen DRAG ({sx}, {sy})  |  swm 105 81 {sx} {sy} 49",
                PAL_LEGEND_AMBER,
            )
            if self._hold is not None:
                self._hold.notify_update()

    def _on_release(self, _event: tk.Event) -> None:
        if not self._app.touch_active:
            return
        self.reset_visual()
        self._app.end_native_hold(self._hold)
        self._hold = None

    def _on_hover(self, event: tk.Event) -> None:
        if self._app.touch_active:
            return
        sx, sy, _, _ = self._coords(event)
        self._canvas.itemconfigure(
            self._label_id, text=f"X={sx:3d} Y={sy:3d}", fill="#94a3b8"
        )
        self._app.set_hint(
            f"800x480 Resistive Touch ({sx}, {sy})  |  Click, hold, or drag (swm 105)"
        )

    def bind(self) -> None:
        self._app.touch_reset_cb = self.reset_visual
        self._canvas.tag_bind("touchpad", "<ButtonPress-1>", self._on_press)
        self._canvas.tag_bind("touchpad", "<B1-Motion>", self._on_drag)
        self._canvas.tag_bind("touchpad", "<ButtonRelease-1>", self._on_release)
        self._canvas.tag_bind("touchpad", "<Motion>", self._on_hover)
        self._canvas.tag_bind(
            "touchpad",
            "<Leave>",
            lambda _e: self._app.clear_hint() if not self._app.touch_active else None,
        )


def _bind_touchpad_events(
    app: PanelState,
    tp_items: tuple[int, int, int, int],
) -> None:
    _TouchpadController(app, tp_items).bind()


def build_zone_touch(app: PanelState) -> None:
    canvas = app.require_canvas()
    canvas.create_polygon(
        rounded_rect_points(12, 6, 728, 112, 10),
        fill=PAL_HOOD,
        outline=PAL_HOOD_RIM,
        width=1.4,
    )
    canvas.create_text(
        22,
        17,
        text="BENCH MFD (mfd 2 / 0x3f)",
        anchor="w",
        fill="#64748b",
        font=(app.ui_font, 8, "bold"),
    )
    canvas.create_text(
        718,
        17,
        text="BENCH DIAG / DISPLAY",
        anchor="e",
        fill="#64748b",
        font=(app.ui_font, 8, "bold"),
    )

    canvas.create_polygon(
        rounded_rect_points(
            _TP_X0 - 5, _TP_Y0 - 3, _TP_X0 + _TP_W + 5, _TP_Y0 + _TP_H + 3, 6
        ),
        fill="#06080b",
        outline="#3c4350",
        width=1.4,
    )
    tp_bg = canvas.create_rectangle(
        _TP_X0,
        _TP_Y0,
        _TP_X0 + _TP_W,
        _TP_Y0 + _TP_H,
        fill="#0b1220",
        outline="#1e293b",
        width=1,
        tags="touchpad",
    )
    canvas.create_line(
        _TP_X0 + _TP_W / 2,
        _TP_Y0,
        _TP_X0 + _TP_W / 2,
        _TP_Y0 + _TP_H,
        fill="#172338",
        dash=(2, 3),
        tags="touchpad",
    )
    canvas.create_line(
        _TP_X0,
        _TP_Y0 + _TP_H / 2,
        _TP_X0 + _TP_W,
        _TP_Y0 + _TP_H / 2,
        fill="#172338",
        dash=(2, 3),
        tags="touchpad",
    )
    canvas.create_line(
        _TP_X0 + 6,
        _TP_Y0 + 3,
        _TP_X0 + 46,
        _TP_Y0 + 3,
        fill="#1e2d45",
        width=1,
        tags="touchpad",
    )
    tp_label_id = canvas.create_text(
        _TP_X0 + _TP_W / 2,
        _TP_Y0 + 11,
        text="800x480 TOUCH",
        fill="#64748b",
        font=(app.mono_font, 8),
        tags="touchpad",
    )
    tp_ripple = canvas.create_oval(
        -20, -20, -20, -20, outline=PAL_LEGEND_CYAN, width=1.8, tags="touchpad"
    )
    tp_dot = canvas.create_oval(
        -20, -20, -20, -20, fill=PAL_LEGEND_AMBER, outline="", tags="touchpad"
    )

    _bind_touchpad_events(app, (tp_bg, tp_label_id, tp_ripple, tp_dot))
    _build_bench_rail_buttons(app)


def _build_bench_rail_buttons(app: PanelState) -> None:
    bench_left = [
        (
            0,
            0,
            "MFD",
            PAL_LEGEND_GTR,
            "mfd_ev_0",
            "Direct MFD (0x105c)  |  mfd 2 0",
            None,
            lambda: app.send_line(cmd_mfd_event(0), label="MFD"),
        ),
        (
            1,
            0,
            "FUNC 0x3F",
            PAL_LEGEND_GTR,
            "mfs_k_3f",
            "R35 FUNCTION (key 0x3f -> 0x105c)  |  swm 101 0x200 0x3f 0",
            lambda: app.start_center_hold(0x3F, "FUNCTION"),
            None,
        ),
        (
            0,
            1,
            "START/STOP",
            PAL_LEGEND_CYAN,
            "mfd_ev_1",
            "Lap Timer START/STOP (0x10a8)  |  mfd 2 1",
            None,
            lambda: app.send_line(cmd_mfd_event(1), label="START/STOP"),
        ),
        (
            1,
            1,
            "MARKER",
            PAL_LEGEND_CYAN,
            "mfd_ev_2",
            "Lap Marker (0x10a6)  |  mfd 2 2",
            None,
            lambda: app.send_line(cmd_mfd_event(2), label="MARKER"),
        ),
    ]
    for col, row, lbl, acc, tag, hint, press_fn, click_fn in bench_left:
        bx1 = 22 + col * 128
        by1 = 28 + row * 40
        app.make_oem_poly_button(
            OemButtonSpec(
                points=rounded_rect_points(bx1, by1, bx1 + 120, by1 + 33, 6),
                tag=tag,
                label=lbl,
                hint=hint,
                font_size=9,
                accent=acc,
                fill_norm="#1a1f28",
                outline_norm="#333c4c",
                on_press=press_fn,
                on_click=click_fn,
            )
        )

    bench_right = [
        (
            0,
            0,
            "SELFCHK",
            PAL_LEGEND_AMBER,
            "mfd_ev_3",
            "Self-Diagnosis Screen (0x1122)  |  mfd 2 3",
            None,
            lambda: app.send_line(cmd_mfd_event(3), label="SELFCHK"),
        ),
        (
            1,
            0,
            "FUNC CHK",
            PAL_LEGEND_CYAN,
            "mfd_ev_4",
            "Function Check (0x1134)  |  mfd 2 4",
            None,
            lambda: app.send_line(cmd_mfd_event(4), label="FUNC CHK"),
        ),
        (
            0,
            1,
            "NISMO",
            PAL_LEGEND_GTR,
            "mfd_ev_6",
            "NISMO Mode on Gear Page (0x1137)  |  mfd 2 6",
            None,
            lambda: app.send_line(cmd_mfd_event(6), label="NISMO"),
        ),
        (
            1,
            1,
            "DISP D/N",
            PAL_LEGEND_AMBER,
            "mfs_disp_10",
            "Display Day/Night (key 0x10 -> 0x1014)  |  swm 101 0x200 0x10 0",
            lambda: app.start_center_hold(0x10, "DISP"),
            None,
        ),
    ]
    for col, row, lbl, acc, tag, hint, press_fn, click_fn in bench_right:
        bx1 = 468 + col * 128
        by1 = 28 + row * 40
        app.make_oem_poly_button(
            OemButtonSpec(
                points=rounded_rect_points(bx1, by1, bx1 + 120, by1 + 33, 6),
                tag=tag,
                label=lbl,
                hint=hint,
                font_size=9,
                accent=acc,
                fill_norm="#1a1f28",
                outline_norm="#333c4c",
                on_press=press_fn,
                on_click=click_fn,
            )
        )
