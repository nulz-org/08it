"""Zone C1-C3: brushed gunmetal fascia, audio wave, analog clock, knobs, presets, CD slot."""

from __future__ import annotations

from dataclasses import dataclass
import math
import time
from typing import TYPE_CHECKING

from tools._bench_control_panel.geometry import (
    PAL_BLUE_BLOOM,
    PAL_BLUE_CORE,
    PAL_BLUE_MID,
    PAL_BLUE_OFF_CORE,
    PAL_BLUE_OFF_OUTER,
    PAL_CD_LED_GLOW,
    PAL_CD_LED_OFF,
    PAL_CD_LED_ON,
    PAL_GUNMETAL_BASE,
    PAL_GUNMETAL_RIM,
    PAL_LEGEND_AMBER,
    PAL_LEGEND_WHITE,
    PAL_OEM_KEY_HOVER,
    PAL_OEM_KEY_PRESS,
    PAL_OEM_KEY_PRESS_EDGE,
    audio_wave_polygon,
    ellipse_arc_points,
    rounded_rect_points,
    watch_hand_polygon,
)
from tools._bench_control_panel.gui_state import OemButtonSpec, PanelState
from tools._bench_control_panel.icons import (
    draw_chevron_down,
    draw_chevron_up,
    draw_eject_icon,
    draw_wave_icon,
)
from tools._bench_control_panel.protocol import (
    TUNE_KNOB_CENTER,
    VOL_KNOB_CENTER,
    HoldSession,
    cmd_audio_power,
)

if TYPE_CHECKING:
    from collections.abc import Callable
    import tkinter as tk

_CLK_CX = 370.0
_CLK_CY = 374.0


@dataclass(frozen=True)
class _BlueKnobSpec:
    cx: float
    cy: float
    enc_code: int
    knob_name: str
    push_hint: str
    on_push_press: Callable[[], HoldSession | None] | None = None
    on_push_click: Callable[[], None] | None = None


def _clock_edge_x(y: float, side: str) -> float:
    ny = max(-1.0, min(1.0, (y - _CLK_CY) / 45.0))
    dx = 88.0 * math.sqrt(max(0.0, 1.0 - ny * ny))
    return _CLK_CX - dx if side == "left" else _CLK_CX + dx


def _build_gunmetal_backdrop_and_wave(app: PanelState) -> None:
    canvas = app.require_canvas()
    fx1, fy1, fx2, fy2 = 72.0, 321.0, 668.0, 584.0
    canvas.create_polygon(
        rounded_rect_points(fx1 + 2, fy1 + 3, fx2 + 2, fy2 + 4, 8),
        fill="#050608",
        outline="",
    )
    canvas.create_polygon(
        rounded_rect_points(fx1, fy1, fx2, fy2, 8),
        fill=PAL_GUNMETAL_BASE,
        outline=PAL_GUNMETAL_RIM,
        width=1.6,
    )
    sheen_bands = (
        (3, 18, "#606266"),
        (18, 38, "#585a5d"),
        (38, 68, "#525356"),
        (68, 110, "#4d4e51"),
        (110, 155, "#48494c"),
        (155, 200, "#434447"),
        (200, 236, "#3e3f42"),
        (236, 260, "#393a3d"),
    )
    for dy1, dy2, scol in sheen_bands:
        canvas.create_rectangle(
            fx1 + 4, fy1 + dy1, fx2 - 4, fy1 + dy2, fill=scol, outline=""
        )
    canvas.create_line(
        fx1 + 10, fy1 + 1.5, fx2 - 10, fy1 + 1.5, fill="#96999f", width=1.3
    )
    canvas.create_line(
        fx1 + 10, fy2 - 1.5, fx2 - 10, fy2 - 1.5, fill="#2b2c2f", width=1.2
    )

    wave_pts = audio_wave_polygon()
    canvas.create_polygon(
        [v + (0 if i % 2 == 0 else 2.2) for i, v in enumerate(wave_pts)],
        fill="#222326",
        outline="",
    )
    canvas.create_polygon(wave_pts, fill="#14161a", outline="#686b72", width=1.4)

    canvas.create_text(
        194, 353, text="TUNE", fill=PAL_LEGEND_WHITE, font=(app.ui_font, 8, "bold")
    )
    canvas.create_text(
        194, 363, text="FOLDER", fill="#cbd5e1", font=(app.ui_font, 6, "bold")
    )
    canvas.create_text(
        194, 389, text="PUSH", fill="#cbd5e1", font=(app.ui_font, 7, "bold")
    )
    canvas.create_text(
        194, 399, text="SOUND", fill=PAL_LEGEND_WHITE, font=(app.ui_font, 8, "bold")
    )
    canvas.create_text(
        546, 354, text="VOL", fill=PAL_LEGEND_WHITE, font=(app.ui_font, 10, "bold")
    )
    canvas.create_text(
        546, 389, text="PUSH", fill="#cbd5e1", font=(app.ui_font, 7, "bold")
    )
    canvas.create_text(
        546, 399, text="ON·OFF", fill=PAL_LEGEND_WHITE, font=(app.ui_font, 8, "bold")
    )


def _build_audio_curved_buttons(app: PanelState) -> None:
    canvas = app.require_canvas()
    seek_cy = 357.0
    seek_cx = (220.0 + _clock_edge_x(seek_cy, "left")) / 2.0
    app.make_oem_poly_button(
        OemButtonSpec(
            points=[
                220.0,
                342.0,
                *ellipse_arc_points(
                    _CLK_CX,
                    _CLK_CY,
                    88.0,
                    45.0,
                    y_start=342.0,
                    y_end=372.0,
                    side="left",
                    steps=6,
                ),
                220.0,
                372.0,
            ],
            tag="aud_12",
            label="SEEK",
            hint="SEEK UP / >> (key 0x12 -> 0x1019)  |  swm 101 0x200 0x12 0",
            font_size=8,
            text_pos=(seek_cx, seek_cy),
            text_offset=(0.0, 5.0),
            on_press=lambda: app.start_center_hold(0x12, "SEEK ^"),
            extra_draw=lambda cx, cy, tg: draw_chevron_up(canvas, cx, cy, tg),
        )
    )

    track_cy = 391.0
    track_cx = (220.0 + _clock_edge_x(track_cy, "left")) / 2.0
    app.make_oem_poly_button(
        OemButtonSpec(
            points=[
                220.0,
                376.0,
                *ellipse_arc_points(
                    _CLK_CX,
                    _CLK_CY,
                    88.0,
                    45.0,
                    y_start=376.0,
                    y_end=406.0,
                    side="left",
                    steps=6,
                ),
                220.0,
                406.0,
            ],
            tag="aud_11",
            label="TRACK",
            hint="TRACK DOWN / << (key 0x11 -> 0x101a)  |  swm 101 0x200 0x11 0",
            font_size=8,
            text_pos=(track_cx, track_cy),
            text_offset=(0.0, -5.0),
            on_press=lambda: app.start_center_hold(0x11, "TRACK v"),
            extra_draw=lambda cx, cy, tg: draw_chevron_down(canvas, cx, cy, tg),
        )
    )

    traffic_cx = (_clock_edge_x(seek_cy, "right") + 520.0) / 2.0
    app.make_oem_poly_button(
        OemButtonSpec(
            points=[
                520.0,
                342.0,
                520.0,
                372.0,
                *ellipse_arc_points(
                    _CLK_CX,
                    _CLK_CY,
                    88.0,
                    45.0,
                    y_start=372.0,
                    y_end=342.0,
                    side="right",
                    steps=6,
                ),
            ],
            tag="aud_2b",
            label="",
            hint="TRAFFIC / AUDIO INFO (key 0x2b -> 0x102e)  |  swm 101 0x200 0x2b 0",
            text_pos=(traffic_cx, seek_cy),
            on_press=lambda: app.start_center_hold(0x2B, "TRAFFIC"),
            extra_draw=lambda cx, cy, tg: draw_wave_icon(canvas, cx, cy, tg),
        )
    )

    prog_cx = (_clock_edge_x(track_cy, "right") + 520.0) / 2.0
    app.make_oem_poly_button(
        OemButtonSpec(
            points=[
                520.0,
                376.0,
                520.0,
                406.0,
                *ellipse_arc_points(
                    _CLK_CX,
                    _CLK_CY,
                    88.0,
                    45.0,
                    y_start=406.0,
                    y_end=376.0,
                    side="right",
                    steps=6,
                ),
            ],
            tag="aud_23",
            label="PROG\nAUTO.P",
            hint="PROG / AUTO.P (key 0x23 -> 0x1027)  |  swm 101 0x200 0x23 0",
            font_size=8,
            text_pos=(prog_cx, track_cy),
            on_press=lambda: app.start_center_hold(0x23, "AUTO.P"),
        )
    )


def _build_analog_clock(app: PanelState) -> Callable[[], None]:
    canvas = app.require_canvas()
    rx_c, ry_c = 82.0, 40.0
    canvas.create_oval(
        _CLK_CX - rx_c - 3,
        _CLK_CY - ry_c - 3,
        _CLK_CX + rx_c + 3,
        _CLK_CY + ry_c + 3,
        fill="#0d0e11",
        outline="#32363e",
        width=1.2,
    )
    canvas.create_oval(
        _CLK_CX - rx_c,
        _CLK_CY - ry_c,
        _CLK_CX + rx_c,
        _CLK_CY + ry_c,
        fill="#9aa0aa",
        outline="#e5e7eb",
        width=1.8,
    )
    canvas.create_oval(
        _CLK_CX - rx_c + 4,
        _CLK_CY - ry_c + 3.5,
        _CLK_CX + rx_c - 4,
        _CLK_CY + ry_c - 3.5,
        fill="#222428",
        outline="#4a4f59",
        width=1.5,
    )
    canvas.create_oval(
        _CLK_CX - rx_c + 18,
        _CLK_CY - ry_c + 12,
        _CLK_CX + rx_c - 18,
        _CLK_CY + ry_c - 12,
        fill="#2a2c31",
        outline="#3e424a",
        width=1.0,
    )
    for h in range(12):
        ang = math.radians(h * 30.0 - 90.0)
        ca, sa = math.cos(ang), math.sin(ang)
        if h == 0:
            for dx in (-2.0, 2.0):
                canvas.create_line(
                    _CLK_CX + dx,
                    _CLK_CY - ry_c + 5.5,
                    _CLK_CX + dx,
                    _CLK_CY - ry_c + 12.5,
                    fill="#d1d5db",
                    width=1.4,
                )
        else:
            r_in = 0.72 if h in (3, 6, 9) else 0.78
            r_out = 0.91
            canvas.create_line(
                _CLK_CX + (rx_c - 5) * r_in * ca,
                _CLK_CY + (ry_c - 4) * r_in * sa,
                _CLK_CX + (rx_c - 5) * r_out * ca,
                _CLK_CY + (ry_c - 4) * r_out * sa,
                fill="#cbd5e1",
                width=1.7 if h in (3, 6, 9) else 1.2,
            )
    canvas.create_arc(
        _CLK_CX - rx_c + 9,
        _CLK_CY - ry_c + 6,
        _CLK_CX + rx_c - 9,
        _CLK_CY + ry_c - 6,
        start=115,
        extent=55,
        style="arc",
        outline="#606774",
        width=1.2,
    )
    clk_hour_hand = canvas.create_polygon(
        watch_hand_polygon(
            _CLK_CX,
            _CLK_CY,
            math.radians(-150),
            length_x=32.0,
            length_y=19.0,
            tail=6.0,
            half_w=2.4,
        ),
        fill="#d8dde6",
        outline="#111827",
        width=0.8,
    )
    clk_min_hand = canvas.create_polygon(
        watch_hand_polygon(
            _CLK_CX,
            _CLK_CY,
            math.radians(120),
            length_x=47.0,
            length_y=27.0,
            tail=7.5,
            half_w=1.8,
        ),
        fill="#f1f5f9",
        outline="#111827",
        width=0.8,
    )
    canvas.create_oval(
        _CLK_CX - 3.6,
        _CLK_CY - 3.6,
        _CLK_CX + 3.6,
        _CLK_CY + 3.6,
        fill="#dce1e9",
        outline="#475569",
        width=1.0,
    )

    last_clock_bucket = [-1]

    def update_analog_clock() -> None:
        now = time.localtime()
        bucket = now.tm_hour * 360 + now.tm_min * 6 + (now.tm_sec // 10)
        if bucket != last_clock_bucket[0]:
            last_clock_bucket[0] = bucket
            m_frac = now.tm_min + now.tm_sec / 60.0
            h_frac = (now.tm_hour % 12) + m_frac / 60.0
            h_ang = math.radians(h_frac * 30.0 - 90.0)
            m_ang = math.radians(m_frac * 6.0 - 90.0)
            canvas.coords(
                clk_hour_hand,
                *watch_hand_polygon(
                    _CLK_CX,
                    _CLK_CY,
                    h_ang,
                    length_x=32.0,
                    length_y=19.0,
                    tail=6.0,
                    half_w=2.4,
                ),
            )
            canvas.coords(
                clk_min_hand,
                *watch_hand_polygon(
                    _CLK_CX,
                    _CLK_CY,
                    m_ang,
                    length_x=47.0,
                    length_y=27.0,
                    tail=7.5,
                    half_w=1.8,
                ),
            )
        app.root.after(2000, update_analog_clock)

    return update_analog_clock


def _bind_blue_knob_cap(
    app: PanelState, cap: int, push_tag: str, spec: _BlueKnobSpec
) -> None:
    canvas = app.require_canvas()
    sb: list[HoldSession | None] = [None]
    cap_hov = [False]

    def norm() -> None:
        cap_hov[0] = False
        canvas.itemconfigure(cap, fill="#1c1e23", outline="#484e5a")

    def prs(_e: tk.Event) -> None:
        app.reset_active_visual()
        cap_hov[0] = False
        canvas.itemconfigure(
            cap, fill=PAL_OEM_KEY_PRESS, outline=PAL_OEM_KEY_PRESS_EDGE
        )
        app.set_hint(f"ACTIVE: {spec.push_hint}", PAL_LEGEND_AMBER)
        if spec.on_push_press is not None:
            sb[0] = spec.on_push_press()
            app.active_visual_reset = norm
        elif spec.on_push_click is not None:
            spec.on_push_click()

    def rel(_e: tk.Event) -> None:
        if sb[0] is not None:
            app.end_native_hold(sb[0])
            sb[0] = None
        norm()
        if app.active_visual_reset == norm:
            app.active_visual_reset = None

    def on_enter(_e: tk.Event) -> None:
        app.set_hint(spec.push_hint)
        if sb[0] is None and not cap_hov[0]:
            cap_hov[0] = True
            canvas.itemconfigure(cap, fill="#262932")

    canvas.tag_bind(push_tag, "<Enter>", on_enter)
    canvas.tag_bind(
        push_tag,
        "<Leave>",
        lambda _e: (app.clear_hint(), norm()) if sb[0] is None else None,
    )
    canvas.tag_bind(push_tag, "<ButtonPress-1>", prs)
    canvas.tag_bind(push_tag, "<ButtonRelease-1>", rel)


def _build_blue_lit_knob(app: PanelState, spec: _BlueKnobSpec) -> None:
    canvas = app.require_canvas()
    cx, cy = spec.cx, spec.cy
    r_ring = 30.0
    r_cap = 21.0
    ring_tag = f"knob_outer_{spec.enc_code}"
    push_tag = f"knob_push_{spec.enc_code}"

    canvas.create_oval(
        cx - r_ring - 2,
        cy - r_ring - 2,
        cx + r_ring + 2,
        cy + r_ring + 2,
        fill="#0b0d12",
        outline="#383e4a",
        width=1.2,
        tags=ring_tag,
    )
    kb_bloom = canvas.create_oval(
        cx - 27.5,
        cy - 27.5,
        cx + 27.5,
        cy + 27.5,
        fill="",
        outline=PAL_BLUE_BLOOM,
        width=7.0,
        tags=ring_tag,
    )
    kb_mid = canvas.create_oval(
        cx - 27.0,
        cy - 27.0,
        cx + 27.0,
        cy + 27.0,
        fill="",
        outline=PAL_BLUE_MID,
        width=3.8,
        tags=ring_tag,
    )
    kb_core = canvas.create_oval(
        cx - 27.0,
        cy - 27.0,
        cx + 27.0,
        cy + 27.0,
        fill="",
        outline=PAL_BLUE_CORE,
        width=1.4,
        tags=ring_tag,
    )
    app.blue_halo_items.extend(
        [
            (kb_bloom, PAL_BLUE_BLOOM, PAL_BLUE_OFF_OUTER),
            (kb_mid, PAL_BLUE_MID, PAL_BLUE_OFF_OUTER),
            (kb_core, PAL_BLUE_CORE, PAL_BLUE_OFF_CORE),
        ]
    )

    def on_ring_click(e: tk.Event) -> None:
        cw = e.x >= cx
        app.send_rotary_tick(
            spec.enc_code,
            cw=cw,
            steps=1,
            label=f"{spec.knob_name} {'+' if cw else '-'}",
        )

    canvas.tag_bind(ring_tag, "<ButtonPress-1>", on_ring_click)
    canvas.tag_bind(
        ring_tag,
        "<Enter>",
        lambda _e: app.set_hint(
            f"{spec.knob_name} Rotary (enc {spec.enc_code})  |  "
            f"Scroll or click L/R ring  |  swm 107 <dir> {spec.enc_code} 1"
        ),
    )
    canvas.tag_bind(ring_tag, "<Leave>", lambda _e: app.clear_hint())

    canvas.create_oval(
        cx - r_cap - 1,
        cy - r_cap,
        cx + r_cap + 2,
        cy + r_cap + 3,
        fill="#06070a",
        outline="",
    )
    cap = canvas.create_oval(
        cx - r_cap,
        cy - r_cap,
        cx + r_cap,
        cy + r_cap,
        fill="#1c1e23",
        outline="#484e5a",
        width=1.6,
        tags=push_tag,
    )
    canvas.create_oval(
        cx - r_cap + 4,
        cy - r_cap + 4,
        cx + r_cap - 4,
        cy + r_cap - 4,
        fill="#17191e",
        outline="#2d323b",
        width=1.0,
        tags=push_tag,
    )
    canvas.create_arc(
        cx - r_cap + 3,
        cy - r_cap + 3,
        cx + r_cap - 3,
        cy + r_cap - 3,
        start=40,
        extent=100,
        style="arc",
        outline="#474e5c",
        width=1.2,
        tags=push_tag,
    )
    _bind_blue_knob_cap(app, cap, push_tag, spec)


def _bind_preset_button(  # noqa: PLR0913
    app: PanelState,
    *,
    oval_id: int,
    text_id: int,
    key_no: int,
    num: int,
    tag: str,
    hint: str,
) -> None:
    canvas = app.require_canvas()
    sb: list[HoldSession | None] = [None]
    hov_flag = [False]

    def norm() -> None:
        hov_flag[0] = False
        canvas.itemconfigure(oval_id, fill="#14161b", outline="#3c404a")
        canvas.itemconfigure(text_id, fill=PAL_LEGEND_WHITE)

    def prs(_e: tk.Event) -> None:
        app.reset_active_visual()
        hov_flag[0] = False
        canvas.itemconfigure(
            oval_id, fill=PAL_OEM_KEY_PRESS, outline=PAL_OEM_KEY_PRESS_EDGE
        )
        canvas.itemconfigure(text_id, fill=PAL_LEGEND_AMBER)
        app.set_hint(f"ACTIVE: {hint}", PAL_LEGEND_AMBER)
        sb[0] = app.start_center_hold(key_no, f"PRE {num}")
        app.active_visual_reset = norm

    def rel(_e: tk.Event) -> None:
        if sb[0] is not None:
            app.end_native_hold(sb[0])
            sb[0] = None
        norm()
        if app.active_visual_reset == norm:
            app.active_visual_reset = None

    def on_enter(_e: tk.Event) -> None:
        app.set_hint(hint)
        if sb[0] is None and not hov_flag[0]:
            hov_flag[0] = True
            canvas.itemconfigure(oval_id, fill=PAL_OEM_KEY_HOVER)

    canvas.tag_bind(tag, "<Enter>", on_enter)
    canvas.tag_bind(
        tag,
        "<Leave>",
        lambda _e: (app.clear_hint(), norm()) if sb[0] is None else None,
    )
    canvas.tag_bind(tag, "<ButtonPress-1>", prs)
    canvas.tag_bind(tag, "<ButtonRelease-1>", rel)


def _build_presets_and_cd_slot(app: PanelState) -> None:
    canvas = app.require_canvas()
    preset_xs = [118.0, 174.0, 230.0, 510.0, 566.0, 622.0]
    preset_y = 434.0
    preset_r = 12.5
    for idx, px in enumerate(preset_xs):
        key_no = 0x04 + idx
        p_tag = f"pre_{key_no:02x}"
        p_hint = (
            f"PRESET {idx + 1} (key 0x{key_no:02x} -> 0x{0x1007 + idx:04x})  |  "
            f"swm 101 0x200 0x{key_no:02x} 0"
        )
        canvas.create_oval(
            px - preset_r - 2.5,
            preset_y - preset_r - 2.5,
            px + preset_r + 2.5,
            preset_y + preset_r + 2.5,
            fill="#282a2e",
            outline="#6e7178",
            width=1.1,
        )
        p_oval = canvas.create_oval(
            px - preset_r,
            preset_y - preset_r,
            px + preset_r,
            preset_y + preset_r,
            fill="#14161b",
            outline="#3c404a",
            width=1.2,
            tags=p_tag,
        )
        p_txt = canvas.create_text(
            px,
            preset_y + 0.5,
            text=str(idx + 1),
            fill=PAL_LEGEND_WHITE,
            font=(app.ui_font, 10, "bold"),
            tags=p_tag,
        )
        _bind_preset_button(
            app,
            oval_id=p_oval,
            text_id=p_txt,
            key_no=key_no,
            num=idx + 1,
            tag=p_tag,
            hint=p_hint,
        )

    canvas.create_polygon(
        rounded_rect_points(104, 455, 636, 478, 7),
        fill="#0c0d10",
        outline="#73767d",
        width=1.3,
    )
    canvas.create_rectangle(
        166, 464, 622, 469, fill="#030406", outline="#23262d", width=1
    )
    for lx1, lx2 in ((170, 206), (534, 570)):
        glow = canvas.create_rectangle(
            lx1 - 2, 463, lx2 + 2, 470, fill=PAL_CD_LED_GLOW, outline=""
        )
        bar = canvas.create_rectangle(
            lx1, 464.5, lx2, 468.5, fill=PAL_CD_LED_ON, outline=""
        )
        app.cd_led_items.append((glow, PAL_CD_LED_GLOW, "#171c24"))
        app.cd_led_items.append((bar, PAL_CD_LED_ON, PAL_CD_LED_OFF))

    app.make_oem_poly_button(
        OemButtonSpec(
            points=rounded_rect_points(110, 459, 156, 474, 4),
            tag="cd_eject",
            label="",
            hint=(
                "CD / DVD Eject  |  Direct mechanism signal "
                "(GMGR_SGNL EJECT, no swm push code)"
            ),
            on_click=lambda: app.append_log(
                "[DISC] Eject switch is direct mechanism GPIO (not swm center-switch)"
            ),
            extra_draw=lambda cx, cy, tg: draw_eject_icon(canvas, cx, cy, tg),
        )
    )


def build_zone_audio(app: PanelState) -> Callable[[], None]:
    _build_gunmetal_backdrop_and_wave(app)
    _build_audio_curved_buttons(app)
    update_clock = _build_analog_clock(app)
    _build_blue_lit_knob(
        app,
        _BlueKnobSpec(
            cx=TUNE_KNOB_CENTER[0],
            cy=TUNE_KNOB_CENTER[1],
            enc_code=2,
            knob_name="TUNE/FOLDER",
            push_hint=(
                "PUSH SOUND / AUDIO (key 0x31 -> 0x1020)  |  "
                "swm 101 0x200 0x31 0  |  Scroll for TUNE"
            ),
            on_push_press=lambda: app.start_center_hold(0x31, "SOUND"),
        ),
    )
    _build_blue_lit_knob(
        app,
        _BlueKnobSpec(
            cx=VOL_KNOB_CENTER[0],
            cy=VOL_KNOB_CENTER[1],
            enc_code=1,
            knob_name="VOL",
            push_hint=(
                "PUSH ON-OFF / PUSHAUDIO  |  swm 101 0x100 0 0  |  Scroll for VOL"
            ),
            on_push_click=lambda: app.send_line(cmd_audio_power(0), label="PWR/AUDIO"),
        ),
    )
    _build_presets_and_cd_slot(app)
    return update_clock
