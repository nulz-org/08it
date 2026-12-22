"""Zone C4: dual-zone climate control (HVAC) pod, rotating knob indicators, and wheel dispatch."""

from __future__ import annotations

from dataclasses import dataclass
import math
from typing import TYPE_CHECKING

from tools._bench_control_panel.geometry import (
    PAL_LEGEND_AMBER,
    PAL_LEGEND_WHITE,
    PAL_OEM_KEY_PRESS,
    PAL_OEM_KEY_PRESS_EDGE,
    rounded_rect_points,
)
from tools._bench_control_panel.gui_state import OemButtonSpec, PanelState
from tools._bench_control_panel.icons import (
    draw_fan_icon,
    draw_front_defrost,
    draw_rear_defrost,
    draw_recirc_fresh,
)
from tools._bench_control_panel.protocol import (
    DIAL_CENTER,
    HVAC_LH_KNOB_CENTER,
    HVAC_RH_KNOB_CENTER,
)

if TYPE_CHECKING:
    from collections.abc import Callable
    import tkinter as tk


@dataclass(frozen=True)
class _HvacKnobSpec:
    cx: float
    cy: float
    enc_code: int
    side_lbl: str
    push_title: str
    pill: bool


def _build_hvac_temp_knob(app: PanelState, spec: _HvacKnobSpec) -> None:
    canvas = app.require_canvas()
    cx, cy = spec.cx, spec.cy
    r_arc = 31.0
    r_cap = 20.5
    ring_tag = f"knob_outer_{spec.enc_code}"
    push_tag = f"knob_push_{spec.enc_code}"

    canvas.create_arc(
        cx - r_arc,
        cy - r_arc,
        cx + r_arc,
        cy + r_arc,
        start=94,
        extent=98,
        style="arc",
        outline="#2563eb",
        width=4.0,
        tags=ring_tag,
    )
    canvas.create_arc(
        cx - r_arc,
        cy - r_arc,
        cx + r_arc,
        cy + r_arc,
        start=98,
        extent=88,
        style="arc",
        outline="#38bdf8",
        width=1.8,
        tags=ring_tag,
    )
    red_cols = ("#f87171", "#ef4444", "#ef4444", "#dc2626", "#dc2626", "#b91c1c")
    for i, col in enumerate(red_cols):
        canvas.create_arc(
            cx - r_arc,
            cy - r_arc,
            cx + r_arc,
            cy + r_arc,
            start=86 - i * 16,
            extent=-12,
            style="arc",
            outline=col,
            width=4.0,
            tags=ring_tag,
        )
    canvas.create_oval(
        cx - r_arc,
        cy - r_arc,
        cx + r_arc,
        cy + r_arc,
        fill="",
        outline="#272b34",
        width=1.0,
        tags=ring_tag,
    )

    canvas.tag_bind(
        ring_tag,
        "<ButtonPress-1>",
        lambda e: app.send_rotary_tick(
            spec.enc_code,
            cw=e.x >= cx,
            steps=1,
            label=f"TEMP {spec.side_lbl} {'+' if e.x >= cx else '-'}",
        ),
    )
    canvas.tag_bind(
        ring_tag,
        "<Enter>",
        lambda _e: app.set_hint(
            f"HVAC Temp {spec.side_lbl} (enc {spec.enc_code})  |  "
            f"Scroll or click L/R arc  |  swm 107 <dir> {spec.enc_code} 1"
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
        fill="#1c1f25",
        outline="#484e5a",
        width=1.5,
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

    lx = cx + 40.0 if spec.side_lbl == "LH" else cx - 40.0
    canvas.create_text(
        lx,
        cy + 16,
        text="PUSH",
        fill="#cbd5e1",
        font=(app.ui_font, 7, "bold"),
        tags=push_tag,
    )
    if spec.pill:
        canvas.create_polygon(
            rounded_rect_points(lx - 17, cy + 22, lx + 17, cy + 33, 5),
            fill="#e2e8f0",
            outline="",
            tags=push_tag,
        )
        canvas.create_text(
            lx,
            cy + 27.5,
            text=spec.push_title,
            fill="#111827",
            font=(app.ui_font, 6, "bold"),
            tags=push_tag,
        )
    else:
        canvas.create_text(
            lx,
            cy + 28,
            text=spec.push_title,
            fill=PAL_LEGEND_WHITE,
            font=(app.ui_font, 9, "bold"),
            tags=push_tag,
        )

    def on_push(_e: tk.Event) -> None:
        key_state = "clean" if spec.pill else "auto"
        app.hvac_led_state[key_state] = not app.hvac_led_state[key_state]
        canvas.itemconfigure(
            cap, fill=PAL_OEM_KEY_PRESS, outline=PAL_OEM_KEY_PRESS_EDGE
        )
        app.append_log(
            f"[HVAC] PUSH {spec.push_title} "
            f"(AC-amp M-CAN switch; rotate knob for swm 107 <dir> {spec.enc_code} 1)"
        )

    def on_rel(_e: tk.Event) -> None:
        canvas.itemconfigure(cap, fill="#1c1f25", outline="#484e5a")

    canvas.tag_bind(
        push_tag,
        "<Enter>",
        lambda _e: app.set_hint(
            f"HVAC PUSH {spec.push_title}  |  "
            f"Scroll knob for Temp {spec.side_lbl} (swm 107 <dir> {spec.enc_code} 1)"
        ),
    )
    canvas.tag_bind(push_tag, "<Leave>", lambda _e: app.clear_hint())
    canvas.tag_bind(push_tag, "<ButtonPress-1>", on_push)
    canvas.tag_bind(push_tag, "<ButtonRelease-1>", on_rel)


def _build_hvac_matrix(app: PanelState) -> None:
    canvas = app.require_canvas()

    def toggle_recirc() -> None:
        app.hvac_led_state["recirc"] = not app.hvac_led_state["recirc"]
        if len(app.recirc_led_ids) == 2:
            canvas.itemconfigure(
                app.recirc_led_ids[0],
                fill=PAL_LEGEND_AMBER if app.hvac_led_state["recirc"] else "#334155",
            )
            canvas.itemconfigure(
                app.recirc_led_ids[1],
                fill="#334155" if app.hvac_led_state["recirc"] else PAL_LEGEND_AMBER,
            )
        mode_str = "RECIRC" if app.hvac_led_state["recirc"] else "FRESH"
        app.append_log(
            f"[HVAC] Air intake {mode_str} (AC-amp M-CAN switch, no swm push code)"
        )

    hvac_matrix: list[
        tuple[
            int,
            int,
            str,
            str,
            str,
            Callable[[], None],
            Callable[[float, float, str], list[int]] | None,
        ]
    ] = [
        (
            0,
            0,
            "hvac_mode",
            "MODE",
            "HVAC MODE (AC-amp M-CAN switch, no swm push code)",
            lambda: app.append_log(
                "[HVAC] MODE (AC-amp M-CAN switch, no swm push code)"
            ),
            None,
        ),
        (
            0,
            1,
            "hvac_recirc",
            "",
            "HVAC Recirc / Fresh Air (AC-amp M-CAN switch)",
            toggle_recirc,
            lambda cx, cy, tg: draw_recirc_fresh(
                canvas, cx, cy, tg, app.recirc_led_ids
            ),
        ),
        (
            1,
            0,
            "hvac_fan_up",
            "",
            "HVAC Fan +1 (enc 7 CW)  |  swm 107 0 7 1",
            lambda: app.send_rotary_tick(7, cw=True, steps=1, label="FAN +"),
            lambda cx, cy, tg: draw_fan_icon(canvas, cx, cy, tg, plus=True),
        ),
        (
            1,
            1,
            "hvac_fan_dn",
            "",
            "HVAC Fan -1 (enc 7 CCW)  |  swm 107 1 7 1",
            lambda: app.send_rotary_tick(7, cw=False, steps=1, label="FAN -"),
            lambda cx, cy, tg: draw_fan_icon(canvas, cx, cy, tg, plus=False),
        ),
        (
            2,
            0,
            "hvac_fdef",
            "",
            "HVAC Front Defrost (AC-amp M-CAN switch, no swm push code)",
            lambda: app.append_log(
                "[HVAC] Front Defrost (AC-amp M-CAN switch, no swm push code)"
            ),
            lambda cx, cy, tg: draw_front_defrost(canvas, cx, cy, tg),
        ),
        (
            2,
            1,
            "hvac_rdef",
            "",
            "HVAC Rear Defogger (AC-amp M-CAN switch, no swm push code)",
            lambda: app.append_log(
                "[HVAC] Rear Defogger (AC-amp M-CAN switch, no swm push code)"
            ),
            lambda cx, cy, tg: draw_rear_defrost(canvas, cx, cy, tg),
        ),
        (
            3,
            0,
            "hvac_ac",
            "A/C",
            "HVAC A/C (AC-amp M-CAN switch, no swm push code)",
            lambda: app.append_log(
                "[HVAC] A/C (AC-amp M-CAN switch, no swm push code)"
            ),
            None,
        ),
        (
            3,
            1,
            "hvac_off",
            "OFF",
            "HVAC OFF (AC-amp M-CAN switch, no swm push code)",
            lambda: app.append_log(
                "[HVAC] OFF (AC-amp M-CAN switch, no swm push code)"
            ),
            None,
        ),
    ]
    for col, row, tag, lbl, hint, click_fn, extra in hvac_matrix:
        hx1 = 224 + col * 74
        hy1 = 496 + row * 37
        app.make_oem_poly_button(
            OemButtonSpec(
                points=rounded_rect_points(hx1, hy1, hx1 + 70, hy1 + 33, 5),
                tag=tag,
                label=lbl,
                hint=hint,
                font_size=10,
                fill_norm="#191c22",
                outline_norm="#323742",
                on_click=click_fn,
                extra_draw=extra,
            )
        )


def _build_knob_indicators_and_wheel(
    app: PanelState, on_menu_dial_click: Callable[[tk.Event], None]
) -> None:
    canvas = app.require_canvas()
    dcx, dcy = DIAL_CENTER

    for i in range(24):
        a = math.radians(i * 15.0)
        canvas.create_line(
            dcx + 58.5 * math.cos(a),
            dcy + 58.5 * math.sin(a),
            dcx + 63.8 * math.cos(a),
            dcy + 63.8 * math.sin(a),
            fill="#525b6b",
            width=1.0,
            tags="knob_ring_0",
        )
    dial_marker_id = canvas.create_line(
        dcx + 58.0,
        dcy,
        dcx + 64.2,
        dcy,
        fill=PAL_LEGEND_AMBER,
        width=2.2,
        tags="knob_ring_0",
    )
    app.dial_marker_id = dial_marker_id
    app.knob_indicator_ids[0].append(dial_marker_id)
    canvas.tag_bind("knob_ring_0", "<ButtonPress-1>", on_menu_dial_click)

    for code, (cx, cy, r_pip) in app.knob_pip_geom.items():
        a = math.radians(-90.0)
        px = cx + r_pip * math.cos(a)
        py = cy + r_pip * math.sin(a)
        pip = canvas.create_oval(
            px - 2.0,
            py - 2.0,
            px + 2.0,
            py + 2.0,
            fill="#94a3b8",
            outline="",
            tags=f"knob_push_{code}",
        )
        app.knob_indicator_ids[code].append(pip)

    canvas.bind("<MouseWheel>", lambda e: app.dispatch_wheel(e.x, e.y, cw=e.delta > 0))
    canvas.bind("<Button-4>", lambda e: app.dispatch_wheel(e.x, e.y, cw=True))
    canvas.bind("<Button-5>", lambda e: app.dispatch_wheel(e.x, e.y, cw=False))


def build_zone_hvac(
    app: PanelState, on_menu_dial_click: Callable[[tk.Event], None]
) -> None:
    canvas = app.require_canvas()
    canvas.create_polygon(
        rounded_rect_points(104, 488, 636, 574, 42, steps=8),
        fill="#0e1014",
        outline="#6e7178",
        width=1.6,
    )
    canvas.create_polygon(
        rounded_rect_points(108, 491, 632, 571, 39, steps=8),
        fill="#15171c",
        outline="#2b2f38",
        width=1.0,
    )
    _build_hvac_temp_knob(
        app,
        _HvacKnobSpec(
            cx=HVAC_LH_KNOB_CENTER[0],
            cy=HVAC_LH_KNOB_CENTER[1],
            enc_code=5,
            side_lbl="LH",
            push_title="CLEAN",
            pill=True,
        ),
    )
    _build_hvac_temp_knob(
        app,
        _HvacKnobSpec(
            cx=HVAC_RH_KNOB_CENTER[0],
            cy=HVAC_RH_KNOB_CENTER[1],
            enc_code=6,
            side_lbl="RH",
            push_title="AUTO",
            pill=False,
        ),
    )
    _build_hvac_matrix(app)
    _build_knob_indicators_and_wheel(app, on_menu_dial_click)
