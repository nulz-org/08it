"""Zone B: V36 Multifunction Switch (IT-Commander) silver fascia, dial, D-pad, and keys."""

from __future__ import annotations

import math
from typing import TYPE_CHECKING

from tools._bench_control_panel.geometry import (
    PAL_BLUE_BLOOM,
    PAL_BLUE_CORE,
    PAL_BLUE_MID,
    PAL_BLUE_OFF_CORE,
    PAL_BLUE_OFF_OUTER,
    PAL_HAZARD_OFF,
    PAL_HAZARD_ON,
    PAL_LEGEND_AMBER,
    PAL_LEGEND_WHITE,
    PAL_OEM_KEY_HOVER,
    PAL_OEM_KEY_PRESS,
    PAL_OEM_KEY_PRESS_EDGE,
    PAL_SILVER_BASE,
    PAL_SILVER_CAVITY,
    PAL_SILVER_DARK,
    PAL_SILVER_LIGHT,
    circle_arc_points,
    mfs_outer_housing_polygon,
    rounded_rect_points,
)
from tools._bench_control_panel.gui_state import OemButtonSpec, PanelState
from tools._bench_control_panel.icons import (
    draw_camera_box,
    draw_hazard_triangles,
    draw_headset_icon,
)
from tools._bench_control_panel.protocol import (
    CANVAS_WIDTH,
    DIAL_CENTER,
    HoldSession,
)

if TYPE_CHECKING:
    from collections.abc import Callable
    import tkinter as tk

_MFS_ROWS = [(136.0, 175.0), (179.0, 218.0), (222.0, 261.0)]


def _left_outer_x(y: float) -> float:
    return 100.0 - 10.0 * ((y - 136.0) / 125.0)


def _left_mid_x(y: float) -> float:
    return 168.0 - 10.0 * ((y - 136.0) / 125.0)


def _build_mfs_housing_and_side_keys(app: PanelState) -> None:
    canvas = app.require_canvas()
    dcx, dcy = DIAL_CENTER
    housing_pts = mfs_outer_housing_polygon()
    canvas.create_polygon(
        [v + (2 if i % 2 == 0 else 4) for i, v in enumerate(housing_pts)],
        smooth=False,
        fill="#040507",
        outline="",
    )
    canvas.create_polygon(
        housing_pts,
        smooth=False,
        fill=PAL_SILVER_BASE,
        outline=PAL_SILVER_LIGHT,
        width=1.8,
    )
    canvas.create_line(108, 130, 290, 130, fill="#cfd5dd", width=1.2)
    canvas.create_line(450, 130, 632, 130, fill="#cfd5dd", width=1.2)
    canvas.create_line(102, 309, 224, 309, fill=PAL_SILVER_DARK, width=1.5)
    canvas.create_line(516, 309, 638, 309, fill=PAL_SILVER_DARK, width=1.5)

    left_well = [
        98,
        134,
        323,
        134,
        *circle_arc_points(dcx, dcy, 85.0, 134.0, 263.0, side="left", steps=10),
        88,
        263,
    ]
    canvas.create_polygon(
        left_well, fill=PAL_SILVER_CAVITY, outline="#5b6068", width=1.2
    )
    right_well = [
        642,
        134,
        417,
        134,
        *circle_arc_points(dcx, dcy, 85.0, 134.0, 263.0, side="right", steps=10),
        652,
        263,
    ]
    canvas.create_polygon(
        right_well, fill=PAL_SILVER_CAVITY, outline="#5b6068", width=1.2
    )

    left_outer_specs: list[
        tuple[
            int,
            int,
            str,
            str,
            int,
            tuple[float, float],
            Callable[[float, float, str], list[int]] | None,
        ]
    ] = [
        (
            0,
            0x41,
            "OPER",
            "OPERATOR (key 0x41 -> 0x1057)  |  swm 101 0x200 0x41 0",
            8,
            (0.0, 9.5),
            lambda cx, cy, tg: draw_headset_icon(canvas, cx, cy, tg),
        ),
        (
            1,
            0x32,
            "STATUS",
            "STATUS (key 0x32 -> 0x1035)  |  swm 101 0x200 0x32 0",
            9,
            (0.0, 0.0),
            None,
        ),
        (
            2,
            0x21,
            "TV\nAUX",
            "TV / AUX (key 0x21 -> 0x1025)  |  swm 101 0x200 0x21 0",
            9,
            (0.0, 0.0),
            None,
        ),
    ]
    for row, key_no, lbl, hint, fs, toff, extra in left_outer_specs:
        y1, y2 = _MFS_ROWS[row]
        cy_mid = (y1 + y2) / 2.0
        cx_mid = (_left_outer_x(cy_mid) + _left_mid_x(cy_mid) - 1.8) / 2.0
        pts = [
            _left_outer_x(y1),
            y1,
            _left_mid_x(y1) - 1.8,
            y1,
            _left_mid_x(y2) - 1.8,
            y2,
            _left_outer_x(y2),
            y2,
        ]
        clean_lbl = lbl.replace("\n", "/")
        app.make_oem_poly_button(
            OemButtonSpec(
                points=pts,
                tag=f"mfs_k_{key_no:02x}",
                label=lbl,
                hint=hint,
                font_size=fs,
                text_pos=(cx_mid, cy_mid),
                text_offset=toff,
                on_press=lambda k=key_no, name=clean_lbl: app.start_center_hold(
                    k, name
                ),
                extra_draw=extra,
            )
        )

    left_inner_specs = [
        (
            0,
            0x33,
            "CARWINGS",
            "CARWINGS / MFD remap (key 0x33 -> 0x1036 / 0x105c)  |  swm 101 0x200 0x33 0",
            11,
        ),
        (1, 0x40, "INFO", "INFO (key 0x40 -> 0x1034)  |  swm 101 0x200 0x40 0", 11),
        (
            2,
            0x0A,
            "SETTING",
            "SETTING (key 0x0a -> 0x100d)  |  swm 101 0x200 0x0a 0",
            11,
        ),
    ]
    for row, key_no, lbl, hint, fs in left_inner_specs:
        y1, y2 = _MFS_ROWS[row]
        cy_mid = (y1 + y2) / 2.0
        x_l = _left_mid_x(cy_mid) + 1.8
        x_r = dcx - math.sqrt(max(0.0, 87.0 * 87.0 - (cy_mid - dcy) ** 2))
        arc = circle_arc_points(dcx, dcy, 87.0, y1, y2, side="left", steps=8)
        pts = [_left_mid_x(y1) + 1.8, y1, *arc, _left_mid_x(y2) + 1.8, y2]
        app.make_oem_poly_button(
            OemButtonSpec(
                points=pts,
                tag=f"mfs_k_{key_no:02x}",
                label=lbl,
                hint=hint,
                font_size=fs,
                text_pos=((x_l + x_r) / 2.0, cy_mid),
                on_press=lambda k=key_no, name=lbl: app.start_center_hold(k, name),
            )
        )

    right_inner_specs = [
        (0, 0x0B, "DEST", "DEST (key 0x0b -> 0x100e)  |  swm 101 0x200 0x0b 0", 11),
        (1, 0x0D, "ROUTE", "ROUTE (key 0x0d -> 0x1010)  |  swm 101 0x200 0x0d 0", 11),
        (
            2,
            0x0C,
            "MAP",
            "MAP / Current Pos (key 0x0c -> 0x100f)  |  swm 101 0x200 0x0c 0",
            11,
        ),
    ]
    for row, key_no, lbl, hint, fs in right_inner_specs:
        y1, y2 = _MFS_ROWS[row]
        cy_mid = (y1 + y2) / 2.0
        x_r = CANVAS_WIDTH - _left_mid_x(cy_mid) - 1.8
        x_l = dcx + math.sqrt(max(0.0, 87.0 * 87.0 - (cy_mid - dcy) ** 2))
        arc = circle_arc_points(dcx, dcy, 87.0, y2, y1, side="right", steps=8)
        pts = [
            CANVAS_WIDTH - _left_mid_x(y1) - 1.8,
            y1,
            CANVAS_WIDTH - _left_mid_x(y2) - 1.8,
            y2,
            *arc,
        ]
        app.make_oem_poly_button(
            OemButtonSpec(
                points=pts,
                tag=f"mfs_k_{key_no:02x}",
                label=lbl,
                hint=hint,
                font_size=fs,
                text_pos=((x_l + x_r) / 2.0, cy_mid),
                on_press=lambda k=key_no, name=lbl: app.start_center_hold(k, name),
            )
        )

    right_outer_specs: list[
        tuple[int, int, str, str, int, Callable[[float, float, str], list[int]] | None]
    ] = [
        (
            0,
            0x43,
            "CAMERA",
            "CAMERA (key 0x43 -> 0x106e)  |  swm 101 0x200 0x43 0",
            8,
            lambda cx, cy, tg: draw_camera_box(canvas, cx, cy, tg),
        ),
        (
            1,
            0x0E,
            "ZOOM -",
            "ZOOM OUT / WIDE (key 0x0e -> 0x1011)  |  swm 101 0x200 0x0e 0",
            9,
            None,
        ),
        (
            2,
            0x0F,
            "ZOOM +",
            "ZOOM IN / DETAIL (key 0x0f -> 0x1012)  |  swm 101 0x200 0x0f 0",
            9,
            None,
        ),
    ]
    for row, key_no, lbl, hint, fs, extra in right_outer_specs:
        y1, y2 = _MFS_ROWS[row]
        cy_mid = (y1 + y2) / 2.0
        cx_mid = (
            CANVAS_WIDTH
            - _left_mid_x(cy_mid)
            + 1.8
            + CANVAS_WIDTH
            - _left_outer_x(cy_mid)
        ) / 2.0
        pts = [
            CANVAS_WIDTH - _left_mid_x(y1) + 1.8,
            y1,
            CANVAS_WIDTH - _left_outer_x(y1),
            y1,
            CANVAS_WIDTH - _left_outer_x(y2),
            y2,
            CANVAS_WIDTH - _left_mid_x(y2) + 1.8,
            y2,
        ]
        app.make_oem_poly_button(
            OemButtonSpec(
                points=pts,
                tag=f"mfs_k_{key_no:02x}",
                label=lbl,
                hint=hint,
                font_size=fs,
                text_pos=(cx_mid, cy_mid),
                on_press=lambda k=key_no, name=lbl: app.start_center_hold(k, name),
                extra_draw=extra,
            )
        )


def _build_mfs_bottom_row(app: PanelState) -> None:
    canvas = app.require_canvas()
    bottom_buttons = [
        (
            rounded_rect_points(96, 270, 156, 305, 6),
            "mfs_k_1a",
            "DISC",
            "DISC (key 0x1a -> 0x101e)  |  swm 101 0x200 0x1a 0",
            10,
            0x1A,
            "DISC",
        ),
        (
            rounded_rect_points(159, 270, 223, 305, 6),
            "mfs_k_19",
            "FM·AM",
            "FM-AM (key 0x19 -> 0x101d)  |  swm 101 0x200 0x19 0",
            10,
            0x19,
            "FM-AM",
        ),
        (
            rounded_rect_points(236, 271, 294, 304, 10),
            "mfs_k_42",
            "GUIDE",
            "VOICE / GUIDE (key 0x42 -> 0x1033)  |  swm 101 0x200 0x42 0",
            9,
            0x42,
            "GUIDE",
        ),
        (
            rounded_rect_points(446, 271, 504, 304, 10),
            "mfs_back_01",
            "BACK",
            "BACK (key 0x01 -> 0x1003)  |  swm 101 0x200 0x01 0",
            9,
            0x01,
            "BACK",
        ),
    ]
    for pts, tag, lbl, hint, fs, key_no, hold_lbl in bottom_buttons:
        app.make_oem_poly_button(
            OemButtonSpec(
                points=pts,
                tag=tag,
                label=lbl,
                hint=hint,
                font_size=fs,
                on_press=lambda k=key_no, name=hold_lbl: app.start_center_hold(k, name),
            )
        )

    def toggle_hazard() -> None:
        app.hazard_blinking = not app.hazard_blinking
        state = "ON" if app.hazard_blinking else "OFF"
        app.append_log(
            f"[BCM] Hazard flasher visual {state} (hardwired to BCM, not 08IT swm)"
        )
        if app.hazard_blinking:
            app.tick_hazard_blink()
        else:
            col = PAL_HAZARD_ON if app.backlight_var.get() else PAL_HAZARD_OFF
            for tid in app.hazard_tri_ids:
                canvas.itemconfigure(tid, outline=col)

    app.make_oem_poly_button(
        OemButtonSpec(
            points=rounded_rect_points(517, 270, 644, 305, 7),
            tag="mfs_hazard",
            label="",
            hint=(
                "HAZARD Flasher  |  Hardwired to vehicle BCM "
                "(click to toggle visual indicator)"
            ),
            on_click=toggle_hazard,
            extra_draw=lambda cx, cy, tg: draw_hazard_triangles(
                canvas, cx, cy, tg, app.hazard_tri_ids
            ),
        )
    )


def _bind_dpad_wedge(  # noqa: PLR0913
    app: PanelState,
    *,
    wedge_id: int,
    icon_id: int,
    fill_norm: str,
    is_cardinal: bool,
    d_code: int,
    d_lbl: str,
) -> None:
    canvas = app.require_canvas()
    d_hint = f"8-Way D-Pad {d_lbl} (dir {d_code})  |  swm 101 0x202 {d_code} 0"
    sess_box: list[HoldSession | None] = [None]
    hov_flag = [False]

    def norm() -> None:
        hov_flag[0] = False
        canvas.itemconfigure(wedge_id, fill=fill_norm, outline="#0a0c0f")
        canvas.itemconfigure(
            icon_id, fill=PAL_LEGEND_WHITE if is_cardinal else "#e2e8f0"
        )

    def hov() -> None:
        app.set_hint(d_hint)
        if sess_box[0] is None and not hov_flag[0]:
            hov_flag[0] = True
            canvas.itemconfigure(wedge_id, fill=PAL_OEM_KEY_HOVER, outline="#475569")

    def prs(_e: tk.Event) -> None:
        app.reset_active_visual()
        hov_flag[0] = False
        canvas.itemconfigure(
            wedge_id, fill=PAL_OEM_KEY_PRESS, outline=PAL_OEM_KEY_PRESS_EDGE
        )
        canvas.itemconfigure(icon_id, fill=PAL_LEGEND_AMBER)
        app.set_hint(f"ACTIVE: {d_hint}", PAL_LEGEND_AMBER)
        sess_box[0] = app.start_dpad_hold(d_code, f"DPAD {d_lbl}")
        app.active_visual_reset = norm

    def rel(_e: tk.Event) -> None:
        if sess_box[0] is not None:
            app.end_native_hold(sess_box[0])
            sess_box[0] = None
        norm()
        if app.active_visual_reset == norm:
            app.active_visual_reset = None

    tag = f"dpad_{d_code}"
    canvas.tag_bind(tag, "<Enter>", lambda _e: hov())
    canvas.tag_bind(
        tag,
        "<Leave>",
        lambda _e: (app.clear_hint(), norm()) if sess_box[0] is None else None,
    )
    canvas.tag_bind(tag, "<ButtonPress-1>", prs)
    canvas.tag_bind(tag, "<ButtonRelease-1>", rel)


def _build_central_dial_and_dpad(app: PanelState) -> Callable[[tk.Event], None]:
    canvas = app.require_canvas()
    dcx, dcy = DIAL_CENTER
    r_bezel = 82.0
    r_chrome = 65.5
    r_dpad_out = 57.0
    r_enter = 21.5

    canvas.create_oval(
        dcx - r_bezel,
        dcy - r_bezel,
        dcx + r_bezel,
        dcy + r_bezel,
        fill="#7f858d",
        outline="#c2c8d0",
        width=1.8,
    )
    canvas.create_oval(
        dcx - r_bezel + 3,
        dcy - r_bezel + 3,
        dcx + r_bezel - 3,
        dcy + r_bezel - 3,
        fill="#161920",
        outline="#4a505a",
        width=1.4,
    )
    h_bloom = canvas.create_oval(
        dcx - 73.0,
        dcy - 73.0,
        dcx + 73.0,
        dcy + 73.0,
        fill="",
        outline=PAL_BLUE_BLOOM,
        width=7.5,
        tags="menu_dial_ring",
    )
    h_mid = canvas.create_oval(
        dcx - 72.5,
        dcy - 72.5,
        dcx + 72.5,
        dcy + 72.5,
        fill="",
        outline=PAL_BLUE_MID,
        width=4.2,
        tags="menu_dial_ring",
    )
    h_core = canvas.create_oval(
        dcx - 72.5,
        dcy - 72.5,
        dcx + 72.5,
        dcy + 72.5,
        fill="",
        outline=PAL_BLUE_CORE,
        width=1.6,
        tags="menu_dial_ring",
    )
    app.blue_halo_items.extend(
        [
            (h_bloom, PAL_BLUE_BLOOM, PAL_BLUE_OFF_OUTER),
            (h_mid, PAL_BLUE_MID, PAL_BLUE_OFF_OUTER),
            (h_core, PAL_BLUE_CORE, PAL_BLUE_OFF_CORE),
        ]
    )

    canvas.create_oval(
        dcx - r_chrome - 1.5,
        dcy - r_chrome - 1.5,
        dcx + r_chrome + 1.5,
        dcy + r_chrome + 1.5,
        fill="#1e222a",
        outline="#d1d8e0",
        width=2.2,
        tags="menu_dial_ring",
    )
    canvas.create_oval(
        dcx - r_chrome + 1.5,
        dcy - r_chrome + 1.5,
        dcx + r_chrome - 1.5,
        dcy + r_chrome - 1.5,
        fill="#1a1d23",
        outline="#475569",
        width=1.0,
        tags="menu_dial_ring",
    )

    def on_menu_dial_click(event: tk.Event) -> None:
        cw = event.x >= dcx
        app.send_rotary_tick(0, cw=cw, steps=1, label=f"DIAL {'+1' if cw else '-1'}")

    canvas.tag_bind("menu_dial_ring", "<ButtonPress-1>", on_menu_dial_click)
    canvas.tag_bind(
        "menu_dial_ring",
        "<Enter>",
        lambda _e: app.set_hint(
            "Menu Rotary Dial (enc 0)  |  Scroll wheel or click L/R ring  |  swm 107 <dir> 0 1"
        ),
    )
    canvas.tag_bind("menu_dial_ring", "<Leave>", lambda _e: app.clear_hint())

    dpad_specs = [
        (0, "UP", 65, 50),
        (1, "UR", 25, 40),
        (2, "RIGHT", -25, 50),
        (3, "DR", -65, 40),
        (4, "DOWN", -115, 50),
        (5, "DL", -155, 40),
        (6, "LEFT", 155, 50),
        (7, "UL", 115, 40),
    ]
    for d_code, d_lbl, start_deg, ext_deg in dpad_specs:
        tag = f"dpad_{d_code}"
        is_cardinal = d_code % 2 == 0
        fill_norm = "#1a1d23" if is_cardinal else "#15171c"
        wedge = canvas.create_arc(
            dcx - r_dpad_out,
            dcy - r_dpad_out,
            dcx + r_dpad_out,
            dcy + r_dpad_out,
            start=start_deg,
            extent=ext_deg,
            style="pieslice",
            fill=fill_norm,
            outline="#0a0c0f",
            width=2.2,
            tags=tag,
        )
        mid_rad = math.radians(start_deg + ext_deg / 2.0)
        if is_cardinal:
            perp = mid_rad + math.pi / 2.0
            tx, ty = dcx + 48.0 * math.cos(mid_rad), dcy - 48.0 * math.sin(mid_rad)
            bx, by = dcx + 39.5 * math.cos(mid_rad), dcy - 39.5 * math.sin(mid_rad)
            icon_id = canvas.create_polygon(
                tx,
                ty,
                bx + 4.6 * math.cos(perp),
                by - 4.6 * math.sin(perp),
                bx - 4.6 * math.cos(perp),
                by + 4.6 * math.sin(perp),
                fill=PAL_LEGEND_WHITE,
                outline="",
                tags=tag,
            )
        else:
            icon_id = canvas.create_line(
                dcx + 38.0 * math.cos(mid_rad),
                dcy - 38.0 * math.sin(mid_rad),
                dcx + 44.5 * math.cos(mid_rad),
                dcy - 44.5 * math.sin(mid_rad),
                fill="#e2e8f0",
                width=2.2,
                capstyle="round",
                tags=tag,
            )
        _bind_dpad_wedge(
            app,
            wedge_id=wedge,
            icon_id=icon_id,
            fill_norm=fill_norm,
            is_cardinal=is_cardinal,
            d_code=d_code,
            d_lbl=d_lbl,
        )

    _build_enter_dome(app, dcx, dcy, r_enter)
    return on_menu_dial_click


def _build_enter_dome(app: PanelState, dcx: float, dcy: float, r_enter: float) -> None:
    canvas = app.require_canvas()
    enter_tag = "mfs_enter_00"
    canvas.create_oval(
        dcx - r_enter - 2,
        dcy - r_enter - 2,
        dcx + r_enter + 2,
        dcy + r_enter + 2,
        fill="#08090c",
        outline="",
    )
    enter_oval = canvas.create_oval(
        dcx - r_enter,
        dcy - r_enter,
        dcx + r_enter,
        dcy + r_enter,
        fill="#1e222a",
        outline="#475060",
        width=1.8,
        tags=enter_tag,
    )
    canvas.create_arc(
        dcx - r_enter + 3,
        dcy - r_enter + 3,
        dcx + r_enter - 3,
        dcy + r_enter - 3,
        start=30,
        extent=120,
        style="arc",
        outline="#3c4352",
        width=1.2,
        tags=enter_tag,
    )
    enter_txt = canvas.create_text(
        dcx,
        dcy,
        text="ENTER",
        fill=PAL_LEGEND_WHITE,
        font=(app.ui_font, 8, "bold"),
        tags=enter_tag,
    )
    enter_sess: list[HoldSession | None] = [None]
    enter_hov = [False]

    def enter_norm() -> None:
        enter_hov[0] = False
        canvas.itemconfigure(enter_oval, fill="#1e222a", outline="#475060")
        canvas.itemconfigure(enter_txt, fill=PAL_LEGEND_WHITE)

    def enter_press(_e: tk.Event) -> None:
        app.reset_active_visual()
        enter_hov[0] = False
        canvas.itemconfigure(
            enter_oval, fill=PAL_OEM_KEY_PRESS, outline=PAL_OEM_KEY_PRESS_EDGE
        )
        canvas.itemconfigure(enter_txt, fill=PAL_LEGEND_AMBER)
        app.set_hint(
            "ACTIVE: ENTER (key 0x00 -> 0x1002)  |  swm 101 0x200 0x00 0",
            PAL_LEGEND_AMBER,
        )
        enter_sess[0] = app.start_center_hold(0x00, "ENTER")
        app.active_visual_reset = enter_norm

    def enter_release(_e: tk.Event) -> None:
        if enter_sess[0] is not None:
            app.end_native_hold(enter_sess[0])
            enter_sess[0] = None
        enter_norm()
        if app.active_visual_reset == enter_norm:
            app.active_visual_reset = None

    def enter_on_enter(_e: tk.Event) -> None:
        app.set_hint("ENTER (key 0x00 -> 0x1002)  |  swm 101 0x200 0x00 0")
        if enter_sess[0] is None and not enter_hov[0]:
            enter_hov[0] = True
            canvas.itemconfigure(enter_oval, fill=PAL_OEM_KEY_HOVER)

    canvas.tag_bind(enter_tag, "<Enter>", enter_on_enter)
    canvas.tag_bind(
        enter_tag,
        "<Leave>",
        lambda _e: (app.clear_hint(), enter_norm()) if enter_sess[0] is None else None,
    )
    canvas.tag_bind(enter_tag, "<ButtonPress-1>", enter_press)
    canvas.tag_bind(enter_tag, "<ButtonRelease-1>", enter_release)


def build_zone_mfs(app: PanelState) -> Callable[[tk.Event], None]:
    _build_mfs_housing_and_side_keys(app)
    _build_mfs_bottom_row(app)
    return _build_central_dial_and_dpad(app)
