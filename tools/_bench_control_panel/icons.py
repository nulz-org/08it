"""Vector icon drawing helpers for the Tkinter V36 08IT console canvas."""

from __future__ import annotations

import math
from typing import TYPE_CHECKING

from tools._bench_control_panel.geometry import (
    PAL_HAZARD_ON,
    PAL_LEGEND_AMBER,
    PAL_LEGEND_WHITE,
    rounded_rect_points,
)

if TYPE_CHECKING:
    import tkinter as tk


def draw_headset_icon(canvas: tk.Canvas, cx: float, cy: float, tag: str) -> list[int]:
    iy = cy - 6.5
    return [
        canvas.create_arc(
            cx - 6.5,
            iy - 5.5,
            cx + 6.5,
            iy + 7.5,
            start=0,
            extent=180,
            style="arc",
            outline=PAL_LEGEND_WHITE,
            width=1.7,
            tags=tag,
        ),
        canvas.create_oval(
            cx - 8.0,
            iy - 0.5,
            cx - 4.2,
            iy + 4.8,
            fill=PAL_LEGEND_WHITE,
            outline="",
            tags=tag,
        ),
        canvas.create_oval(
            cx + 4.2,
            iy - 0.5,
            cx + 8.0,
            iy + 4.8,
            fill=PAL_LEGEND_WHITE,
            outline="",
            tags=tag,
        ),
        canvas.create_line(
            cx + 5.5,
            iy + 3.8,
            cx + 1.5,
            iy + 6.5,
            fill=PAL_LEGEND_WHITE,
            width=1.3,
            tags=tag,
        ),
    ]


def draw_camera_box(canvas: tk.Canvas, cx: float, cy: float, tag: str) -> list[int]:
    return [
        canvas.create_polygon(
            rounded_rect_points(cx - 25, cy - 10.5, cx + 25, cy + 10.5, 4),
            fill="",
            outline="#cbd5e1",
            width=1.1,
            tags=tag,
        )
    ]


def draw_hazard_triangles(
    canvas: tk.Canvas, cx: float, cy: float, tag: str, hazard_tri_ids: list[int]
) -> list[int]:
    outer = canvas.create_polygon(
        cx,
        cy - 10,
        cx + 11.5,
        cy + 8.5,
        cx - 11.5,
        cy + 8.5,
        fill="",
        outline=PAL_HAZARD_ON,
        width=2.2,
        joinstyle="round",
        tags=tag,
    )
    inner = canvas.create_polygon(
        cx,
        cy - 4.5,
        cx + 5.5,
        cy + 5.2,
        cx - 5.5,
        cy + 5.2,
        fill="",
        outline=PAL_HAZARD_ON,
        width=1.4,
        joinstyle="round",
        tags=tag,
    )
    hazard_tri_ids.extend((outer, inner))
    return [outer, inner]


def draw_chevron_up(canvas: tk.Canvas, cx: float, cy: float, tag: str) -> list[int]:
    return [
        canvas.create_line(
            [cx - 5.5, cy - 3.5, cx, cy - 9.0, cx + 5.5, cy - 3.5],
            fill=PAL_LEGEND_WHITE,
            width=1.6,
            capstyle="round",
            joinstyle="round",
            tags=tag,
        )
    ]


def draw_chevron_down(canvas: tk.Canvas, cx: float, cy: float, tag: str) -> list[int]:
    return [
        canvas.create_line(
            [cx - 5.5, cy + 3.5, cx, cy + 9.0, cx + 5.5, cy + 3.5],
            fill=PAL_LEGEND_WHITE,
            width=1.6,
            capstyle="round",
            joinstyle="round",
            tags=tag,
        )
    ]


def draw_wave_icon(canvas: tk.Canvas, cx: float, cy: float, tag: str) -> list[int]:
    ox = cx - 7.5
    ids: list[int] = [
        canvas.create_oval(
            ox - 2.3,
            cy - 2.3,
            ox + 2.3,
            cy + 2.3,
            fill=PAL_LEGEND_WHITE,
            outline="",
            tags=tag,
        )
    ]
    ids.extend(
        canvas.create_arc(
            ox - r,
            cy - r,
            ox + r,
            cy + r,
            start=-38,
            extent=76,
            style="arc",
            outline=PAL_LEGEND_WHITE,
            width=1.6,
            tags=tag,
        )
        for r in (5.8, 9.6, 13.4)
    )
    return ids


def draw_eject_icon(canvas: tk.Canvas, cx: float, cy: float, tag: str) -> list[int]:
    return [
        canvas.create_polygon(
            cx,
            cy - 4.5,
            cx + 5,
            cy + 1,
            cx - 5,
            cy + 1,
            fill=PAL_LEGEND_WHITE,
            outline="",
            tags=tag,
        ),
        canvas.create_rectangle(
            cx - 5,
            cy + 2.5,
            cx + 5,
            cy + 4.5,
            fill=PAL_LEGEND_WHITE,
            outline="",
            tags=tag,
        ),
    ]


def draw_fan_icon(
    canvas: tk.Canvas, cx: float, cy: float, tag: str, *, plus: bool
) -> list[int]:
    fx = cx - 10.0
    ids: list[int] = [
        canvas.create_polygon(
            fx,
            cy,
            fx + 7.5 * math.cos(math.radians(ang)),
            cy + 7.5 * math.sin(math.radians(ang)),
            fx + 7.5 * math.cos(math.radians(ang + 48)),
            cy + 7.5 * math.sin(math.radians(ang + 48)),
            fill=PAL_LEGEND_WHITE,
            outline="",
            tags=tag,
        )
        for ang in (20, 110, 200, 290)
    ]
    ids.append(
        canvas.create_oval(
            fx - 2, cy - 2, fx + 2, cy + 2, fill="#15171c", outline="", tags=tag
        )
    )
    sx = cx + 11.0
    ids.append(
        canvas.create_line(
            sx - 4.5, cy, sx + 4.5, cy, fill=PAL_LEGEND_WHITE, width=2.0, tags=tag
        )
    )
    if plus:
        ids.append(
            canvas.create_line(
                sx,
                cy - 4.5,
                sx,
                cy + 4.5,
                fill=PAL_LEGEND_WHITE,
                width=2.0,
                tags=tag,
            )
        )
    return ids


def draw_front_defrost(canvas: tk.Canvas, cx: float, cy: float, tag: str) -> list[int]:
    ids: list[int] = [
        canvas.create_arc(
            cx - 14,
            cy - 8,
            cx + 14,
            cy + 12,
            start=28,
            extent=124,
            style="arc",
            outline=PAL_LEGEND_WHITE,
            width=1.4,
            tags=tag,
        ),
        canvas.create_line(
            cx - 12.2,
            cy - 3.0,
            cx - 7.5,
            cy + 5.2,
            fill=PAL_LEGEND_WHITE,
            width=1.4,
            tags=tag,
        ),
        canvas.create_line(
            cx + 12.2,
            cy - 3.0,
            cx + 7.5,
            cy + 5.2,
            fill=PAL_LEGEND_WHITE,
            width=1.4,
            tags=tag,
        ),
        canvas.create_arc(
            cx - 11,
            cy + 2.5,
            cx + 11,
            cy + 10.5,
            start=35,
            extent=110,
            style="arc",
            outline=PAL_LEGEND_WHITE,
            width=1.4,
            tags=tag,
        ),
    ]
    for dx in (-4.5, 0.0, 4.5):
        ids.append(
            canvas.create_line(
                [
                    cx + dx,
                    cy + 7.5,
                    cx + dx - 1.2,
                    cy + 2,
                    cx + dx + 1.2,
                    cy - 3,
                    cx + dx,
                    cy - 8,
                ],
                fill=PAL_LEGEND_WHITE,
                width=1.2,
                tags=tag,
            )
        )
        ids.append(
            canvas.create_polygon(
                cx + dx,
                cy - 9.5,
                cx + dx - 2.0,
                cy - 6.5,
                cx + dx + 2.0,
                cy - 6.5,
                fill=PAL_LEGEND_WHITE,
                outline="",
                tags=tag,
            )
        )
    return ids


def draw_rear_defrost(canvas: tk.Canvas, cx: float, cy: float, tag: str) -> list[int]:
    ids: list[int] = [
        canvas.create_polygon(
            rounded_rect_points(cx - 10.5, cy - 5.5, cx + 10.5, cy + 5.5, 2.5),
            fill="",
            outline=PAL_LEGEND_WHITE,
            width=1.4,
            tags=tag,
        ),
    ]
    for dx in (-4.5, 0.0, 4.5):
        ids.append(
            canvas.create_line(
                [
                    cx + dx,
                    cy + 8,
                    cx + dx - 1.2,
                    cy + 2.5,
                    cx + dx + 1.2,
                    cy - 2.5,
                    cx + dx,
                    cy - 7.5,
                ],
                fill=PAL_LEGEND_WHITE,
                width=1.2,
                tags=tag,
            )
        )
        ids.append(
            canvas.create_polygon(
                cx + dx,
                cy - 9.2,
                cx + dx - 2.0,
                cy - 6.2,
                cx + dx + 2.0,
                cy - 6.2,
                fill=PAL_LEGEND_WHITE,
                outline="",
                tags=tag,
            )
        )
    return ids


def draw_recirc_fresh(
    canvas: tk.Canvas, cx: float, cy: float, tag: str, recirc_led_ids: list[int]
) -> list[int]:
    ids: list[int] = [
        canvas.create_polygon(
            ox - 10,
            cy + 2,
            ox - 8,
            cy - 3,
            ox - 3,
            cy - 6,
            ox + 5,
            cy - 6,
            ox + 10,
            cy - 2,
            ox + 10,
            cy + 2,
            fill="",
            outline=PAL_LEGEND_WHITE,
            width=1.2,
            tags=tag,
        )
        for ox in (cx - 15.0, cx + 15.0)
    ]
    ids.append(
        canvas.create_arc(
            cx - 19,
            cy - 4,
            cx - 11,
            cy + 2,
            start=0,
            extent=250,
            style="arc",
            outline=PAL_LEGEND_WHITE,
            width=1.1,
            tags=tag,
        )
    )
    ids.append(
        canvas.create_line(
            cx + 8,
            cy - 8,
            cx + 16,
            cy - 1,
            fill=PAL_LEGEND_WHITE,
            width=1.2,
            tags=tag,
        )
    )
    l1 = canvas.create_rectangle(
        cx - 21,
        cy + 9,
        cx - 9,
        cy + 11.5,
        fill=PAL_LEGEND_AMBER,
        outline="",
        tags=tag,
    )
    l2 = canvas.create_rectangle(
        cx + 9, cy + 9, cx + 21, cy + 11.5, fill="#334155", outline="", tags=tag
    )
    recirc_led_ids.extend((l1, l2))
    ids.extend((l1, l2))
    return ids
