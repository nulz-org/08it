"""Tkinter top-level window assembly, secondary tabs, command bar, and key bindings."""

from __future__ import annotations

import tkinter as tk
from tkinter import messagebox, ttk
from typing import TYPE_CHECKING

from tools._bench_control_panel.gui_state import (
    DEFAULT_HINT,
    BurstSender,
    PanelState,
)
from tools._bench_control_panel.protocol import (
    DEFAULT_BAUD_RATE,
    ROTARY_ENCODERS,
    SERVICE_COMMANDS,
    STEERING_KEYS,
    TABLE7_KEYS,
    TABLE11_EXTRA_KEYS,
    CommandStep,
    HoldSession,
    cmd_center_push,
    cmd_dpad,
    cmd_mfd_event,
    cmd_push_release,
    sw_code_center,
    sw_code_dpad,
)
from tools._bench_control_panel.zone_audio import build_zone_audio
from tools._bench_control_panel.zone_hvac import build_zone_hvac
from tools._bench_control_panel.zone_mfs import build_zone_mfs
from tools._bench_control_panel.zone_touch import build_zone_touch

if TYPE_CHECKING:
    from collections.abc import Callable


def _build_top_bars(app: PanelState) -> None:
    top = ttk.Frame(app.root, padding=(8, 6, 8, 2))
    top.pack(fill="x")

    ttk.Label(top, text="Port:").pack(side="left")
    port_combo = ttk.Combobox(top, textvariable=app.port_var, width=23)
    port_combo.pack(side="left", padx=(4, 4))
    app.port_combo = port_combo
    ttk.Button(top, text="Refresh", width=7, command=app.refresh_ports).pack(
        side="left", padx=(0, 8)
    )

    ttk.Label(top, text="Baud:").pack(side="left")
    ttk.Combobox(
        top,
        textvariable=app.baud_var,
        values=("115200", "9600", "38400"),
        width=7,
        state="readonly",
    ).pack(side="left", padx=(4, 8))

    status_lbl = tk.Label(
        top, text="PORT FREE", fg="#16a34a", font=(app.ui_font, 11, "bold")
    )
    status_lbl.pack(side="right", padx=(4, 2))
    app.status_lbl = status_lbl

    opts = ttk.Frame(app.root, padding=(8, 0, 8, 3))
    opts.pack(fill="x")

    ttk.Checkbutton(opts, text="Wait xanavi>", variable=app.wait_reply_var).pack(
        side="left", padx=(0, 10)
    )
    ttk.Checkbutton(
        opts, text="Instant release (IOM_SW)", variable=app.fast_release_var
    ).pack(side="left", padx=(0, 12))
    ttk.Checkbutton(
        opts,
        text="Night Backlight",
        variable=app.backlight_var,
        command=app.apply_backlight,
    ).pack(side="left")


def _bind_ttk_hold_button(
    app: PanelState,
    btn: ttk.Button,
    press_fn: Callable[[], HoldSession | None],
) -> None:
    sb: list[HoldSession | None] = [None]

    def _p(_e: tk.Event) -> None:
        sb[0] = press_fn()

    def _r(_e: tk.Event) -> None:
        if sb[0] is not None:
            app.end_native_hold(sb[0])
            sb[0] = None

    btn.bind("<ButtonPress-1>", _p)
    btn.bind("<ButtonRelease-1>", _r)


def _build_tab_all(app: PanelState, tab_all: ttk.Frame) -> None:
    all_canvas = tk.Canvas(tab_all, highlightthickness=0)
    all_scroll = ttk.Scrollbar(tab_all, orient="vertical", command=all_canvas.yview)
    all_inner = ttk.Frame(all_canvas)
    all_inner.bind(
        "<Configure>",
        lambda _e: all_canvas.configure(scrollregion=all_canvas.bbox("all")),
    )
    all_canvas.create_window((0, 0), window=all_inner, anchor="nw")
    all_canvas.configure(yscrollcommand=all_scroll.set)
    all_canvas.pack(side="left", fill="both", expand=True)
    all_scroll.pack(side="right", fill="y")

    t7_box = ttk.LabelFrame(
        all_inner,
        text="V36 Table[7] Active Keys (33 keys - hold natively)",
        padding=6,
    )
    t7_box.pack(fill="x", pady=(0, 8))
    for idx, (key_no, ev_id, label) in enumerate(TABLE7_KEYS):
        r, c = divmod(idx, 5)
        b = ttk.Button(t7_box, text=f"{label}\n0x{key_no:02x} ({ev_id:#06x})", width=14)
        b.grid(row=r, column=c, padx=2, pady=2, sticky="ew")
        _bind_ttk_hold_button(
            app, b, lambda k=key_no, name=label: app.start_center_hold(k, name)
        )

    t11_box = ttk.LabelFrame(
        all_inner,
        text="Extended Table[11] Keys (requires `switch 3 0 0xd0` if inactive on Table[7])",
        padding=6,
    )
    t11_box.pack(fill="x", pady=(0, 8))
    for idx, (key_no, ev_id) in enumerate(TABLE11_EXTRA_KEYS):
        r, c = divmod(idx, 6)
        b = ttk.Button(t11_box, text=f"0x{key_no:02x} ({ev_id:#06x})", width=12)
        b.grid(row=r, column=c, padx=2, pady=2, sticky="ew")
        _bind_ttk_hold_button(
            app, b, lambda k=key_no: app.start_center_hold(k, f"KEY 0x{k:02x}")
        )

    str_box = ttk.LabelFrame(
        all_inner,
        text="Steering Wheel SW (swm 103 0x100 - hold natively)",
        padding=6,
    )
    str_box.pack(fill="x", pady=(0, 8))
    for idx, (key_no, ev_id) in enumerate(STEERING_KEYS):
        r, c = divmod(idx, 6)
        b = ttk.Button(str_box, text=f"0x{key_no:02x} ({ev_id:#06x})", width=12)
        b.grid(row=r, column=c, padx=2, pady=2, sticky="ew")
        _bind_ttk_hold_button(
            app, b, lambda k=key_no: app.start_steering_hold(k, f"STR 0x{k:02x}")
        )

    hvac_box = ttk.LabelFrame(
        all_inner, text="HVAC Rotary Encoders (swm 107)", padding=6
    )
    hvac_box.pack(fill="x")
    for idx, (enc_code, name) in enumerate(ROTARY_ENCODERS[3:]):
        ttk.Label(hvac_box, text=name, width=14).grid(
            row=idx, column=0, sticky="w", padx=4, pady=2
        )
        ttk.Button(
            hvac_box,
            text="-",
            width=5,
            command=lambda ec=enc_code, lbl=name: app.send_rotary_tick(
                ec, cw=False, steps=1, label=lbl
            ),
        ).grid(row=idx, column=1, padx=2, pady=2)
        ttk.Button(
            hvac_box,
            text="+",
            width=5,
            command=lambda ec=enc_code, lbl=name: app.send_rotary_tick(
                ec, cw=True, steps=1, label=lbl
            ),
        ).grid(row=idx, column=2, padx=2, pady=2)


def _build_tab_service(app: PanelState, tab_service: ttk.Frame) -> None:
    svc_box = ttk.LabelFrame(tab_service, text="Verified Console Commands", padding=6)
    svc_box.pack(fill="x", pady=(0, 8))
    for idx, (label, cmd_str, desc) in enumerate(SERVICE_COMMANDS):
        r, c = divmod(idx, 3)
        ttk.Button(
            svc_box,
            text=f"{label}\n({desc})",
            command=lambda cs=cmd_str, name=label: app.send_line(cs, label=name),
        ).grid(row=r, column=c, padx=3, pady=3, sticky="ew")
    for c in range(3):
        svc_box.columnconfigure(c, weight=1)

    danger_box = ttk.LabelFrame(
        tab_service, text="Power / Reboot (Confirmation Required)", padding=6
    )
    danger_box.pack(fill="x")

    def confirm_reboot() -> None:
        if messagebox.askyesno(
            "Confirm 08IT Reboot", "Send `usbrb 0` to reboot the 08IT unit?"
        ):
            app.send_line("usbrb 0", label="REBOOT")

    ttk.Button(danger_box, text="Reboot 08IT (usbrb 0)", command=confirm_reboot).pack(
        side="left", padx=4
    )


def _build_bottom_console(app: PanelState) -> None:
    cmd_bar = ttk.Frame(app.root, padding=(8, 2, 8, 2))
    cmd_bar.pack(fill="x")

    ttk.Label(cmd_bar, text="xanavi>").pack(side="left")
    cmd_entry = ttk.Entry(cmd_bar, textvariable=app.custom_cmd_var)
    cmd_entry.pack(side="left", fill="x", expand=True, padx=(4, 4))

    def on_send_custom(_event: tk.Event | None = None) -> None:
        line = app.custom_cmd_var.get().strip()
        if not line:
            return
        if not app.cmd_history or app.cmd_history[-1] != line:
            app.cmd_history.append(line)
        app.history_idx = len(app.cmd_history)
        app.custom_cmd_var.set("")
        app.send_line(line)

    def on_history_up(_event: tk.Event) -> str:
        if app.cmd_history and app.history_idx > 0:
            app.history_idx -= 1
            app.custom_cmd_var.set(app.cmd_history[app.history_idx])
        return "break"

    def on_history_down(_event: tk.Event) -> str:
        if app.cmd_history and app.history_idx < len(app.cmd_history) - 1:
            app.history_idx += 1
            app.custom_cmd_var.set(app.cmd_history[app.history_idx])
        else:
            app.history_idx = len(app.cmd_history)
            app.custom_cmd_var.set("")
        return "break"

    cmd_entry.bind("<Return>", on_send_custom)
    cmd_entry.bind("<Up>", on_history_up)
    cmd_entry.bind("<Down>", on_history_down)

    ttk.Button(cmd_bar, text="Send", width=7, command=on_send_custom).pack(
        side="left", padx=(0, 4)
    )

    log_frame = ttk.Frame(app.root, padding=(8, 0, 8, 6))
    log_frame.pack(fill="both", expand=False)
    log_text = tk.Text(
        log_frame, height=4, state="disabled", wrap="none", font=(app.mono_font, 10)
    )
    log_scroll = ttk.Scrollbar(log_frame, orient="vertical", command=log_text.yview)
    log_text.configure(yscrollcommand=log_scroll.set)
    log_text.pack(side="left", fill="both", expand=True)
    log_scroll.pack(side="right", fill="y")
    app.log_text = log_text

    def clear_log() -> None:
        log_text.configure(state="normal")
        log_text.delete("1.0", "end")
        log_text.configure(state="disabled")

    ttk.Button(cmd_bar, text="Clear", width=6, command=clear_log).pack(side="left")


def _build_key_actions(app: PanelState) -> dict[str, Callable[[], None]]:
    def quick_tap_center(key_no: int, label: str) -> None:
        steps = [CommandStep(cmd_center_push(key_no, 0))]
        if app.fast_release_var.get():
            steps.append(CommandStep(cmd_push_release(sw_code_center(key_no))))
        app.enqueue_burst(steps, label=label)

    def quick_tap_dpad(direction: int, label: str) -> None:
        steps = [CommandStep(cmd_dpad(direction, 0))]
        if app.fast_release_var.get():
            steps.append(CommandStep(cmd_push_release(sw_code_dpad(direction))))
        app.enqueue_burst(steps, label=label)

    return {
        "Up": lambda: quick_tap_dpad(0, "UP"),
        "Right": lambda: quick_tap_dpad(2, "RIGHT"),
        "Down": lambda: quick_tap_dpad(4, "DOWN"),
        "Left": lambda: quick_tap_dpad(6, "LEFT"),
        "Return": lambda: quick_tap_center(0x00, "ENTER"),
        "Escape": lambda: quick_tap_center(0x01, "BACK"),
        "BackSpace": lambda: quick_tap_center(0x01, "BACK"),
        "bracketleft": lambda: app.send_rotary_tick(
            0, cw=False, steps=1, label="DIAL -1"
        ),
        "bracketright": lambda: app.send_rotary_tick(
            0, cw=True, steps=1, label="DIAL +1"
        ),
        "minus": lambda: app.send_rotary_tick(1, cw=False, steps=1, label="VOL -"),
        "equal": lambda: app.send_rotary_tick(1, cw=True, steps=1, label="VOL +"),
        "plus": lambda: app.send_rotary_tick(1, cw=True, steps=1, label="VOL +"),
        "m": lambda: quick_tap_center(0x0C, "MAP"),
        "f": lambda: app.send_line(cmd_mfd_event(0), label="MFD"),
    }


def _bind_global_events(app: PanelState) -> None:
    def on_focus_out(event: tk.Event) -> None:
        if event.widget is not app.root:
            return
        app.end_native_hold()
        app.reset_active_visual()
        if app.touch_reset_cb is not None:
            app.touch_reset_cb()

    app.root.bind("<FocusOut>", on_focus_out)

    key_actions = _build_key_actions(app)

    def on_key(event: tk.Event) -> None:
        if isinstance(app.root.focus_get(), (ttk.Entry, tk.Entry, ttk.Combobox)):
            return
        ks = event.keysym
        action = key_actions.get(ks) or key_actions.get(ks.lower())
        if action is not None:
            action()

    app.root.bind_all("<KeyPress>", on_key)

    def on_close() -> None:
        app.end_native_hold()
        app.work_q.put(None)
        app.root.destroy()

    app.root.protocol("WM_DELETE_WINDOW", on_close)


def run_panel_gui(
    *,
    initial_port: str | None = None,
    initial_baud: int = DEFAULT_BAUD_RATE,
    burst_fn: BurstSender,
) -> int:
    """Build and run the standalone Tkinter V36 08IT center-console panel."""
    root = tk.Tk()
    root.title("08IT V36 Skyline Console Panel")
    root.geometry("824x846")
    root.minsize(820, 816)

    app = PanelState(
        root,
        initial_port=initial_port,
        initial_baud=initial_baud,
        burst_fn=burst_fn,
    )
    _build_top_bars(app)

    nb = ttk.Notebook(root)
    nb.pack(fill="both", expand=True, padx=8, pady=(0, 3))
    tab_console = ttk.Frame(nb, padding=2)
    tab_all = ttk.Frame(nb, padding=6)
    tab_service = ttk.Frame(nb, padding=8)
    nb.add(tab_console, text="08IT V36 Panel")
    nb.add(tab_all, text="All Keys")
    nb.add(tab_service, text="Service")

    app.create_console_canvas(tab_console)
    hint_lbl = tk.Label(
        tab_console,
        text=DEFAULT_HINT,
        bg="#12151c",
        fg="#94a3b8",
        font=(app.mono_font, 9),
        anchor="center",
        pady=2,
    )
    hint_lbl.pack(fill="x", padx=12, pady=(1, 2))
    app.hint_lbl = hint_lbl

    build_zone_touch(app)
    on_menu_dial_click = build_zone_mfs(app)
    update_analog_clock = build_zone_audio(app)
    build_zone_hvac(app, on_menu_dial_click)

    tabs_built = {"all": False, "service": False}

    def on_tab_changed(_event: tk.Event) -> None:
        cur_tab = nb.select()
        if cur_tab == str(tab_all) and not tabs_built["all"]:
            tabs_built["all"] = True
            _build_tab_all(app, tab_all)
        elif cur_tab == str(tab_service) and not tabs_built["service"]:
            tabs_built["service"] = True
            _build_tab_service(app, tab_service)

    nb.bind("<<NotebookTabChanged>>", on_tab_changed)

    _build_bottom_console(app)
    _bind_global_events(app)

    app.refresh_ports()
    update_analog_clock()
    app.append_log(
        "Ready. Hold any button or touchscreen natively; serial port closes immediately on release."
    )
    app.poll_results()
    root.mainloop()
    return 0
