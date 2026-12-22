"""Live macOS/Linux USB host emulator for the Nissan/Infiniti 08IT CP08 v1 display.

Connects to the Radxa ZERO 3E FunctionFS gadget (VID 0x1209, PID 0x0817,
interface class 0xFF / subclass 0xCA / protocol 0x01) directly or over
VirtualHere, renders incoming 800x480 RGB565 frames in a live Tk window, plays
digital PCM48/44/32 audio through ffplay, and sends mouse clicks/drags,
keyboard keys, scroll wheel events, and visibility status back over Bulk OUT.

Controls in the GUI window:
  - Left mouse button press / drag / release -> CP08_PKT_TOUCH
  - Enter -> CP08_KEY_ENTER, Backspace/Esc -> CP08_KEY_BACK
  - Arrow keys -> CP08_KEY_DPAD (0x01020200 / 02 / 04 / 06)
  - Mouse wheel / scroll -> CP08_ENC_MENU (0x01040000)
  - 'h' key -> toggle CP08_PKT_STATUS visible=0/1 (pauses/resumes video)
  - 'q' key -> quit cleanly
"""

from __future__ import annotations

import argparse
from array import array
import contextlib
import ctypes
from functools import lru_cache
from pathlib import Path
import queue
import shutil
import subprocess
import sys
import threading
import time
from typing import TYPE_CHECKING, Any

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from tools.carplay_protocol import (  # noqa: E402
    AUDIO_FMT_PCM32,
    AUDIO_FMT_PCM44,
    AUDIO_FMT_PCM48,
    AUDIO_FMT_STOPPED,
    CTRL_AUDIO_STOP,
    CTRL_HIDE,
    CTRL_PING,
    CTRL_SHOW,
    ENC_MENU,
    FLAG_EOF,
    FRAME_BYTES,
    KEY_BACK,
    KEY_ENTER,
    MAX_PACKET_BYTES,
    SCREEN_H,
    SCREEN_W,
    STATE_PUSH,
    STATE_RELEASE,
    STATE_REPEAT,
    USB_PID,
    USB_VID,
    AudioPcmPacket,
    Cp08Packet,
    CtrlPacket,
    VideoRectPacket,
    decode_packet,
    encode_encoder,
    encode_key,
    encode_status,
    encode_touch,
)

if TYPE_CHECKING:
    import tkinter as tk

AUDIO_SAMPLE_RATES = {
    AUDIO_FMT_PCM32: 32000,
    AUDIO_FMT_PCM44: 44100,
    AUDIO_FMT_PCM48: 48000,
}


@lru_cache(maxsize=1)
def _get_rgb565_lut() -> tuple[bytes, ...]:
    lut = [b""] * 65536
    for v in range(65536):
        r = ((v >> 11) & 0x1F) * 255 // 31
        g = ((v >> 5) & 0x3F) * 255 // 63
        b = (v & 0x1F) * 255 // 31
        lut[v] = bytes((r, g, b))
    return tuple(lut)


def rgb565_to_ppm(fb_rgb565: bytes | bytearray) -> bytes:
    """Convert an 800x480 RGB565 little-endian framebuffer to raw binary PPM (P6)."""
    lut = _get_rgb565_lut()
    words = array("H")
    words.frombytes(fb_rgb565)
    if sys.byteorder != "little":
        words.byteswap()
    header = f"P6 {SCREEN_W} {SCREEN_H} 255\n".encode("ascii")
    return header + b"".join(lut[w] for w in words)


def _load_libusb() -> ctypes.CDLL:
    candidates: list[str] = []
    brew = shutil.which("brew")
    if brew is not None:
        try:
            prefix = subprocess.check_output(  # noqa: S603
                [brew, "--prefix", "libusb"], text=True, stderr=subprocess.DEVNULL
            ).strip()
            candidates.append(f"{prefix}/lib/libusb-1.0.dylib")
        except subprocess.SubprocessError:
            pass
    candidates.extend(
        [
            "/opt/homebrew/lib/libusb-1.0.dylib",
            "/usr/local/lib/libusb-1.0.dylib",
            "libusb-1.0.so.0",
            "libusb-1.0.dylib",
        ]
    )
    last_err: Exception | None = None
    for path in candidates:
        try:
            lib = ctypes.CDLL(path)
            break
        except OSError as exc:
            last_err = exc
    else:
        raise RuntimeError(f"Unable to load libusb-1.0: {last_err}")

    lib.libusb_init.argtypes = [ctypes.POINTER(ctypes.c_void_p)]
    lib.libusb_init.restype = ctypes.c_int
    lib.libusb_exit.argtypes = [ctypes.c_void_p]
    lib.libusb_open_device_with_vid_pid.argtypes = [
        ctypes.c_void_p,
        ctypes.c_uint16,
        ctypes.c_uint16,
    ]
    lib.libusb_open_device_with_vid_pid.restype = ctypes.c_void_p
    lib.libusb_get_device.argtypes = [ctypes.c_void_p]
    lib.libusb_get_device.restype = ctypes.c_void_p
    lib.libusb_get_device_speed.argtypes = [ctypes.c_void_p]
    lib.libusb_get_device_speed.restype = ctypes.c_int
    lib.libusb_claim_interface.argtypes = [ctypes.c_void_p, ctypes.c_int]
    lib.libusb_claim_interface.restype = ctypes.c_int
    lib.libusb_release_interface.argtypes = [ctypes.c_void_p, ctypes.c_int]
    lib.libusb_release_interface.restype = ctypes.c_int
    lib.libusb_close.argtypes = [ctypes.c_void_p]
    lib.libusb_bulk_transfer.argtypes = [
        ctypes.c_void_p,
        ctypes.c_ubyte,
        ctypes.c_void_p,
        ctypes.c_int,
        ctypes.POINTER(ctypes.c_int),
        ctypes.c_uint,
    ]
    lib.libusb_bulk_transfer.restype = ctypes.c_int
    return lib


class _AudioPlayer:
    """Streams incoming raw PCM16 stereo packets into ffplay."""

    def __init__(self, *, enabled: bool, big_endian: bool) -> None:
        self._ffplay = shutil.which("ffplay")
        self.enabled = enabled and (self._ffplay is not None)
        self.big_endian = big_endian
        self._proc: subprocess.Popen[bytes] | None = None
        self._fmt = AUDIO_FMT_STOPPED

    def write(self, fmt: int, pcm: bytes) -> None:
        if not self.enabled or self._ffplay is None:
            return
        if fmt != self._fmt or self._proc is None or self._proc.poll() is not None:
            self.stop()
            rate = AUDIO_SAMPLE_RATES.get(fmt, 48000)
            sfmt = "s16be" if self.big_endian else "s16le"
            self._proc = subprocess.Popen(  # noqa: S603
                [
                    self._ffplay,
                    "-loglevel",
                    "quiet",
                    "-nodisp",
                    "-autoexit",
                    "-fflags",
                    "nobuffer",
                    "-flags",
                    "low_delay",
                    "-probesize",
                    "32",
                    "-analyzeduration",
                    "0",
                    "-f",
                    sfmt,
                    "-ar",
                    str(rate),
                    "-ac",
                    "2",
                    "-i",
                    "pipe:0",
                ],
                stdin=subprocess.PIPE,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
            self._fmt = fmt
        assert self._proc is not None
        assert self._proc.stdin is not None
        try:
            self._proc.stdin.write(pcm)
            self._proc.stdin.flush()
        except BrokenPipeError:
            self.stop()

    def stop(self) -> None:
        if self._proc is not None:
            with contextlib.suppress(OSError, subprocess.SubprocessError):
                if self._proc.stdin:
                    self._proc.stdin.close()
                self._proc.terminate()
                self._proc.wait(timeout=1.0)
            self._proc = None
        self._fmt = AUDIO_FMT_STOPPED


class Cp08UsbSession:
    """Threaded USB Bulk IN/OUT driver emulating the 08IT host side."""

    def __init__(
        self,
        *,
        ep_in: int = 0x81,
        ep_out: int = 0x01,
        enable_audio: bool = True,
        audio_be: bool = False,
    ) -> None:
        self.lib = _load_libusb()
        self.ctx = ctypes.c_void_p()
        if self.lib.libusb_init(ctypes.byref(self.ctx)) != 0:
            raise RuntimeError("libusb_init failed")
        self.dev = self.lib.libusb_open_device_with_vid_pid(self.ctx, USB_VID, USB_PID)
        if not self.dev:
            self.lib.libusb_exit(self.ctx)
            raise RuntimeError(
                f"CP08 device {USB_VID:04x}:{USB_PID:04x} not found on USB"
            )
        self.speed = self.lib.libusb_get_device_speed(
            self.lib.libusb_get_device(self.dev)
        )
        if self.lib.libusb_claim_interface(self.dev, 0) != 0:
            self.lib.libusb_close(self.dev)
            self.lib.libusb_exit(self.ctx)
            raise RuntimeError("libusb_claim_interface(0) failed")

        self.ep_in = ep_in
        self.ep_out = ep_out
        self.audio = _AudioPlayer(enabled=enable_audio, big_endian=audio_be)

        self._stop = threading.Event()
        self._tx_q: queue.Queue[bytes] = queue.Queue(maxsize=64)
        self._tx_seq = 0
        self._lock = threading.Lock()
        self._back_fb = bytearray(FRAME_BYTES)
        self._front_fb: bytes | None = None
        self.frame_seq = 0

        self.visible = 1
        self.audio_fmt = AUDIO_FMT_STOPPED
        self.rx_frames = 0
        self.rx_audio = 0
        self.rx_bytes = 0
        self.seq_gaps = 0
        self.last_error = ""
        self._start_t = time.monotonic()

        self._rx_thread = threading.Thread(target=self._rx_loop, daemon=True)
        self._tx_thread = threading.Thread(target=self._tx_loop, daemon=True)

    def start(self) -> None:
        self._rx_thread.start()
        self._tx_thread.start()

    def close(self) -> None:
        self._stop.set()
        self._rx_thread.join(timeout=2.0)
        self._tx_thread.join(timeout=2.0)
        self.audio.stop()
        if not self._rx_thread.is_alive() and not self._tx_thread.is_alive():
            self.lib.libusb_release_interface(self.dev, 0)
            self.lib.libusb_close(self.dev)
            self.lib.libusb_exit(self.ctx)

    def _next_seq(self) -> int:
        seq = self._tx_seq
        self._tx_seq = (self._tx_seq + 1) & 0xFFFFFFFF
        return seq

    def _enqueue(self, pkt: bytes) -> None:
        with contextlib.suppress(queue.Full):
            self._tx_q.put_nowait(pkt)

    def send_touch(self, state: int, x: int, y: int) -> None:
        x = max(0, min(SCREEN_W - 1, x))
        y = max(0, min(SCREEN_H - 1, y))
        ts = int((time.monotonic() - self._start_t) * 100) & 0xFFFFFFFF
        self._enqueue(encode_touch(state, x, y, ts, seq=self._next_seq()))

    def send_key(self, code: int, state: int) -> None:
        ts = int((time.monotonic() - self._start_t) * 100) & 0xFFFFFFFF
        self._enqueue(encode_key(code, state, ts, seq=self._next_seq()))

    def send_encoder(self, direct: int, pulse: int = 1) -> None:
        self._enqueue(encode_encoder(ENC_MENU, direct, pulse, seq=self._next_seq()))

    def send_status(self, visible: int | None = None) -> None:
        if visible is not None:
            self.visible = 1 if visible else 0
        self._enqueue(
            encode_status(
                self.visible, 0, self.audio_fmt, self.rx_frames, seq=self._next_seq()
            )
        )

    def snapshot_frame(self) -> tuple[bytes | None, int]:
        with self._lock:
            return self._front_fb, self.frame_seq

    def _tx_loop(self) -> None:
        tr = ctypes.c_int()
        while not self._stop.is_set():
            try:
                raw = self._tx_q.get(timeout=0.05)
            except queue.Empty:
                continue
            arr = (ctypes.c_ubyte * len(raw))(*raw)
            rc = self.lib.libusb_bulk_transfer(
                self.dev, self.ep_out, arr, len(raw), ctypes.byref(tr), 500
            )
            if rc != 0 and self.ep_out == 0x01:
                # Fallback to 0x02 if UDC assigned EP2 OUT
                rc2 = self.lib.libusb_bulk_transfer(
                    self.dev, 0x02, arr, len(raw), ctypes.byref(tr), 500
                )
                if rc2 == 0:
                    self.ep_out = 0x02
                    continue
            if rc != 0:
                self.last_error = f"TX bulk rc={rc}"

    def _handle_video_rect(self, pkt: VideoRectPacket) -> None:
        if pkt.x == 0 and pkt.w == SCREEN_W:
            off = pkt.y * SCREEN_W * 2
            self._back_fb[off : off + len(pkt.pixels)] = pkt.pixels
        else:
            row_b = pkt.w * 2
            for r in range(pkt.h):
                dst = ((pkt.y + r) * SCREEN_W + pkt.x) * 2
                src = r * row_b
                self._back_fb[dst : dst + row_b] = pkt.pixels[src : src + row_b]
        if pkt.flags & FLAG_EOF:
            with self._lock:
                self._front_fb = bytes(self._back_fb)
                self.frame_seq += 1
                self.rx_frames += 1

    def _handle_ctrl(self, pkt: CtrlPacket) -> None:
        if pkt.cmd == CTRL_SHOW:
            self.visible = 1
        elif pkt.cmd == CTRL_HIDE:
            self.visible = 0
        elif pkt.cmd == CTRL_AUDIO_STOP:
            self.audio.stop()
            self.audio_fmt = AUDIO_FMT_STOPPED
        elif pkt.cmd == CTRL_PING:
            self.send_status()

    def _handle_packet(self, pkt: Cp08Packet) -> None:
        if isinstance(pkt, VideoRectPacket):
            self._handle_video_rect(pkt)
        elif isinstance(pkt, AudioPcmPacket):
            self.audio_fmt = pkt.audio_format
            self.rx_audio += 1
            self.audio.write(pkt.audio_format, pkt.pcm)
        elif isinstance(pkt, CtrlPacket):
            self._handle_ctrl(pkt)

    def _rx_loop(self) -> None:
        buf = (ctypes.c_ubyte * MAX_PACKET_BYTES)()
        tr = ctypes.c_int()
        last_seq: int | None = None
        while not self._stop.is_set():
            rc = self.lib.libusb_bulk_transfer(
                self.dev, self.ep_in, buf, MAX_PACKET_BYTES, ctypes.byref(tr), 250
            )
            if rc == -7:  # LIBUSB_ERROR_TIMEOUT
                continue
            if rc != 0:
                self.last_error = f"RX bulk rc={rc}"
                time.sleep(0.05)
                continue
            raw = bytes(buf[: tr.value])
            self.rx_bytes += len(raw)
            try:
                pkt = decode_packet(raw)
            except ValueError as exc:
                self.last_error = str(exc)
                continue
            if last_seq is not None and pkt.seq != ((last_seq + 1) & 0xFFFFFFFF):
                self.seq_gaps += 1
            last_seq = pkt.seq
            self._handle_packet(pkt)


_GUI_KEY_MAP: dict[str, int] = {
    "Return": KEY_ENTER,
    "BackSpace": KEY_BACK,
    "Escape": KEY_BACK,
    "Up": 0x01020200,
    "Right": 0x01020202,
    "Down": 0x01020204,
    "Left": 0x01020206,
}


def _bind_gui_events(
    root: tk.Tk,
    canvas: tk.Canvas,
    session: Cp08UsbSession,
) -> None:
    def on_press(ev: tk.Event[tk.Misc]) -> None:
        session.send_touch(STATE_PUSH, ev.x, ev.y)

    def on_drag(ev: tk.Event[tk.Misc]) -> None:
        session.send_touch(STATE_REPEAT, ev.x, ev.y)

    def on_release(ev: tk.Event[tk.Misc]) -> None:
        session.send_touch(STATE_RELEASE, ev.x, ev.y)

    def on_wheel(ev: tk.Event[tk.Misc]) -> None:
        if ev.delta == 0:
            return
        session.send_encoder(1 if ev.delta > 0 else -1, 1)

    def on_key(ev: tk.Event[tk.Misc]) -> None:
        if ev.keysym in ("q", "Q"):
            root.quit()
            return
        if ev.keysym in ("h", "H"):
            session.send_status(0 if session.visible else 1)
            return
        code = _GUI_KEY_MAP.get(ev.keysym)
        if code is not None:
            session.send_key(code, STATE_PUSH)
            session.send_key(code, STATE_RELEASE)

    canvas.bind("<ButtonPress-1>", on_press)
    canvas.bind("<B1-Motion>", on_drag)
    canvas.bind("<ButtonRelease-1>", on_release)
    canvas.bind("<MouseWheel>", on_wheel)
    root.bind("<KeyPress>", on_key)


def run_gui(session: Cp08UsbSession) -> int:
    import tkinter as tk  # noqa: PLC0415

    root = tk.Tk()
    root.title("08IT CP08 v1 Live Display Emulator (800x480)")
    root.resizable(width=False, height=False)

    canvas = tk.Canvas(
        root, width=SCREEN_W, height=SCREEN_H, bg="black", highlightthickness=0
    )
    canvas.pack()

    status_var = tk.StringVar(value="Waiting for CP08 frames...")
    status_lbl = tk.Label(root, textvariable=status_var, anchor="w", font=("Menlo", 11))
    status_lbl.pack(fill="x", padx=6, pady=4)

    img_item: int | None = None
    photo_ref: list[Any] = [None]
    last_drawn_seq = -1
    t0 = time.monotonic()

    _bind_gui_events(root, canvas, session)

    def tick() -> None:
        nonlocal img_item, last_drawn_seq
        fb, seq = session.snapshot_frame()
        if fb is not None and seq != last_drawn_seq:
            ppm = rgb565_to_ppm(fb)
            img = tk.PhotoImage(data=ppm)
            photo_ref[0] = img
            if img_item is None:
                img_item = canvas.create_image(0, 0, anchor="nw", image=img)
            else:
                canvas.itemconfig(img_item, image=img)
            last_drawn_seq = seq
        dt = max(0.001, time.monotonic() - t0)
        spd_name = {2: "FS", 3: "HS-480M", 4: "SS"}.get(
            session.speed, str(session.speed)
        )
        status_var.set(
            f"USB:{spd_name} | {session.rx_frames / dt:.1f} fps | "
            f"{session.rx_bytes / dt / 1e6:.2f} MB/s | audio_pkts:{session.rx_audio} "
            f"(fmt={session.audio_fmt}) | vis:{session.visible} | gaps:{session.seq_gaps} "
            f"| [click/drag=touch, arrows/Enter/BS=keys, wheel=dial, H=hide/show, Q=quit]"
        )
        root.after(16, tick)

    root.protocol("WM_DELETE_WINDOW", root.quit)
    root.after(16, tick)
    try:
        root.mainloop()
    finally:
        with contextlib.suppress(tk.TclError):
            root.destroy()
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Live macOS/Linux 08IT CP08 v1 display emulator."
    )
    parser.add_argument(
        "--no-audio", action="store_true", help="Disable ffplay PCM playback"
    )
    parser.add_argument(
        "--audio-be", action="store_true", help="Decode PCM16 as big-endian"
    )
    parser.add_argument(
        "--ep-out", type=lambda s: int(s, 0), default=0x01, help="Bulk OUT endpoint"
    )
    parser.add_argument(
        "--headless-seconds",
        type=float,
        default=0.0,
        help="Run headless for N seconds and print throughput summary (no GUI)",
    )
    args = parser.parse_args(argv)

    session = Cp08UsbSession(
        ep_out=args.ep_out,
        enable_audio=not args.no_audio,
        audio_be=args.audio_be,
    )
    session.start()
    try:
        if args.headless_seconds > 0:
            t0 = time.monotonic()
            time.sleep(args.headless_seconds)
            dt = max(0.001, time.monotonic() - t0)
            fb, _ = session.snapshot_frame()
            ppm_len = len(rgb565_to_ppm(fb)) if fb is not None else 0
            print(
                f"HEADLESS_OK speed={session.speed} frames={session.rx_frames} "
                f"fps={session.rx_frames / dt:.2f} mbps={session.rx_bytes / dt / 1e6:.2f} "
                f"audio={session.rx_audio} seq_gaps={session.seq_gaps} ppm_bytes={ppm_len}"
            )
            return 0 if session.rx_frames > 0 else 1
        return run_gui(session)
    finally:
        session.close()


if __name__ == "__main__":
    raise SystemExit(main())
