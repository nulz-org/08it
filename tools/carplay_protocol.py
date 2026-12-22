"""Canonical Python reference model for the CP08 v1 USB 2.0 HS Bulk protocol.

Mirrors `tools/carplay-gadget/cp08_proto.h` and `docs/carplay-usb-protocol.md` for offline
validation, C-header consistency tests, and QEMU SH-4 verification.
"""

from __future__ import annotations

from dataclasses import dataclass
import struct
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from collections.abc import Callable

USB_VID = 0x1209
USB_PID = 0x0817
USB_IFACE_CLASS = 0xFF
USB_IFACE_SUBCLASS = 0xCA
USB_IFACE_PROTOCOL = 0x01

SCREEN_W = 800
SCREEN_H = 480
FRAME_BYTES = SCREEN_W * SCREEN_H * 2
BAND_H = 40
BAND_COUNT = SCREEN_H // BAND_H
MAX_PACKET_BYTES = 65024  # 0xFE00 = 127 * 512 B (512-B and 32-B aligned)
HDR_BYTES = 16
VIDEO_SUBHDR_BYTES = 8
AUDIO_SUBHDR_BYTES = 4
MAX_PCM_BYTES = 32768
DEFAULT_PCM_CHUNK = 4096

CP08_MAGIC = 0x38305043  # b"CP08" LE
FLAG_EOF = 0x0001

PKT_VIDEO_RECT = 0x0001
PKT_AUDIO_PCM = 0x0002
PKT_CTRL = 0x0003

PKT_TOUCH = 0x0101
PKT_KEY = 0x0102
PKT_ENCODER = 0x0103
PKT_STATUS = 0x0104

AUDIO_FMT_STOPPED = 0
AUDIO_FMT_PCM32 = 7
AUDIO_FMT_PCM44 = 8
AUDIO_FMT_PCM48 = 9
VALID_AUDIO_FORMATS = frozenset({AUDIO_FMT_PCM32, AUDIO_FMT_PCM44, AUDIO_FMT_PCM48})

CTRL_SHOW = 1
CTRL_HIDE = 2
CTRL_AUDIO_STOP = 3
CTRL_PING = 4

KEY_ENTER = 0x01020000
KEY_BACK = 0x01020001
KEY_DPAD_CODES = frozenset({0x01020200, 0x01020202, 0x01020204, 0x01020206})
ENC_MENU = 0x01040000
ENC_VOLUME = 0x01040001

STATE_PUSH = 0
STATE_REPEAT = 1
STATE_RELEASE = 2

_HDR_FMT = "<IHHII"
_VIDEO_FMT = "<HHHH"
_AUDIO_FMT = "<HH"
_CTRL_FMT = "<II"
_TOUCH_FMT = "<IHHI"
_KEY_FMT = "<III"
_ENC_FMT = "<IiI"
_STATUS_FMT = "<IIII"


@dataclass(frozen=True)
class VideoRectPacket:
    seq: int
    flags: int
    x: int
    y: int
    w: int
    h: int
    pixels: bytes


@dataclass(frozen=True)
class AudioPcmPacket:
    seq: int
    flags: int
    audio_format: int
    pcm: bytes


@dataclass(frozen=True)
class CtrlPacket:
    seq: int
    flags: int
    cmd: int
    arg: int


@dataclass(frozen=True)
class TouchPacket:
    seq: int
    flags: int
    state: int
    x: int
    y: int
    ts: int


@dataclass(frozen=True)
class KeyPacket:
    seq: int
    flags: int
    code: int
    state: int
    ts: int


@dataclass(frozen=True)
class EncoderPacket:
    seq: int
    flags: int
    code: int
    direct: int
    pulse: int


@dataclass(frozen=True)
class StatusPacket:
    seq: int
    flags: int
    visible: int
    impose_active: int
    audio_format: int
    rx_frames: int


Cp08Packet = (
    VideoRectPacket
    | AudioPcmPacket
    | CtrlPacket
    | TouchPacket
    | KeyPacket
    | EncoderPacket
    | StatusPacket
)


def _pack_frame(pkt_type: int, flags: int, seq: int, payload: bytes) -> bytes:
    total = HDR_BYTES + len(payload)
    if total > MAX_PACKET_BYTES:
        raise ValueError(f"CP08 packet exceeds {MAX_PACKET_BYTES} B: {total}")
    return (
        struct.pack(_HDR_FMT, CP08_MAGIC, pkt_type, flags, seq, len(payload)) + payload
    )


def encode_video_rect(  # noqa: PLR0913
    x: int,
    y: int,
    w: int,
    h: int,
    pixels: bytes,
    *,
    seq: int = 0,
    eof: bool = False,
) -> bytes:
    if w <= 0 or h <= 0 or x < 0 or y < 0 or x + w > SCREEN_W or y + h > SCREEN_H:
        raise ValueError(f"Video rect out of bounds: ({x}, {y}, {w}, {h})")
    expected = w * h * 2
    if len(pixels) != expected:
        raise ValueError(
            f"Pixel length mismatch: expected {expected}, got {len(pixels)}"
        )
    flags = FLAG_EOF if eof else 0
    payload = struct.pack(_VIDEO_FMT, x, y, w, h) + pixels
    return _pack_frame(PKT_VIDEO_RECT, flags, seq, payload)


def encode_full_frame_bands(frame_rgb565: bytes, *, start_seq: int = 0) -> list[bytes]:
    if len(frame_rgb565) != FRAME_BYTES:
        raise ValueError(
            f"Full frame must be {FRAME_BYTES} bytes, got {len(frame_rgb565)}"
        )
    row_bytes = SCREEN_W * 2
    packets: list[bytes] = []
    for idx in range(BAND_COUNT):
        y = idx * BAND_H
        start = y * row_bytes
        end = (y + BAND_H) * row_bytes
        packets.append(
            encode_video_rect(
                0,
                y,
                SCREEN_W,
                BAND_H,
                frame_rgb565[start:end],
                seq=start_seq + idx,
                eof=(idx == BAND_COUNT - 1),
            )
        )
    return packets


def encode_audio_pcm(audio_format: int, pcm: bytes, *, seq: int = 0) -> bytes:
    if audio_format not in VALID_AUDIO_FORMATS:
        raise ValueError(f"Unsupported IOM_Dsp audio format: {audio_format}")
    if not (4 <= len(pcm) <= MAX_PCM_BYTES) or (len(pcm) % 4 != 0):
        raise ValueError(f"Invalid PCM chunk length: {len(pcm)}")
    payload = struct.pack(_AUDIO_FMT, audio_format, 0) + pcm
    return _pack_frame(PKT_AUDIO_PCM, 0, seq, payload)


def encode_ctrl(cmd: int, arg: int = 0, *, seq: int = 0) -> bytes:
    payload = struct.pack(_CTRL_FMT, cmd, arg)
    return _pack_frame(PKT_CTRL, 0, seq, payload)


def encode_touch(state: int, x: int, y: int, ts: int = 0, *, seq: int = 0) -> bytes:
    if state not in (STATE_PUSH, STATE_REPEAT, STATE_RELEASE):
        raise ValueError(f"Invalid touch state: {state}")
    if not (0 <= x < SCREEN_W and 0 <= y < SCREEN_H):
        raise ValueError(f"Touch coordinates out of range: ({x}, {y})")
    payload = struct.pack(_TOUCH_FMT, state, x, y, ts)
    return _pack_frame(PKT_TOUCH, 0, seq, payload)


def encode_key(code: int, state: int, ts: int = 0, *, seq: int = 0) -> bytes:
    payload = struct.pack(_KEY_FMT, code, state, ts)
    return _pack_frame(PKT_KEY, 0, seq, payload)


def encode_encoder(code: int, direct: int, pulse: int, *, seq: int = 0) -> bytes:
    payload = struct.pack(_ENC_FMT, code, direct, pulse)
    return _pack_frame(PKT_ENCODER, 0, seq, payload)


def encode_status(
    visible: int,
    impose_active: int,
    audio_format: int,
    rx_frames: int,
    *,
    seq: int = 0,
) -> bytes:
    payload = struct.pack(_STATUS_FMT, visible, impose_active, audio_format, rx_frames)
    return _pack_frame(PKT_STATUS, 0, seq, payload)


def _decode_video_rect(seq: int, flags: int, payload: bytes) -> VideoRectPacket:
    if len(payload) < VIDEO_SUBHDR_BYTES:
        raise ValueError("Truncated video rect header")
    x, y, w, h = struct.unpack_from(_VIDEO_FMT, payload, 0)
    pixels = payload[VIDEO_SUBHDR_BYTES:]
    if w == 0 or h == 0 or x + w > SCREEN_W or y + h > SCREEN_H:
        raise ValueError(f"Video rect out of bounds: ({x}, {y}, {w}, {h})")
    if len(pixels) != w * h * 2:
        raise ValueError(f"Video pixel length mismatch: {len(pixels)} != {w * h * 2}")
    return VideoRectPacket(seq=seq, flags=flags, x=x, y=y, w=w, h=h, pixels=pixels)


def _decode_audio_pcm(seq: int, flags: int, payload: bytes) -> AudioPcmPacket:
    if len(payload) < AUDIO_SUBHDR_BYTES + 4:
        raise ValueError("Truncated audio packet")
    audio_format, _res = struct.unpack_from(_AUDIO_FMT, payload, 0)
    pcm = payload[AUDIO_SUBHDR_BYTES:]
    if audio_format not in VALID_AUDIO_FORMATS:
        raise ValueError(f"Invalid audio format: {audio_format}")
    if len(pcm) > MAX_PCM_BYTES or len(pcm) % 4 != 0:
        raise ValueError(f"Invalid PCM payload length: {len(pcm)}")
    return AudioPcmPacket(seq=seq, flags=flags, audio_format=audio_format, pcm=pcm)


def _decode_ctrl(seq: int, flags: int, payload: bytes) -> CtrlPacket:
    if len(payload) != 8:
        raise ValueError(f"Invalid ctrl payload length: {len(payload)}")
    cmd, arg = struct.unpack(_CTRL_FMT, payload)
    return CtrlPacket(seq=seq, flags=flags, cmd=cmd, arg=arg)


def _decode_touch(seq: int, flags: int, payload: bytes) -> TouchPacket:
    if len(payload) != 12:
        raise ValueError(f"Invalid touch payload length: {len(payload)}")
    state, x, y, ts = struct.unpack(_TOUCH_FMT, payload)
    return TouchPacket(seq=seq, flags=flags, state=state, x=x, y=y, ts=ts)


def _decode_key(seq: int, flags: int, payload: bytes) -> KeyPacket:
    if len(payload) != 12:
        raise ValueError(f"Invalid key payload length: {len(payload)}")
    code, state, ts = struct.unpack(_KEY_FMT, payload)
    return KeyPacket(seq=seq, flags=flags, code=code, state=state, ts=ts)


def _decode_encoder(seq: int, flags: int, payload: bytes) -> EncoderPacket:
    if len(payload) != 12:
        raise ValueError(f"Invalid encoder payload length: {len(payload)}")
    code, direct, pulse = struct.unpack(_ENC_FMT, payload)
    return EncoderPacket(seq=seq, flags=flags, code=code, direct=direct, pulse=pulse)


def _decode_status(seq: int, flags: int, payload: bytes) -> StatusPacket:
    if len(payload) != 16:
        raise ValueError(f"Invalid status payload length: {len(payload)}")
    visible, impose_active, audio_format, rx_frames = struct.unpack(
        _STATUS_FMT, payload
    )
    return StatusPacket(
        seq=seq,
        flags=flags,
        visible=visible,
        impose_active=impose_active,
        audio_format=audio_format,
        rx_frames=rx_frames,
    )


_PACKET_DECODERS: dict[int, Callable[[int, int, bytes], Cp08Packet]] = {
    PKT_VIDEO_RECT: _decode_video_rect,
    PKT_AUDIO_PCM: _decode_audio_pcm,
    PKT_CTRL: _decode_ctrl,
    PKT_TOUCH: _decode_touch,
    PKT_KEY: _decode_key,
    PKT_ENCODER: _decode_encoder,
    PKT_STATUS: _decode_status,
}


def decode_packet(raw: bytes) -> Cp08Packet:
    if len(raw) < HDR_BYTES or len(raw) > MAX_PACKET_BYTES:
        raise ValueError(f"Invalid CP08 packet size: {len(raw)}")
    magic, pkt_type, flags, seq, payload_len = struct.unpack_from(_HDR_FMT, raw, 0)
    if magic != CP08_MAGIC:
        raise ValueError(f"Bad CP08 magic: 0x{magic:08x}")
    if HDR_BYTES + payload_len != len(raw):
        raise ValueError(
            f"CP08 payload length mismatch: header={payload_len}, actual={len(raw) - HDR_BYTES}"
        )
    decoder = _PACKET_DECODERS.get(pkt_type)
    if decoder is None:
        raise ValueError(f"Unknown CP08 packet type: 0x{pkt_type:04x}")
    return decoder(seq, flags, raw[HDR_BYTES:])
