"""Tests for CP08 v1 USB protocol, Radxa C test streamer, and SH-4 CarPlay client."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
import re
import shutil
import struct
import subprocess
import sys

import pytest

from tools.app_carplay_streamer import (
    DEFAULT_EVIDENCE_PATH,
    EXPECTED_BLOB_SHA256,
    EXPECTED_BLOB_SIZE,
    SOURCE_PATH,
    build_report,
    generate_xanavi_ram_staging_lines,
)
from tools.carplay_mac_viewer import rgb565_to_ppm
from tools.carplay_protocol import (
    AUDIO_FMT_PCM32,
    AUDIO_FMT_PCM44,
    AUDIO_FMT_PCM48,
    BAND_COUNT,
    BAND_H,
    CP08_MAGIC,
    CTRL_AUDIO_STOP,
    CTRL_HIDE,
    CTRL_PING,
    CTRL_SHOW,
    DEFAULT_PCM_CHUNK,
    ENC_MENU,
    FLAG_EOF,
    FRAME_BYTES,
    HDR_BYTES,
    KEY_BACK,
    KEY_ENTER,
    MAX_PACKET_BYTES,
    PKT_AUDIO_PCM,
    PKT_CTRL,
    PKT_ENCODER,
    PKT_KEY,
    PKT_STATUS,
    PKT_TOUCH,
    PKT_VIDEO_RECT,
    SCREEN_H,
    SCREEN_W,
    STATE_PUSH,
    STATE_RELEASE,
    USB_IFACE_CLASS,
    USB_IFACE_PROTOCOL,
    USB_IFACE_SUBCLASS,
    USB_PID,
    USB_VID,
    AudioPcmPacket,
    CtrlPacket,
    EncoderPacket,
    KeyPacket,
    StatusPacket,
    TouchPacket,
    VideoRectPacket,
    decode_packet,
    encode_audio_pcm,
    encode_ctrl,
    encode_encoder,
    encode_full_frame_bands,
    encode_key,
    encode_status,
    encode_touch,
    encode_video_rect,
)

ROOT = Path(__file__).resolve().parents[1]


def _parse_c_defines(header_path: Path) -> dict[str, int]:
    defines: dict[str, int] = {}
    pat = re.compile(r"^#define\s+(CP08_[A-Z0-9_]+)\s+(0x[0-9A-Fa-f]+|\d+)U?\b")
    for line in header_path.read_text(encoding="utf-8").splitlines():
        m = pat.match(line.strip())
        if m:
            defines[m.group(1)] = int(m.group(2), 0)
    return defines


def test_c_header_matches_python_protocol() -> None:
    defs = _parse_c_defines(ROOT / "tools" / "carplay-gadget" / "cp08_proto.h")
    expected = {
        "CP08_USB_VID": USB_VID,
        "CP08_USB_PID": USB_PID,
        "CP08_USB_IFACE_CLASS": USB_IFACE_CLASS,
        "CP08_USB_IFACE_SUBCLASS": USB_IFACE_SUBCLASS,
        "CP08_USB_IFACE_PROTOCOL": USB_IFACE_PROTOCOL,
        "CP08_SCREEN_W": SCREEN_W,
        "CP08_SCREEN_H": SCREEN_H,
        "CP08_BAND_H": BAND_H,
        "CP08_MAX_PACKET_BYTES": MAX_PACKET_BYTES,
        "CP08_HDR_BYTES": HDR_BYTES,
        "CP08_DEFAULT_PCM_CHUNK": DEFAULT_PCM_CHUNK,
        "CP08_MAGIC": CP08_MAGIC,
        "CP08_FLAG_EOF": FLAG_EOF,
        "CP08_PKT_VIDEO_RECT": PKT_VIDEO_RECT,
        "CP08_PKT_AUDIO_PCM": PKT_AUDIO_PCM,
        "CP08_PKT_CTRL": PKT_CTRL,
        "CP08_PKT_TOUCH": PKT_TOUCH,
        "CP08_PKT_KEY": PKT_KEY,
        "CP08_PKT_ENCODER": PKT_ENCODER,
        "CP08_PKT_STATUS": PKT_STATUS,
        "CP08_AUDIO_FMT_PCM32": AUDIO_FMT_PCM32,
        "CP08_AUDIO_FMT_PCM44": AUDIO_FMT_PCM44,
        "CP08_AUDIO_FMT_PCM48": AUDIO_FMT_PCM48,
        "CP08_CTRL_SHOW": CTRL_SHOW,
        "CP08_CTRL_HIDE": CTRL_HIDE,
        "CP08_CTRL_AUDIO_STOP": CTRL_AUDIO_STOP,
        "CP08_CTRL_PING": CTRL_PING,
    }
    for name, value in expected.items():
        assert defs[name] == value, f"{name} mismatch between C header and Python"


def test_protocol_roundtrip_and_usb_hs_framing() -> None:
    frame = bytes(range(256)) * (FRAME_BYTES // 256)
    bands = encode_full_frame_bands(frame, start_seq=10)
    assert len(bands) == BAND_COUNT
    for i, pkt in enumerate(bands):
        assert len(pkt) <= MAX_PACKET_BYTES
        # Guaranteed USB 2.0 HS short-packet termination without ZLP
        assert len(pkt) % 512 != 0
        dec = decode_packet(pkt)
        assert isinstance(dec, VideoRectPacket)
        assert (dec.x, dec.y, dec.w, dec.h, dec.seq) == (
            0,
            i * BAND_H,
            SCREEN_W,
            BAND_H,
            10 + i,
        )
        assert dec.flags == (FLAG_EOF if i == BAND_COUNT - 1 else 0)

    pcm_pkt = encode_audio_pcm(
        AUDIO_FMT_PCM48, b"\x01\x02\x03\x04" * (DEFAULT_PCM_CHUNK // 4), seq=55
    )
    assert len(pcm_pkt) <= MAX_PACKET_BYTES and len(pcm_pkt) % 512 != 0
    dec_pcm = decode_packet(pcm_pkt)
    assert isinstance(dec_pcm, AudioPcmPacket)
    assert (
        dec_pcm.audio_format == AUDIO_FMT_PCM48
        and len(dec_pcm.pcm) == DEFAULT_PCM_CHUNK
    )

    for raw, cls in (
        (encode_ctrl(CTRL_SHOW, 0, seq=1), CtrlPacket),
        (encode_touch(STATE_PUSH, 320, 240, 100, seq=2), TouchPacket),
        (encode_key(KEY_BACK, STATE_RELEASE, 200, seq=3), KeyPacket),
        (encode_encoder(ENC_MENU, -1, 2, seq=4), EncoderPacket),
        (encode_status(1, 0, AUDIO_FMT_PCM48, 42, seq=5), StatusPacket),
    ):
        assert len(raw) % 512 != 0
        assert isinstance(decode_packet(raw), cls)

    with pytest.raises(ValueError, match="Bad CP08 magic"):
        decode_packet(b"\x00" * 16)
    with pytest.raises(ValueError, match="Video rect out of bounds"):
        encode_video_rect(799, 0, 2, 1, b"\x00\x00\x00\x00")
    with pytest.raises(ValueError, match="Invalid PCM chunk length"):
        encode_audio_pcm(AUDIO_FMT_PCM48, b"\x00\x00")


def test_radxa_gadget_script_syntax() -> None:
    bash = shutil.which("bash")
    if bash is None:
        pytest.skip("bash not available")
    script_path = ROOT / "tools" / "carplay-gadget" / "setup_usb_gadget.sh"
    res = subprocess.run(  # noqa: S603
        [bash, "-n", str(script_path)],
        capture_output=True,
        text=True,
        check=False,
    )
    assert res.returncode == 0, res.stderr
    text = script_path.read_text(encoding="utf-8")
    assert 'echo "high-speed" > max_speed' in text
    assert 'umount "${FFS_DIR}" || true' not in text
    assert text.index('umount "${FFS_DIR}"') < text.index(
        'rmdir "${GADGET_DIR}/functions/ffs.cp08"'
    )


def _decode_cp08_stream(raw: bytes) -> list[object]:
    pos = 0
    packets: list[object] = []
    while pos < len(raw):
        magic, _ptype, _flags, _seq, plen = struct.unpack_from("<IHHII", raw, pos)
        assert magic == CP08_MAGIC
        pkt_end = pos + HDR_BYTES + plen
        packets.append(decode_packet(raw[pos:pkt_end]))
        pos = pkt_end
    assert pos == len(raw)
    return packets


def test_radxa_c_streamer_compile_and_loopback(tmp_path: Path) -> None:
    if sys.platform == "win32":
        pytest.skip("POSIX C streamer test not supported on win32")
    cc = shutil.which("cc") or shutil.which("clang") or shutil.which("gcc")
    if cc is None:
        pytest.skip("C compiler not available")

    exe = tmp_path / "cp08_test_streamer"
    build = subprocess.run(  # noqa: S603
        [
            cc,
            "-O2",
            "-std=c11",
            "-Wall",
            "-Wextra",
            "-Werror",
            "-o",
            str(exe),
            str(ROOT / "tools" / "carplay-gadget" / "cp08_test_streamer.c"),
            "-lm",
            "-lpthread",
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert build.returncode == 0, build.stderr

    # Feed uplink touch/key/encoder/status packets into C streamer
    rx_file = tmp_path / "rx.bin"
    tx_file = tmp_path / "tx.bin"
    rx_file.write_bytes(
        encode_touch(STATE_PUSH, 400, 240, 1001, seq=1)
        + encode_key(KEY_ENTER, STATE_PUSH, 1002, seq=2)
        + encode_encoder(ENC_MENU, 1, 1, seq=3)
        + encode_status(1, 0, AUDIO_FMT_PCM48, 5, seq=4)
    )

    run = subprocess.run(  # noqa: S603
        [
            str(exe),
            "--loopback",
            str(tx_file),
            "--rx",
            str(rx_file),
            "--frames",
            "2",
            "--audio-chunks",
            "2",
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert run.returncode == 0, run.stderr
    assert (
        "LOOPBACK_DONE frames=2 audio_chunks=2 rx_touch=1 rx_key=1 rx_enc=1 rx_status=1"
        in run.stdout
    )
    assert "RX TOUCH seq=1 state=PUSH x=400 y=240" in run.stdout

    # Parse every emitted downlink packet from tx.bin
    packets = _decode_cp08_stream(tx_file.read_bytes())

    # Expect: CTRL_SHOW + 2*12 VIDEO_RECT + 2 AUDIO_PCM + CTRL_PING = 28 packets
    assert len(packets) == 1 + 2 * BAND_COUNT + 2 + 1
    assert isinstance(packets[0], CtrlPacket) and packets[0].cmd == CTRL_SHOW
    assert isinstance(packets[-1], CtrlPacket) and packets[-1].cmd == CTRL_PING

    # Verify green touch crosshair was rendered at (400, 240) in band 6 (y=240..279)
    band6 = packets[1 + 6]
    assert isinstance(band6, VideoRectPacket) and band6.y == 240
    px_400_240 = struct.unpack_from("<H", band6.pixels, 400 * 2)[0]
    expected_green = ((0 & 0xF8) << 8) | ((255 & 0xFC) << 3) | (80 >> 3)
    assert px_400_240 == expected_green

    audio_pkts = [p for p in packets if isinstance(p, AudioPcmPacket)]
    assert len(audio_pkts) == 2
    assert all(
        p.audio_format == AUDIO_FMT_PCM48 and len(p.pcm) == DEFAULT_PCM_CHUNK
        for p in audio_pkts
    )

    # Verify --audio-be swaps 16-bit PCM byte order identically
    tx_be = tmp_path / "tx_be.bin"
    run_be = subprocess.run(  # noqa: S603
        [
            str(exe),
            "--loopback",
            str(tx_be),
            "--frames",
            "0",
            "--audio-chunks",
            "1",
            "--audio-be",
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert run_be.returncode == 0, run_be.stderr
    be_audio = next(
        (
            p
            for p in _decode_cp08_stream(tx_be.read_bytes())
            if isinstance(p, AudioPcmPacket)
        ),
        None,
    )
    assert be_audio is not None
    le_words = struct.unpack("<16H", audio_pkts[0].pcm[:32])
    be_words = struct.unpack(">16H", be_audio.pcm[:32])
    assert le_words == be_words


def test_autokit_carlinkit_skeleton_compile_and_self_test(tmp_path: Path) -> None:
    if sys.platform == "win32":
        pytest.skip("POSIX C Carlinkit test not supported on win32")
    cc = shutil.which("cc") or shutil.which("clang") or shutil.which("gcc")
    if cc is None:
        pytest.skip("C compiler not available")

    exe = tmp_path / "cp08_carlinkit"
    build = subprocess.run(  # noqa: S603
        [
            cc,
            "-O2",
            "-std=c11",
            "-Wall",
            "-Wextra",
            "-Werror",
            "-o",
            str(exe),
            str(ROOT / "tools" / "carplay-gadget" / "cp08_carlinkit.c"),
            "-lm",
            "-lpthread",
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert build.returncode == 0, build.stderr

    run = subprocess.run(  # noqa: S603
        [str(exe), "--self-test"], capture_output=True, text=True, check=False
    )
    assert run.returncode == 0, run.stderr
    assert "AUTOKIT_SELF_TEST=PASS" in run.stdout


def test_mac_viewer_rgb565_to_ppm_conversion() -> None:
    # Pure red (0xF800) followed by pure green (0x07E0) and pure blue (0x001F)
    fb = bytearray(FRAME_BYTES)
    struct.pack_into("<HHH", fb, 0, 0xF800, 0x07E0, 0x001F)
    ppm = rgb565_to_ppm(fb)
    hdr = b"P6 800 480 255\n"
    assert ppm.startswith(hdr)
    assert len(ppm) == len(hdr) + SCREEN_W * SCREEN_H * 3
    assert ppm[len(hdr) : len(hdr) + 9] == bytes([255, 0, 0, 0, 255, 0, 0, 0, 255])


def test_sh4_client_evidence_and_ram_staging_contract() -> None:
    evidence = json.loads((ROOT / DEFAULT_EVIDENCE_PATH).read_text(encoding="utf-8"))
    source_sha = hashlib.sha256((ROOT / SOURCE_PATH).read_bytes()).hexdigest()
    assert evidence["source"]["sha256"] == source_sha

    blob = bytes.fromhex(evidence["assembled_blob"]["hex"])
    assert len(blob) == EXPECTED_BLOB_SIZE
    assert hashlib.sha256(blob).hexdigest() == EXPECTED_BLOB_SHA256
    assert evidence["assembled_blob"]["pic_body_identical_across_bases"] is True

    q = evidence["qemu_execution"]
    assert q["coverage_complete"] is True
    assert q["instructions_covered"] == q["instructions_total"]
    assert q["branch_outcomes_covered"] == q["branch_outcomes_total"]
    assert q["branch_outcomes_total"] == q["conditional_branches"] * 2

    lines = generate_xanavi_ram_staging_lines(blob, 0x0EFF0000, 0x0EFF2000)
    assert any(line == "m 0x0eff0000,4" for line in lines)
    assert any(
        f"call 0x0905d4e0,0,0x0eff0000,{EXPECTED_BLOB_SIZE}" in line for line in lines
    )
    assert any(
        f"call 0x092e2e40,0x0eff0000,{EXPECTED_BLOB_SIZE}" in line for line in lines
    )
    assert any("call 0x0eff004c,0x0eff2000" in line for line in lines)


@pytest.mark.slow
def test_sh4_client_qemu_live_parity() -> None:
    if shutil.which("qemu-system-sh4") is None:
        pytest.skip("qemu-system-sh4 not available")
    report = build_report(ROOT)
    expected = json.loads((ROOT / DEFAULT_EVIDENCE_PATH).read_text(encoding="utf-8"))
    assert report == expected
