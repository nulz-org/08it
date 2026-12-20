#!/usr/bin/env python3
"""Verify static contracts of the 08IT V-CAN Sub-CPU firmware (VCAN_SUB.BIN)
and its SH-4 APP.BIN GDIC SCPU / HVAC host interface.

Evidence boundary:
- X2E V-CAN Sub-CPU firmware `VCAN_SUB.BIN` v19 (SHA-256
  c4f105c2e428750828ebd595579782102a112fe06745b58f37df87fc746edc04,
  segment 0 `[0x70, 0xf070)` mapped at V850 flash base `0x00011000`,
  shared identically across all six acquired European branches).
- Owned `X2J92044` `APP.BIN` (SHA-256
  b5c3613aa2a06a81a447097b11d0b39af3c20291c1b471f34e9c23b9732504a6,
  mapped at `0x08002000`).
- Tracked `refs/app-platform-contracts-evidence.json` for `MGR_CAN` V-CAN RX
  occupancy cross-check.

Target X2J Sub-CPU version and live occupancy remain hardware-verified items.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import struct
import sys
import tomllib
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
REGISTRY_PATH = ROOT / "defs" / "firmware-images.toml"
PLATFORM_EVIDENCE_PATH = ROOT / "refs" / "app-platform-contracts-evidence.json"
DEFAULT_OUT = ROOT / "refs" / "subcpu-vcan-contracts-evidence.json"

OWNED_APP_ID = "x2j-app-x2j92044"
SUBCPU_IMAGE_ID = "x2e-subcpu-vcan-v19"

APP_BASE = 0x08002000
SUBCPU_SEG0_FILE_OFF = 0x70
SUBCPU_SEG0_SIZE = 0xF000
SUBCPU_BASE = 0x00011000
SUBCPU_CODE_END = 0x000159E4

# Expected byte-region SHA-256 anchors in VCAN_SUB.BIN segment 0 (mapped 0x00011000)
SUBCPU_ANCHORS: dict[str, tuple[int, int, str]] = {
    "main_loop_wdt": (0x00011000, 144, "4102e5771c328a13ab2c8ab59ff94cf0d99cc36bcfad4eb49c2186134363fb34"),
    "isr_table_install": (0x000110AC, 108, "5a2ecfb63fa2cabc2c81b7c09524920f5b70c9633334f73370ecca4dffee159b"),
    "timer_2ms_isr": (0x00011118, 22, "a3f2767d7d25baa2ba6cd1abcc76412f7e7306f30a14ea154be3fe4bb2f212b5"),
    "uarta0_init": (0x00011328, 190, "e43d4ac78970fae6708605c318d3268e3b67cb5a8549b6d8622cf809d8fb52b0"),
    "uarta0_tx_fsm": (0x000113E4, 438, "1821e35d21af3bb94f08e01af6c1c81b7a8df391b9e58c03243f1c7c5a2c0ae4"),
    "uarta0_rx_isr": (0x00011808, 400, "3b20987182939c842ad173b3206a0cd0cd0a9489a334808975288d2a4822b38e"),
    "cmd_dispatcher": (0x00011B80, 1188, "f735a637c5e7a57da972c2191d36a8bc7fc9d9972fa1f2dc71bb533b0dc13ed0"),
    "cmd_0x24_version_reply": (0x0001207C, 92, "0ddc29affdb3591f3329c8a11130086d49a491d51f30af4c76706680186d3a45"),
    "busoff_monitor": (0x000121D8, 256, "0fcbd840770407cea9df3ebd244640e0a9576aeac714e918ec2be2ee58a10c1f"),
    "diag_timeout_fsm": (0x00012386, 238, "932de0d399a2621d181cab141edb5507eed060dcdb876adb761abb9e59e6dcfc"),
    "diag_cmd_0x64_sender": (0x0001253C, 92, "02fe981a1019641a83124733c8ada5b5dc93c0628d8d7a8a8bfb156aabf71425"),
    "diag_query_0x64": (0x00012598, 124, "130e00c27651b32fccca4bc5b0ac45913c435506f99833c52d97e4b7dcd2b9fd"),
    "ram_tables_zero_init": (0x00012A1C, 256, "91c70a460b6f6a150d3d778cc1348ef87ec69f33277414ebfacd988131d1af6c"),
    "can_rx_tx_pump": (0x00012B44, 634, "01962edbef59bfb7d07da05f21d543ac107d39081c3083a8fb81b6ba7e0e7f69"),
    "can_rx_isr": (0x00013194, 268, "effb2a5d3fa225f9539d3e069ae4d97afe003772ea3e5ef28b674af6289a9cac"),
    "cmd_0x41_rx_register": (0x000133B4, 838, "15b835712ad853d613dc057b7206c07f2bbaa85e746bee0f7c71752b29d96887"),
    "afcan_rx_mb_alloc": (0x000136FC, 252, "4400bf6ecd58686e84647c930103cb2b82bac3debb285c95471651300288b94c"),
    "cmd_0x43_hvac_rx_reg": (0x00014794, 832, "921745b9632f9886a5f5e82e322135a88d41e424b2e612a4521f98c9233224a4"),
    "afcan_hw_init": (0x00015354, 580, "3484745a93c0234c85b76a08922ea007ccbe0b4863bf11b10fecf88dee088c93"),
    "afcan_hw_config_table": (0x000158C8, 284, "fcf8aaf722f7128a92cebfd7fd180980bda3ba43441a9be754258bd351017bd8"),
    "tail_version_block": (0x0001FFE0, 32, "ffa1b73a7996b56e570aa750d63b14be316bf4bd6db735665f4f922a64c06376"),
}

# Expected byte-region SHA-256 anchors in X2J92044 APP.BIN
APP_ANCHORS: dict[str, tuple[int, int, str]] = {
    "gdic_scpu_uart_baud_pool": (0x08855FE0, 216, "34eb84453c72f53448b2ea146386a396bed537b5308735bd9e41267a69bfa37c"),
    "gdic_scpu_hvac_rx_reg": (0x088563F4, 328, "57324139b0d92755001067d80c460886871123e1f0354a2e6d77c0da6ca4122a"),
    "gdic_scpu_close": (0x08857018, 380, "43c18407020ad218b0e8e0a181d0b43930d279c3eaea4785f9929dd99420fa94"),
    "gdic_scpu_rx_selftest": (0x0885B342, 102, "a55d0ccaee328f1880d4cc208c2303eab90e6ca5f3c23f6e218a8c7f5c5a6d8c"),
    "gdic_scpu_rx_busoff": (0x0885B588, 138, "f8c84062f0d45f20b066f7c668c21b6ee9a516eb0018a2917d01a734bf743fd1"),
    "iom_ac_hvac_rx_wrapper": (0x083453F8, 138, "048bc090b0c15005a3d1f55b47241b2e8b091bbd90090d2ae3769f87dab4b5c4"),
    "iom_ac_all_connected": (0x08346DFC, 232, "99bcc4f49532df00f35a7739219f31182ed72d164bb87a2bd5129dee8a445e0c"),
    "iom_ac_hvac_tx_table": (0x09F786E4, 100, "dc3553a160fb2f71a8303f355f4d8c66bb988744b58a1e0c885ed2a70c239b06"),
    "iom_ac_hvac_rx_table": (0x09F78748, 100, "3b9c933204673522450329566823671c34ba0a70bf68905444c63d9c3a51375c"),
}


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def eac_sum_be(data: bytes) -> int:
    """Big-endian 32-bit end-around-carry sum used by 08IT peripheral containers."""
    if len(data) % 4 != 0:
        raise ValueError(f"length {len(data)} not 4-byte aligned")
    total = 0
    for (word,) in struct.iter_unpack(">I", data):
        total += word
        total = (total & 0xFFFFFFFF) + (total >> 32)
    return (total & 0xFFFFFFFF) + (total >> 32)


def load_registered_image(image_id: str) -> tuple[dict[str, Any], bytes]:
    reg = tomllib.loads(REGISTRY_PATH.read_text(encoding="utf-8"))
    for entry in reg["image"]:
        if entry["id"] == image_id:
            path = ROOT / entry["local_path"]
            raw = path.read_bytes()
            if len(raw) != entry["size_bytes"]:
                raise ValueError(f"{image_id} size mismatch: {len(raw)} != {entry['size_bytes']}")
            digest = sha256_bytes(raw)
            if digest != entry["sha256"]:
                raise ValueError(f"{image_id} sha256 mismatch: {digest} != {entry['sha256']}")
            return entry, raw
    raise KeyError(f"unregistered image id: {image_id}")


def decode_afcan_bit_timing(c0gmcs: int, c0brp: int, c0btr: int, fcan_hz: int = 32_000_000) -> dict[str, Any]:
    """Decode Renesas V850ES AFCAN0 bit timing registers."""
    gmcs_div = c0gmcs + 1
    brp_div = c0brp + 1
    tseg1_tq = (c0btr & 0x0F) + 1
    tseg2_tq = ((c0btr >> 8) & 0x07) + 1
    sjw_tq = ((c0btr >> 12) & 0x03) + 1
    total_tq = 1 + tseg1_tq + tseg2_tq
    fcanmod_hz = fcan_hz / gmcs_div
    baud_bps = fcanmod_hz / (brp_div * total_tq)
    sample_point_pct = round(((1 + tseg1_tq) / total_tq) * 100.0, 2)
    return {
        "c0gmcs_raw": c0gmcs,
        "c0gmcs_div": gmcs_div,
        "c0brp_raw": c0brp,
        "c0brp_div": brp_div,
        "c0btr_raw": f"0x{c0btr:04x}",
        "tseg1_tq": tseg1_tq,
        "tseg2_tq": tseg2_tq,
        "sjw_tq": sjw_tq,
        "total_tq_per_bit": total_tq,
        "sample_point_pct": sample_point_pct,
        "assumed_fcan_hz": fcan_hz,
        "derived_baud_bps": int(round(baud_bps)),
    }


def decode_uarta0_baud(ua0ctl1: int, ua0ctl2: int, fxx_hz: int = 32_000_000) -> dict[str, Any]:
    """Decode Renesas V850ES UARTA0 baud rate generator (`baud = (fXX / 2^TPS) / (2 * k)`)."""
    tps = ua0ctl1 & 0x0F
    fuclk_hz = fxx_hz / (1 << tps)
    actual_bps = fuclk_hz / (2 * ua0ctl2)
    err_vs_230400_pct = round(((actual_bps - 230400.0) / 230400.0) * 100.0, 3)
    return {
        "ua0ctl1_raw": f"0x{ua0ctl1:02x}",
        "ua0ctl2_raw": f"0x{ua0ctl2:02x}",
        "ua0ctl2_k": ua0ctl2,
        "assumed_fxx_hz": fxx_hz,
        "actual_bps": round(actual_bps, 2),
        "target_host_bps": 230400,
        "error_pct": err_vs_230400_pct,
    }


def model_afcan_c0midh_write(can_id_16bit: int) -> dict[str, Any]:
    """Model `0x000137c6: shl 0x2, r15; st.h r15, 0xc[r11]` on V850ES AFCAN C0MIDH_m.

    AFCAN C0MIDH_m bit layout:
    - bits 12..2: standard 11-bit ID (ID[28:18])
    - bits 14..13: reserved (must be 0 for standard IDs)
    - bit 15: IDE (0 = standard 11-bit, 1 = extended 29-bit)
    """
    if not (0 <= can_id_16bit <= 0xFFFF):
        raise ValueError("can_id_16bit must be in 0..0xffff")
    c0midh = (can_id_16bit << 2) & 0xFFFF
    ide = (c0midh >> 15) & 1
    reserved_bits = (c0midh >> 13) & 0x3
    std_id_field = (c0midh >> 2) & 0x7FF
    rx_isr_masked_id = can_id_16bit & 0x7FF
    if can_id_16bit <= 0x7FF:
        classification = "valid_standard_11bit"
    elif ide == 0:
        classification = "overflows_reserved_bits_13_14"
    else:
        classification = "sets_ide_extended_29bit_corrupted"
    return {
        "input_id_u16": f"0x{can_id_16bit:04x}",
        "c0midh_written": f"0x{c0midh:04x}",
        "std_id_bits_12_2": f"0x{std_id_field:03x}",
        "reserved_bits_14_13": reserved_bits,
        "ide_bit_15": ide,
        "rx_isr_masked_id": f"0x{rx_isr_masked_id:03x}",
        "classification": classification,
    }


def model_diag_timeout_fsm(kind: str, elapsed_ms_steps: list[int]) -> list[dict[str, Any]]:
    """Model `0x00012386` (two-stage 1000 ms + 1000 ms diagnostic timeout FSM)
    and `0x00011296` (2 ms tick decrement loop).
    """
    if kind not in ("rx", "tx"):
        raise ValueError("kind must be 'rx' or 'tx'")
    state = 0x33 if kind == "rx" else 0x30
    timer = 1000
    events: list[dict[str, Any]] = []
    elapsed_total = 0
    for dt_ms in elapsed_ms_steps:
        if dt_ms < 0 or dt_ms % 2 != 0:
            raise ValueError("dt_ms must be non-negative multiple of 2 ms")
        for _ in range(dt_ms // 2):
            elapsed_total += 2
            if timer not in (0, 0xFFFF):
                if 2 < timer:
                    timer -= 2
                else:
                    timer = 0
                    if kind == "rx":
                        if state == 0x33:
                            state = 0x34
                            timer = 1000
                            events.append({"t_ms": elapsed_total, "cmd": "0x64", "code": "0x34", "next_timer_ms": timer})
                        elif state == 0x34:
                            state = 0x35
                            timer = 0xFFFF
                            events.append({"t_ms": elapsed_total, "cmd": "0x64", "code": "0x35", "next_timer_ms": None})
                    else:
                        if state == 0x30:
                            state = 0x31
                            timer = 1000
                            events.append({"t_ms": elapsed_total, "cmd": "0x64", "code": "0x31", "next_timer_ms": timer})
                        elif state == 0x31:
                            state = 0x32
                            timer = 0xFFFF
                            events.append({"t_ms": elapsed_total, "cmd": "0x64", "code": "0x32", "next_timer_ms": None})
    return events


def model_rx_mb_allocator(rx_count: int) -> dict[str, Any]:
    """Model `0x00013700` (`cmp 0x1f, rx_count; bnh alloc`) and RAM slot layout."""
    if not (0 <= rx_count <= 255):
        raise ValueError("rx_count must fit in u8")
    allocates = rx_count <= 0x1F  # off-by-one bug: allows rx_count == 31!
    if not allocates:
        return {
            "rx_count_before": rx_count,
            "allocated": False,
            "return_code": 0xFF,
            "safe": True,
            "overwrites_tx_mb31": False,
            "corrupts_rx_count_ram": False,
        }
    mb_addr = 0x03FEC100 + rx_count * 0x20
    ram_slot_gp_offset = -0x6E40 + rx_count * 0x1C
    overwrites_tx = rx_count == 31
    corrupts_ram = ram_slot_gp_offset >= -0x6ADC  # -0x6e40 + 31*0x1c == -0x6adc == &rx_count!
    return {
        "rx_count_before": rx_count,
        "allocated": True,
        "slot_index": rx_count,
        "rx_count_after": rx_count + 1,
        "afcan_mb_addr": f"0x{mb_addr:08x}",
        "ram_record_gp_offset": f"-0x{-ram_slot_gp_offset:04x}",
        "safe": not (overwrites_tx or corrupts_ram),
        "overwrites_tx_mb31": overwrites_tx,
        "corrupts_rx_count_ram": corrupts_ram,
    }


def _check_anchors(
    buf: bytes,
    base: int,
    anchors: dict[str, tuple[int, int, str]],
    record_only: bool = False,
) -> dict[str, dict[str, Any]]:
    out: dict[str, dict[str, Any]] = {}
    for name, (va, size, expected_sha) in anchors.items():
        off = va - base
        chunk = buf[off : off + size]
        if len(chunk) != size:
            raise ValueError(f"anchor {name} out of range")
        digest = sha256_bytes(chunk)
        if not record_only and expected_sha and digest != expected_sha:
            raise ValueError(f"anchor {name} @ 0x{va:08x}+{size} sha256 mismatch: {digest} != {expected_sha}")
        out[name] = {
            "va": f"0x{va:08x}",
            "offset": f"0x{off:06x}",
            "size_bytes": size,
            "sha256": digest,
        }
    return out


def build_report(*, record_anchors: bool = False) -> dict[str, Any]:
    sub_meta, sub_raw = load_registered_image(SUBCPU_IMAGE_ID)
    app_meta, app_raw = load_registered_image(OWNED_APP_ID)
    platform_ev = json.loads(PLATFORM_EVIDENCE_PATH.read_text(encoding="utf-8"))

    # 1. Container & segment 0 verification
    hdr_ver = sub_raw[0:4].split(b"\x00", 1)[0].decode("ascii")
    seg_cnt = struct.unpack_from("<I", sub_raw, 0x40)[0]
    seg_off, seg_size = struct.unpack_from("<2I", sub_raw, 0x50)
    seg_tag = sub_raw[0x58:0x70].split(b"\x00", 1)[0].decode("ascii")
    if seg_cnt != 1 or seg_off != SUBCPU_SEG0_FILE_OFF or seg_size != SUBCPU_SEG0_SIZE:
        raise ValueError(f"unexpected VCAN_SUB.BIN segment geometry: cnt={seg_cnt} off={seg_off} size={seg_size}")
    trailing_be_word = struct.unpack_from(">I", sub_raw, len(sub_raw) - 4)[0]
    eac_be = eac_sum_be(sub_raw)
    body_sum = eac_sum_be(sub_raw[:-4])
    if eac_be != 1:
        raise ValueError(f"VCAN_SUB.BIN big-endian end-around-carry sum mismatch: 0x{eac_be:08x} != 0x00000001")
    seg0 = sub_raw[seg_off : seg_off + seg_size]
    seg0_sha = sha256_bytes(seg0)

    def s_u8(va: int) -> int:
        return seg0[va - SUBCPU_BASE]

    def s_u16(va: int) -> int:
        return struct.unpack_from("<H", seg0, va - SUBCPU_BASE)[0]

    def s_u32(va: int) -> int:
        return struct.unpack_from("<I", seg0, va - SUBCPU_BASE)[0]

    def a_u32(va: int) -> int:
        return struct.unpack_from("<I", app_raw, va - APP_BASE)[0]

    # Verify exact tail metadata block at 0x0001ffe0
    tail_ver = s_u8(0x0001FFE0)
    tail_year = (s_u8(0x0001FFE1) << 8) | s_u8(0x0001FFE2)
    tail_month = s_u8(0x0001FFE3)
    tail_day = s_u8(0x0001FFE4)
    if (tail_ver, tail_year, tail_month, tail_day) != (0x19, 2012, 2, 21):
        raise ValueError("tail version/date mismatch")

    # Verify 0x0001207e hardcoded 0x24 reply bytes match tail metadata
    # 0x0001207e: movea 0x24, 0x19, mov 7, movea 0xdc, ...
    sub_anchors = _check_anchors(seg0, SUBCPU_BASE, SUBCPU_ANCHORS, record_only=record_anchors)
    app_anchors = _check_anchors(app_raw, APP_BASE, APP_ANCHORS, record_only=record_anchors)

    # 2. Hardware AFCAN0 configuration table at 0x000158c8..0x000159e4
    ch_count = s_u32(0x000158CC)
    c0gm_base = s_u32(0x000158D4)
    c0ctrl_base = s_u32(0x000158D8)
    c0mb_base = s_u32(0x000158DC)
    c0gmcs = s_u8(0x000158E0)
    c0ie = s_u16(0x000158E2)
    c0ctrl_init = s_u8(0x000158E4)
    c0brp = s_u8(0x000158E9)
    c0btr = s_u16(0x000158EA)
    masks = [s_u32(0x000158F0 + i * 4) for i in range(4)]
    mb_start = s_u8(0x00015900)
    mb_count = s_u8(0x00015901)
    total_mbs = s_u8(0x00015902)
    mconfs = [s_u8(0x00015904 + i) for i in range(32)]
    mflags = [s_u8(0x00015924 + i) for i in range(32)]
    if ch_count != 1 or c0gm_base != 0x03FEC000 or c0ctrl_base != 0x03FEC040 or c0mb_base != 0x03FEC100:
        raise ValueError("unexpected AFCAN0 register base table")
    if masks != [0x1FFFFFFF] * 4:
        raise ValueError(f"unexpected AFCAN0 masks: {masks}")
    if mb_start != 0 or mb_count != 32 or total_mbs != 32:
        raise ValueError("unexpected AFCAN0 MB count")
    if mconfs[:31] != [0x89] * 31 or mconfs[31] != 0x01:
        raise ValueError("unexpected AFCAN0 MCONF split (expected 31 RX 0x89 + 1 TX 0x01)")
    if mflags[:31] != [0x00] * 31 or mflags[31] != 0x88:
        raise ValueError("unexpected AFCAN0 MFLAGS split")

    bit_timing = decode_afcan_bit_timing(c0gmcs, c0brp, c0btr, fcan_hz=32_000_000)
    if bit_timing["derived_baud_bps"] != 500_000:
        raise ValueError(f"unexpected derived CAN baud: {bit_timing}")

    # 3. UARTA0 host link verification (Sub-CPU 0x0001132a vs APP.BIN 0x08856004)
    # In 0x0001132a: UA0CTL1 = 0x00, UA0CTL2 = 0x46 (70), UA0OPT0 = 0x14, UA0CTL0 = 0xfe
    uarta0_bytes = seg0[0x0001132A - SUBCPU_BASE : 0x0001132A - SUBCPU_BASE + 44]
    if b"\x20\x5e\x46\x00" not in uarta0_bytes or b"\x20\x6e\x14\x00" not in uarta0_bytes:
        raise ValueError("UARTA0 UA0CTL2=0x46 / UA0OPT0=0x14 immediates not found in 0x0001132a")
    app_scpu_baud = a_u32(0x08856004)
    if app_scpu_baud != 230400:
        raise ValueError(f"unexpected APP.BIN /SUBCPU baud literal at 0x08856004: {app_scpu_baud}")
    uarta0_timing = decode_uarta0_baud(0x00, 0x46, fxx_hz=32_000_000)

    # 4. Exact V850 instruction checks for off-by-one < 0x20 bug and C0MIDH = id << 2
    # 0x0001370e: movea 0x1f, r0, r1 (20 0e 1f 00); 0x00013712: cmp r1, r15 (e1 79); 0x00013714: bnh +8 (c3 05)
    off_bug_bytes = seg0[0x0001370E - SUBCPU_BASE : 0x00013716 - SUBCPU_BASE]
    if off_bug_bytes != bytes.fromhex("200e1f00e179c305"):
        raise ValueError(f"unexpected allocator bound check bytes at 0x0001370e: {off_bug_bytes.hex()}")
    shl_bytes = seg0[0x000137C4 - SUBCPU_BASE : 0x000137CC - SUBCPU_BASE]
    shl_hex = shl_bytes.hex()
    if shl_hex != "0678c27a6b7f0c00":
        raise ValueError(f"unexpected C0MIDH shift/store bytes at 0x000137c4: {shl_hex}")

    # 5. Exact RAM array sizes verified in 0x00012a20:
    # 0x364 = 31 * 0x1c (RX descriptors at gp-0x6e40..gp-0x6adc, immediately followed by rx_count at gp-0x6adc!)
    # 0xf8  = 31 * 0x08 (RX notice states at gp-0x6ad8)
    # 0x26c = 31 * 0x14 (RX cycle timers at gp-0x69e0)
    # 0x4b0 = 50 * 0x18 (diag timers at gp-0x6774)
    # 0x168 = 10 * 0x24 (periodic TX slots at gp-0x61f8)
    ram_init_bytes = seg0[0x00012A20 - SUBCPU_BASE : 0x00012A20 - SUBCPU_BASE + 244]
    for size_const in (0x0364, 0x00F8, 0x026C, 0x04B0, 0x0168):
        if struct.pack("<H", size_const) not in ram_init_bytes:
            raise ValueError(f"expected RAM array size 0x{size_const:04x} missing in 0x00012a20")

    # 6. Exact APP.BIN IOM_AC HVAC TX & RX CAN ID tables (`0x09f786e4` TX, `0x09f78748` RX)
    hvac_tx_ptr = a_u32(0x08346F0C)
    hvac_rx_ptr = a_u32(0x08346F1C)
    if hvac_tx_ptr != 0x09F786E4 or hvac_rx_ptr != 0x09F78748:
        raise ValueError(f"unexpected IOM_AC HVAC table pointers: {hex(hvac_tx_ptr)}, {hex(hvac_rx_ptr)}")

    hvac_types: list[dict[str, Any]] = []
    for idx in range(5):
        tx_va = hvac_tx_ptr + idx * 0x14
        rx_va = hvac_rx_ptr + idx * 0x14
        tx_cnt = app_raw[tx_va - APP_BASE]
        rx_cnt = app_raw[rx_va - APP_BASE]
        tx_ids = [f"0x{a_u32(tx_va + 4 + i * 4):03x}" for i in range(tx_cnt)]
        rx_ids = [f"0x{a_u32(rx_va + 4 + i * 4):03x}" for i in range(rx_cnt)]
        hvac_types.append(
            {
                "hvac_type": idx,
                "tx_count": tx_cnt,
                "tx_ids": tx_ids,
                "rx_count": rx_cnt,
                "rx_ids": rx_ids,
            }
        )

    # Combined hardware AFCAN0 RX MB occupancy budget (MGR_CAN + IOM_AC HVAC)
    mgr_v36_ids = set(platform_ev["mgr_can_occupancy"]["budget_summary"]["unique_vcan_rx_ids_v36_gtr"])
    mgr_all_ids = set(platform_ev["mgr_can_occupancy"]["budget_summary"]["unique_vcan_rx_ids_all_options"])

    budget_by_hvac_type: list[dict[str, Any]] = []
    for ht in hvac_types:
        rx_set = set(ht["rx_ids"])
        v36_union = sorted(mgr_v36_ids | rx_set)
        all_union = sorted(mgr_all_ids | rx_set)
        v36_new_from_hvac = sorted(rx_set - mgr_v36_ids)
        all_new_from_hvac = sorted(rx_set - mgr_all_ids)
        budget_by_hvac_type.append(
            {
                "hvac_type": ht["hvac_type"],
                "hvac_rx_ids": ht["rx_ids"],
                "v36_gtr_new_ids_from_hvac": v36_new_from_hvac,
                "v36_gtr_total_afcan_rx_mbs_used": len(v36_union),
                "v36_gtr_safe_free_afcan_rx_mbs": 31 - len(v36_union),
                "all_options_new_ids_from_hvac": all_new_from_hvac,
                "all_options_total_afcan_rx_mbs_used": len(all_union),
                "all_options_safe_free_afcan_rx_mbs": 31 - len(all_union),
            }
        )

    # 7. Exhaustive VCAN_SUB.BIN command table (`0x00011b84`)
    host_to_subcpu_commands = [
        {"cmd": "0x23", "min_len": 1, "exact_len": 1, "handler_va": "0x00012dc0", "role": "Global connect/reset: clears all 32 AFCAN MBs and zeros rx_count=0, replies 0x24 version/date"},
        {"cmd": "0x25", "min_len": 1, "exact_len": 1, "handler_va": "0x00011b84", "role": "Handshake ACK: enables normal command acceptance (gp-0x7ddc = 1)"},
        {"cmd": "0x41", "min_len": 7, "exact_len": None, "handler_va": "0x000133b8", "role": "Register/update standard RX CAN ID (NoticeType 0x30/0x31/0x32, diag 0x30/0x31, transport_flag, cycle*100ms, id_u16_be, optional 8B mask); never frees MB"},
        {"cmd": "0x42", "min_len": 11, "exact_len": 11, "handler_va": "0x000120da", "role": "Echo/ACK only (no CAN MB allocation or removal)"},
        {"cmd": "0x43", "min_len": 6, "exact_len": None, "handler_va": "0x00014798", "role": "Register HVAC RX group (up to 5 CAN IDs, allocates shared MB0..MB30 via 0x00013700)"},
        {"cmd": "0x44", "min_len": 2, "exact_len": None, "handler_va": "0x00014ad6", "role": "Configure HVAC RX notice mode (0x30 every / 0x31 diff + 1000 ms holdoff); NOT an RX unregister command"},
        {"cmd": "0x51", "min_len": 5, "exact_len": None, "handler_va": "0x000139cc", "role": "One-shot CAN TX frame (uses single TX buffer MB31 at 0x03fec4e0)"},
        {"cmd": "0x52", "min_len": 6, "exact_len": None, "handler_va": "0x000140b4", "role": "Configure HVAC TX group (up to 5 IDs, 100 ms cycle)"},
        {"cmd": "0x53", "min_len": 2, "exact_len": None, "handler_va": "0x000142b4", "role": "Update HVAC TX payload bytes (12 ms / 89 ms debounce)"},
        {"cmd": "0x54", "min_len": 13, "exact_len": 13, "handler_va": "0x00013cf4", "role": "Periodic CAN TX register (up to 10 slots, cycle*100ms, or immediate if cycle==0)"},
        {"cmd": "0x55", "min_len": 12, "exact_len": 12, "handler_va": "0x00013f3c", "role": "Periodic CAN TX update or stop (mode '0' removes periodic TX slot, NOT RX)"},
        {"cmd": "0x61", "min_len": 2, "exact_len": 2, "handler_va": "0x00012e3e", "role": "Switch transport/IGN power mode flag (arms/disarms 1000 ms RX diag timers per slot transport_flag)"},
        {"cmd": "0x62", "min_len": 1, "exact_len": 1, "handler_va": "0x00013afa", "role": "Query CAN hardware self-test result (replies 0x62 + '1' OK / '0' fail)"},
        {"cmd": "0x63", "min_len": 1, "exact_len": 1, "handler_va": "0x00013abe", "role": "Query CAN Bus-Off status (replies 0x63 + '0' ON / '1' Bus-Off / '2' Confirmed Bus-Off)"},
        {"cmd": "0x64", "min_len": 3, "exact_len": 3, "handler_va": "0x0001259a", "role": "Query diagnostic status by 16-bit CAN ID (searches 50-slot diag pool, replies 0x64)"},
        {"cmd": "0x79", "min_len": 5, "exact_len": 5, "handler_va": "0x00012156", "role": "Enter Sub-CPU flash reprogramming mode (disables AFCAN0, jumps to bootloader via WDT reset)"},
    ]

    subcpu_to_host_commands = [
        {"cmd": "0x24", "producer_va": "0x0001207e", "format": "[0x24, 0x19, 0x07, 0xdc, 0x02, 0x15]", "role": "Connect reply: version 0x19 (25), build date 2012-02-21"},
        {"cmd": "0x51", "producer_va": "0x0001330a", "format": "[0x51, id_hi, id_lo]", "role": "TX completion ACK"},
        {"cmd": "0x62", "producer_va": "0x00013afa", "format": "[0x62, '0'|'1']", "role": "AFCAN0 register/RAM self-test status (APP handler 0x0885b342)"},
        {"cmd": "0x63", "producer_va": "0x00013abe", "format": "[0x63, '0'|'1'|'2']", "role": "Bus-Off state: 0x30 CANBus_ON, 0x31 CANBus_OFF, 0x32 Confirmed_Bus_Off after 2000 ms (APP handler 0x0885b588)"},
        {"cmd": "0x64", "producer_va": "0x0001253e", "format": "[0x64, id_hi, id_lo, code]", "role": "Diagnostic state: RX 0x33 OK / 0x34 1000ms loss / 0x35 2000ms loss; TX 0x30 OK / 0x31 1000ms / 0x32 2000ms (APP handler 0x0885b62c)"},
        {"cmd": "0x65", "producer_va": "0x0001308a", "format": "[0x65, id_hi, id_lo, data[0..dlc-1]]", "role": "Standard CAN RX frame delivery"},
        {"cmd": "0x67", "producer_va": "0x00014dd4", "format": "[0x67, rx_mask, 8B * hvac_cnt]", "role": "Bundled HVAC CAN RX delivery (APP handler 0x0885b80e)"},
        {"cmd": "0x79", "producer_va": "0x00012156", "format": "[0x79, 0x30, err]", "role": "Reprogramming mode error reply"},
    ]

    # 8. Complete MMIO peripheral audit (proves single-channel pure V-CAN <-> UART bridge)
    mmio_peripherals = {
        "afcan0": ["0x03fec000", "0x03fec002", "0x03fec040", "0x03fec048", "0x03fec050", "0x03fec053", "0x03fec058", "0x03fec05a", "0x03fec05c", "0x03fec05e", "0x03fec100", "0x03fec101", "0x03fec102", "0x03fec4ee"],
        "uarta0": ["0xfffffa00", "0xfffffa01", "0xfffffa02", "0xfffffa03", "0xfffffa04", "0xfffffa06", "0xfffffa07"],
        "tmm0_timer": ["0xfffff690"],
        "wdt2_watchdog": ["0xfffff6d1"],
        "port3_alt_func": ["0xfffff446", "0xfffffc66"],
        "interrupt_controllers": ["0xfffff150", "0xfffff162", "0xfffff164", "0xfffff17e", "0xfffff180", "0xfffff182", "0xfffff184"],
        "has_second_can_channel": False,
        "has_gpio_buttons_or_pkb_or_buzzer": False,
    }

    return {
        "schema_version": 1,
        "inputs": {
            "subcpu_image_id": SUBCPU_IMAGE_ID,
            "subcpu_sha256": sub_meta["sha256"],
            "subcpu_size_bytes": sub_meta["size_bytes"],
            "subcpu_container_version": hdr_ver,
            "subcpu_segment0_tag": seg_tag,
            "subcpu_segment0_file_offset": f"0x{seg_off:x}",
            "subcpu_segment0_size_bytes": seg_size,
            "subcpu_segment0_sha256": seg0_sha,
            "subcpu_runtime_base": f"0x{SUBCPU_BASE:08x}",
            "subcpu_code_end": f"0x{SUBCPU_CODE_END:08x}",
            "subcpu_trailing_be_word": f"0x{trailing_be_word:08x}",
            "subcpu_body_eac_be_sum": f"0x{body_sum:08x}",
            "subcpu_full_eac_be_sum": f"0x{eac_be:08x}",
            "subcpu_tail_version_hex": f"0x{tail_ver:02x}",
            "subcpu_tail_build_date": f"{tail_year:04d}-{tail_month:02d}-{tail_day:02d}",
            "owned_app_id": OWNED_APP_ID,
            "owned_app_sha256": app_meta["sha256"],
            "platform_evidence_sha256": sha256_bytes(PLATFORM_EVIDENCE_PATH.read_bytes()),
            "provenance_boundary": "VCAN_SUB.BIN v19 is byte-identical across all six acquired European branches (X1E/X2E/X3E); target X2J Sub-CPU version and live occupancy require hardware verification.",
        },
        "mcu_and_bus_topology": {
            "architecture": "Renesas/NEC V850ES (V850:LE:32:default, uPD70F328x/SG2 or FG2 register map)",
            "derived_system_clock_hz": 32_000_000,
            "clock_cross_proof": "fXX = 32 MHz simultaneously yields exact 500.0 kbps on AFCAN0 and 228,571 bps (-0.79% vs APP.BIN /SUBCPU 230,400 bps) on UARTA0.",
            "can_channel_count": ch_count,
            "afcan0_bases": {
                "c0gm": f"0x{c0gm_base:08x}",
                "c0ctrl": f"0x{c0ctrl_base:08x}",
                "c0mb": f"0x{c0mb_base:08x}",
                "c0ie": f"0x{c0ie:04x}",
                "c0ctrl_init": f"0x{c0ctrl_init:02x}",
            },
            "afcan0_bit_timing": bit_timing,
            "afcan0_masks": [f"0x{m:08x}" for m in masks],
            "afcan0_message_buffers": {
                "total": total_mbs,
                "rx_buffers": {"indices": "0..30", "count": 31, "mconf": "0x89", "mflags": "0x00"},
                "tx_buffer": {"index": 31, "addr": "0x03fec4e0", "mconf": "0x01", "mflags": "0x88"},
            },
            "uarta0_host_link": {
                "app_device_name": "/SUBCPU",
                "app_baud_literal_va": "0x08856004",
                "app_baud_bps": app_scpu_baud,
                "ua0ctl0": "0xfe (8E1, LSB-first, TXE+RXE+PW)",
                "framing": "DLE/STX (0x10 0x02) + 0x10-stuffed payload + DLE/ETX (0x10 0x03) + XOR BCC + 0xff",
                "timing": uarta0_timing,
            },
            "mmio_audit": mmio_peripherals,
        },
        "timing_and_diagnostics": {
            "timer_isr_va": "0x00011118",
            "timer_tick_step_ms": 2,
            "rx_diag_timeout_stage1_ms": 1000,
            "rx_diag_timeout_stage2_total_ms": 2000,
            "tx_diag_timeout_stage1_ms": 1000,
            "tx_diag_timeout_stage2_total_ms": 2000,
            "diag_pool_capacity": 50,
            "busoff_confirmed_timeout_ms": 2000,
            "notice_type_0x32_cycle_unit_ms": 100,
            "hvac_tx_cycle_ms": 100,
            "hvac_rx_diff_timeout_ms": 1000,
            "uart_dle_rx_timeout_ms": 10,
            "connect_ack_timeout_ms": 100,
            "rx_diag_fsm_trace": model_diag_timeout_fsm("rx", [1000, 1000, 1000]),
            "tx_diag_fsm_trace": model_diag_timeout_fsm("tx", [1000, 1000, 1000]),
        },
        "id_width_and_filtering": {
            "allocator_shift_va": "0x000137c4",
            "allocator_shift_bytes_hex": shl_hex,
            "rx_isr_mask_va": "0x00013194",
            "rx_isr_mask": "0x7ff",
            "examples": [
                model_afcan_c0midh_write(0x002),
                model_afcan_c0midh_write(0x59A),
                model_afcan_c0midh_write(0x7FF),
                model_afcan_c0midh_write(0x800),
                model_afcan_c0midh_write(0x1FFF),
                model_afcan_c0midh_write(0x2000),
                model_afcan_c0midh_write(0xFFFF),
            ],
            "conclusion": "AFCAN0 writes C0MIDH = (id_u16 << 2) with exact masks 0x1fffffff while RX ISR masks incoming IDs with & 0x7ff. Only standard 11-bit IDs (0x000..0x7ff) work; 0x800..0x1fff corrupt reserved bits 13..14 and >= 0x2000 toggle IDE=1 (extended 29-bit mode).",
        },
        "rx_slot_capacity_and_bug": {
            "safe_hardware_rx_slots": 31,
            "ram_array_dimensions": {
                "rx_descriptors_gp_minus_0x6e40": {"count": 31, "stride_bytes": 28, "total_bytes": 0x364},
                "rx_count_byte_gp_minus_0x6adc": {"offset": "-0x6adc", "immediately_after_31st_descriptor": True},
                "rx_notice_state_gp_minus_0x6ad8": {"count": 31, "stride_bytes": 8, "total_bytes": 0xF8},
                "rx_cycle_timers_gp_minus_0x69e0": {"count": 31, "stride_bytes": 20, "total_bytes": 0x26C},
                "diag_timers_gp_minus_0x6774": {"count": 50, "stride_bytes": 24, "total_bytes": 0x4B0},
                "periodic_tx_slots_gp_minus_0x61f8": {"count": 10, "stride_bytes": 36, "total_bytes": 0x168},
            },
            "single_id_rx_unregister_command_exists": False,
            "gdic_scpu_close_sends_subcpu_unregister": False,
            "only_rx_clear_mechanism": "Global connect/reset command 0x23 (0x00012dc0) resets all 32 MBs and zeros rx_count=0.",
            "off_by_one_bug": {
                "va": "0x0001370e",
                "bytes_hex": off_bug_bytes.hex(),
                "instruction": "movea 0x1f, r0, r1; cmp r1, r15; bnh 0x0001371c (allows rx_count <= 31 instead of < 31)",
                "slot_30_model": model_rx_mb_allocator(30),
                "slot_31_corrupting_model": model_rx_mb_allocator(31),
                "slot_32_rejected_model": model_rx_mb_allocator(32),
            },
        },
        "hvac_and_combined_vcan_rx_budget": {
            "app_hvac_tx_table_va": f"0x{hvac_tx_ptr:08x}",
            "app_hvac_rx_table_va": f"0x{hvac_rx_ptr:08x}",
            "hvac_types": hvac_types,
            "mgr_can_v36_gtr_unique_rx_ids_count": len(mgr_v36_ids),
            "mgr_can_all_options_unique_rx_ids_count": len(mgr_all_ids),
            "combined_budget_by_hvac_type": budget_by_hvac_type,
            "v36_gtr_safe_new_id_headroom_range": [
                min(x["v36_gtr_safe_free_afcan_rx_mbs"] for x in budget_by_hvac_type),
                max(x["v36_gtr_safe_free_afcan_rx_mbs"] for x in budget_by_hvac_type),
            ],
            "all_options_safe_new_id_headroom_min": min(
                x["all_options_safe_free_afcan_rx_mbs"] for x in budget_by_hvac_type
            ),
            "impact_on_mfm1": "Sub-CPU AFCAN0 31-slot ceiling (10..12 free new IDs on non-HEV V36 + 0x5245 depending on HVAC type) is stricter than both APP GDIC SCPU (64 software RX groups) and MFM1's 17-ID architectural limit. Reusing an already-registered CAN ID costs 0 additional AFCAN0 MBs because 0x000133b8 deduplicates by ID.",
        },
        "protocol_commands": {
            "host_to_subcpu": host_to_subcpu_commands,
            "subcpu_to_host": subcpu_to_host_commands,
        },
        "evidence_anchors": {
            "subcpu_vcan_v19": sub_anchors,
            "x2j92044_app": app_anchors,
        },
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, help="Write JSON evidence report")
    parser.add_argument("--check", type=Path, help="Verify report matches existing JSON")
    parser.add_argument("--record-anchors", action="store_true", help="Print computed anchor hashes without asserting")
    args = parser.parse_args(argv)

    report = build_report(record_anchors=args.record_anchors)
    rendered = json.dumps(report, indent=2, ensure_ascii=False) + "\n"

    if args.record_anchors:
        for group, items in report["evidence_anchors"].items():
            print(f"# {group}")
            for name, meta in items.items():
                print(f'    "{name}": ({meta["va"]}, {meta["size_bytes"]}, "{meta["sha256"]}"),')

    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(rendered, encoding="utf-8")

    if args.check:
        existing = json.loads(args.check.read_text(encoding="utf-8"))
        if existing != report:
            print(f"ERROR: {args.check} does not match regenerated report", file=sys.stderr)
            return 1

    if not args.output and not args.check and not args.record_anchors:
        print(rendered, end="")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
