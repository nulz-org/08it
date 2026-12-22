"""Pure models and decoders for V850ES AFCAN0, UARTA0, and Sub-CPU FSMs."""

from __future__ import annotations

import hashlib
import struct
import tomllib
from typing import Any

from tools._subcpu_vcan_contracts.specs import REGISTRY_PATH, ROOT


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def eac_sum_be(data: bytes) -> int:
    """Big-endian 32-bit end-around-carry sum used by 08IT peripheral containers."""
    if len(data) % 4 != 0:
        raise ValueError(f"length {len(data)} not 4-byte aligned")
    total = 0
    for (word,) in struct.iter_unpack(">I", data):
        total += int(word)
        total = (total & 0xFFFFFFFF) + (total >> 32)
    return (total & 0xFFFFFFFF) + (total >> 32)


def load_registered_image(image_id: str) -> tuple[dict[str, Any], bytes]:
    reg = tomllib.loads(REGISTRY_PATH.read_text(encoding="utf-8"))
    for entry in reg["image"]:
        if entry["id"] == image_id:
            path = ROOT / entry["local_path"]
            raw = path.read_bytes()
            if len(raw) != entry["size_bytes"]:
                raise ValueError(
                    f"{image_id} size mismatch: {len(raw)} != {entry['size_bytes']}"
                )
            digest = sha256_bytes(raw)
            if digest != entry["sha256"]:
                raise ValueError(
                    f"{image_id} sha256 mismatch: {digest} != {entry['sha256']}"
                )
            return entry, raw
    raise KeyError(f"unregistered image id: {image_id}")


def decode_afcan_bit_timing(
    c0gmcs: int, c0brp: int, c0btr: int, fcan_hz: int = 32_000_000
) -> dict[str, Any]:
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
        "derived_baud_bps": round(baud_bps),
    }


def decode_uarta0_baud(
    ua0ctl1: int, ua0ctl2: int, fxx_hz: int = 32_000_000
) -> dict[str, Any]:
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
    """Model `0x000137c6: shl 0x2, r15; st.h r15, 0xc[r11]` on V850ES AFCAN C0MIDH_m."""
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


def _advance_diag_expiry(
    kind: str, state: int, elapsed_total: int
) -> tuple[int, int, dict[str, Any] | None]:
    stage1_state, stage1_code, stage2_code = (
        (0x33, 0x34, 0x35) if kind == "rx" else (0x30, 0x31, 0x32)
    )
    if state == stage1_state:
        return (
            stage1_code,
            1000,
            {
                "t_ms": elapsed_total,
                "cmd": "0x64",
                "code": f"0x{stage1_code:02x}",
                "next_timer_ms": 1000,
            },
        )
    if state == stage1_code:
        return (
            stage2_code,
            0xFFFF,
            {
                "t_ms": elapsed_total,
                "cmd": "0x64",
                "code": f"0x{stage2_code:02x}",
                "next_timer_ms": None,
            },
        )
    return state, 0, None


def model_diag_timeout_fsm(
    kind: str, elapsed_ms_steps: list[int]
) -> list[dict[str, Any]]:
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
            if timer in (0, 0xFFFF):
                continue
            if timer > 2:
                timer -= 2
            else:
                state, timer, event = _advance_diag_expiry(kind, state, elapsed_total)
                if event is not None:
                    events.append(event)
    return events


def model_rx_mb_allocator(rx_count: int) -> dict[str, Any]:
    """Model `0x00013700` (`cmp 0x1f, rx_count; bnh alloc`) and RAM slot layout."""
    if not (0 <= rx_count <= 255):
        raise ValueError("rx_count must fit in u8")
    if rx_count > 0x1F:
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
    corrupts_ram = ram_slot_gp_offset >= -0x6ADC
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
    *,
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
            raise ValueError(
                f"anchor {name} @ 0x{va:08x}+{size} sha256 mismatch: {digest} != {expected_sha}"
            )
        out[name] = {
            "va": f"0x{va:08x}",
            "offset": f"0x{off:06x}",
            "size_bytes": size,
            "sha256": digest,
        }
    return out
