"""Generate 4-bit AA RLE OEM font tables and XRGB1555 LUTs for patches/app-serial-flasher.s.

Usage:
    uv run --with pillow python tools/gen_sfl1_oem_font.py [--write]

Without --write, prints summary statistics. With --write, updates the
BEGIN_GENERATED_OEM_FONT .. END_GENERATED_OEM_FONT section inside
patches/app-serial-flasher.s in place.
"""

from __future__ import annotations

import argparse
from pathlib import Path
from typing import TypedDict

from PIL import Image, ImageDraw, ImageFont


class GlyphEntry(TypedDict):
    ch: int
    w: int
    h: int
    xoff: int
    yoff: int
    adv: int
    rle: bytes


ROOT = Path(__file__).resolve().parents[1]
ASM_PATH = ROOT / "patches" / "app-serial-flasher.s"
DEFAULT_FONT_PATH = "/System/Library/Fonts/Supplemental/Arial.ttf"

TITLE_SIZE = 36
BODY_SIZE = 26

# Exact OEM CONSULT-III style strings rendered by SFL1 Plane 3 HUD (no ellipses)
TITLE_STRINGS = [
    "Software Update",
    "Update Complete",
    "Update Failed",
]

BODY_STRINGS = [
    "Writing image",
    "Verifying image",
    "Installing image",
    "Updating backup",
    "Ready to restart",
    "Restarting system",
    "Check USB connection",
    "Do not turn off ignition",
    "System will restart automatically",
    "0123456789%",
]

# XRGB1555 LUT foreground colors (blended against pure #000000 black background)
LUT_COLORS: list[tuple[str, tuple[int, int, int], str]] = [
    ("sfl_ui_lut_title", (240, 240, 240), "#F0F0F0 OEM crisp white title"),
    ("sfl_ui_lut_body", (208, 208, 208), "#D0D0D0 OEM neutral light gray status"),
    ("sfl_ui_lut_pct", (240, 240, 240), "#F0F0F0 OEM crisp white percentage"),
    ("sfl_ui_lut_muted", (164, 164, 164), "#A4A4A4 OEM muted gray footer caution"),
    ("sfl_ui_lut_err", (232, 168, 168), "#E8A8A8 OEM muted error title"),
]


def rgb888_to_xrgb1555(r: int, g: int, b: int) -> int:
    return ((r >> 3) << 10) | ((g >> 3) << 5) | (b >> 3)


def make_lut16(fg_rgb: tuple[int, int, int]) -> list[int]:
    lut = [0]
    for a in range(1, 16):
        r = (fg_rgb[0] * a + 7) // 15
        g = (fg_rgb[1] * a + 7) // 15
        b = (fg_rgb[2] * a + 7) // 15
        lut.append(rgb888_to_xrgb1555(r, g, b))
    return lut


def rle_encode_glyph(grid: list[list[int]]) -> bytes:
    """Encode 4-bit alpha pixels as byte runs: (alpha4 << 4) | (run_len - 1), run_len in 1..16."""
    flat = [a for row in grid for a in row]
    out = bytearray()
    i = 0
    n = len(flat)
    while i < n:
        a = flat[i]
        run = 1
        while i + run < n and flat[i + run] == a and run < 16:
            run += 1
        out.append(((a & 0xF) << 4) | ((run - 1) & 0xF))
        i += run
    # Self-verify exact pixel count
    decoded = sum((b & 0xF) + 1 for b in out)
    assert decoded == n, f"RLE count mismatch: {decoded} != {n}"
    return bytes(out)


def build_atlas(font_path: str, size: int, charset: str) -> list[GlyphEntry]:
    font = ImageFont.truetype(font_path, size=size)
    ascent, descent = font.getmetrics()
    entries: list[GlyphEntry] = []
    for ch in sorted(set(charset), key=ord):
        code = ord(ch)
        assert 0x20 <= code <= 0x7E
        adv = round(font.getlength(ch))
        if ch == " ":
            entries.append(
                {
                    "ch": code,
                    "w": 0,
                    "h": 0,
                    "xoff": 0,
                    "yoff": 0,
                    "adv": adv,
                    "rle": b"",
                }
            )
            continue
        pad = 8
        cw, ch_h = size * 2 + pad * 2, ascent + descent + pad * 2
        im = Image.new("L", (cw, ch_h), 0)
        ImageDraw.Draw(im).text((pad, pad), ch, font=font, fill=255)
        bbox = im.getbbox()
        if bbox is None:
            entries.append(
                {
                    "ch": code,
                    "w": 0,
                    "h": 0,
                    "xoff": 0,
                    "yoff": 0,
                    "adv": adv,
                    "rle": b"",
                }
            )
            continue
        x0, y0, x1, y1 = bbox
        gw, gh = x1 - x0, y1 - y0
        xoff = x0 - pad
        yoff = y0 - pad
        assert -128 <= xoff <= 127
        assert -128 <= yoff <= 127
        assert 0 <= gw <= 64
        assert 0 <= gh <= 64
        pixels = im.tobytes()
        grid = [
            [(pixels[y * cw + x] * 15 + 127) // 255 for x in range(x0, x1)]
            for y in range(y0, y1)
        ]
        entries.append(
            {
                "ch": code,
                "w": gw,
                "h": gh,
                "xoff": xoff & 0xFF,
                "yoff": yoff & 0xFF,
                "adv": adv,
                "rle": rle_encode_glyph(grid),
            }
        )
    return entries


def emit_font_asm(
    label: str, desc: str, entries: list[GlyphEntry]
) -> tuple[list[str], int]:
    lines = [
        f"// {desc} ({len(entries)} glyphs)",
        ".align 4",
        f"{label}:",
        f".word 0x{len(entries):04X},0x0000",
    ]
    # Header = 4 B, glyph table = 8 * N B, RLE data follows immediately
    cur_off = 4 + 8 * len(entries)
    rle_chunks: list[tuple[int, bytes]] = []
    for e in entries:
        off = cur_off if e["rle"] else 0
        assert off <= 0xFFFF
        ch_repr = chr(e["ch"])
        lines.append(
            f".byte 0x{e['ch']:02X},0x{e['w']:02X},0x{e['h']:02X},"
            f"0x{e['xoff']:02X},0x{e['yoff']:02X},0x{e['adv']:02X} // '{ch_repr}'"
        )
        lines.append(f".word 0x{off:04X}")
        if e["rle"]:
            rle_chunks.append((e["ch"], e["rle"]))
            cur_off += len(e["rle"])
    for code, rle in rle_chunks:
        for i in range(0, len(rle), 16):
            chunk = ",".join(f"0x{b:02X}" for b in rle[i : i + 16])
            suffix = f" // '{chr(code)}'" if i == 0 else ""
            lines.append(f".byte {chunk}{suffix}")
    lines.append(".align 4")
    padded = (cur_off + 3) & ~3
    return lines, padded


def generate_asm_block(font_path: str) -> tuple[str, dict[str, int]]:
    lines = [
        "// BEGIN_GENERATED_OEM_FONT",
        "// Generated by tools/gen_sfl1_oem_font.py (4-bit AA RLE Arial 27px/20px + XRGB1555 LUTs).",
        "// Format per font: .word num_glyphs,0; N x {u8 ch,w,h,s8 xoff,yoff,u8 adv,u16 rle_off}; RLE.",
        ".align 2",
    ]
    for label, rgb, comment in LUT_COLORS:
        lut = make_lut16(rgb)
        lines.append(f"// {comment}")
        lines.append(f"{label}:")
        row0 = ",".join(f"0x{v:04X}" for v in lut[:8])
        row1 = ",".join(f"0x{v:04X}" for v in lut[8:])
        lines.append(f".word {row0}")
        lines.append(f".word {row1}")

    title_entries = build_atlas(font_path, TITLE_SIZE, "".join(TITLE_STRINGS))
    body_entries = build_atlas(font_path, BODY_SIZE, "".join(BODY_STRINGS))
    t_lines, t_bytes = emit_font_asm(
        "sfl_ui_font_title", f"OEM Title Font {TITLE_SIZE}px", title_entries
    )
    b_lines, b_bytes = emit_font_asm(
        "sfl_ui_font_body", f"OEM Body Font {BODY_SIZE}px", body_entries
    )
    lines.extend(t_lines)
    lines.extend(b_lines)
    lines.append("// END_GENERATED_OEM_FONT")

    stats = {
        "lut_bytes": len(LUT_COLORS) * 32,
        "title_glyphs": len(title_entries),
        "title_bytes": t_bytes,
        "body_glyphs": len(body_entries),
        "body_bytes": b_bytes,
        "total_bytes": len(LUT_COLORS) * 32 + t_bytes + b_bytes,
    }
    return "\n".join(lines) + "\n", stats


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--font", default=DEFAULT_FONT_PATH)
    ap.add_argument("--write", action="store_true")
    args = ap.parse_args()

    block, stats = generate_asm_block(args.font)
    print(f"Generated OEM font block: {stats}")
    if args.write:
        text = ASM_PATH.read_text(encoding="utf-8")
        start = text.index("// BEGIN_GENERATED_OEM_FONT")
        end_marker = "// END_GENERATED_OEM_FONT"
        end = text.index(end_marker) + len(end_marker)
        if end < len(text) and text[end] == "\n":
            end += 1
        ASM_PATH.write_text(text[:start] + block + text[end:], encoding="utf-8")
        print(f"Updated {ASM_PATH}")


if __name__ == "__main__":
    main()
