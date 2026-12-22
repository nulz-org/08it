"""Constants, FDL font parser, width models, and pure contract helpers."""

from __future__ import annotations

import hashlib
from pathlib import Path
import struct
import tomllib
from typing import Any

ROOT = Path(__file__).resolve().parents[2]
SCHEMA_VERSION = 1
APP_BASE = 0x08002000
DEFAULT_OUT = ROOT / "refs" / "app-localization-bot-contracts-evidence.json"
REGISTRY_PATH = ROOT / "defs" / "firmware-images.toml"

OWNED_APP_ID = "x2j-app-x2j92044"
X2ED_APP_ID = "x2e-app-x2ed2001"
X2EC_APP_ID = "x2e-app-x2ec2001"
EUROPEAN_BOT_IDS = [
    "x1e-bot-x1eh0001",
    "x2e-bot-x2ed0001",
    "x3e-bot-x3e80002",
    "x1e-bot-x1eg0001",
    "x2e-bot-x2ec0001",
    "x3e-bot-x3e50002",
]

X2J_FDL_FONTS = [
    ("jp_gothic_main", 0x080CD024, 1111681),
    ("aux_symbol_1", 0x081DC6A5, 4420),
    ("aux_symbol_2", 0x081DD7E9, 2564),
    ("aux_symbol_3", 0x081DE1ED, 6082),
    ("aux_symbol_4", 0x081DF9AF, 2190),
    ("proportional_latin", 0x081E023D, 57647),
]
X2ED_PROPORTIONAL_LATIN_VA = 0x080EA760
PROPORTIONAL_LATIN_SIZE = 57647

EXCLUDED_LATIN_ASCII = frozenset(b"#$&<>?@[\\]^_`")

REGIONAL_UNIT_PRESERVE_SLOTS: dict[int, tuple[str, str, str]] = {
    0x00CD: ("Gk5", "℃", "°F"),
    0x2044: ("D7n", "km/l", "-"),
    0x2045: ("D7o", "-", "l/100km"),
    0x204F: ("D7y", "-", "MPH"),
    0x206D: ("D8s", "x100kPa", "psi"),
    0x207A: ("D95", "MPa", "psi"),
    0x24D6: ("Dmc", "km/l", "-"),
    0x24D7: ("Dmd", "-", "l/100km"),
    0x3F0A: ("G5x", "x100kPa", "psi"),
    0x3F2A: ("G6t", "MPa", "psi"),
    0x4089: ("Ga8", "-", "MPH"),
}

VERIFIED_X2J_REGIONS: list[tuple[str, int, int]] = [
    ("font_select_table", 0x080CBBD4, 220),
    ("font_get_outline_font", 0x080CC228, 876),
    ("font_get_image_info", 0x080CC9F8, 126),
    ("font_get_outline_info", 0x080CCA98, 630),
    ("font_code_convert", 0x080CCD58, 430),
    ("dcw_create", 0x081EE36C, 584),
    ("dcw_get_char_width", 0x081EE970, 246),
    ("dcw_read_le_uint", 0x081EF708, 50),
    ("dcw_get_glyph_metrics", 0x081EFB78, 578),
    ("hmi_find_word_boundary", 0x08ADCB00, 98),
    ("hmi_is_word_wrap_codec", 0x08ADCE70, 18),
    ("hmi_wrap_text_core", 0x08ADE16C, 3364),
    ("hmi_wrap_text_entry", 0x08AE0600, 440),
    ("hmi_layout_multiline", 0x08AE0994, 2338),
    ("hmi_measure_wrapped_text", 0x08ADF5DC, 412),
    ("master_font_table", 0x0939B9DC, 67 * 20),
    ("acl_radio_freq_call_am", 0x08803FA8, 218),
    ("acl_radio_is_valid_am_freq", 0x08808AE0, 34),
    ("acl_radio_is_valid_fm_freq", 0x08808B06, 34),
    ("acl_radio_band_console_help", 0x0880A4C0, 1120),
    ("acl_radio_preset_console_cmd", 0x0880A9FC, 564),
    ("acl_radio_default_presets_fn", 0x0880B2C8, 508),
    ("pld_boot_prog_dispatch", 0x082DA2D8, 96),
    ("pld_boot_state_table", 0x0962B024, 12 * 12),
    ("pld_boot_flash_region_table", 0x0962D724, 4 * 16),
    ("pld_boot_stage_and_check", 0x082DED2C, 308),
    ("pld_boot_flash_verify", 0x082DEF64, 368),
    ("pld_boot_prepare_flash", 0x082DF0EC, 98),
    ("pld_boot_checksum_3region", 0x082DF2B8, 270),
    ("pld_boot_flash_erase", 0x082DF3D8, 288),
    ("pld_boot_flash_write", 0x082DF658, 410),
    ("pld_boot_get_region_addr", 0x082DF838, 114),
    ("pld_boot_verify_and_clean", 0x082DF8F4, 102),
    ("pld_boot_delete_staging", 0x082DF978, 40),
    ("pld_splash_flash_loader", 0x082E7050, 378),
    ("loading_dat_startup_probe", 0x082C8CB4, 132),
    ("sys_load_recovery_dispatch", 0x082D2534, 178),
    ("loading_dat_create", 0x082DB2E0, 36),
    ("loading_dat_delete", 0x082DB310, 52),
    ("loading_dat_write_cu", 0x082DB350, 236),
    ("loading_dat_write_status", 0x082DB470, 380),
    ("loading_dat_console_dump", 0x082DB634, 364),
    ("pld_mgr_component_done", 0x082DE302, 146),
    ("pld_mgr_session_done", 0x082DE458, 156),
    ("pld_mgr_session_start", 0x082DE8D0, 286),
    ("pld_ecu_prog_dispatch", 0x082DA438, 96),
    ("pld_ecu_state_table", 0x0962B15C, 4 * 12),
    ("pld_ecu_probe_source", 0x082E2600, 78),
    ("pld_ecu_stage_check", 0x082E26B4, 178),
    ("pld_ecu_copy_tree", 0x082E2794, 110),
    ("pld_ecu_af_dispatch", 0x082DA6F8, 96),
    ("pld_ecu_af_wait_bg", 0x082E6324, 94),
    ("pld_ecu_af_bg_done_msg", 0x082E639C, 92),
    ("pld_ecu_af_delete_ecu_up", 0x082E6408, 76),
    ("pld_after_proc_dispatch", 0x082DAE54, 96),
    ("pld_after_proc_delete_old_cu", 0x082E0BE4, 98),
]


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def read_u16(buf: bytes, va: int, base: int = APP_BASE) -> int:
    return struct.unpack_from("<H", buf, va - base)[0]


def read_u32(buf: bytes, va: int, base: int = APP_BASE) -> int:
    return struct.unpack_from("<I", buf, va - base)[0]


def read_cstr_bytes(buf: bytes, va: int, base: int = APP_BASE) -> bytes:
    off = va - base
    end = buf.find(b"\x00", off)
    if end < 0:
        raise ValueError(f"Unterminated string at 0x{va:08x}")
    return buf[off:end]


def load_registered_image(image_id: str) -> tuple[dict[str, Any], bytes]:
    reg = tomllib.loads(REGISTRY_PATH.read_text(encoding="utf-8"))
    for entry in reg["image"]:
        if entry["id"] == image_id:
            path = ROOT / entry["local_path"]
            data = path.read_bytes()
            if len(data) != entry["size_bytes"]:
                raise ValueError(
                    f"{image_id}: size mismatch {len(data)} != {entry['size_bytes']}"
                )
            digest = sha256_bytes(data)
            if digest != entry["sha256"]:
                raise ValueError(
                    f"{image_id}: sha256 mismatch {digest} != {entry['sha256']}"
                )
            return entry, data
    raise KeyError(f"Unregistered image id: {image_id}")


class FdlFont:
    """Exact parser for DynaComware FDL Font (format 0x0100) matching
    DCW_Create (0x081ee36c) and DCW_GetGlyphMetrics (0x081efb78)."""

    def __init__(self, buf: bytes, va: int, base: int = APP_BASE) -> None:
        self.buf = buf
        self.va = va
        self.base = va - base
        if buf[self.base : self.base + 8] != b"FDL Font":
            raise ValueError(f"Missing FDL Font signature at 0x{va:08x}")
        self.glyph_count = self._rd(0x1C, 2)
        self.off_tbl_base = self._rd(0x2E, 4)
        self.glyph_data_base = self._rd(0x32, 4)
        self.fmt = self._rd(0x38, 2)
        if self.fmt != 0x0100:
            raise ValueError(f"Unsupported FDL format 0x{self.fmt:04x} at 0x{va:08x}")

    def _rd(self, off: int, n: int) -> int:
        return int.from_bytes(self.buf[self.base + off : self.base + off + n], "little")

    def glyph_metrics(self, codepoint: int) -> dict[str, int] | None:
        if codepoint < 0 or codepoint >= self.glyph_count:
            return None
        off = self.off_tbl_base + codepoint * 4
        v0 = self._rd(off, 4)
        v1 = self._rd(off + 4, 4)
        flags = (v0 >> 24) & 0xFF
        o0 = v0 & 0x00FFFFFF
        o1 = v1 & 0x00FFFFFF
        raw_len = o1 - o0
        if raw_len <= 0:
            return None
        lsb = 0
        adv_x = 0
        if flags & 1:
            gpos = self.base + self.glyph_data_base + o0
            lsb, adv_x = struct.unpack_from("<hh", self.buf, gpos)
        return {"flags": flags, "lsb": lsb, "adv_x": adv_x, "raw_len": raw_len}

    def glyph_adv(self, codepoint: int) -> int | None:
        m = self.glyph_metrics(codepoint)
        return None if m is None else m["adv_x"]


def dcw_char_px(
    codepoint: int,
    font_jp: FdlFont,
    font_lat: FdlFont,
    font_w: int = 24,
    proportional: bool = True,  # noqa: FBT001, FBT002
) -> int:
    """Bit-exact advance-width model matching FONT_selectTable (0x080cbbd4),
    getOutlineInfo (0x080cca98), and DCW_GetCharWidth (0x081ee970)."""
    if codepoint in (0x0A, 0x0D):
        return 0
    if proportional:
        if (0x20 <= codepoint < 0x7B and codepoint not in EXCLUDED_LATIN_ASCII) or (
            codepoint in (0x2103, 0x2109)
        ):
            adv = font_lat.glyph_adv(codepoint)
            if adv is not None:
                return font_w if adv == 0 else (adv * font_w + 999) // 1000
        adv = font_jp.glyph_adv(codepoint)
        if adv is None:
            adv = font_jp.glyph_adv(0x20)
        return font_w if (adv is None or adv == 0) else (adv * font_w + 999) // 1000

    eff_w = font_w
    eff_cp = codepoint
    if (0x41 <= codepoint <= 0x5A) or (0x61 <= codepoint <= 0x7A):
        eff_cp = codepoint + 0xFEE0
        eff_w = font_w >> 1
    adv = font_jp.glyph_adv(eff_cp)
    if adv is None:
        adv = font_jp.glyph_adv(0x20)
    return eff_w if (adv is None or adv == 0) else (adv * eff_w + 999) // 1000


def measure_text_px(
    text: str,
    font_jp: FdlFont,
    font_lat: FdlFont,
    font_w: int = 24,
    proportional: bool = True,  # noqa: FBT001, FBT002
) -> tuple[int, int, int]:
    """Return (explicit_line_count, max_line_px, total_px)."""
    lines = text.replace("\r\n", "\n").replace("\r", "\n").split("\n")
    widths = [
        sum(
            dcw_char_px(ord(ch), font_jp, font_lat, font_w, proportional=proportional)
            for ch in ln
        )
        for ln in lines
    ]
    return len(lines), max(widths) if widths else 0, sum(widths)


def eac_sum_le(data: bytes) -> int:
    """32-bit little-endian end-around-carry sum matching 0x082bcd14."""
    if len(data) % 4 != 0:
        raise ValueError(f"Unaligned checksum buffer length {len(data)}")
    acc = 0
    for (word,) in struct.iter_unpack("<I", data):
        acc += int(word)
        if acc >= 0x100000000:
            acc = (acc & 0xFFFFFFFF) + 1
    return acc


def validate_am_freq(freq: int, family: str) -> bool:
    """Compiled AM/LW/MW frequency validator model (X2J 0x08808ae0 vs X2ED 0x085ab024)."""
    f = freq & 0xFFFF
    if family == "X2J":
        return 521 < f <= 1629
    if family == "X2ED":
        return 152 < f <= 1602
    raise ValueError(f"Unknown family: {family}")


def validate_fm_freq(freq: int, family: str) -> bool:
    """Compiled FM frequency validator model (X2J 0x08808b06 vs X2ED 0x085ab080)."""
    f = freq & 0xFFFF
    if family == "X2J":
        return 7599 < f <= 9000
    if family == "X2ED":
        return 8749 < f <= 10800
    raise ValueError(f"Unknown family: {family}")


def classify_startup_loading_state(
    has_loading_dat: bool,  # noqa: FBT001
    has_dvd_mec_dir: bool,  # noqa: FBT001
    has_bot_bin: bool,  # noqa: FBT001
    has_ecu_up_dir: bool,  # noqa: FBT001
) -> int:
    """Exact model of startup probe 0x082c8cb4 posting message 0x00a5 to SYS_Load."""
    if has_loading_dat:
        return 2 if has_dvd_mec_dir else 1
    if has_bot_bin or has_ecu_up_dir:
        return 3
    return 0


def should_delete_loading_dat(result_code: int, pld_mode: int) -> bool:
    """Exact model of 0x082de458 deciding whether 0x082db310 unlinks /LOADING.DAT."""
    if result_code == 0:
        return pld_mode != 4
    if result_code == 8:
        if pld_mode == 5:
            return False
        return pld_mode != 4
    return False
