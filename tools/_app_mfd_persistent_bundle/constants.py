"""Constants, contract validators, and binary helpers for the persistent APP.BIN bundle."""

from __future__ import annotations

import array as _array
import hashlib
from pathlib import Path
import struct
import sys
from typing import Any

from tools.app_mfd_toml_compiler import TOML_COMPILER_VA
from tools.app_mfd_v6_config_module import V6_CODE_SIZE
from tools.mfd_abi import ABI

ROOT = Path(__file__).resolve().parents[2]

# Canonical Layer 2 embedded layout (from defs/mfd-abi.toml):
#  - Option A tail (0x098D4700..0x098D922E, 19,246 B):
#      autoload-v6 (1,536 B) + MFD1 (1,408 B) -> 16,302 B free (+15.4 KiB before 0x098D4700 in Full EN).
#  - Reclaimed debug INDEX (0x58) string pool (0x098D92E0..0x098EA21C, 69,436 B):
#      MFDC v3 (0x098D9300..0x098DB800) + TOML compiler (0x098DB800..0x098E2000, 26 KiB) + 33.3 KiB free.
#  - Proven-free VMENU TTS zero tail (0x0A09EB00..0x0A0FF260, 395,104 B = 385.84 KiB, 0 refs, 0 redirects):
#      MFDM embedded (0x0A09EC00..0x0A0AEC00, 64 KiB) + 3 x 64 KiB plugin slots + 129.6 KiB free.
EMBEDDED_CODE_VA = int(ABI["slots"]["autoload"]["start_va"])
EMBEDDED_CODE_SIZE = int(ABI["slots"]["autoload"]["size"])
EMBEDDED_MFD1_VA = int(ABI["slots"]["mfd1"]["start_va"])
EMBEDDED_MFD1_SLOT_SIZE = int(ABI["slots"]["mfd1"]["size"])
EMBEDDED_MFDM_VA = int(ABI["slots"]["mfdm_embedded"]["start_va"])
EMBEDDED_MFDM_SLOT_SIZE = int(ABI["slots"]["mfdm_embedded"]["size"])
EMBEDDED_MFDM_SIZE = 100 + V6_CODE_SIZE  # 100 B MFM1 header w/ 18 CAN slots + MFDM code
EMBEDDED_MFDM_END_VA = EMBEDDED_MFDM_VA + EMBEDDED_MFDM_SIZE
OPTION_A_POOL_END_VA = int(ABI["caves"]["option_a_tail"]["end_va"])
VMENU_CAVE_START_VA = int(ABI["caves"]["vmenu_tts_tail"]["start_va"])
VMENU_CAVE_END_VA = int(ABI["caves"]["vmenu_tts_tail"]["end_va"])

EMBEDDED_MFDC_VA = int(ABI["slots"]["default_cfg"]["start_va"])
EMBEDDED_MFDC_SIZE = 0x1EB8
EMBEDDED_TOML_VA = TOML_COMPILER_VA
EMBEDDED_MFDC_CAVE_END_VA = int(ABI["caves"]["index_str_pool"]["end_va"])
EMBEDDED_END_VA = EMBEDDED_MFD1_VA + EMBEDDED_MFD1_SLOT_SIZE

# Debug INDEX (lang 0x58) descriptor redirected to live EN/JP table before reclaiming [0x098D92E0..0x098EA21C)
INDEX_LANG_DESC_TABLE_VA = 0x098EA268
INDEX_LANG_DESC_TABLE_ORIG = 0x09FFF4B0
INDEX_LANG_DESC_TABLE_PATCHED = 0x09FE6A60
INDEX_LANG_DESC_META_VA = 0x098EA26C
INDEX_LANG_DESC_META_ORIG = 0x098EA21C
INDEX_LANG_DESC_META_PATCHED = 0x098D9230

# Literals inside autoload-v6 updated dynamically during APP0001 composition
AUTOLOAD_MFDM_VA_LIT_VA = 0x098D487C
AUTOLOAD_MFDM_WORDS_LIT_VA = 0x098D4880
AUTOLOAD_MFDM_BYTES_LIT_VA = 0x098D4884
AUTOLOAD_MFDC_VA_LIT_VA = 0x098D489C
AUTOLOAD_MFDC_SIZE_LIT_VA = 0x098D48A0

# Descriptor worker hook literal redirected from 0x082D96A8 -> 0x098D4700
WORKER_HOOK_LITERAL_VA = 0x09201198
# USB warning publication literal redirected from 0x082D9680 -> 0x098D493C (native USB PLD + MFDC hot-reload)
USB_HOOK_LITERAL_VA = 0x089D9ACC
USB_PLD_AUTO_WRAPPER_VA = 0x098D493C

# Permanent USB PLD usability fixes in APP.BIN
MEDIA_PROBE_PATCH_VA = 0x082D0D9A
MEDIA_PROBE_ORIG = bytes.fromhex("01880c8f")
MEDIA_PROBE_PATCHED = bytes.fromhex("01e00900")

FILE_READ_LITERAL_VA = 0x082D28D4
STOCK_SYS_LOAD_READ_VA = 0x082D175C
FILTER_DOTFILE_VA = 0x098D48A4

PLD_SUM_READ_LITERAL_VA = 0x082DFE2C
PLD_COPY_READ_LITERAL_VA = 0x082E1C2C
STOCK_PLD_READ_VA = 0x082E146C
PLD_READ_CHUNKED_EXACT_VA = 0x098D48CC

PLD_OPEN_APP_LITERAL_VA = 0x082DFBA4
PLD_OPEN_CNF_LITERAL_VA = 0x082E469C
STOCK_PLD_OPEN_VA = 0x082E170C
PLD_OPEN_NONEMPTY_VA = 0x098D4924

USB_REMOVE_WARNING_LITERALS: tuple[int, ...] = (0x089D9BA0, 0x089D9BE4, 0x089D9C28)
STOCK_USB_WARNING_VA = 0x089D9E34
USB_EJECT_REBOOT_WRAPPER_VA = 0x098D4A68
HDDCHECK_REMOVE_LITERAL_VA = 0x084EA17C
STOCK_HDDCHECK_STS_VA = 0x084E2C60
USB_HDDCHECK_REMOVE_WRAPPER_VA = 0x098D4A78
SRAM_BOOT_MAGIC_LIT_VA = 0x098D4AE8
EJECT_BZERO_VA = 0x09357CE0
EJECT_OSM_SEND_VA = 0x08209D74
SYS_PWR_TASK_PTR_VA = 0x0CBFECD8
REBOOT_CB_PTR_VA = 0x0D1B3C38

USB_DEV_VALIDATOR_VA = 0x089DB050
USB_DEV_VALIDATOR_ORIG = bytes.fromhex("e62ff36e436007882900ff70e36f0b00f66e")
USB_DEV_VALIDATOR_PATCHED = bytes.fromhex("436007880389058801890b00ffe00b0000e0")

# Permanent Stage 1 MFD presentation patches in APP.BIN
UNIT_UPDATER_TBL_VA = 0x091F3D0C
UNIT_UPDATER_TBL_ORIG = bytes.fromhex("3a3a063a3a06")
UNIT_UPDATER_TBL_PATCHED = bytes.fromhex("3a3a3a3a3a3a")

NEEDLE_LINEAR_EXT6_VA = 0x091F398E
NEEDLE_LINEAR_EXT6_ORIG = bytes.fromhex("608d")
NEEDLE_LINEAR_EXT6_PATCHED = bytes.fromhex("0900")

NEEDLE_LINEAR_EXT8_VA = 0x091F3994
NEEDLE_LINEAR_EXT8_ORIG = bytes.fromhex("028d")
NEEDLE_LINEAR_EXT8_PATCHED = bytes.fromhex("0900")

PICKER_COUNT_VAS: tuple[int, ...] = (0x091E7352, 0x091E735A)
PICKER_COUNT_ORIG = bytes.fromhex("0de8")
PICKER_COUNT_PATCHED = bytes.fromhex("13e8")
PICKER_HIGHLIGHT_COUNT_VA = 0x091E7436
PICKER_HIGHLIGHT_COUNT_ORIG = bytes.fromhex("0de1")
PICKER_HIGHLIGHT_COUNT_PATCHED = bytes.fromhex("13e1")
PICKER_STR_LIT_VA = 0x091E74E8
PICKER_STR_LIT_ORIG = 0x0A171858
PICKER_STR_LIT_PATCHED = 0x0A1719E8
PICKER_CID_LIT_VA = 0x091E74EC
PICKER_CID_LIT_ORIG = 0x0A17179C
PICKER_CID_LIT_PATCHED = 0x0A1718B4

DIAL_READOUT_DEFAULT_BRA_VA = 0x091F2DCE
DIAL_READOUT_DEFAULT_BRA_ORIG = bytes.fromhex("55a1")
DIAL_READOUT_DEFAULT_BRA_PATCHED = bytes.fromhex("8da0")
DIAL_READOUT_JT_VA = 0x091F2DDC
DIAL_READOUT_JT_ORIG = bytes.fromhex("10011001a002a0021001a002a002a002a002")
DIAL_READOUT_JT_PATCHED = bytes.fromhex("1001" * 9)
DIAL_READOUT_SNPRINTF_LITERALS: tuple[int, ...] = (0x091F2FC8, 0x091F30AC)
STOCK_DIAL_SNPRINTF_VA = 0x091E8AE8
DIAL_DIGITAL_FMT_HOOK_VA = 0x098D4B04
DIAL_STARS_STR_VA = 0x09F02250
DIAL_PCT_D_STR_VA = 0x09F02254

# Permanent Stage 2 custom dial slot (content_id 34..63) fallback-safe hooks in APP.BIN
STAGE2_EXT_INPUT_PTR_VA = 0x0ECCDB18
STAGE2_RETRIEVE_LITERALS: tuple[int, ...] = (0x091E3574, 0x091E3C04, 0x091E41E0)
STOCK_RETRIEVE_METRIC_VA = 0x091E44B8
RETRIEVE_METRIC_HOOK_VA = 0x098D4C50

STAGE2_LAYER0_SW_VA = 0x091EF754
STAGE2_LAYER0_SW_ORIG = bytes.fromhex("218d")
STAGE2_LAYER0_SW_PATCHED = bytes.fromhex("148d")
STAGE2_LAYER0_GUARD_LIT_VA = 0x091EF828
STOCK_DIAL_L0_DRAW_VA = 0x091F18F4
DIAL_L0_GUARD_HOOK_VA = 0x098D4C90

STAGE2_LAYER1_SW_VA = 0x091EF93A
STAGE2_LAYER1_SW_ORIG = bytes.fromhex("51a1")
STAGE2_LAYER1_SW_PATCHED = bytes.fromhex("28a0")

STAGE2_LAYER2_SW_VA = 0x091EFD8A
STAGE2_LAYER2_SW_ORIG = bytes.fromhex("3c8d")
STAGE2_LAYER2_SW_PATCHED = bytes.fromhex("288d")

# Permanent Phase A HDLMFD_VcanInit (0x09208148) dead/MFD-only R35 CAN ID skips:
# Frees all 4 MFD-only Sub-CPU AFCAN0 RX mailboxes (0x2DE, 0x292, 0x59A, 0x2D5)
# plus 1 MGR_CAN handle (0x580) so Nissan 0x174/0x2A0 + 0x6F0..0x6F7 + HVAC stay <= 30/31.
VCAN_INIT_VA = 0x09208148
VCAN_INIT_REG_HELPER_VA = 0x092082F4
VCAN_INIT_SKIP_DEAD_R35_PATCHES: tuple[tuple[str, int, bytes, bytes], ...] = (
    (
        "vcan_skip_0x2de",
        0x09208172,
        bytes.fromhex("959954d6"),
        bytes.fromhex("0ba00900"),
    ),
    (
        "vcan_skip_0x292",
        0x092081A6,
        bytes.fromhex("7d9949d6"),
        bytes.fromhex("0ba00900"),
    ),
    (
        "vcan_skip_0x580_0x59a",
        0x092081F4,
        bytes.fromhex("599939d6"),
        bytes.fromhex("18a00900"),
    ),
    (
        "vcan_skip_0x2d5",
        0x09208240,
        bytes.fromhex("359929d6"),
        bytes.fromhex("0ba00900"),
    ),
)

# CARWINGS (key_no 0x33 = 51, event 0x1036) -> FUNCTION (event 0x105c)
EVENT_CARWINGS = 0x00001036
EVENT_FUNCTION = 0x0000105C
CARWINGS_PATCH_SITES: tuple[tuple[str, int], ...] = (
    ("table7_key33_csw_0x5e", 0x09EC6CEC),
    ("table11_key33_fallback_0xd0", 0x09EC732C),
)

# Default-on MFD VehicleType == 0x5245 startup gate bypasses in secondary_app_entry
# (leaves EMS_mgr gates at 0x08212bb4 / 0x08212f7a and NOR PROM VehicleType intact)
MFD_TASK_GATE_ENTRY_VA = 0x08212AF6
MFD_TASK_GATE_BRANCH_VA = 0x08212AFC
MFD_TASK_GATE_EXIT_VA = 0x08212B4A
MFD_TASK_GATE_ORIG = bytes.fromhex("258b")
MFD_TASK_GATE_PATCHED = bytes.fromhex("0900")

MFD_ROOT_INIT_GATE_ENTRY_VA = 0x08212F54
MFD_ROOT_INIT_GATE_BRANCH_VA = 0x08212F5A
MFD_ROOT_INIT_GATE_EXIT_VA = 0x08212F94
MFD_ROOT_INIT_GATE_ORIG = bytes.fromhex("058b")
MFD_ROOT_INIT_GATE_PATCHED = bytes.fromhex("0900")

MFD_VEHICLE_TYPE_GATE_PATCHES: tuple[tuple[str, int, bytes, bytes], ...] = (
    (
        "mfd_task_creation_gate",
        MFD_TASK_GATE_BRANCH_VA,
        MFD_TASK_GATE_ORIG,
        MFD_TASK_GATE_PATCHED,
    ),
    (
        "mfd_root_init_gate",
        MFD_ROOT_INIT_GATE_BRANCH_VA,
        MFD_ROOT_INIT_GATE_ORIG,
        MFD_ROOT_INIT_GATE_PATCHED,
    ),
)

DEFAULT_AUTOLOAD_BIN = Path(
    "work/ghidra-exports/embedded-autoload/app-mfd-embedded-autoload-v6.bin"
)

EXPECTED_AUTOLOAD_BIN_SHA256 = (
    "e7e08afc43333140620b90d5a63f2b2bbb6c035cf2c79f49c28c71344dc72928"
)


def _build_mmain001_bytes() -> bytes:
    buf = bytearray(b"\xff" * 0x0182 + b"\x00" * (4096 - 0x0182))
    fields = {
        0x0000: b"\x00X\x00A\x00N\x00A\x00V\x00I",
        0x0040: b"\x00X\x00A\x00N\x00A\x00V\x00I",
        0x0080: b"\x00X\x00I\x00C\x00-\x00N\x00A\x00V\x00I\x000\x001\x00-\x000\x001",
        0x00A0: b"\x00F\x00O\x00R\x00M\x00A\x00T\x00 \x00V\x00E\x00R\x00S\x00I\x00O\x00N\x00 \x00X\x000\x005\x00-\x000\x000\x00-\x000\x000",
        0x00E0: b"\x00D\x00A\x00T\x00A\x00 \x00V\x00E\x00R\x00S\x00I\x00O\x00N\x00 \x009\x009\x00/\x000\x001\x00/\x002\x004\x00/\x000\x001",
        0x0120: b"\x00P\x00R\x00O\x00G\x00R\x00A\x00M\x00 \x00C\x00D\x00-\x00R\x00O\x00M\x00.\x00 \x00V\x000\x000\x00-\x000\x002\x00-\x002\x002",
        0x0160: b" \x00\x00V\x00*\x00*\x00.\x00*\x00*\x00.\x00*\x00*",
    }
    for off, chunk in fields.items():
        buf[off : off + len(chunk)] = chunk
    return bytes(buf)


MMAIN001_BYTES = _build_mmain001_bytes()
ZZATTRIB_BYTES = b"\x00" * 8


def resolve_bundle_blob_path(attr_name: str, default: Path) -> Path:
    """Resolve a module-level DEFAULT_*_BIN override set on tools.app_mfd_persistent_bundle."""
    mod = sys.modules.get("tools.app_mfd_persistent_bundle")
    if mod is None:
        return default
    candidate = getattr(mod, attr_name, default)
    return candidate if isinstance(candidate, Path) else Path(candidate)


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def diff_non_checksum_offsets(orig: bytes, modified: bytes) -> list[int]:
    if len(orig) != len(modified):
        raise ValueError(f"Length mismatch: {len(orig)} != {len(modified)}")
    limit = len(orig) - 4
    out: list[int] = []
    chunk = 4096
    for base in range(0, limit, chunk):
        end = min(base + chunk, limit)
        if orig[base:end] != modified[base:end]:
            out.extend(i for i in range(base, end) if orig[i] != modified[i])
    return out


def offsets_to_spans(offsets: list[int]) -> list[tuple[int, int]]:
    if not offsets:
        return []
    spans: list[tuple[int, int]] = []
    start = prev = offsets[0]
    for off in offsets[1:]:
        if off == prev + 1:
            prev = off
        else:
            spans.append((start, prev + 1))
            start = prev = off
    spans.append((start, prev + 1))
    return spans


def min_span_gap(spans_a: list[tuple[int, int]], spans_b: list[tuple[int, int]]) -> int:
    best = 1 << 60
    for a0, a1 in spans_a:
        for b0, b1 in spans_b:
            if a1 <= b0:
                gap = b0 - a1
            elif b1 <= a0:
                gap = a0 - b1
            else:
                return -1
            best = min(best, gap)
    return best


def verify_bot_and_pld_app_contract(app_blob: bytes) -> dict[str, Any]:
    """Validate APP.BIN against exact BOT0001 loader and PLD catalog."""
    size = len(app_blob)
    size_ok = 0x80 <= size <= 0x03FFE080 and (size % 4 == 0)
    w0, entry, w2, w3 = struct.unpack_from("<4I", app_blob, 0x00)
    header_ok = (
        (w0 == 0xFFFFFFFF)
        and (0x08002000 <= entry <= 0x0BFE0000)
        and (w2 == 0)
        and (w3 == 0xFFFFFFFF)
    )
    text_start, text_end, data_start, data_end, bss_start, bss_end = struct.unpack_from(
        "<6I", app_blob, 0x10
    )
    bss_ok = (
        text_start >= 0x08002000
        and text_end <= data_start
        and data_end <= bss_start
        and bss_end <= 0x14ADFFFF
    )
    words = _array.array("I")
    words.frombytes(app_blob[4 : size - 4])
    if sys.byteorder != "little":
        words.byteswap()
    total = sum(words)
    while total > 0xFFFFFFFF:
        total = (total & 0xFFFFFFFF) + (total >> 32)
    body_sum = total
    trailing = struct.unpack_from("<I", app_blob, size - 4)[0]
    checksum_valid = ((body_sum + trailing) & 0xFFFFFFFF) == 0
    family = app_blob[0x110:0x113].decode("ascii", errors="replace")
    ver_raw = app_blob[0x160:0x170]
    ver_text = ver_raw.split(b"\x00", 1)[0].decode("ascii", errors="replace")
    return {
        "size_bytes": size,
        "size_ok": size_ok,
        "entry_va": f"0x{entry:08x}",
        "header_ok": header_ok,
        "bss_start_va": f"0x{bss_start:08x}",
        "bss_end_va": f"0x{bss_end:08x}",
        "bss_ok": bss_ok,
        "body_eac_sum": f"0x{body_sum:08x}",
        "trailing_checksum": f"0x{trailing:08x}",
        "checksum_valid": checksum_valid,
        "pld_family_0x110": family,
        "pld_version_0x160": ver_text,
        "all_valid": size_ok
        and header_ok
        and bss_ok
        and checksum_valid
        and family == "X2J",
    }


def recompute_app_trailing_checksum(buf: bytearray) -> None:
    words = _array.array("I")
    words.frombytes(memoryview(buf)[4 : len(buf) - 4])
    if sys.byteorder != "little":
        words.byteswap()
    total = sum(words)
    while total > 0xFFFFFFFF:
        total = (total & 0xFFFFFFFF) + (total >> 32)
    struct.pack_into("<I", buf, len(buf) - 4, (-total) & 0xFFFFFFFF)


def emit_pld_tree(out_dir: Path, app_bytes: bytes) -> dict[str, str]:
    """Emit a PLD-ready directory tree (works for both USB object-5 and DVD ISO)."""
    out_dir.mkdir(parents=True, exist_ok=True)
    mmain = out_dir / "MMAIN001.DAT"
    zzattr = out_dir / "ZZPROG" / "X2J" / "ZZATTRIB.DAT"
    app0001 = out_dir / "ZZPROG" / "X2J" / "APP" / "APP0001"
    zzattr.parent.mkdir(parents=True, exist_ok=True)
    app0001.parent.mkdir(parents=True, exist_ok=True)
    mmain.write_bytes(MMAIN001_BYTES)
    zzattr.write_bytes(ZZATTRIB_BYTES)
    app0001.write_bytes(app_bytes)
    return {
        "MMAIN001.DAT": sha256_bytes(MMAIN001_BYTES),
        "ZZPROG/X2J/ZZATTRIB.DAT": sha256_bytes(ZZATTRIB_BYTES),
        "ZZPROG/X2J/APP/APP0001": sha256_bytes(app_bytes),
    }
