#!/usr/bin/env python3
"""Build and QEMU-verify the Stage 1 persistent X2J92044 APP.BIN bundle.

Extends the triple composite (Option A Compact EN + stage-0 + 14-byte PLD USB)
with persistent customizations so the unit boots directly into a declarative,
USB-hot-reloadable custom MFD setup without requiring a USB stick at boot:
  1. Hardware button remap: CARWINGS (key_no 0x33, event 0x1036) -> FUNCTION
     (event 0x105c, opens MFD) in Table[7] (0x09ec6cec, csw=0x5e) and fallback
     Table[11] (0x09ec732c, csw=0xd0). Secret key combos run before center-
     switch table lookup and remain intact.
  2. Cold-boot embedded autoload: places `boot_worker_wrapper` + USB PLD/eject
     wrappers + `dial_digital_fmt_hook` (assembled via Ghidra AssembleSh4.java)
     plus byte-identical MFD1 (stage-1), MFDM-v6 (unified fixed-point + float32
     graph runtime), and compiled MFDC binary (from configs/custom-mfd.toml)
     in the unused aligned tail of the Option A Compact string pool
     (0x098D7204..0x098D922E).
  3. Permanent Stage 1 MFD presentation patches in APP.BIN:
     - Disable stock unit-switch clobber on custom dials 4 & 7 (0x091f3d0c).
     - Linearize stock boost/timing needle math on ext 6 & ext 8 (0x091f398e/94).
     - Unlock all 19 MFD parameters in the Big Meter picker (palette 0,
       0x091e735a / 0x091e74e8 / 0x091e74ec).
     - Enable per-dial digital readouts across all 10 dials via
       `dial_digital_fmt_hook` (0x091f2dce / 0x091f2ddc..0x091f2dee /
       0x091f2fc8 / 0x091f30ac).
  4. Native USB PLD update + USB-unplug auto-reboot + 5-second USB hot-reload
     of `/x/MFD/config.toml` or `/x/MFD/config.bin` when USB does not contain `APP0001`.
"""

from __future__ import annotations

import argparse
import array as _array
import hashlib
import itertools
import json
from pathlib import Path
import struct
import sys
from typing import Any
import zlib

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from tools.mfd_abi import ABI
from tools.app_image import AddressMap, hex32
from tools.app_localization_full_en import (
    build_compact_option_a_slot_payloads,
    build_full_en_option_a_slot_payloads,
)
from tools.app_localization_option_a_patch import (
    APP_RUNTIME_BASE,
    DEFAULT_X2E_APP,
    DEFAULT_X2J_APP,
    apply_option_a_patch,
    end_around_word_sum,
    load_verified_stage0_blob,
    trailing_checksum_observation,
)
from tools.app_mfd_ram_module import compose_candidate
from tools.app_mfd_stage1 import DEFAULT_STAGE1_MFD1
from tools.app_pld_usb_object5_patch import apply_pld_usb_patch
from tools.app_mfd_ecu_control import (
    DEFAULT_ECU_CTRL_BIN,
    ECU_CTRL_BSS_END_VA,
    ECU_CTRL_CODE_MAX_SIZE,
    ECU_CTRL_STATE_SIZE,
    ECU_CTRL_STATE_VA,
    ECU_CTRL_VA,
    load_ecu_control_blob,
)
from tools.app_mfd_phase_c import (
    DEFAULT_PHASE_C_BIN,
    INDEX_TABLE_CAVE_END_VA,
    PHASE_C_BSS_END_VA,
    PHASE_C_CODE_MAX_SIZE,
    PHASE_C_MLG_HDR_MAX_SIZE,
    PHASE_C_MLG_HDR_VA,
    PHASE_C_STATE_SIZE,
    PHASE_C_STATE_VA,
    PHASE_C_VA,
    build_mlg_header_blob,
    load_phase_c_blob,
)
from tools.app_mfd_ui import (
    DEFAULT_MFD_UI_BIN,
    MFD_UI_CODE_MAX_SIZE,
    MFD_UI_STATE_SIZE,
    MFD_UI_STATE_VA,
    MFD_UI_VA,
    load_mfd_ui_blob,
)
from tools.app_mfd_monitor import (
    DEFAULT_MFD_MON_BIN,
    MFD_MON_CODE_MAX_SIZE,
    MFD_MON_STATE_SIZE,
    MFD_MON_STATE_VA,
    MFD_MON_VA,
    load_mfd_mon_blob,
)
from tools.app_carplay_streamer import (
    CARPLAY_CODE_MAX_SIZE,
    CARPLAY_STATE_SIZE,
    CARPLAY_STATE_VA,
    CARPLAY_VA,
    DEFAULT_CARPLAY_BIN,
    ENTRY_SW_HOOK as CARPLAY_ENTRY_SW_HOOK,
    ENTRY_TOUCH_HOOK as CARPLAY_ENTRY_TOUCH_HOOK,
    load_carplay_blob,
    parse_carplay_header,
)
from tools.app_mfd_toml_compiler import (
    DEFAULT_TOML_COMPILER_BIN,
    TOML_COMPILER_VA,
    load_toml_compiler_blob,
)
from tools.app_mfd_v6_config_module import (
    DEFAULT_CUSTOM_TOML,
    DEFAULT_V6_CODE_BIN,
    V6_CODE_SIZE,
    V6_CONFIG_USB_PATH,
    V6_DIAL_FMT_VA,
    V6_RT_BASE_VA,
    build_v6_mfdm,
)
from tools.qemu_sh4_execution import (
    CONTROL_BASE,
    MODULE_BASE,
    PROTECTED_GENERAL,
    REGISTER_PC,
    REGISTER_PR,
    REGISTER_SR,
    RETURN_SENTINEL,
    SPECIAL_SEEDS,
    STACK_TOP,
    STAGE0_BASE,
    STAGE0_INIT_ENTRY,
    STAGE0_STOCK_INIT,
    STAGE0_USB_ENTRY,
    STAGE0_WORKER_ENTRY,
    STAGE1_ENTRY,
    STAGE1_CALLBACK,
    AbiHooks,
    QemuExecutionError,
    QemuProcess,
    install_hooks,
    require_registers_preserved,
    run_with_hooks,
    seed_registers,
    u32,
)
from tools.mfd_config import (
    ACTIVE_RESOURCES_BASE_VA,
    ACTIVE_SCALES_BASE_VA,
    DIAL_FMT_DEC1,
    DIAL_FMT_DEC2,
    DIAL_FMT_INT,
    DIAL_FMT_MAP,
    DIAL_FMT_NONE,
    DIAL_FMT_SIGNED_INT,
    DIAL_FMT_STOCK_DEFAULT,
    FLAG_STRIP_FUEL_ECO,
    UI_STRING_TABLE_VA,
    compile_mfd_config_toml,
    evaluate_descriptor_fixed_point,
)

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
    ("vcan_skip_0x2de", 0x09208172, bytes.fromhex("959954d6"), bytes.fromhex("0ba00900")),
    ("vcan_skip_0x292", 0x092081A6, bytes.fromhex("7d9949d6"), bytes.fromhex("0ba00900")),
    ("vcan_skip_0x580_0x59a", 0x092081F4, bytes.fromhex("599939d6"), bytes.fromhex("18a00900")),
    ("vcan_skip_0x2d5", 0x09208240, bytes.fromhex("359929d6"), bytes.fromhex("0ba00900")),
)

# CARWINGS (key_no 0x33 = 51, event 0x1036) -> FUNCTION (event 0x105c)
EVENT_CARWINGS = 0x00001036
EVENT_FUNCTION = 0x0000105C
CARWINGS_PATCH_SITES: tuple[tuple[str, int], ...] = (
    ("table7_key33_csw_0x5e", 0x09EC6CEC),
    ("table11_key33_fallback_0xd0", 0x09EC732C),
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
            for i in range(base, end):
                if orig[i] != modified[i]:
                    out.append(i)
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
            if gap < best:
                best = gap
    return best


def verify_bot_and_pld_app_contract(app_blob: bytes) -> dict[str, Any]:
    """Validate APP.BIN against exact BOT0001 loader and PLD catalog."""
    size = len(app_blob)
    size_ok = 0x80 <= size <= 0x03FFE080 and (size % 4 == 0)
    w0, entry, w2, w3 = struct.unpack_from("<4I", app_blob, 0x00)
    header_ok = (w0 == 0xFFFFFFFF) and (0x08002000 <= entry <= 0x0BFE0000) and (w2 == 0) and (w3 == 0xFFFFFFFF)
    text_start, text_end, data_start, data_end, bss_start, bss_end = struct.unpack_from("<6I", app_blob, 0x10)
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
        "all_valid": size_ok and header_ok and bss_ok and checksum_valid and family == "X2J",
    }


def _recompute_app_trailing_checksum(buf: bytearray) -> None:
    words = _array.array("I")
    words.frombytes(memoryview(buf)[4 : len(buf) - 4])
    if sys.byteorder != "little":
        words.byteswap()
    total = sum(words)
    while total > 0xFFFFFFFF:
        total = (total & 0xFFFFFFFF) + (total >> 32)
    struct.pack_into("<I", buf, len(buf) - 4, (-total) & 0xFFFFFFFF)


def compose_triple_app(
    x2j: bytes,
    compact_payloads: dict[int, bytes],
    stage0_blob: bytes,
    *,
    byte_packed: bool = False,
) -> tuple[bytes, dict[str, Any]]:
    """Apply Option A Compact (A), stage-0 + 4 KiB RAM (B), and PLD object 5 -> USB (C)."""
    am = AddressMap(APP_RUNTIME_BASE, len(x2j))

    def step_a(blob: bytes) -> bytes:
        out, _ = apply_option_a_patch(
            blob,
            compact_payloads,
            original_x2j_blob=x2j,
            byte_packed=byte_packed,
        )
        return out

    def step_b(blob: bytes) -> bytes:
        out, _ = compose_candidate(blob, am, stage0_blob)
        return out

    def step_c(blob: bytes) -> bytes:
        out, _ = apply_pld_usb_patch(blob)
        return out

    steps = {"A_option_a_compact": step_a, "B_stage0_ram": step_b, "C_pld_usb_obj5": step_c}
    indiv_blobs = {k: fn(x2j) for k, fn in steps.items()}
    indiv_offsets = {k: diff_non_checksum_offsets(x2j, b) for k, b in indiv_blobs.items()}
    indiv_spans = {k: offsets_to_spans(offs) for k, offs in indiv_offsets.items()}
    indiv_deltas = {
        k: [(s, e, indiv_blobs[k][s:e]) for s, e in spans]
        for k, spans in indiv_spans.items()
    }
    pairwise_gaps: dict[str, int] = {}
    keys = list(steps.keys())
    for i in range(len(keys)):
        for j in range(i + 1, len(keys)):
            k1, k2 = keys[i], keys[j]
            gap = min_span_gap(indiv_spans[k1], indiv_spans[k2])
            if gap < 0:
                raise ValueError(f"Overlapping non-checksum spans between {k1} and {k2}")
            pairwise_gaps[f"{k1}__vs__{k2}"] = gap
    direct_abc = step_c(step_b(indiv_blobs["A_option_a_compact"]))
    perm_hashes: dict[str, str] = {}
    for order in itertools.permutations(keys):
        cur = bytearray(x2j)
        for k in order:
            for s, e, patch_bytes in indiv_deltas[k]:
                cur[s:e] = patch_bytes
        _recompute_app_trailing_checksum(cur)
        cur_bytes = bytes(cur)
        label = " -> ".join(k.split("_", 1)[0] for k in order)
        perm_hashes[label] = sha256_bytes(cur_bytes)
        if cur_bytes != direct_abc:
            raise ValueError(f"Non-commutative triple composition for order {label}")
    bot_pld_check = verify_bot_and_pld_app_contract(direct_abc)
    assert bot_pld_check["all_valid"] is True
    return direct_abc, {
        "deployable": False,
        "triple_composite_sha256": sha256_bytes(direct_abc),
        "individual_non_checksum_bytes": {k: len(v) for k, v in indiv_offsets.items()},
        "individual_non_checksum_span_counts": {k: len(v) for k, v in indiv_spans.items()},
        "pairwise_minimum_gap_bytes": pairwise_gaps,
        "all_pairs_strictly_disjoint": all(g >= 0 for g in pairwise_gaps.values()),
        "all_6_permutations_byte_identical": len(set(perm_hashes.values())) == 1,
        "permutation_sha256": perm_hashes,
        "bot_and_pld_validation": bot_pld_check,
    }


def _patch_exact(buf: bytearray, amap: AddressMap, va: int, orig: bytes, patched: bytes, label: str) -> None:
    off = amap.address_to_offset(va)
    cur = bytes(buf[off : off + len(orig)])
    if cur != orig:
        raise ValueError(
            f"{label} at {hex32(va)}: expected {orig.hex()}, got {cur.hex()}"
        )
    buf[off : off + len(patched)] = patched


def _patch_u32(buf: bytearray, amap: AddressMap, va: int, orig: int, patched: int, label: str) -> None:
    off = amap.address_to_offset(va)
    cur = struct.unpack_from("<I", buf, off)[0]
    if cur != orig:
        raise ValueError(
            f"{label} at {hex32(va)}: expected {hex32(orig)}, got {hex32(cur)}"
        )
    struct.pack_into("<I", buf, off, patched)


def compose_persistent_app(
    *,
    x2j_path: Path = DEFAULT_X2J_APP,
    x2e_path: Path | None = None,
    autoload_bin_path: Path = DEFAULT_AUTOLOAD_BIN,
    mfd1_path: Path = DEFAULT_STAGE1_MFD1,
    v6_code_path: Path = DEFAULT_V6_CODE_BIN,
    config_toml_path: Path = DEFAULT_CUSTOM_TOML,
    full_en: bool = True,
) -> tuple[bytes, dict[str, Any]]:
    """Compose the Stage 1 persistent APP.BIN and verify every byte contract."""
    x2j_bytes = x2j_path.read_bytes()
    x2e_bytes = x2e_path.read_bytes() if x2e_path is not None and x2e_path.is_file() else None
    if full_en:
        compact_payloads, localization_meta = build_full_en_option_a_slot_payloads(
            x2j_bytes, x2e_bytes
        )
    else:
        compact_payloads = build_compact_option_a_slot_payloads(x2j_bytes, x2e_bytes)
        localization_meta = {"mode": "option_a_compact_self_contained"}
    triple_bytes, _triple_meta = compose_triple_app(
        x2j_bytes,
        compact_payloads,
        load_verified_stage0_blob(),
        byte_packed=True,
    )

    autoload_bin = autoload_bin_path.read_bytes()
    if len(autoload_bin) != EMBEDDED_CODE_SIZE:
        raise ValueError(
            f"autoload code size {len(autoload_bin)} != {EMBEDDED_CODE_SIZE}"
        )
    if sha256_bytes(autoload_bin) != EXPECTED_AUTOLOAD_BIN_SHA256:
        raise ValueError(
            f"autoload code SHA-256 mismatch: {sha256_bytes(autoload_bin)}"
        )

    mfd1 = mfd1_path.read_bytes()
    if len(mfd1) != 1406:
        raise ValueError(f"Expected 1406-byte MFD1, got {len(mfd1)}")

    compiled_cfg = compile_mfd_config_toml(config_toml_path)
    mfdc_blob = compiled_cfg.binary
    mfdm = build_v6_mfdm(compiled_cfg.can_ids, code_path=v6_code_path)
    if len(mfdm) % 4 != 0:
        raise ValueError(f"MFDM-v6 container size {len(mfdm)} must be 4-byte aligned")

    mfdm_end_va = EMBEDDED_MFDM_VA + len(mfdm)
    mfdm_slot_end_va = EMBEDDED_MFDM_VA + EMBEDDED_MFDM_SLOT_SIZE
    if mfdm_end_va > mfdm_slot_end_va:
        raise ValueError(
            f"Embedded MFDM overflows 64 KiB VMENU slot: "
            f"{hex32(mfdm_end_va)} > {hex32(mfdm_slot_end_va)} "
            f"(excess {mfdm_end_va - mfdm_slot_end_va} bytes)"
        )

    mfdc_va = EMBEDDED_MFDC_VA
    mfdc_end_va = mfdc_va + len(mfdc_blob)
    if mfdc_end_va > EMBEDDED_TOML_VA:
        raise ValueError(
            f"Embedded MFDC overflows into TOML compiler slot: "
            f"{hex32(mfdc_end_va)} > {hex32(EMBEDDED_TOML_VA)} "
            f"(excess {mfdc_end_va - EMBEDDED_TOML_VA} bytes)"
        )
    toml_compiler_blob = load_toml_compiler_blob(DEFAULT_TOML_COMPILER_BIN)
    toml_end_va = EMBEDDED_TOML_VA + len(toml_compiler_blob)
    if toml_end_va > EMBEDDED_MFDC_CAVE_END_VA:
        raise ValueError(
            f"Embedded TOML compiler overflows reclaimed INDEX cave end: "
            f"{hex32(toml_end_va)} > {hex32(EMBEDDED_MFDC_CAVE_END_VA)}"
        )
    mfd_ui_blob = load_mfd_ui_blob(DEFAULT_MFD_UI_BIN)
    if len(mfd_ui_blob) > MFD_UI_CODE_MAX_SIZE:
        raise ValueError(
            f"Embedded MFD_UI ({len(mfd_ui_blob)} B) exceeds 64 KiB VMENU slot ({MFD_UI_CODE_MAX_SIZE} B)"
        )
    phase_c_blob = load_phase_c_blob(DEFAULT_PHASE_C_BIN)
    if len(phase_c_blob) > PHASE_C_CODE_MAX_SIZE:
        raise ValueError(
            f"Embedded MFD_LOG ({len(phase_c_blob)} B) exceeds 64 KiB VMENU slot ({PHASE_C_CODE_MAX_SIZE} B)"
        )
    mlg_hdr_blob = build_mlg_header_blob()
    if len(mlg_hdr_blob) > PHASE_C_MLG_HDR_MAX_SIZE:
        raise ValueError(
            f"Embedded MLG header ({len(mlg_hdr_blob)} B) exceeds slot ({PHASE_C_MLG_HDR_MAX_SIZE} B)"
        )
    ecu_ctrl_blob = load_ecu_control_blob(DEFAULT_ECU_CTRL_BIN)
    if len(ecu_ctrl_blob) > ECU_CTRL_CODE_MAX_SIZE:
        raise ValueError(
            f"Embedded ECU_CTRL ({len(ecu_ctrl_blob)} B) exceeds 64 KiB VMENU slot ({ECU_CTRL_CODE_MAX_SIZE} B)"
        )
    mfd_mon_blob = load_mfd_mon_blob(DEFAULT_MFD_MON_BIN)
    if len(mfd_mon_blob) > MFD_MON_CODE_MAX_SIZE:
        raise ValueError(
            f"Embedded MFD_MON ({len(mfd_mon_blob)} B) exceeds 64 KiB VMENU slot ({MFD_MON_CODE_MAX_SIZE} B)"
        )
    mfd_mon_bss_end_va = MFD_MON_STATE_VA + MFD_MON_STATE_SIZE
    carplay_blob = load_carplay_blob(DEFAULT_CARPLAY_BIN)
    if len(carplay_blob) > CARPLAY_CODE_MAX_SIZE:
        raise ValueError(
            f"Embedded CARPLAY ({len(carplay_blob)} B) exceeds 64 KiB VMENU slot ({CARPLAY_CODE_MAX_SIZE} B)"
        )
    carplay_bss_end_va = CARPLAY_STATE_VA + CARPLAY_STATE_SIZE
    if carplay_bss_end_va > INDEX_TABLE_CAVE_END_VA:
        raise ValueError(
            f"Static BSS end {hex32(carplay_bss_end_va)} exceeds reclaimed INDEX table cave "
            f"{hex32(INDEX_TABLE_CAVE_END_VA)}"
        )

    # Update the 5 size/address literals in autoload_buf to match compiled MFDM/MFDC
    autoload_buf = bytearray(autoload_bin)
    struct.pack_into("<I", autoload_buf, AUTOLOAD_MFDM_VA_LIT_VA - EMBEDDED_CODE_VA, EMBEDDED_MFDM_VA)
    struct.pack_into("<I", autoload_buf, AUTOLOAD_MFDM_WORDS_LIT_VA - EMBEDDED_CODE_VA, len(mfdm) // 4)
    struct.pack_into("<I", autoload_buf, AUTOLOAD_MFDM_BYTES_LIT_VA - EMBEDDED_CODE_VA, len(mfdm))
    struct.pack_into("<I", autoload_buf, AUTOLOAD_MFDC_VA_LIT_VA - EMBEDDED_CODE_VA, mfdc_va)
    struct.pack_into("<I", autoload_buf, AUTOLOAD_MFDC_SIZE_LIT_VA - EMBEDDED_CODE_VA, len(mfdc_blob))

    amap = AddressMap(APP_RUNTIME_BASE, len(triple_bytes))
    buf = bytearray(triple_bytes)

    # 1. Verify Option A unused tail (autoload + MFD1) and all 4 x 64 KiB VMENU slots are strictly all-zero
    tail_off = amap.address_to_offset(EMBEDDED_CODE_VA)
    tail_end_off = amap.address_to_offset(EMBEDDED_MFD1_VA + EMBEDDED_MFD1_SLOT_SIZE)
    if any(buf[tail_off:tail_end_off]):
        raise ValueError(
            f"Option A tail [{hex32(EMBEDDED_CODE_VA)}, {hex32(EMBEDDED_MFD1_VA + EMBEDDED_MFD1_SLOT_SIZE)}) "
            "is not empty zero padding!"
        )
    for slot_name, slot_va, slot_sz in (
        ("MFDM", EMBEDDED_MFDM_VA, EMBEDDED_MFDM_SLOT_SIZE),
        ("MFD_UI", MFD_UI_VA, MFD_UI_CODE_MAX_SIZE),
        ("MFD_LOG", PHASE_C_VA, PHASE_C_CODE_MAX_SIZE),
        ("ECU_CTRL", ECU_CTRL_VA, ECU_CTRL_CODE_MAX_SIZE),
        ("MFD_MON", MFD_MON_VA, MFD_MON_CODE_MAX_SIZE),
        ("CARPLAY", CARPLAY_VA, CARPLAY_CODE_MAX_SIZE),
    ):
        slot_off = amap.address_to_offset(slot_va)
        if any(buf[slot_off : slot_off + slot_sz]):
            raise ValueError(
                f"VMENU {slot_name} slot [{hex32(slot_va)}, {hex32(slot_va + slot_sz)}) "
                "is not empty zero padding!"
            )
    mfdm_off = amap.address_to_offset(EMBEDDED_MFDM_VA)

    # 2. Place autoload code, MFD1 (padded to 1408), MFDM (in VMENU 64 KiB slot), and MFDC/TOML (in INDEX pool)
    buf[tail_off : tail_off + EMBEDDED_CODE_SIZE] = autoload_buf

    mfd1_off = amap.address_to_offset(EMBEDDED_MFD1_VA)
    buf[mfd1_off : mfd1_off + len(mfd1)] = mfd1
    buf[mfd1_off + len(mfd1) : mfd1_off + EMBEDDED_MFD1_SLOT_SIZE] = b"\x00" * (
        EMBEDDED_MFD1_SLOT_SIZE - len(mfd1)
    )

    buf[mfdm_off : mfdm_off + len(mfdm)] = mfdm

    # Redirect debug INDEX (0x58) descriptor to live EN/JP table, then write MFDC into [0x098D9300..0x098DDEF0)
    _patch_u32(
        buf,
        amap,
        INDEX_LANG_DESC_TABLE_VA,
        INDEX_LANG_DESC_TABLE_ORIG,
        INDEX_LANG_DESC_TABLE_PATCHED,
        "index_lang_desc_table",
    )
    _patch_u32(
        buf,
        amap,
        INDEX_LANG_DESC_META_VA,
        INDEX_LANG_DESC_META_ORIG,
        INDEX_LANG_DESC_META_PATCHED,
        "index_lang_desc_meta",
    )
    mfdc_off = amap.address_to_offset(mfdc_va)
    mfdc_cave_end_off = amap.address_to_offset(EMBEDDED_MFDC_CAVE_END_VA)
    buf[mfdc_off:mfdc_cave_end_off] = b"\x00" * (mfdc_cave_end_off - mfdc_off)
    buf[mfdc_off : mfdc_off + len(mfdc_blob)] = mfdc_blob
    toml_off = amap.address_to_offset(EMBEDDED_TOML_VA)
    buf[toml_off : toml_off + len(toml_compiler_blob)] = toml_compiler_blob
    # Embed all 5 Layer 2 plugins in their dedicated 64 KiB VMENU TTS tail slots:
    #   MFD_UI   @ 0x0A0AEC00..0x0A0BEC00
    #   MFD_LOG  @ 0x0A0BEC00..0x0A0CEC00
    #   ECU_CTRL @ 0x0A0CEC00..0x0A0DEC00
    #   MFD_MON  @ 0x0A0DEC00..0x0A0EEC00
    #   CARPLAY  @ 0x0A0EEC00..0x0A0FEC00
    mfd_ui_off = amap.address_to_offset(MFD_UI_VA)
    buf[mfd_ui_off : mfd_ui_off + len(mfd_ui_blob)] = mfd_ui_blob
    phase_c_off = amap.address_to_offset(PHASE_C_VA)
    buf[phase_c_off : phase_c_off + len(phase_c_blob)] = phase_c_blob
    ecu_ctrl_off = amap.address_to_offset(ECU_CTRL_VA)
    buf[ecu_ctrl_off : ecu_ctrl_off + len(ecu_ctrl_blob)] = ecu_ctrl_blob
    mfd_mon_off = amap.address_to_offset(MFD_MON_VA)
    buf[mfd_mon_off : mfd_mon_off + len(mfd_mon_blob)] = mfd_mon_blob
    carplay_off = amap.address_to_offset(CARPLAY_VA)
    buf[carplay_off : carplay_off + len(carplay_blob)] = carplay_blob

    # Reclaimed debug INDEX pointer table [0x09FFF500..0x0A017F0C):
    #   Zero entire region (clean BSS for MFD_LOG, MFD_UI, ECU_CTRL + 46.5 KiB free tail),
    #   then embed the 3,940 B MLVLG v2 header template at PHASE_C_MLG_HDR_VA (0x09FFF500).
    mlg_hdr_off = amap.address_to_offset(PHASE_C_MLG_HDR_VA)
    idx_tbl_end_off = amap.address_to_offset(INDEX_TABLE_CAVE_END_VA)
    buf[mlg_hdr_off:idx_tbl_end_off] = b"\x00" * (idx_tbl_end_off - mlg_hdr_off)
    buf[mlg_hdr_off : mlg_hdr_off + len(mlg_hdr_blob)] = mlg_hdr_blob

    # 3. Redirect descriptor_worker and USB warning publication literals
    _patch_u32(buf, amap, WORKER_HOOK_LITERAL_VA, STAGE0_WORKER_ENTRY, EMBEDDED_CODE_VA, "worker_hook")
    _patch_u32(buf, amap, USB_HOOK_LITERAL_VA, STAGE0_USB_ENTRY, USB_PLD_AUTO_WRAPPER_VA, "usb_hook")

    # 4. Remap CARWINGS (key_no 0x33, event 0x1036) -> FUNCTION (0x105c)
    button_sites_meta: list[dict[str, str]] = []
    for label, va in CARWINGS_PATCH_SITES:
        _patch_u32(buf, amap, va, EVENT_CARWINGS, EVENT_FUNCTION, label)
        button_sites_meta.append(
            {
                "id": label,
                "address": hex32(va),
                "file_offset": hex32(amap.address_to_offset(va)),
                "original": hex32(EVENT_CARWINGS),
                "patched": hex32(EVENT_FUNCTION),
            }
        )

    # 5. Permanent USB PLD + auto-reboot fixes
    _patch_exact(buf, amap, MEDIA_PROBE_PATCH_VA, MEDIA_PROBE_ORIG, MEDIA_PROBE_PATCHED, "media_probe")
    _patch_u32(buf, amap, FILE_READ_LITERAL_VA, STOCK_SYS_LOAD_READ_VA, FILTER_DOTFILE_VA, "sys_load_read")
    for lit_va in (PLD_SUM_READ_LITERAL_VA, PLD_COPY_READ_LITERAL_VA):
        _patch_u32(buf, amap, lit_va, STOCK_PLD_READ_VA, PLD_READ_CHUNKED_EXACT_VA, "pld_read")
    for lit_va in (PLD_OPEN_APP_LITERAL_VA, PLD_OPEN_CNF_LITERAL_VA):
        _patch_u32(buf, amap, lit_va, STOCK_PLD_OPEN_VA, PLD_OPEN_NONEMPTY_VA, "pld_open")
    for lit_va in USB_REMOVE_WARNING_LITERALS:
        _patch_u32(buf, amap, lit_va, STOCK_USB_WARNING_VA, USB_EJECT_REBOOT_WRAPPER_VA, "usb_remove_warn")
    _patch_u32(
        buf,
        amap,
        HDDCHECK_REMOVE_LITERAL_VA,
        STOCK_HDDCHECK_STS_VA,
        USB_HDDCHECK_REMOVE_WRAPPER_VA,
        "hddcheck_remove",
    )
    _patch_exact(
        buf,
        amap,
        USB_DEV_VALIDATOR_VA,
        USB_DEV_VALIDATOR_ORIG,
        USB_DEV_VALIDATOR_PATCHED,
        "usb_dev_validator",
    )

    # 6. Permanent Stage 1 MFD presentation patches
    _patch_exact(
        buf, amap, UNIT_UPDATER_TBL_VA, UNIT_UPDATER_TBL_ORIG, UNIT_UPDATER_TBL_PATCHED, "unit_updater_tbl"
    )
    _patch_exact(
        buf, amap, NEEDLE_LINEAR_EXT6_VA, NEEDLE_LINEAR_EXT6_ORIG, NEEDLE_LINEAR_EXT6_PATCHED, "needle_ext6"
    )
    _patch_exact(
        buf, amap, NEEDLE_LINEAR_EXT8_VA, NEEDLE_LINEAR_EXT8_ORIG, NEEDLE_LINEAR_EXT8_PATCHED, "needle_ext8"
    )
    for pcnt_va in PICKER_COUNT_VAS:
        _patch_exact(buf, amap, pcnt_va, PICKER_COUNT_ORIG, PICKER_COUNT_PATCHED, "picker_count")
    _patch_exact(
        buf,
        amap,
        PICKER_HIGHLIGHT_COUNT_VA,
        PICKER_HIGHLIGHT_COUNT_ORIG,
        PICKER_HIGHLIGHT_COUNT_PATCHED,
        "picker_highlight_count",
    )
    _patch_u32(buf, amap, PICKER_STR_LIT_VA, PICKER_STR_LIT_ORIG, PICKER_STR_LIT_PATCHED, "picker_str_lit")
    _patch_u32(buf, amap, PICKER_CID_LIT_VA, PICKER_CID_LIT_ORIG, PICKER_CID_LIT_PATCHED, "picker_cid_lit")
    _patch_exact(
        buf,
        amap,
        DIAL_READOUT_DEFAULT_BRA_VA,
        DIAL_READOUT_DEFAULT_BRA_ORIG,
        DIAL_READOUT_DEFAULT_BRA_PATCHED,
        "dial_default_bra",
    )
    _patch_exact(
        buf, amap, DIAL_READOUT_JT_VA, DIAL_READOUT_JT_ORIG, DIAL_READOUT_JT_PATCHED, "dial_jt"
    )
    for lit_va in DIAL_READOUT_SNPRINTF_LITERALS:
        _patch_u32(buf, amap, lit_va, STOCK_DIAL_SNPRINTF_VA, DIAL_DIGITAL_FMT_HOOK_VA, "dial_snprintf")

    # 6b. Permanent Stage 2 custom dial slot hooks (fallback-safe for content_id 34..63)
    for lit_va in STAGE2_RETRIEVE_LITERALS:
        _patch_u32(
            buf,
            amap,
            lit_va,
            STOCK_RETRIEVE_METRIC_VA,
            RETRIEVE_METRIC_HOOK_VA,
            "stage2_retrieve_metric",
        )
    _patch_exact(
        buf,
        amap,
        STAGE2_LAYER0_SW_VA,
        STAGE2_LAYER0_SW_ORIG,
        STAGE2_LAYER0_SW_PATCHED,
        "stage2_layer0_sw",
    )
    _patch_u32(
        buf,
        amap,
        STAGE2_LAYER0_GUARD_LIT_VA,
        STOCK_DIAL_L0_DRAW_VA,
        DIAL_L0_GUARD_HOOK_VA,
        "stage2_layer0_guard",
    )
    _patch_exact(
        buf,
        amap,
        STAGE2_LAYER1_SW_VA,
        STAGE2_LAYER1_SW_ORIG,
        STAGE2_LAYER1_SW_PATCHED,
        "stage2_layer1_sw",
    )
    _patch_exact(
        buf,
        amap,
        STAGE2_LAYER2_SW_VA,
        STAGE2_LAYER2_SW_ORIG,
        STAGE2_LAYER2_SW_PATCHED,
        "stage2_layer2_sw",
    )

    # 6c. Permanent Phase A HDLMFD_VcanInit dead R35 CAN ID skips (+4 Sub-CPU RX mailboxes)
    for label, va, orig, patched in VCAN_INIT_SKIP_DEAD_R35_PATCHES:
        _patch_exact(buf, amap, va, orig, patched, label)

    # 7. Recompute trailing end-around-carry checksum word
    body_sum = end_around_word_sum(bytes(buf[:-4]))
    struct.pack_into("<I", buf, len(buf) - 4, (-body_sum) & 0xFFFFFFFF)
    final_bytes = bytes(buf)
    chk = trailing_checksum_observation(final_bytes)
    if not chk["valid_as_complete_descriptor_region"]:
        raise ValueError(f"Final trailing checksum invalid: {chk}")

    meta: dict[str, Any] = {
        "base_triple_sha256": sha256_bytes(triple_bytes),
        "output_size_bytes": len(final_bytes),
        "output_sha256": sha256_bytes(final_bytes),
        "trailing_checksum": chk,
        "localization": localization_meta,
        "button_remap": button_sites_meta,
        "stage1_patches": {
            "unit_updater_tbl": hex32(UNIT_UPDATER_TBL_VA),
            "needle_linear_ext6": hex32(NEEDLE_LINEAR_EXT6_VA),
            "needle_linear_ext8": hex32(NEEDLE_LINEAR_EXT8_VA),
            "picker_unlock_counts": [hex32(v) for v in PICKER_COUNT_VAS],
            "picker_highlight_count": hex32(PICKER_HIGHLIGHT_COUNT_VA),
            "dial_digital_fmt_hook": hex32(DIAL_DIGITAL_FMT_HOOK_VA),
            "dial_snprintf_literals": [hex32(v) for v in DIAL_READOUT_SNPRINTF_LITERALS],
        },
        "embedded_autoload": {
            "worker_hook_literal_va": hex32(WORKER_HOOK_LITERAL_VA),
            "code_va": hex32(EMBEDDED_CODE_VA),
            "code_size": EMBEDDED_CODE_SIZE,
            "code_sha256": sha256_bytes(bytes(autoload_buf)),
            "mfd1_va": hex32(EMBEDDED_MFD1_VA),
            "mfd1_size": len(mfd1),
            "mfd1_sha256": sha256_bytes(mfd1),
            "mfdm_va": hex32(EMBEDDED_MFDM_VA),
            "mfdm_size": len(mfdm),
            "mfdm_sha256": sha256_bytes(mfdm),
            "mfdc_va": hex32(mfdc_va),
            "mfdc_size": len(mfdc_blob),
            "mfdc_sha256": sha256_bytes(mfdc_blob),
            "toml_compiler_va": hex32(EMBEDDED_TOML_VA),
            "toml_compiler_size": len(toml_compiler_blob),
            "toml_compiler_sha256": sha256_bytes(toml_compiler_blob),
            "mfd_ui_va": hex32(MFD_UI_VA),
            "mfd_ui_size": len(mfd_ui_blob),
            "mfd_ui_headroom_bytes": MFD_UI_CODE_MAX_SIZE - len(mfd_ui_blob),
            "mfd_ui_sha256": sha256_bytes(mfd_ui_blob),
            "phase_c_va": hex32(PHASE_C_VA),
            "phase_c_size": len(phase_c_blob),
            "phase_c_headroom_bytes": PHASE_C_CODE_MAX_SIZE - len(phase_c_blob),
            "phase_c_sha256": sha256_bytes(phase_c_blob),
            "phase_c_bss_end_va": hex32(PHASE_C_BSS_END_VA),
            "mlg_hdr_va": hex32(PHASE_C_MLG_HDR_VA),
            "mlg_hdr_size": len(mlg_hdr_blob),
            "ecu_control_va": hex32(ECU_CTRL_VA),
            "ecu_control_size": len(ecu_ctrl_blob),
            "ecu_control_headroom_bytes": ECU_CTRL_CODE_MAX_SIZE - len(ecu_ctrl_blob),
            "ecu_control_sha256": sha256_bytes(ecu_ctrl_blob),
            "ecu_control_bss_end_va": hex32(ECU_CTRL_BSS_END_VA),
            "mfd_mon_va": hex32(MFD_MON_VA),
            "mfd_mon_size": len(mfd_mon_blob),
            "mfd_mon_headroom_bytes": MFD_MON_CODE_MAX_SIZE - len(mfd_mon_blob),
            "mfd_mon_sha256": sha256_bytes(mfd_mon_blob),
            "mfd_mon_bss_end_va": hex32(mfd_mon_bss_end_va),
            "carplay_va": hex32(CARPLAY_VA),
            "carplay_size": len(carplay_blob),
            "carplay_headroom_bytes": CARPLAY_CODE_MAX_SIZE - len(carplay_blob),
            "carplay_sha256": sha256_bytes(carplay_blob),
            "carplay_bss_end_va": hex32(carplay_bss_end_va),
            "vmenu_free_tail_bytes": VMENU_CAVE_END_VA - (CARPLAY_VA + CARPLAY_CODE_MAX_SIZE),
            "phase_c_cave_headroom_bytes": INDEX_TABLE_CAVE_END_VA - carplay_bss_end_va,
            "config_toml": str(config_toml_path),
            "can_ids": [f"0x{cid:03x}" for cid in compiled_cfg.can_ids],
            "descriptor_count": len(compiled_cfg.descriptors),
            "custom_string_count": len(compiled_cfg.str_binds),
            "ram_patch_count": len(compiled_cfg.ram_patches),
            "remaining_pool_headroom_bytes": OPTION_A_POOL_END_VA - (EMBEDDED_MFD1_VA + EMBEDDED_MFD1_SLOT_SIZE),
            "mfdm_slot_headroom_bytes": mfdm_slot_end_va - mfdm_end_va,
            "mfdc_headroom_before_toml_bytes": EMBEDDED_TOML_VA - mfdc_end_va,
            "toml_cave_headroom_bytes": EMBEDDED_MFDC_CAVE_END_VA - toml_end_va,
            "mfdc_cave_headroom_bytes": EMBEDDED_MFDC_CAVE_END_VA - toml_end_va,
        },
    }
    return final_bytes, meta


class _PersistentV6Hooks(AbiHooks):
    """AbiHooks subclass supporting arbitrary OSM_Malloc sizes and stock snprintf emulation."""

    def __init__(
        self,
        files: dict[str, bytes],
        *,
        can_payload: bytes = b"",
        service_results: dict[str, Any] | None = None,
        tick: int = 1000,
        heap_start: int = 0x0F100000,
        extra_stubs: dict[int, Any] | None = None,
    ) -> None:
        merged = dict(service_results or {})
        merged.setdefault("raw_tick", tick)
        super().__init__(files, can_payload=can_payload, service_results=merged)
        self._heap_cursor = heap_start
        self._carplay_heap_cursor = 0x0F400000
        self._msgq_next = 0x50001000
        self._sem_next = 0x51001000
        self._write_fds: dict[int, tuple[str, bytearray]] = {}
        self._next_write_fd = 0x40
        self._extra_stubs: dict[int, Any] = dict(extra_stubs or {})

    def set_tick(self, tick: int) -> None:
        self.service_results["raw_tick"] = tick

    def dispatch(self, remote: Any, registers: list[int]) -> None:
        pc = registers[REGISTER_PC]
        if pc in self._extra_stubs:
            rc = self._extra_stubs[pc](remote, registers)
            remote.write_register(0, u32(rc or 0))
            remote.write_register(REGISTER_PC, registers[REGISTER_PR])
            return
        if pc == 0x08209608:  # OSM_Malloc
            size = registers[4]
            if size == 0x10000:
                default_addr = MODULE_BASE
            elif size in (0xBB820, 0x10020):
                default_addr = self._carplay_heap_cursor
                self._carplay_heap_cursor = (self._carplay_heap_cursor + ((size + 0xFF) & ~0x1F)) & 0xFFFFFFFF
            else:
                default_addr = self._heap_cursor
                self._heap_cursor = (self._heap_cursor + ((size + 15) & ~15)) & 0xFFFFFFFF
            addr = self.configured_result("malloc", default_addr)
            self.calls.append({"service": "malloc", "size": size, "result": hex32(addr)})
            remote.write_register(0, u32(addr))
            remote.write_register(REGISTER_PC, registers[REGISTER_PR])
            return
        if pc == 0x082096BC:  # OSM_Free
            self.calls.append({"service": "free", "address": hex32(registers[4])})
            remote.write_register(0, 0)
            remote.write_register(REGISTER_PC, registers[REGISTER_PR])
            return
        if pc == 0x09338280:  # memset(dst, val, len)
            dst, val, length = registers[4], registers[5] & 0xFF, registers[6]
            if length <= 0x2000:
                remote.write_memory(dst, bytes([val]) * length)
            self.calls.append({"service": "memset", "dst": hex32(dst), "len": length})
            remote.write_register(0, u32(dst))
            remote.write_register(REGISTER_PC, registers[REGISTER_PR])
            return
        if pc in (0x092E2560, 0x092E2780, 0x092E2AC0):  # cacheSh7750Flush/Clear/Invalidate
            self.calls.append({"service": "cache_op", "pc": hex32(pc), "addr": hex32(registers[5]), "len": registers[6]})
            remote.write_register(0, 0)
            remote.write_register(REGISTER_PC, registers[REGISTER_PR])
            return
        if pc == 0x0936A360:  # msgQCreate
            qid = self._msgq_next
            self._msgq_next += 0x10
            self.calls.append({"service": "msgQCreate", "ret": hex32(qid)})
            remote.write_register(0, u32(qid))
            remote.write_register(REGISTER_PC, registers[REGISTER_PR])
            return
        if pc == 0x0936A6A0:  # msgQDelete
            self.calls.append({"service": "msgQDelete", "qid": hex32(registers[4])})
            remote.write_register(0, 0)
            remote.write_register(REGISTER_PC, registers[REGISTER_PR])
            return
        if pc == 0x0936C960:  # semMCreate
            sid = self._sem_next
            self._sem_next += 0x10
            self.calls.append({"service": "semMCreate", "ret": hex32(sid)})
            remote.write_register(0, u32(sid))
            remote.write_register(REGISTER_PC, registers[REGISTER_PR])
            return
        if pc in (0x0936C1E0, 0x092E6800, 0x092E65E0, 0x0936F160, 0x0936F1E0):
            # semDelete / semTake / semGive / taskLock / taskUnlock
            self.calls.append({"service": "sync_op", "pc": hex32(pc), "arg0": hex32(registers[4])})
            remote.write_register(0, 0)
            remote.write_register(REGISTER_PC, registers[REGISTER_PR])
            return
        if pc in (
            0x080B66CC, 0x080B6808, 0x080B6950, 0x080B6A4C,
            0x080B72C0, 0x080B72E0, 0x080B7340, 0x080B735C,
            0x08022308, 0x080223AC, 0x0846089C,
        ):
            # DU_* / xglDispLayer / xglSwapLayerPosition / IOM_Dsp_stopDecode
            self.calls.append({"service": "du_dsp_op", "pc": hex32(pc), "r4": registers[4], "r5": registers[5]})
            remote.write_register(0, 0)
            remote.write_register(REGISTER_PC, registers[REGISTER_PR])
            return
        if pc == 0x084C1B08:  # usbClassDrvInstall
            self.calls.append({"service": "usbClassDrvInstall", "vid": registers[6], "pid": registers[7]})
            remote.write_register(0, 7)
            remote.write_register(REGISTER_PC, registers[REGISTER_PR])
            return
        if pc == 0x084C1F64:  # usbClassDrvUninstall
            self.calls.append({"service": "usbClassDrvUninstall", "drv_num": registers[4]})
            remote.write_register(0, 0)
            remote.write_register(REGISTER_PC, registers[REGISTER_PR])
            return
        if pc == 0x0936DBC0:  # taskSpawn
            self.calls.append({"service": "taskSpawn", "prio": registers[5], "stack": registers[7]})
            remote.write_register(0, 0x70001234)
            remote.write_register(REGISTER_PC, registers[REGISTER_PR])
            return
        if pc == 0x09370340:  # tickGet
            remote.write_register(0, u32(self.service_results.get("raw_tick", 1000)))
            remote.write_register(REGISTER_PC, registers[REGISTER_PR])
            return
        if pc == 0x08209D50:  # OSM_Sleep: simulate CP08_RX clean exit when stop_flag == 1
            if struct.unpack("<I", remote.read_memory(CARPLAY_STATE_VA + 0x5C, 4))[0] != 0:
                remote.write_memory(CARPLAY_STATE_VA + 0x7C, struct.pack("<I", 1))
            self.calls.append({"service": "delay", "ms": registers[4]})
            remote.write_register(0, 0)
            remote.write_register(REGISTER_PC, registers[REGISTER_PR])
            return
        if pc == 0x08338134:  # stock IOM_Sw_touchDispatch
            self.calls.append({"service": "stock_touch", "state": registers[4], "x": registers[5], "y": registers[6]})
            remote.write_register(0, 0x11110001)
            remote.write_register(REGISTER_PC, registers[REGISTER_PR])
            return
        if pc == 0x0914C684:  # stock HMI_Sw
            self.calls.append({"service": "stock_sw", "raw_msg": hex32(registers[4]), "out_evt": hex32(registers[5])})
            remote.write_register(0, 0x22220002)
            remote.write_register(REGISTER_PC, registers[REGISTER_PR])
            return
        if pc == STOCK_DIAL_SNPRINTF_VA:
            dst = registers[4]
            cap = registers[5]
            fmt_va = registers[6]
            val_u32 = registers[7]
            val_s32 = val_u32 - 0x100000000 if (val_u32 & 0x80000000) else val_u32
            fmt_raw = remote.read_memory(fmt_va, 32).split(b"\x00", 1)[0].decode("ascii")
            if fmt_raw == "***":
                rendered = "***"
            elif fmt_raw == "%d":
                rendered = str(val_s32)
            else:
                raise QemuExecutionError(f"Unexpected dial snprintf fmt: {fmt_raw!r}")
            enc = rendered.encode("ascii")[: max(0, cap - 1)] + b"\x00"
            remote.write_memory(dst, enc)
            remote.write_register(0, len(enc) - 1)
            remote.write_register(REGISTER_PC, registers[REGISTER_PR])
            return
        if pc == 0x0933F560 and (registers[5] & 0x200):  # open(..., O_CREAT|O_TRUNC)
            path = self.read_c_string(remote, registers[4])
            fd = self._next_write_fd
            self._next_write_fd += 1
            self._write_fds[fd] = (path, bytearray())
            self.files[path] = b""
            self.calls.append({"service": "open_write", "path": path, "fd": fd})
            remote.write_register(0, fd)
            remote.write_register(REGISTER_PC, registers[REGISTER_PR])
            return
        if pc == 0x0933FAA0:  # write(fd, buf, len)
            fd = registers[4]
            ptr = registers[5]
            length = registers[6]
            if fd in self._write_fds:
                path, buf = self._write_fds[fd]
                buf.extend(remote.read_memory(ptr, length))
                self.files[path] = bytes(buf)
                rc = length
            else:
                rc = 0xFFFFFFFF
            self.calls.append({"service": "write", "fd": fd, "len": length})
            remote.write_register(0, rc)
            remote.write_register(REGISTER_PC, registers[REGISTER_PR])
            return
        if pc == 0x0933F940 and registers[4] in self._write_fds:
            fd = registers[4]
            path, buf = self._write_fds.pop(fd)
            self.files[path] = bytes(buf)
            self.calls.append({"service": "close_write", "path": path, "fd": fd})
            remote.write_register(0, 0)
            remote.write_register(REGISTER_PC, registers[REGISTER_PR])
            return
        super().dispatch(remote, registers)


def verify_persistent_bundle_in_qemu(
    persistent_app: bytes,
    *,
    config_toml_path: Path = DEFAULT_CUSTOM_TOML,
    qemu_executable: str = "qemu-system-sh4",
) -> dict[str, Any]:
    """Execute the Stage 1 persistent APP.BIN chain in live QEMU SH-4:
    cold boot autoload of MFDM-v6 + MFDC, live CAN decoding across all 12 slots
    (including 3 float32 line graphs), dial_digital_fmt_hook across all 6 modes,
    USB hot-reload via usb_pld_auto_wrapper, USB PLD update trigger, error
    branches, dotfile filter, chunked reads, and USB-eject auto-reboot.
    """
    compiled = compile_mfd_config_toml(config_toml_path)
    amap = AddressMap(APP_RUNTIME_BASE, len(persistent_app))
    stage0_off = amap.address_to_offset(STAGE0_BASE)
    stage0_bytes = persistent_app[stage0_off : stage0_off + 384]
    emb_off = amap.address_to_offset(EMBEDDED_CODE_VA)
    emb_bytes = persistent_app[emb_off : amap.address_to_offset(OPTION_A_POOL_END_VA)]
    mfdm_emb_off = amap.address_to_offset(EMBEDDED_MFDM_VA)
    mfdm_emb_size = struct.unpack_from("<I", persistent_app, mfdm_emb_off + 8)[0]
    mfdm_emb_bytes = persistent_app[mfdm_emb_off : mfdm_emb_off + mfdm_emb_size]
    mfdc_emb_off = amap.address_to_offset(EMBEDDED_MFDC_VA)
    mfdc_emb_end = EMBEDDED_TOML_VA + len(load_toml_compiler_blob(DEFAULT_TOML_COMPILER_BIN))
    mfdc_emb_bytes = persistent_app[mfdc_emb_off : amap.address_to_offset(mfdc_emb_end)]
    mfd_ui_len = len(load_mfd_ui_blob(DEFAULT_MFD_UI_BIN))
    mfd_ui_off = amap.address_to_offset(MFD_UI_VA)
    mfd_ui_emb_bytes = persistent_app[mfd_ui_off : mfd_ui_off + mfd_ui_len]
    phase_c_len = len(load_phase_c_blob(DEFAULT_PHASE_C_BIN))
    phase_c_off = amap.address_to_offset(PHASE_C_VA)
    phase_c_emb_bytes = persistent_app[phase_c_off : phase_c_off + phase_c_len]
    mlg_hdr_len = len(build_mlg_header_blob())
    mlg_hdr_off = amap.address_to_offset(PHASE_C_MLG_HDR_VA)
    mlg_hdr_emb_bytes = persistent_app[mlg_hdr_off : mlg_hdr_off + mlg_hdr_len]
    ecu_ctrl_len = len(load_ecu_control_blob(DEFAULT_ECU_CTRL_BIN))
    ecu_ctrl_off = amap.address_to_offset(ECU_CTRL_VA)
    ecu_ctrl_emb_bytes = persistent_app[ecu_ctrl_off : ecu_ctrl_off + ecu_ctrl_len]
    mfd_mon_len = len(load_mfd_mon_blob(DEFAULT_MFD_MON_BIN))
    mfd_mon_off = amap.address_to_offset(MFD_MON_VA)
    mfd_mon_emb_bytes = persistent_app[mfd_mon_off : mfd_mon_off + mfd_mon_len]
    carplay_len = len(load_carplay_blob(DEFAULT_CARPLAY_BIN))
    carplay_off = amap.address_to_offset(CARPLAY_VA)
    carplay_emb_bytes = persistent_app[carplay_off : carplay_off + carplay_len]
    carplay_hdr = parse_carplay_header(carplay_emb_bytes)
    hmi_base = 0x0A1709E0

    picker_code_off = amap.address_to_offset(0x091E72A8)
    picker_code_bytes = persistent_app[picker_code_off : picker_code_off + 0x300]
    dial_code_off = amap.address_to_offset(0x091F18F4)
    dial_code_bytes = persistent_app[dial_code_off : dial_code_off + 0x2600]
    stock_scales_off = amap.address_to_offset(ACTIVE_SCALES_BASE_VA)
    stock_scales_bytes = persistent_app[stock_scales_off : stock_scales_off + 33 * 0x24]
    stock_res_off = amap.address_to_offset(ACTIVE_RESOURCES_BASE_VA)
    stock_res_bytes = persistent_app[stock_res_off : stock_res_off + 10 * 0x30]
    stock_pkr_off = amap.address_to_offset(0x0A171790)
    stock_pkr_bytes = persistent_app[stock_pkr_off : stock_pkr_off + 0x460]
    stock_pkr_cb_off = amap.address_to_offset(0x09EFD9D4)
    stock_pkr_cb_bytes = persistent_app[stock_pkr_cb_off : stock_pkr_cb_off + 0x80]
    stock_l_tbl_off = amap.address_to_offset(0x09990D3C)
    stock_l_tbl_bytes = persistent_app[stock_l_tbl_off : stock_l_tbl_off + 0x10]
    stock_fg_lock_off = amap.address_to_offset(0x091E3240)
    stock_fg_lock_bytes = persistent_app[stock_fg_lock_off : stock_fg_lock_off + 0x40]
    stock_fg_pkr_off = amap.address_to_offset(0x091E42B0)
    stock_fg_pkr_bytes = persistent_app[stock_fg_pkr_off : stock_fg_pkr_off + 0x40]
    stock_fw_tbl_off = amap.address_to_offset(0x09F0CCCC)
    stock_fw_tbl_bytes = persistent_app[stock_fw_tbl_off : stock_fw_tbl_off + 0x20]
    stock_title_tbl_off = amap.address_to_offset(0x0A1707E8)
    stock_title_tbl_bytes = persistent_app[stock_title_tbl_off : stock_title_tbl_off + 11 * 8]
    ext_app_u32_vas = (
        0x091E356C, 0x091E434C, 0x091E5848, 0x091E5A58, 0x091E5A94,
        0x091E5B54, 0x091E5BD4, 0x091E6F84, 0x091E70CC,
        0x091E7DD4, 0x091E7E4C,
        0x091E2520, 0x091E2524,
        0x091E22B4, 0x091E2854, 0x091E3004, 0x091E37CC, 0x091E38BC, 0x091E70D8,
    )
    stock_ext_u32_vals = {
        va: persistent_app[amap.address_to_offset(va) : amap.address_to_offset(va) + 4]
        for va in ext_app_u32_vas
    }
    ext_app_u16_vas = (
        0x091E5B14, 0x091E7D94, 0x091E7DF8, 0x091E24F4,
        0x091E2E7C, 0x091E2E7E, 0x091E7086, 0x091E7088,
        0x091E76DE, 0x091E76E6, 0x091E76EC,
    )
    stock_ext_u16_vals = {
        va: persistent_app[amap.address_to_offset(va) : amap.address_to_offset(va) + 2]
        for va in ext_app_u16_vas
    }

    def _reset_ram(remote: Any) -> None:
        remote.write_memory(STAGE0_BASE, stage0_bytes)
        remote.write_memory(EMBEDDED_CODE_VA, emb_bytes)
        remote.write_memory(EMBEDDED_MFDM_VA, mfdm_emb_bytes)
        remote.write_memory(EMBEDDED_MFDC_VA, mfdc_emb_bytes)
        remote.write_memory(MFD_UI_VA, mfd_ui_emb_bytes)
        remote.write_memory(PHASE_C_VA, phase_c_emb_bytes)
        remote.write_memory(PHASE_C_MLG_HDR_VA, mlg_hdr_emb_bytes)
        remote.write_memory(ECU_CTRL_VA, ecu_ctrl_emb_bytes)
        remote.write_memory(MFD_MON_VA, mfd_mon_emb_bytes)
        remote.write_memory(CARPLAY_VA, carplay_emb_bytes)
        # Zero all 5 Layer 2 static BSS regions (MFD_LOG 36 KiB, MFD_UI 8 KiB, ECU_CTRL 4 KiB, MFD_MON 8 KiB, CARPLAY 4 KiB)
        remote.write_memory(PHASE_C_STATE_VA, bytes(PHASE_C_BSS_END_VA - PHASE_C_STATE_VA))
        remote.write_memory(MFD_UI_STATE_VA, bytes(MFD_UI_STATE_SIZE))
        remote.write_memory(ECU_CTRL_STATE_VA, bytes(ECU_CTRL_STATE_SIZE))
        remote.write_memory(MFD_MON_STATE_VA, bytes(MFD_MON_STATE_SIZE))
        remote.write_memory(CARPLAY_STATE_VA, bytes(CARPLAY_STATE_SIZE))
        remote.write_memory(0x09FE670C, struct.pack("<I", 0))  # ImposeMgr ptr = NULL
        remote.write_memory(0x09990D28, struct.pack("<I", 0x091EF5D0))
        remote.write_memory(0x09A815BC, struct.pack("<I", 0x08B12FF0))
        for va, val_b in stock_ext_u32_vals.items():
            remote.write_memory(va, val_b)
        for va, val_b in stock_ext_u16_vals.items():
            remote.write_memory(va, val_b)
        remote.write_memory(0x0A1707E8, stock_title_tbl_bytes)
        remote.write_memory(0x09EFD1D8, struct.pack("<I", 0x091E2E04))
        remote.write_memory(0x09EFD1F0, struct.pack("<I", 0x091E2E04))
        remote.write_memory(0x08AE4B48, struct.pack("<I", 0x08A9C370))
        remote.write_memory(0x0BDA0870, struct.pack("<I", 0x01A02711))
        remote.write_memory(0x09FE6870, struct.pack("<I", 0))
        remote.write_memory(0x09FE6850, struct.pack("<I", 0xFFFFFFFF))
        remote.write_memory(0x09EFD544, struct.pack("<I", 0x091E38DC))
        remote.write_memory(0x091E8138, struct.pack("<I", 0x091E703C))
        remote.write_memory(0x0A171784, struct.pack("<I", 0))
        remote.write_memory(0x09EFD424, struct.pack("<I", 0x091E38DC))
        remote.write_memory(0x09EFD1FC, struct.pack("<I", 0x091E8144))
        remote.write_memory(0x09EFD214, struct.pack("<I", 0x091E314C))
        remote.write_memory(0x09EFC82C, struct.pack("<I", 0x091E22C4))
        remote.write_memory(0x09EFC838, struct.pack("<I", 0x091E22C4))
        remote.write_memory(0x09EFC844, struct.pack("<I", 0x091E22C4))
        remote.write_memory(0x098F1294, struct.pack("<I", 0x08B03194))
        remote.write_memory(0x098F12A0, struct.pack("<I", 0x08B03194))
        remote.write_memory(0x098F12AC, struct.pack("<I", 0x08B03430))
        remote.write_memory(0x098F12B8, struct.pack("<I", 0x08B034C4))
        remote.write_memory(0x098F12C4, struct.pack("<I", 0x08B034C4))
        remote.write_memory(
            0x098F12E8,
            persistent_app[amap.address_to_offset(0x098F12E8) : amap.address_to_offset(0x098F12E8) + 4],
        )
        remote.write_memory(0x098F1300, struct.pack("<I", 0x08B034F0))
        remote.write_memory(0x098F1318, struct.pack("<I", 0x08B034F0))
        remote.write_memory(0x098F1330, struct.pack("<I", 0x08B034F0))
        remote.write_memory(0x091F00A8, struct.pack("<I", 0x091FC338))
        remote.write_memory(0x091E7CF8, struct.pack("<I", 0x091E7754))
        remote.write_memory(0x098A4E68, struct.pack("<I", 0x08A89824))
        remote.write_memory(0x098A4F28, struct.pack("<I", 0x08A89C0C))
        remote.write_memory(0x091E3BF8, struct.pack("<I", 0x091E6F98))
        remote.write_memory(0x091E3C20, struct.pack("<I", 0x091E7E88))
        remote.write_memory(0x091E3C28, struct.pack("<I", 0x08A9A59C))
        remote.write_memory(0x0A170CE4, struct.pack("<H", 33))
        remote.write_memory(0x091EFBA8, struct.pack("<I", 0x091FB590))
        remote.write_memory(0x091F00A0, struct.pack("<I", 0x091FB5E8))
        remote.write_memory(0x091F59E4, struct.pack("<H", 0x751F))
        remote.write_memory(0x091F59F6, struct.pack("<H", 0xE124))
        remote.write_memory(0x091F5A26, struct.pack("<H", 0x008C))
        remote.write_memory(0x0A171788, struct.pack("<i", 1))
        remote.write_memory(0x08338C30, struct.pack("<I", 0x08338134))
        remote.write_memory(0x0914C664, struct.pack("<I", 0x0914C684))
        remote.write_memory(0x0A171C40, bytes(8))  # LapLogSw=0, Nismo=0
        remote.write_memory(0x0EC46C84, bytes(0x40))  # HDLMFD_tbl (NO USB)
        remote.write_memory(0x091E72A8, picker_code_bytes)
        remote.write_memory(0x091F18F4, dial_code_bytes)
        remote.write_memory(0x09EFD9D4, stock_pkr_cb_bytes)
        remote.write_memory(0x09990D3C, stock_l_tbl_bytes)
        remote.write_memory(0x091E3240, stock_fg_lock_bytes)
        remote.write_memory(0x091E42B0, stock_fg_pkr_bytes)
        remote.write_memory(0x09F0CCCC, stock_fw_tbl_bytes)
        remote.write_memory(0x0A170CE8, struct.pack("<I", 1))
        remote.write_memory(0x0C821DFC, bytes(11 * 28))
        remote.write_memory(CONTROL_BASE, bytes(0x1000))
        remote.write_memory(hmi_base, bytes(33 * 12))
        remote.write_memory(MODULE_BASE, bytes(0x10000))
        remote.write_memory(UI_STRING_TABLE_VA + 0x4589 * 4, bytes((0x48A7 - 0x4589) * 4))
        remote.write_memory(ACTIVE_SCALES_BASE_VA, stock_scales_bytes)
        remote.write_memory(ACTIVE_RESOURCES_BASE_VA, stock_res_bytes)
        remote.write_memory(0x0A171790, stock_pkr_bytes)
        remote.write_memory(0x0A173680, bytes(0x3100))

    report: dict[str, Any] = {}
    with QemuProcess(qemu_executable) as (remote, _supported):
        remote.write_register(REGISTER_SR, SPECIAL_SEEDS[REGISTER_SR])
        install_hooks(remote)
        for extra_bp in (
            0x0933FAA0,
            0x09338280,
            0x092E2560, 0x092E2780, 0x092E2AC0,
            0x0936A360, 0x0936A6A0,
            0x0936C960, 0x0936C1E0, 0x092E6800, 0x092E65E0,
            0x0936F160, 0x0936F1E0,
            0x080B66CC, 0x080B6808, 0x080B6950, 0x080B6A4C,
            0x080B72C0, 0x080B72E0, 0x080B7340, 0x080B735C,
            0x08022308, 0x080223AC, 0x0846089C,
            0x084C1B08, 0x084C1F64, 0x0936DBC0, 0x09370340,
            0x08338134, 0x0914C684,
        ):
            remote.insert_breakpoint(extra_bp)
            remote.write_memory(extra_bp, b"\x09\x00\x09\x00")
        remote.insert_breakpoint(RETURN_SENTINEL)
        remote.write_memory(RETURN_SENTINEL, b"\x09\x00\x09\x00")
        remote.write_memory(STAGE0_STOCK_INIT, b"\x0b\x00\x00\xe0")
        remote.write_memory(DIAL_STARS_STR_VA, b"***\x00")
        remote.write_memory(DIAL_PCT_D_STR_VA, b"%d\x00\x00")
        remote.insert_breakpoint(STOCK_DIAL_SNPRINTF_VA)

        # --- Scenario 1: Cold boot (NO USB) -> descriptor_init + 1st worker tick ---
        _reset_ram(remote)
        lifo_hook_vas = (
            0x09990D3C, 0x09990D40, 0x09990D44, 0x09A815BC,
            0x09EFD1D8, 0x09EFD1F0, 0x08AE4B48, 0x09EFD544, 0x091E8138,
            0x09EFD214, 0x09EFD424, 0x09EFD1FC,
            0x09EFD9DC, 0x09EFD9F4, 0x09EFDA18, 0x09EFDA30, 0x09EFDA48,
            0x09EFC82C, 0x09EFC838, 0x09EFC844,
            0x098A4E68, 0x098A4F28,
            0x08338C30, 0x0914C664,
            0x091E3BF8, 0x091E3C20, 0x091E3C28,
            0x098F1294, 0x098F12A0, 0x098F12AC, 0x098F12B8,
            0x098F12C4, 0x098F12E8, 0x098F1300, 0x098F1318, 0x098F1330,
            0x091EFBA8, 0x091F00A0, 0x09F0CCD8, 0x091F00A8, 0x091E7CF8,
        )
        stock_lifo_hooks = {
            va: struct.unpack("<I", remote.read_memory(va, 4))[0] for va in lifo_hook_vas
        }
        init_hooks = _PersistentV6Hooks({})
        seed_registers(remote, pc=STAGE0_INIT_ENTRY)
        _stop, regs = run_with_hooks(remote, init_hooks, "cold_boot_init")
        require_registers_preserved(regs, special=False, scenario="cold_boot_init")

        cold_hooks = _PersistentV6Hooks({})
        seed_registers(remote, pc=EMBEDDED_CODE_VA)
        _stop, regs = run_with_hooks(remote, cold_hooks, "cold_boot_first_worker_tick")
        require_registers_preserved(regs, special=False, scenario="cold_boot_first_worker_tick")

        usb_opens = [
            c
            for c in cold_hooks.calls
            if c["service"] == "open" and str(c.get("path", "")).startswith("/x/")
        ]
        if usb_opens:
            raise QemuExecutionError(f"cold_boot unexpectedly called USB open: {usb_opens}")
        hdd_cfg_opens = [
            c
            for c in cold_hooks.calls
            if c["service"] == "open" and c.get("path") == "/dev4/USER/MFD/MTR/MFDCFG.bin"
        ]
        if len(hdd_cfg_opens) != 1:
            raise QemuExecutionError(f"cold_boot did not probe HDD MFDCFG.bin once: {hdd_cfg_opens}")
        hdd_lay_a = [c for c in cold_hooks.calls if c["service"] == "open" and c.get("path") == "/dev4/USER/MFD/MTR/MFDLAY.A"]
        hdd_lay_b = [c for c in cold_hooks.calls if c["service"] == "open" and c.get("path") == "/dev4/USER/MFD/MTR/MFDLAY.B"]
        hdd_lay_opens = [
            c
            for c in cold_hooks.calls
            if c["service"] == "open" and c.get("path") == "/dev4/USER/MFD/MTR/MFDLAY.dat"
        ]
        if len(hdd_lay_a) != 1 or len(hdd_lay_b) != 1 or len(hdd_lay_opens) != 1:
            raise QemuExecutionError(
                f"cold_boot did not probe atomic A/B MFDLAY.A/.B + MFDLAY.dat fallback: "
                f"a={hdd_lay_a}, b={hdd_lay_b}, dat={hdd_lay_opens}"
            )

        ctrl_words = struct.unpack("<18I", remote.read_memory(CONTROL_BASE, 72))
        active_base = ctrl_words[4]
        active_event = ctrl_words[5]
        active_cb = ctrl_words[6]
        pending_base = ctrl_words[7]
        active_gen = ctrl_words[14]
        ram_cursor_after = ctrl_words[17]
        registered_count = struct.unpack("<I", remote.read_memory(CONTROL_BASE + 0x4C, 4))[0]
        reg_ids = list(
            struct.unpack(
                f"<{registered_count}H",
                remote.read_memory(CONTROL_BASE + 0xB0, registered_count * 2),
            )
        )
        expected_ids = list(compiled.can_ids)

        assert ctrl_words[0] == 0x3144464D, f"magic mismatch: {hex32(ctrl_words[0])}"
        assert ctrl_words[1] == 0x00010000, f"abi mismatch: {hex32(ctrl_words[1])}"
        assert ctrl_words[2] == 2, f"ready guard mismatch: {ctrl_words[2]}"
        assert ctrl_words[3] == STAGE1_ENTRY, f"stage1_entry mismatch: {hex32(ctrl_words[3])}"
        assert active_base == MODULE_BASE, f"active_base mismatch: {hex32(active_base)}"
        assert active_event > active_base and active_cb > active_base
        assert pending_base == 0, f"pending_base not cleared: {hex32(pending_base)}"
        assert active_gen == 1, f"active_gen mismatch: {active_gen}"
        assert ram_cursor_after == 0, f"ram_cursor not cleared: {ram_cursor_after}"
        assert reg_ids == expected_ids, f"registered IDs {reg_ids} != {expected_ids}"

        # Verify dial_fmt[64], custom string bindings, RAM patches, and Stage 2 tables were applied on cold boot
        live_dial_fmt = remote.read_memory(V6_DIAL_FMT_VA, 64)
        assert live_dial_fmt == compiled.dial_fmt, "cold boot dial_fmt[64] mismatch"
        if compiled.ext_slots:
            ext_scales_ptr = struct.unpack("<I", remote.read_memory(0x091F3CC0, 4))[0]
            ext_res_ptr = struct.unpack("<I", remote.read_memory(0x091F1A14, 4))[0]
            ext_bigp_ptr = struct.unpack("<I", remote.read_memory(0x091E74EC, 4))[0]
            ext_smp_ptr = struct.unpack("<I", remote.read_memory(0x091E74FC, 4))[0]
            ext_sh_ptr = struct.unpack("<I", remote.read_memory(0x091E751C, 4))[0]
            assert ext_scales_ptr >= 0x0F000000 and ext_res_ptr >= 0x0F000000
            assert ext_bigp_ptr >= 0x0F000000 and ext_smp_ptr >= 0x0F000000 and ext_sh_ptr >= 0x0F000000
            base_pkr_cnt = 15 if (compiled.flags & FLAG_STRIP_FUEL_ECO) else 18
            exp_big_cnt = base_pkr_cnt + sum(1 for es in compiled.ext_slots if es.slot_flags & 1) + 1
            exp_sm_cnt = base_pkr_cnt + sum(1 for es in compiled.ext_slots if es.slot_flags & 2) + 1
            got_big_op = struct.unpack("<H", remote.read_memory(0x091E7352, 2))[0]
            got_sm_op = struct.unpack("<H", remote.read_memory(0x091E73B4, 2))[0]
            assert got_big_op == (0xE800 | exp_big_cnt), f"big picker op {got_big_op:#06x} != {0xE800 | exp_big_cnt:#06x}"
            assert got_sm_op == (0xE800 | exp_sm_cnt), f"small picker op {got_sm_op:#06x} != {0xE800 | exp_sm_cnt:#06x}"
            got_res_lim = struct.unpack("<H", remote.read_memory(0x091F3598, 2))[0]
            assert got_res_lim == (0xE100 | (9 + len(compiled.ext_slots)))
            # Verify direct MFDM hooks (Picker OPEN, Kbd OK, pkr_num_hook, Page F suppression)
            for direct_va in (
                0x09EFD9DC, 0x098A4E68, 0x091E7CF8,
                0x09EFC82C, 0x09EFC838, 0x09EFC844,
            ):
                dhv = struct.unpack("<I", remote.read_memory(direct_va, 4))[0]
                assert active_base <= dhv < active_base + EMBEDDED_MFDM_SIZE, (
                    f"Direct MFDM hook {hex32(direct_va)} -> {hex32(dhv)} outside MFDM"
                )
            # Verify 6-module Layer 2 plugin states: MFD_UI, MFD_LOG, ECU_CTRL, MFD_MON, CARPLAY all installed!
            assert struct.unpack("<I", remote.read_memory(MFD_UI_STATE_VA + 0x04, 4))[0] == 1, "MFD_UI did not auto-install"
            assert struct.unpack("<I", remote.read_memory(PHASE_C_STATE_VA + 0x00, 4))[0] == 1, "MFD_LOG did not auto-install"
            assert struct.unpack("<I", remote.read_memory(ECU_CTRL_STATE_VA + 0x04, 4))[0] == 1, "ECU_CTRL did not auto-install"
            assert struct.unpack("<I", remote.read_memory(MFD_MON_STATE_VA + 0x04, 4))[0] == 1, "MFD_MON did not auto-install"
            assert struct.unpack("<I", remote.read_memory(CARPLAY_STATE_VA + 0x00, 4))[0] == 0x38305043, "CARPLAY did not auto-install"
            assert struct.unpack("<I", remote.read_memory(CARPLAY_STATE_VA + 0x58, 4))[0] == 0x70001234, "CARPLAY CP08_RX not spawned"
            cp_usb_inst = [c for c in cold_hooks.calls if c["service"] == "usbClassDrvInstall"]
            assert len(cp_usb_inst) == 1 and (cp_usb_inst[0]["vid"], cp_usb_inst[0]["pid"]) == (0x1209, 0x0817)

            # Verify MFD_UI hooks: Header Bar, Settings->Other (8, HELP 0x098F1318 untouched!), Picker Sel/Back -> MFDM
            assert struct.unpack("<I", remote.read_memory(0x098F1318, 4))[0] == 0x08B034F0, "Settings HELP 0x098F1318 MUST stay untouched!"
            for ui_hva in (
                0x09A815BC,
                0x09EFD1F0, 0x08AE4B48, 0x09EFD544, 0x091E8138,
                0x098F1294, 0x098F12A0, 0x098F12AC, 0x098F12B8,
                0x098F12C4, 0x098F12E8, 0x098F1300, 0x098F1330,
                0x09EFD9F4, 0x09EFDA18, 0x09EFDA30, 0x09EFDA48,
            ):
                uhv = struct.unpack("<I", remote.read_memory(ui_hva, 4))[0]
                assert MFD_UI_VA <= uhv < MFD_UI_VA + MFD_UI_CODE_MAX_SIZE, (
                    f"MFD_UI hook {hex32(ui_hva)} -> {hex32(uhv)} outside MFD_UI"
                )
            # Verify 2-layer Screen OPEN chain: 0x09EFD1D8 -> MFD_MON -> MFD_UI -> stock 0x091E2E04
            mo_hv = struct.unpack("<I", remote.read_memory(0x09EFD1D8, 4))[0]
            assert MFD_MON_VA <= mo_hv < MFD_MON_VA + MFD_MON_CODE_MAX_SIZE, (
                f"Screen OPEN 0x09EFD1D8 -> {hex32(mo_hv)} not in MFD_MON"
            )
            mo_ui_chain = struct.unpack("<I", remote.read_memory(MFD_MON_STATE_VA + 0x74, 4))[0]
            assert MFD_UI_VA <= mo_ui_chain < MFD_UI_VA + MFD_UI_CODE_MAX_SIZE, (
                f"MFD_MON saved_open_hook -> {hex32(mo_ui_chain)} not in MFD_UI"
            )
            for ui_sav_idx in (4, 5, 6, 7):  # Picker Sel/Back/Back2/TouchBack saved_hooks -> MFDM!
                chained = struct.unpack("<I", remote.read_memory(MFD_UI_STATE_VA + 0x60 + ui_sav_idx * 4, 4))[0]
                assert active_base <= chained < active_base + EMBEDDED_MFDM_SIZE, (
                    f"MFD_UI saved_hooks[{ui_sav_idx}] -> {hex32(chained)} outside MFDM"
                )

            # Verify 4-layer L0/L1/L2 chain: MFD_MON -> ECU_CTRL -> MFDM
            for hook_va, sav_idx in ((0x09990D3C, 0), (0x09990D40, 1), (0x09990D44, 2)):
                hv = struct.unpack("<I", remote.read_memory(hook_va, 4))[0]
                assert MFD_MON_VA <= hv < MFD_MON_VA + MFD_MON_CODE_MAX_SIZE, (
                    f"L-hook {hex32(hook_va)} -> {hex32(hv)} not in MFD_MON"
                )
                mon_chain = struct.unpack("<I", remote.read_memory(MFD_MON_STATE_VA + 0x40 + sav_idx * 4, 4))[0]
                assert ECU_CTRL_VA <= mon_chain < ECU_CTRL_VA + ECU_CTRL_CODE_MAX_SIZE, (
                    f"MFD_MON saved_hooks[{sav_idx}] -> {hex32(mon_chain)} not in ECU_CTRL"
                )
                chained = struct.unpack("<I", remote.read_memory(ECU_CTRL_STATE_VA + 0x170 + sav_idx * 4, 4))[0]
                assert active_base <= chained < active_base + EMBEDDED_MFDM_SIZE
            # Verify 4-layer main_msg chain: 0x09EFD424 -> MFD_MON -> ECU_CTRL -> MFD_UI -> stock
            mm_hv = struct.unpack("<I", remote.read_memory(0x09EFD424, 4))[0]
            assert MFD_MON_VA <= mm_hv < MFD_MON_VA + MFD_MON_CODE_MAX_SIZE
            mm_mon_chain = struct.unpack("<I", remote.read_memory(MFD_MON_STATE_VA + 0x40 + 3 * 4, 4))[0]
            assert ECU_CTRL_VA <= mm_mon_chain < ECU_CTRL_VA + ECU_CTRL_CODE_MAX_SIZE
            mm_ec_chain = struct.unpack("<I", remote.read_memory(ECU_CTRL_STATE_VA + 0x170 + 4 * 4, 4))[0]
            assert MFD_UI_VA <= mm_ec_chain < MFD_UI_VA + MFD_UI_CODE_MAX_SIZE
            # Verify ECU_CTRL close hook -> MFD_UI, and 3-layer touch/sw chain:
            # 0x08338C30 / 0x0914C664 -> CARPLAY -> ECU_CTRL -> MFD_UI -> stock!
            ec_close_hv = struct.unpack("<I", remote.read_memory(0x09EFD1FC, 4))[0]
            assert ECU_CTRL_VA <= ec_close_hv < ECU_CTRL_VA + ECU_CTRL_CODE_MAX_SIZE
            ec_close_chain = struct.unpack("<I", remote.read_memory(ECU_CTRL_STATE_VA + 0x170 + 5 * 4, 4))[0]
            assert MFD_UI_VA <= ec_close_chain < MFD_UI_VA + MFD_UI_CODE_MAX_SIZE
            for hook_va, cp_exp_off, cp_orig_off, ec_sav_idx, ui_sav_idx, stock_va in (
                (0x08338C30, CARPLAY_ENTRY_TOUCH_HOOK, 0x68, 6, 8, 0x08338134),
                (0x0914C664, CARPLAY_ENTRY_SW_HOOK, 0x6C, 7, 9, 0x0914C684),
            ):
                hv = struct.unpack("<I", remote.read_memory(hook_va, 4))[0]
                assert hv == CARPLAY_VA + cp_exp_off, (
                    f"Hook {hex32(hook_va)} -> {hex32(hv)}, expected CARPLAY {hex32(CARPLAY_VA + cp_exp_off)}"
                )
                cp_chain = struct.unpack("<I", remote.read_memory(CARPLAY_STATE_VA + cp_orig_off, 4))[0]
                assert ECU_CTRL_VA <= cp_chain < ECU_CTRL_VA + ECU_CTRL_CODE_MAX_SIZE, (
                    f"CARPLAY orig hook ({hex32(hook_va)}) -> {hex32(cp_chain)} not chained to ECU_CTRL!"
                )
                ec_chain = struct.unpack("<I", remote.read_memory(ECU_CTRL_STATE_VA + 0x170 + ec_sav_idx * 4, 4))[0]
                assert MFD_UI_VA <= ec_chain < MFD_UI_VA + MFD_UI_CODE_MAX_SIZE, (
                    f"ECU_CTRL saved_hooks[{ec_sav_idx}] ({hex32(hook_va)}) -> {hex32(ec_chain)} not chained to MFD_UI!"
                )
                ui_chain = struct.unpack("<I", remote.read_memory(MFD_UI_STATE_VA + 0x60 + ui_sav_idx * 4, 4))[0]
                assert ui_chain == stock_va, (
                    f"MFD_UI saved_hooks[{ui_sav_idx}] ({hex32(hook_va)}) -> {hex32(ui_chain)} != stock {hex32(stock_va)}"
                )
            # sopen 3-layer chain: 0x09EFD214 -> ECU_CTRL -> MFD_UI -> MFDM -> stock
            sopen_hv = struct.unpack("<I", remote.read_memory(0x09EFD214, 4))[0]
            sopen_ec_chain = struct.unpack("<I", remote.read_memory(ECU_CTRL_STATE_VA + 0x170 + 3 * 4, 4))[0]
            sopen_ui_chain = struct.unpack("<I", remote.read_memory(MFD_UI_STATE_VA + 0x60 + 1 * 4, 4))[0]
            assert ECU_CTRL_VA <= sopen_hv < ECU_CTRL_VA + ECU_CTRL_CODE_MAX_SIZE
            assert MFD_UI_VA <= sopen_ec_chain < MFD_UI_VA + MFD_UI_CODE_MAX_SIZE
            assert active_base <= sopen_ui_chain < active_base + EMBEDDED_MFDM_SIZE

            # Verify pb_state extension callbacks (ext_save_cb, ext_pkr_open_cb -> MFD_UI; ext_pkr_params_fn -> MFDM)
            heap_va_live = struct.unpack("<I", remote.read_memory(0x0ECCD640, 4))[0]
            ext_sv, ext_po, ext_pf, ext_ab = struct.unpack("<4I", remote.read_memory(heap_va_live + 0x4560 + 0x24, 16))
            assert MFD_UI_VA <= ext_sv < MFD_UI_VA + MFD_UI_CODE_MAX_SIZE, f"ext_save_cb {hex32(ext_sv)} outside MFD_UI"
            assert MFD_UI_VA <= ext_po < MFD_UI_VA + MFD_UI_CODE_MAX_SIZE, f"ext_pkr_open_cb {hex32(ext_po)} outside MFD_UI"
            assert active_base <= ext_pf < active_base + EMBEDDED_MFDM_SIZE, f"ext_pkr_params_fn {hex32(ext_pf)} outside MFDM"
            assert ext_ab == 0, f"ext_active_bank {ext_ab} != 0"

            # Verify MFD_UI 3-Bank engine initialized cleanly on HDLMFD_Task (Bank 1 active, bank_count=3,
            # b0_seeded==0 & boot_done==0 until HMI_menu runs ui_try_boot_banks per C1 single-thread ownership;
            # Bank 2 & 3 pre-seeded as clean 6-gauge grids)
            act_bank, b0_seeded, boot_done, bank_cnt = struct.unpack(
                "<4I", remote.read_memory(MFD_UI_STATE_VA + 0x10, 16)
            )
            assert (act_bank, b0_seeded, boot_done, bank_cnt) == (0, 0, 0, 3), (
                f"3-Bank cold-init state mismatch: {(act_bank, b0_seeded, boot_done, bank_cnt)}"
            )
            assert struct.unpack("<7I", remote.read_memory(0x0A009F80, 28)) == (0, 1, 1, 1, 1, 1, 1)
            assert struct.unpack("<7I", remote.read_memory(0x0A00A200, 28)) == (0, 1, 1, 1, 1, 1, 1)
            for clrt_va in (0x091E3250, 0x091E36C8, 0x091E3732, 0x091E3848, 0x091E42BE, 0x091E42D0):
                assert struct.unpack("<H", remote.read_memory(clrt_va, 2))[0] == 0x0008

            # Verify MFD_LOG hooks (Accel L1/L2, d25 str, HDLMFD_File) & msg_id 0x11D2 intact
            assert struct.unpack("<I", remote.read_memory(0x09F0CCD4, 4))[0] == 0x000011D2, "HDLMFD_File msg_id 0x11D2 corrupted"
            for pc_hva in (0x091EFBA8, 0x091F00A0, 0x09F0CCD8, 0x091F00A8):
                pc_hv = struct.unpack("<I", remote.read_memory(pc_hva, 4))[0]
                assert PHASE_C_VA <= pc_hv < PHASE_C_VA + PHASE_C_CODE_MAX_SIZE, (
                    f"MFD_LOG hook {hex32(pc_hva)} -> {hex32(pc_hv)} not installed"
                )
            assert struct.unpack("<H", remote.read_memory(0x091F59E4, 2))[0] == 0x750A
            assert struct.unpack("<H", remote.read_memory(0x091F59F6, 2))[0] == 0xE122
            assert struct.unpack("<H", remote.read_memory(0x091F5A26, 2))[0] == 0x00F0
        for sid, expected_bytes in compiled.string_map.items():
            ptr = struct.unpack("<I", remote.read_memory(UI_STRING_TABLE_VA + sid * 4, 4))[0]
            assert ptr != 0, f"SID 0x{sid:04x} unbound after cold boot"
            actual = remote.read_memory(ptr, len(expected_bytes))
            assert actual == expected_bytes, f"SID 0x{sid:04x}: {actual!r} != {expected_bytes!r}"
        for patch_va, patch_val in compiled.ram_patches:
            got_w = struct.unpack("<I", remote.read_memory(patch_va, 4))[0]
            assert got_w == patch_val, f"RAM patch {hex32(patch_va)}: {hex32(got_w)} != {hex32(patch_val)}"

        # --- Scenario 2: Steady-state CAN RX decoding (stock + Nissan Speed/Gear/G + computed) ---
        can_frames = [
            (0x0174, bytes([0xFF, 0xE7, 0x1C, 0x33, 0x0B, 0x80, 0x00, 0x00])),     # TCM gear 3
            (0x0280, bytes([0x01, 0x36, 0x80, 0x00, 0x1E, 0xE8, 0x52, 0x40])),     # Speed 79.12 km/h (7912)
            (0x02A0, bytes([0xFF, 0x80, 0x64, 0x80, 0x00, 0xFE])),                 # Lat G -0.400 G
            (0x02B4, bytes([0x09, 0xC4, 0, 0, 0, 0, 0, 0])),                       # Brake 50 %
            (0x0421, bytes([0x20, 0x00])),                                         # Selector D (Auto) -> D3
            (0x0551, bytes([0x81, 0, 0, 0, 0, 0, 0, 0])),                          # Coolant 89 C
            (0x06F0, bytes([0x01, 0x00, 0x00, 0x80, 0x56, 0x18, 0x00, 0x00])),     # Load 100%, Timing +24 deg
            (0x06F3, bytes([0x1C, 0xB6, 0x1C, 0xB6, 0x40, 0x00, 0x00, 0x02])),     # AFR 14.7/14.7, Map 3
            (0x06F7, bytes([0x4B, 0x8E, 0xAB, 0x00, 0x00, 0x00, 0x00, 0x00])),     # IAT 25 C, Oil 92 C, Batt 13.7 V
        ]
        for cid, payload in can_frames:
            cb_hooks = _PersistentV6Hooks({}, can_payload=payload)
            seed_registers(remote, pc=STAGE1_CALLBACK, arguments={4: 1, 5: cid, 6: 0x100, 7: 0})
            _stop, regs = run_with_hooks(remote, cb_hooks, f"can_rx_{cid:03x}")
            require_registers_preserved(regs, special=False, scenario=f"can_rx_{cid:03x}")

        tick2_hooks = _PersistentV6Hooks({}, tick=1020)
        seed_registers(remote, pc=EMBEDDED_CODE_VA)
        _stop, regs = run_with_hooks(remote, tick2_hooks, "steady_state_worker_tick")
        require_registers_preserved(regs, special=False, scenario="steady_state_worker_tick")
        assert not [c for c in tick2_hooks.calls if c["service"] in ("malloc", "cache_sync")]

        hmi_slots: dict[int, tuple[int, int, int]] = {}
        expected_hmi = {
            3: 89,    # Coolant 89 C
            4: 92,    # Oil temp 92 C
            5: 100,   # Engine load 100 %
            6: 147,   # AFR B1 14.7 (dec1 x10)
            7: 25,    # IAT 25 C
            8: 24,    # Timing +24 deg (signed_int)
            11: 25,   # Active Map 3 -> 25 on [0..50] bar
            23: 50,   # Brake 50 %
        }
        for slot_id, exp_val in expected_hmi.items():
            w0, w1, w2 = struct.unpack("<3I", remote.read_memory(hmi_base + (slot_id - 1) * 12, 12))
            hmi_slots[slot_id] = (w0, w1, w2)
            assert w0 == 2 and w1 == exp_val, (
                f"HMI slot {slot_id} mismatch: got ({w0}, {w1}, {w2}), expected (2, {exp_val})"
            )
        # Verify Speed (ext 9 -> 7912) & Gear (ext 21 -> D3 = 0x10C00000) packed pairs
        sp_m, sp_v0, sp_v1 = struct.unpack("<3I", remote.read_memory(hmi_base + (9 - 1) * 12, 12))
        assert sp_m == 2 and ((sp_v0 << 16) | sp_v1) == 7912
        gr_m, gr_v0, gr_v1 = struct.unpack("<3I", remote.read_memory(hmi_base + (21 - 1) * 12, 12))
        assert gr_m == 2 and ((gr_v0 << 16) | gr_v1) == 0x10C00000

        # Verify Lat G scrolling float32 line graph (ext 19)
        frame_by_cid = dict(can_frames)
        desc_by_ext = {d.target_ext_id: d for d in compiled.descriptors if d.target_ext_id != 0}
        graph_values: dict[int, float] = {}
        for g_ext in (19,):
            gw0, gw1, gw2 = struct.unpack(
                "<3I", remote.read_memory(hmi_base + (g_ext - 1) * 12, 12)
            )
            assert gw0 == 2 and gw1 != 0 and gw2 == 0, (
                f"Graph slot ext {g_ext} header invalid: ({gw0}, {hex32(gw1)}, {gw2})"
            )
            desc_g = desc_by_ext[g_ext]
            ok_g, exp_bits = evaluate_descriptor_fixed_point(desc_g, frame_by_cid[desc_g.can_id])
            assert ok_g, f"Reference evaluator rejected graph ext {g_ext}"
            got_bits = struct.unpack("<I", remote.read_memory(gw1, 4))[0]
            assert got_bits == exp_bits, (
                f"Graph slot ext {g_ext} IEEE-754 bits mismatch: "
                f"got {hex32(got_bits)}, expected {hex32(exp_bits)}"
            )
            graph_values[g_ext] = round(struct.unpack("<f", struct.pack("<I", got_bits))[0], 4)

        # --- Scenario 3: Live QEMU verification of dial_digital_fmt_hook (0x098D75F8) ---
        fake_r14 = 0x0C900800
        out_str_buf = 0x0C900A00
        dial_fmt_results: dict[str, str] = {}

        def _test_dial_fmt(
            label: str,
            internal_id: int,
            fmt_code: int,
            val_s32: int,
            caller_fmt_va: int = DIAL_PCT_D_STR_VA,
        ) -> str:
            remote.write_memory(V6_DIAL_FMT_VA + internal_id, bytes([fmt_code]))
            remote.write_memory(fake_r14 + 0x010C, struct.pack("<h", internal_id))
            remote.write_memory(fake_r14 + 0x00D0, struct.pack("<i", val_s32))
            remote.write_memory(out_str_buf, b"\xAA" * 32)
            seed_registers(
                remote,
                pc=DIAL_DIGITAL_FMT_HOOK_VA,
                arguments={4: out_str_buf, 5: 30, 6: caller_fmt_va, 7: val_s32 & 0xFFFFFFFF},
            )
            remote.write_register(14, fake_r14)
            _stop, dregs = run_with_hooks(remote, _PersistentV6Hooks({}), f"dial_fmt_{label}")
            assert dregs[14] == fake_r14, f"dial_fmt_{label}: clobbered r14"
            dregs_chk = list(dregs)
            dregs_chk[14] = PROTECTED_GENERAL[14]
            require_registers_preserved(dregs_chk, special=False, scenario=f"dial_fmt_{label}")
            rendered = remote.read_memory(out_str_buf, 32).split(b"\x00", 1)[0].decode("ascii")
            dial_fmt_results[label] = rendered
            return rendered

        assert _test_dial_fmt("stock_default_id2", 2, DIAL_FMT_STOCK_DEFAULT, 89) == "89"
        assert _test_dial_fmt("stock_default_id11", 11, DIAL_FMT_STOCK_DEFAULT, 42) == "42"
        assert _test_dial_fmt("stock_default_id5_hidden", 5, DIAL_FMT_STOCK_DEFAULT, 147) == ""
        assert _test_dial_fmt("int_89", 2, DIAL_FMT_INT, 89) == "89"
        assert _test_dial_fmt("dec1_pos", 5, DIAL_FMT_DEC1, 147) == "14.7"
        assert _test_dial_fmt("dec1_neg", 5, DIAL_FMT_DEC1, -5) == "-0.5"
        assert _test_dial_fmt("dec1_zero", 5, DIAL_FMT_DEC1, 0) == "0.0"
        assert _test_dial_fmt("dec1_int32_min", 5, DIAL_FMT_DEC1, -0x80000000) == "-99999.9"
        assert _test_dial_fmt("dec1_clamped_pos", 5, DIAL_FMT_DEC1, 50_000_000) == "99999.9"
        assert _test_dial_fmt("dec2_pos", 5, DIAL_FMT_DEC2, 1470) == "14.70"
        assert _test_dial_fmt("dec2_neg", 5, DIAL_FMT_DEC2, -7) == "-0.07"
        assert _test_dial_fmt("dec2_int32_min", 5, DIAL_FMT_DEC2, -0x80000000) == "-9999.99"
        assert _test_dial_fmt("signed_pos", 7, DIAL_FMT_SIGNED_INT, 24) == "+24"
        assert _test_dial_fmt("signed_zero", 7, DIAL_FMT_SIGNED_INT, 0) == "0"
        assert _test_dial_fmt("signed_neg", 7, DIAL_FMT_SIGNED_INT, -5) == "-5"
        assert _test_dial_fmt("map_3", 4, DIAL_FMT_MAP, 3) == "M3"
        assert _test_dial_fmt("none_hidden", 4, DIAL_FMT_NONE, 100) == ""
        assert _test_dial_fmt("stars_passthrough", 5, DIAL_FMT_DEC1, 0, DIAL_STARS_STR_VA) == "***"
        assert _test_dial_fmt("stars_hidden_on_none", 5, DIAL_FMT_NONE, 0, DIAL_STARS_STR_VA) == ""
        assert _test_dial_fmt("stage2_id34_dec1", 34, DIAL_FMT_DEC1, 147) == "14.7"
        assert _test_dial_fmt("stage2_id63_signed", 63, DIAL_FMT_SIGNED_INT, 24) == "+24"
        # Restore live dial_fmt table
        remote.write_memory(V6_DIAL_FMT_VA, compiled.dial_fmt)

        # --- Scenario 3b: Live QEMU verification of Stage 2 retrieve_metric_hook & dial_l0_guard_hook ---
        if compiled.ext_slots:
            ext_in_base = struct.unpack("<I", remote.read_memory(STAGE2_EXT_INPUT_PTR_VA, 4))[0]
            assert ext_in_base >= 0x0F000000, f"s2_ext_input_ptr invalid: {hex32(ext_in_base)}"
            # Verify Stage 2 content_id 34 (AFR B2 = 14.7 -> 147), 44 (Battery 13.7 -> 137), 45 (AFR AVG 14.7 -> 147)
            for cid_chk, exp_val in ((34, 147), (44, 137), (45, 147)):
                s2_w0, s2_w1, s2_w2 = struct.unpack(
                    "<3I", remote.read_memory(ext_in_base + (cid_chk - 34) * 12, 12)
                )
                assert s2_w0 == 2 and s2_w1 == exp_val, (
                    f"Stage 2 slot {cid_chk} mismatch: got ({s2_w0}, {s2_w1}, {s2_w2}), expected (2, {exp_val})"
                )
            rmh_out = 0x0C900B00
            remote.write_memory(rmh_out, struct.pack("<I", 0xDEADBEEF))
            seed_registers(remote, pc=RETRIEVE_METRIC_HOOK_VA, arguments={4: 34, 5: rmh_out})
            _stop, rregs = run_with_hooks(remote, _PersistentV6Hooks({}), "retrieve_hook_id34")
            require_registers_preserved(rregs, special=False, scenario="retrieve_hook_id34")
            assert rregs[0] == 0 and struct.unpack("<i", remote.read_memory(rmh_out, 4))[0] == 147

            # Populated MFD_MON Table 1 slot 60 -> EXT_INPUT_VALUE[26] active (returns 0)!
            seed_registers(remote, pc=RETRIEVE_METRIC_HOOK_VA, arguments={4: 60, 5: rmh_out})
            _stop, rregs_t1 = run_with_hooks(remote, _PersistentV6Hooks({}), "retrieve_hook_id60_table1")
            require_registers_preserved(rregs_t1, special=False, scenario="retrieve_hook_id60_table1")
            assert rregs_t1[0] == 0

            # Unpopulated custom slot 55 (between Active Map 50 and ECU_CTRL 56..59) -> returns 1 ("***")
            seed_registers(remote, pc=RETRIEVE_METRIC_HOOK_VA, arguments={4: 55, 5: rmh_out})
            _stop, rregs_inv = run_with_hooks(remote, _PersistentV6Hooks({}), "retrieve_hook_id55_invalid")
            require_registers_preserved(rregs_inv, special=False, scenario="retrieve_hook_id55_invalid")
            assert rregs_inv[0] == 1

            # Null s2_ext_input_ptr fallback -> returns 1 ("***") safely without dereferencing NULL
            remote.write_memory(STAGE2_EXT_INPUT_PTR_VA, struct.pack("<I", 0))
            seed_registers(remote, pc=RETRIEVE_METRIC_HOOK_VA, arguments={4: 34, 5: rmh_out})
            _stop, rregs_null = run_with_hooks(remote, _PersistentV6Hooks({}), "retrieve_hook_null_ptr")
            require_registers_preserved(rregs_null, special=False, scenario="retrieve_hook_null_ptr")
            assert rregs_null[0] == 1
            remote.write_memory(STAGE2_EXT_INPUT_PTR_VA, struct.pack("<I", ext_in_base))

            # dial_l0_guard_hook skips 31 & 32 without calling 0x091F18F4, forwards 34 to 0x091F18F4
            saved_l0 = remote.read_memory(STOCK_DIAL_L0_DRAW_VA, 4)
            remote.write_memory(STOCK_DIAL_L0_DRAW_VA, b"\x0b\x00\x34\xe0")  # rts; mov #0x34,r0
            for test_id, exp_r0 in ((31, 0x1F), (32, 0x20), (34, 0x34)):
                seed_registers(remote, pc=DIAL_L0_GUARD_HOOK_VA)
                remote.write_memory(STACK_TOP + 4, struct.pack("<I", test_id))
                _stop, lregs = run_with_hooks(remote, _PersistentV6Hooks({}), f"l0_guard_id{test_id}")
                require_registers_preserved(lregs, special=False, scenario=f"l0_guard_id{test_id}")
                assert lregs[0] == exp_r0, f"l0_guard({test_id}): r0={lregs[0]:#x} != {exp_r0:#x}"
            remote.write_memory(STOCK_DIAL_L0_DRAW_VA, saved_l0)

        # --- Scenario 3c: Live QEMU verification of patched HDLMFD_VcanInit (0x09208148) ---
        # Confirms dead R35 CAN IDs (0x292, 0x580, 0x59A, 0x2D5) are skipped (+4 Sub-CPU RX slots freed)!
        vcan_off = amap.address_to_offset(VCAN_INIT_VA)
        remote.write_memory(VCAN_INIT_VA, persistent_app[vcan_off : vcan_off + 0x1AC])
        pre_init_va = struct.unpack_from("<I", persistent_app, amap.address_to_offset(0x092082B4))[0]
        remote.write_memory(pre_init_va, b"\x0b\x00\x00\xe0")  # rts; mov #0, r0
        # Stub 0x092082F4: record r4 (CAN ID) into scratch log @ 0x0C900C00 (count @ +0, ids[] @ +4)
        vcan_log_va = 0x0C900C00
        remote.write_memory(vcan_log_va, bytes(0x40))
        # SH-4 stub (20 bytes + 4-byte literal @ +0x14):
        #   +0x00: mov.l @(0x10,PC),r1  -> d104  (0x04 + 0x10 = 0x14 -> vcan_log_va)
        #   +0x02: mov.l @r1,r2         -> 6212  (count)
        #   +0x04: add #1,r2            -> 7201
        #   +0x06: mov.l r2,@r1         -> 2122
        #   +0x08: shll2 r2             -> 4208
        #   +0x0A: add r2,r1            -> 312c
        #   +0x0C: mov.l r4,@r1         -> 2142
        #   +0x0E: rts; mov #0,r0       -> 000b e000
        #   +0x12: nop (align 4)        -> 0009
        vcan_stub = bytes.fromhex("04d112620172222108422c3142210b0000e00900") + struct.pack("<I", vcan_log_va)
        remote.write_memory(VCAN_INIT_REG_HELPER_VA, vcan_stub)
        seed_registers(remote, pc=VCAN_INIT_VA)
        _stop, vregs = run_with_hooks(remote, _PersistentV6Hooks({}), "hdlmfd_vcan_init_skip_dead_r35")
        require_registers_preserved(vregs, special=False, scenario="hdlmfd_vcan_init_skip_dead_r35")
        assert vregs[0] == 0, f"HDLMFD_VcanInit returned error {vregs[0]:#x}"
        vcan_cnt = struct.unpack("<I", remote.read_memory(vcan_log_va, 4))[0]
        vcan_ids = list(struct.unpack(f"<{vcan_cnt}I", remote.read_memory(vcan_log_va + 4, vcan_cnt * 4)))
        assert vcan_ids == [0x180, 0x280, 0x355, 0x551, 0x002, 0x354, 0x5C5], (
            f"Unexpected HDLMFD_VcanInit registered CAN IDs: {[hex(x) for x in vcan_ids]}"
        )

        # --- Scenario 4: usb_pld_auto_wrapper -> USB hot-reload of MFDC AND USB PLD update ---
        scratch_so = 0x0C900600
        scratch_tr = 0x0C900610
        stub_so = bytes.fromhex("02d101e0022141110b0000e0") + struct.pack("<I", scratch_so)
        stub_tr = bytes.fromhex("03d101e002214111521163110b0000e0") + struct.pack("<I", scratch_tr)
        remote.write_memory(0x082D1D94, stub_so)
        remote.write_memory(0x082D1F74, stub_tr)
        remote.write_memory(0x082E2472, struct.pack("<H", 0xE903))
        remote.write_memory(0x0A6825E4, struct.pack("<I", 1))
        iom_tbl = bytearray(10 * 100)
        for idx, dev_no in enumerate((1, 2, 3, 4, 6, 7)):
            struct.pack_into("<I", iom_tbl, idx * 100, dev_no)
            for w in range(1, 25):
                struct.pack_into("<I", iom_tbl, idx * 100 + w * 4, (dev_no << 24) | (w * 4))
        remote.write_memory(0x0D2F6D78, bytes(iom_tbl))

        # Case 4a: regular USB stick (no APP0001, no MFDC) -> no PLD trigger, reload_count stays 1
        remote.write_memory(scratch_so, bytes(0x20))
        seed_registers(remote, pc=USB_PLD_AUTO_WRAPPER_VA, arguments={4: 3})
        _stop, u0regs = run_with_hooks(remote, _PersistentV6Hooks({}), "auto_pld_empty_usb")
        require_registers_preserved(u0regs, special=False, scenario="auto_pld_empty_usb")
        assert struct.unpack("<I", remote.read_memory(scratch_so, 4))[0] == 0
        assert struct.unpack("<I", remote.read_memory(V6_RT_BASE_VA + 0x0C, 4))[0] == 1

        # Case 4a2: USB hot-reload guard when pending_base != 0 (no race with MFDM swap!)
        remote.write_memory(CONTROL_BASE + 0x1C, struct.pack("<I", 0x0F200000))
        seed_registers(remote, pc=USB_PLD_AUTO_WRAPPER_VA, arguments={4: 3})
        run_with_hooks(
            remote,
            _PersistentV6Hooks({V6_CONFIG_USB_PATH: compiled.binary}),
            "auto_mfdc_blocked_by_pending_mfdm",
        )
        assert struct.unpack("<I", remote.read_memory(V6_RT_BASE_VA + 0x04, 4))[0] == 0
        remote.write_memory(CONTROL_BASE + 0x1C, struct.pack("<I", 0))

        # Case 4b: USB stick with /x/MFD/config.bin (NO APP0001) -> stages hot-reload!
        # Build a valid alternate MFDC binary with custom title "HOT-RELOAD" on slot 4 (eng_oil_temp)
        alt_toml = (
            config_toml_path.read_text(encoding="utf-8")
            .replace('catalog = "signals-catalog.toml"', f'catalog = "{(config_toml_path.parent / "signals-catalog.toml").resolve()}"')
            .replace('title = "OIL TEMP"', 'title = "HOT-RELOAD"')
        )
        tmp_alt_path = ROOT / "work" / ".tmp-stage1-hotreload.toml"
        tmp_alt_path.parent.mkdir(parents=True, exist_ok=True)
        try:
            tmp_alt_path.write_text(alt_toml, encoding="utf-8")
            alt_compiled = compile_mfd_config_toml(tmp_alt_path)
        finally:
            tmp_alt_path.unlink(missing_ok=True)

        remote.write_memory(scratch_so, bytes(0x20))
        seed_registers(remote, pc=USB_PLD_AUTO_WRAPPER_VA, arguments={4: 3})
        _stop, uhregs = run_with_hooks(
            remote,
            _PersistentV6Hooks({V6_CONFIG_USB_PATH: alt_compiled.binary}, heap_start=0x0F110000),
            "auto_mfdc_usb_hot_reload",
        )
        require_registers_preserved(uhregs, special=False, scenario="auto_mfdc_usb_hot_reload")
        assert struct.unpack("<I", remote.read_memory(scratch_so, 4))[0] == 0
        pending_hot = struct.unpack("<I", remote.read_memory(V6_RT_BASE_VA + 0x04, 4))[0]
        assert pending_hot != 0, "USB hot-reload did not stage pending_hot_cfg!"

        # C3 Warm USB Hot-Reload Regression Test:
        # Activate Bank 2 with custom 1+2 layout (page_layout_kind[0] = 0 @ heap+0x5D70) BEFORE warm hot-reload;
        # assert warm=1 preserves Bank 2, refreshes default_title_ptrs (NO UAF on old_cfg!), re-binds Bank 2 titles,
        # and keeps ALL 4-module hooks intact!
        heap_va_pre = struct.unpack("<I", remote.read_memory(0x0ECCD640, 4))[0]
        bank1_sentinel = (45, 0, 0, 50, 0, 0, 44)
        bank2_sentinel = (2, 0, 0, 8, 0, 0, 12)
        remote.write_memory(0x0A009D00, struct.pack("<7I", *bank1_sentinel))  # BANK0 (Bank 1 snapshot)
        remote.write_memory(0x0A009F80, struct.pack("<7I", *bank2_sentinel))  # BANK1 (Bank 2 snapshot)
        remote.write_memory(0x0C821DFC, struct.pack("<7I", *bank2_sentinel))  # live RAM = Bank 2
        remote.write_memory(heap_va_pre + 0x5D70, bytes([0]))                 # Page 1 layout_kind = 0 (1+2)
        remote.write_memory(MFD_UI_STATE_VA + 0x10, struct.pack("<II", 1, 1)) # active_bank=1, b0_seeded=1
        remote.write_memory(heap_va_pre + 0x4560 + 0x30, struct.pack("<I", 1))# pb_state.ext_active_bank = 1

        # Next 20 ms worker tick atomically swaps the hot-reloaded config in RAM (warm=1!)
        # Old config must NOT be freed immediately (1s deferred-free UAF guard)!
        cp_fb0_before_warm = struct.unpack("<I", remote.read_memory(CARPLAY_STATE_VA + 0x10, 4))[0]
        cp_tid_before_warm = struct.unpack("<I", remote.read_memory(CARPLAY_STATE_VA + 0x58, 4))[0]
        sw_hooks = _PersistentV6Hooks({}, tick=1040)
        seed_registers(remote, pc=EMBEDDED_CODE_VA)
        _stop, swregs = run_with_hooks(remote, sw_hooks, "worker_hot_swap")
        require_registers_preserved(swregs, special=False, scenario="worker_hot_swap")
        assert not [c for c in sw_hooks.calls if c["service"] in ("usbClassDrvUninstall", "usbClassDrvInstall", "taskSpawn")], (
            "CARPLAY must NOT tear down USB/CP08_RX during warm=1 hot-reload!"
        )
        assert struct.unpack("<I", remote.read_memory(CARPLAY_STATE_VA + 0x10, 4))[0] == cp_fb0_before_warm
        assert struct.unpack("<I", remote.read_memory(CARPLAY_STATE_VA + 0x58, 4))[0] == cp_tid_before_warm
        reload_count = struct.unpack("<I", remote.read_memory(V6_RT_BASE_VA + 0x0C, 4))[0]
        assert reload_count == 2, f"expected reload_count == 2, got {reload_count}"
        assert not [c for c in sw_hooks.calls if c["service"] == "free"], "old_cfg freed without grace period!"
        def_ptr = struct.unpack("<I", remote.read_memory(0x0ECCDAF0, 4))[0]
        assert def_ptr != 0, "deferred_free_ptr was not scheduled!"
        found_hot_title = False
        for sid, expected_bytes in alt_compiled.string_map.items():
            if expected_bytes == b"HOT-RELOAD":
                ptr = struct.unpack("<I", remote.read_memory(UI_STRING_TABLE_VA + sid * 4, 4))[0]
                assert remote.read_memory(ptr, len(expected_bytes) + 1) == b"HOT-RELOAD\x00"
                found_hot_title = True
        assert found_hot_title, "HOT-RELOAD custom string not bound after USB hot-swap"
        # Assert NO Use-After-Free in default_title_ptrs[0..10]: NONE may point inside freed old_cfg [def_ptr..def_ptr+0x4000)!
        dt_ptrs = struct.unpack("<11I", remote.read_memory(heap_va_pre + 0x5EE0, 44))
        for p_idx, dt_p in enumerate(dt_ptrs):
            assert dt_p != 0 and not (def_ptr <= dt_p < def_ptr + 0x4000), (
                f"UAF in default_title_ptrs[{p_idx}]={hex32(dt_p)} inside old_cfg {hex32(def_ptr)}!"
            )
        # Assert Bank 2 Page 1 title re-bound to "BANK 2 - 1" after warm=1 hot-reload!
        p1_title_sid = struct.unpack("<H", remote.read_memory(heap_va_pre + 0x45A0 + 17 * 2, 2))[0]
        p1_title_ptr = struct.unpack("<I", remote.read_memory(UI_STRING_TABLE_VA + p1_title_sid * 4, 4))[0]
        assert remote.read_memory(p1_title_ptr, 11) == b"BANK 2 - 1\x00", (
            f"Bank 2 Page 1 title lost after warm=1: {remote.read_memory(p1_title_ptr, 16)!r}"
        )
        # Assert Bank 2 (1+2), all 4 plugin installed flags, and all hooked vectors survived warm=1 hot-reload!
        assert struct.unpack("<I", remote.read_memory(MFD_UI_STATE_VA + 0x10, 4))[0] == 1, "C3: active_bank clobbered by warm hot-reload!"
        assert struct.unpack("<I", remote.read_memory(heap_va_pre + 0x4560 + 0x30, 4))[0] == 1, "C3: ext_active_bank clobbered!"
        assert struct.unpack("<7I", remote.read_memory(0x0C821DFC, 28)) == bank2_sentinel, "C3: Bank 2 live RAM overwritten by warm hot-reload!"
        assert remote.read_memory(heap_va_pre + 0x5D70, 1)[0] == 0, "C3: Bank 2 1+2 layout_kind clobbered by warm hot-reload!"
        assert struct.unpack("<I", remote.read_memory(MFD_UI_STATE_VA + 0x04, 4))[0] == 1
        assert struct.unpack("<I", remote.read_memory(PHASE_C_STATE_VA + 0x00, 4))[0] == 1
        assert struct.unpack("<I", remote.read_memory(ECU_CTRL_STATE_VA + 0x04, 4))[0] == 1
        assert struct.unpack("<I", remote.read_memory(MFD_MON_STATE_VA + 0x04, 4))[0] == 1
        assert MFD_UI_VA <= struct.unpack("<I", remote.read_memory(0x09A815BC, 4))[0] < MFD_UI_VA + MFD_UI_CODE_MAX_SIZE
        assert PHASE_C_VA <= struct.unpack("<I", remote.read_memory(0x09F0CCD8, 4))[0] < PHASE_C_VA + PHASE_C_CODE_MAX_SIZE
        assert struct.unpack("<I", remote.read_memory(0x08338C30, 4))[0] == CARPLAY_VA + CARPLAY_ENTRY_TOUCH_HOOK
        assert struct.unpack("<I", remote.read_memory(0x0914C664, 4))[0] == CARPLAY_VA + CARPLAY_ENTRY_SW_HOOK
        assert ECU_CTRL_VA <= struct.unpack("<I", remote.read_memory(CARPLAY_STATE_VA + 0x68, 4))[0] < ECU_CTRL_VA + ECU_CTRL_CODE_MAX_SIZE
        assert ECU_CTRL_VA <= struct.unpack("<I", remote.read_memory(CARPLAY_STATE_VA + 0x6C, 4))[0] < ECU_CTRL_VA + ECU_CTRL_CODE_MAX_SIZE
        assert MFD_MON_VA <= struct.unpack("<I", remote.read_memory(0x09990D44, 4))[0] < MFD_MON_VA + MFD_MON_CODE_MAX_SIZE

        # After 1s grace period (tick 1040 + 100 = 1140), worker releases old_cfg cleanly
        def_hooks = _PersistentV6Hooks({}, tick=1145)
        seed_registers(remote, pc=EMBEDDED_CODE_VA)
        run_with_hooks(remote, def_hooks, "worker_deferred_free")
        assert struct.unpack("<I", remote.read_memory(0x0ECCDAF0, 4))[0] == 0
        def_frees = [c for c in def_hooks.calls if c["service"] == "free"]
        assert len(def_frees) == 1 and def_frees[0]["address"] == hex32(def_ptr)

        # Case 4c: update USB stick with APP0001 -> auto-clones dev7->5 and starts SYS_Load!
        remote.write_memory(scratch_so, bytes(0x20))
        seed_registers(remote, pc=USB_PLD_AUTO_WRAPPER_VA, arguments={4: 3})
        _stop, u1regs = run_with_hooks(
            remote,
            _PersistentV6Hooks({"/x/ZZPROG/X2J/APP/APP0001": b"FAKE_APP"}),
            "auto_pld_with_app",
        )
        require_registers_preserved(u1regs, special=False, scenario="auto_pld_with_app")
        assert struct.unpack("<2I", remote.read_memory(scratch_so, 8)) == (1, 5)
        assert struct.unpack("<4I", remote.read_memory(scratch_tr, 16)) == (1, 0, 2, 3)
        slot6 = struct.unpack("<25I", remote.read_memory(0x0D2F6D78 + 600, 100))
        assert slot6[0] == 5 and slot6[1] == ((7 << 24) | 4)

        # Case 4c2: Live 3-layer touch/switch hook chain test (CARPLAY -> ECU_CTRL -> MFD_UI -> stock)
        #   1) When CarPlay is hidden (visible == 0), a top-bar Bank 3 touch (x=755, y_bu=450) chains
        #      through CARPLAY -> ECU_CTRL -> MFD_UI and sets bank_req = 3, and volume encoder reaches stock!
        #   2) When CarPlay is visible (visible == 1 via ctrl_cmd), the same touch is consumed by CARPLAY
        #      (queued into tx_ring, bank_req stays 0) while volume encoder STILL reaches stock 0x0914C684!
        remote.write_memory(MFD_UI_STATE_VA + 0x08, struct.pack("<II", 1, 0))  # mfd_main_on=1, bank_req=0
        remote.write_memory(0x0C823000, struct.pack("<I", 0x01A02711))  # active screen = MFD Main
        remote.insert_breakpoint(0x08AAAA18)
        remote.write_memory(0x08AAAA18, b"\x09\x00\x09\x00")
        cp_chain_stubs = {0x08AAAA18: lambda _q, _r: 0x0C823000}
        # Hidden: touch chains all the way to MFD_UI top-bar Bank 3 circle
        ch_hooks = _PersistentV6Hooks({}, tick=1146, extra_stubs=cp_chain_stubs)
        seed_registers(remote, pc=CARPLAY_VA + CARPLAY_ENTRY_TOUCH_HOOK, arguments={4: 0, 5: 755, 6: 450})
        _stop, t0regs = run_with_hooks(remote, ch_hooks, "chain_touch_carplay_hidden")
        require_registers_preserved(t0regs, special=False, scenario="chain_touch_carplay_hidden")
        assert t0regs[0] == 0
        assert struct.unpack("<I", remote.read_memory(MFD_UI_STATE_VA + 0x0C, 4))[0] == 3, (
            "Touch did not chain CARPLAY -> ECU_CTRL -> MFD_UI when CarPlay hidden!"
        )
        # Hidden: volume encoder chains all the way to stock 0x0914C684
        raw_sw_vol = 0x0C621000
        vol_buf = bytearray(0x24)
        struct.pack_into("<H", vol_buf, 0x0A, 0x4A39)
        struct.pack_into("<I", vol_buf, 0x0C, 0x01040001)
        struct.pack_into("<i", vol_buf, 0x14, 1)
        struct.pack_into("<I", vol_buf, 0x18, 1)
        remote.write_memory(raw_sw_vol, bytes(vol_buf))
        ch_sw0 = _PersistentV6Hooks({}, tick=1147, extra_stubs=cp_chain_stubs)
        seed_registers(remote, pc=CARPLAY_VA + CARPLAY_ENTRY_SW_HOOK, arguments={4: raw_sw_vol, 5: raw_sw_vol + 0x40})
        _stop, s0regs = run_with_hooks(remote, ch_sw0, "chain_sw_vol_carplay_hidden")
        assert s0regs[0] == 0x22220002
        # Enable CarPlay (usb_connected=1, ctrl_cmd(2, 1)) -> touch consumed by CarPlay, NOT MFD_UI!
        remote.write_memory(MFD_UI_STATE_VA + 0x0C, struct.pack("<I", 0))
        remote.write_memory(CARPLAY_STATE_VA + 0x40, struct.pack("<I", 1))
        ch_vis = _PersistentV6Hooks({}, tick=1148, extra_stubs=cp_chain_stubs)
        seed_registers(remote, pc=carplay_hdr["ctrl_va"], arguments={4: 2, 5: 1, 6: 0})
        _stop, vregs = run_with_hooks(remote, ch_vis, "carplay_ctrl_show")
        assert vregs[0] == 0
        # Verify on-demand Plane 3 private register programming on show (survives MDP_ctrl/SFL1)
        vis_pcs = {c["pc"] for c in ch_vis.calls if c["service"] == "du_dsp_op"}
        assert {"0x080b6808", "0x080b72c0", "0x080b72e0", "0x080b735c", "0x080223ac", "0x08022308"} <= vis_pcs
        tx_head_before = struct.unpack("<I", remote.read_memory(CARPLAY_STATE_VA + 0x38, 4))[0]
        ch_t1 = _PersistentV6Hooks({}, tick=1149, extra_stubs=cp_chain_stubs)
        seed_registers(remote, pc=CARPLAY_VA + CARPLAY_ENTRY_TOUCH_HOOK, arguments={4: 0, 5: 755, 6: 450})
        _stop, t1regs = run_with_hooks(remote, ch_t1, "chain_touch_carplay_visible")
        assert t1regs[0] == 0
        assert struct.unpack("<I", remote.read_memory(MFD_UI_STATE_VA + 0x0C, 4))[0] == 0, (
            "Touch leaked into MFD_UI while CarPlay overlay was visible!"
        )
        assert struct.unpack("<I", remote.read_memory(CARPLAY_STATE_VA + 0x38, 4))[0] == ((tx_head_before + 1) & 15)
        # Volume encoder STILL chains through CARPLAY -> ECU_CTRL -> MFD_UI -> stock while visible!
        ch_sw1 = _PersistentV6Hooks({}, tick=1149, extra_stubs=cp_chain_stubs)
        seed_registers(remote, pc=CARPLAY_VA + CARPLAY_ENTRY_SW_HOOK, arguments={4: raw_sw_vol, 5: raw_sw_vol + 0x40})
        _stop, s1regs = run_with_hooks(remote, ch_sw1, "chain_sw_vol_carplay_visible")
        assert s1regs[0] == 0x22220002
        # Hide CarPlay & disconnect USB before strict 6-module LIFO DEACTIVATE
        ch_hide = _PersistentV6Hooks({}, tick=1149, extra_stubs=cp_chain_stubs)
        seed_registers(remote, pc=carplay_hdr["ctrl_va"], arguments={4: 2, 5: 0, 6: 0})
        run_with_hooks(remote, ch_hide, "carplay_ctrl_hide")
        remote.write_memory(CARPLAY_STATE_VA + 0x40, struct.pack("<I", 0))
        remote.write_memory(MFD_UI_STATE_VA + 0x08, struct.pack("<I", 0))

        # Case 4d: Strict 6-Module LIFO DEACTIVATE (CARPLAY -> MFD_MON -> ECU_CTRL -> MFD_LOG -> MFD_UI -> MFDM) from active Bank 2:
        # Calling active_event(3) MUST unwind all 5 plugins in strict LIFO order, restore Bank 1 to live RAM,
        # and return 100% of hooked APP.BIN vectors & instructions to exact stock bytes!
        deact_hooks = _PersistentV6Hooks({}, tick=1150)
        seed_registers(remote, pc=active_event, arguments={4: 3, 5: active_base, 6: CONTROL_BASE + 0x50})
        _stop, dregs_lf = run_with_hooks(remote, deact_hooks, "lifo_6module_deactivate")
        require_registers_preserved(dregs_lf, special=False, scenario="lifo_6module_deactivate")
        assert [c for c in deact_hooks.calls if c["service"] == "usbClassDrvUninstall"], "CARPLAY did not uninstall USB driver!"
        assert len([c for c in deact_hooks.calls if c["service"] == "free"]) >= 3, "CARPLAY did not free fb0/fb1/rx_buf!"
        assert struct.unpack("<I", remote.read_memory(CARPLAY_VA + 0x68, 4))[0] == 0, "CARPLAY ctx_ptr_slot not cleared!"
        assert struct.unpack("<I", remote.read_memory(MFD_MON_STATE_VA + 0x04, 4))[0] == 0, "MFD_MON still installed!"
        assert struct.unpack("<I", remote.read_memory(ECU_CTRL_STATE_VA + 0x04, 4))[0] == 0, "ECU_CTRL still installed!"
        assert struct.unpack("<I", remote.read_memory(PHASE_C_STATE_VA + 0x00, 4))[0] == 0, "MFD_LOG still installed!"
        assert struct.unpack("<I", remote.read_memory(MFD_UI_STATE_VA + 0x04, 4))[0] == 0, "MFD_UI still installed!"
        assert struct.unpack("<I", remote.read_memory(MFD_UI_STATE_VA + 0x10, 4))[0] == 0, "active_bank not restored to 0!"
        assert struct.unpack("<7I", remote.read_memory(0x0C821DFC, 28)) == bank1_sentinel, "Bank 1 live RAM not restored on DEACTIVATE!"
        for va, orig_val in stock_lifo_hooks.items():
            got_val = struct.unpack("<I", remote.read_memory(va, 4))[0]
            assert got_val == orig_val, (
                f"LIFO DEACTIVATE hook leak at {hex32(va)}: got {hex32(got_val)}, expected stock {hex32(orig_val)}"
            )
        assert struct.unpack("<H", remote.read_memory(0x091F59E4, 2))[0] == 0x751F, "0x091F59E4 not restored!"
        assert struct.unpack("<H", remote.read_memory(0x091F59F6, 2))[0] == 0xE124, "0x091F59F6 not restored!"
        assert struct.unpack("<H", remote.read_memory(0x091F5A26, 2))[0] == 0x008C, "0x091F5A26 not restored!"
        assert struct.unpack("<H", remote.read_memory(0x0A170CE4, 2))[0] == 33, "base_period_ms not restored to 33!"

        # Case 4e: Full 5-Module Unified Sync Cold Boot (0x0A170CE8 == 0) with REAL MFDM + MFD_UI + MFD_MON!
        # Verifies: frame-0 synchronous load of MFDLAY.A + MFDBNK.A (Bank 2) + MFDMON.A BEFORE stock open,
        # stale MTRINFO.dat blocked by ui_restore_mtrinfo_hook (Nismo/LapLog restored only),
        # METER_READ_ANS starts periodic timer 0x00010028 & latches hint banner with ZERO HMS_gotoSheet flash!
        _reset_ram(remote)
        remote.write_memory(0x0A170CE8, struct.pack("<I", 0))  # real cold boot: /dev4_ready = 0!
        remote.write_memory(0x09990EF4, struct.pack("<I", 0x01A02711))
        remote.write_memory(0x09990EF8, struct.pack("<3I", 0x01A02712, 0x01A02713, 0x01A02714))
        remote.write_memory(0x0C823000, struct.pack("<I", 0x01A02711))  # active screen obj = MFD Main
        # Build real MFDLAY.A (v3, 644 B, Bank 1 pal0=17), MFDBNK.A (v2, 1296 B, active_bank=1 Bank 2 pal0=42),
        # MFDMON.A (v1, 64 B, beep=1, peak=2, table0[0]=7)
        lay_pals = [0] * 77
        lay_pals[0] = 17
        lay_body = struct.pack("<I77I", 5, *lay_pals) + bytes(77) + bytes(3) + bytes(220) + bytes(20)
        mfdlay_a = struct.pack("<III", 0x4C44464D, 3, zlib.crc32(lay_body) & 0xFFFFFFFF) + lay_body
        bnk1_pals = [0] * 77
        bnk1_pals[0] = 42
        bnk1_tail = bytearray(24)
        bnk1_tail[8] = 1  # active_bank = 1 (Bank 2)
        bnk1_tail[9] = 3  # bank_count = 3
        bnk1_slot = struct.pack("<77I", *bnk1_pals) + bytes(77) + bytes(11) + bytes(220) + bytes(bnk1_tail)
        bnk2_slot = bytes(640)
        bnk_body = struct.pack("<I", 10) + bnk1_slot + bnk2_slot
        mfdbnk_a = struct.pack("<III", 0x4244464D, 2, zlib.crc32(bnk_body) & 0xFFFFFFFF) + bnk_body
        mon_tbls = bytearray(24)
        mon_tbls[0] = 7
        mon_head = struct.pack("<IIIIIII", 0x4E4F4D4D, 1, 4, 0, 0, 1, 2)  # rsv=0, warnings=0, beep=1, peak=2
        mon_raw = mon_head[:28] + bytes(mon_tbls) + bytes(8)  # 60 B (0x3C)
        mfdmon_a = mon_raw + struct.pack("<I", zlib.crc32(mon_raw) & 0xFFFFFFFF)
        assert len(mfdlay_a) == 644 and len(mfdbnk_a) == 1296 and len(mfdmon_a) == 64
        # Seed stale MTRINFO.dat (old cid=21, scene=3, nismo=1, lap_log_sw=1)
        stale_mtr = bytearray(0x7C)
        struct.pack_into("<II", stale_mtr, 0x00, 3, 21)
        struct.pack_into("<II", stale_mtr, 0x74, 1, 1)
        remote.write_memory(0x0C829FD0, bytes(stale_mtr))

        cb_log: list[tuple[str, tuple[int, ...]]] = []
        cb_planes: dict[int, int] = {4: 1, 5: 0}
        cb_next_scr: list[int] = [0x01A02711]

        def _cb_xgl_disp(q: QemuProcess, r: dict[int, int]) -> int:
            cb_planes[r[4]] = r[5]
            cb_log.append(("xgl_disp_layer", (r[4], r[5])))
            return 0

        def _cb_get_next_scr(q: QemuProcess, r: dict[int, int]) -> int:
            # Real 0x08AAAB08 copies 12 bytes (0x0C) from 0x0BDA0888 via memcpy!
            q.write_memory(r[4], struct.pack("<3I", cb_next_scr[0], 0xCAFEBABE, 0xDEADBEEF))
            return 1

        cb_stubs: dict[int, Any] = {
            0x091E2E04: lambda q, r: (cb_log.append(("stk_open", (r[4], r[5]))), 0)[1],
            0x08A9C370: lambda q, r: (cb_log.append(("stk_post_swap", ())), 0)[1],
            0x08A66694: lambda q, r: (q.write_memory(0x09FE5CEC, struct.pack("<I", 1)), cb_log.append(("set_mfd_active", ())), 0)[2],
            0x080B6808: lambda q, r: cb_planes.get(r[4], 0),
            0x08022308: _cb_xgl_disp,
            0x08AAAB08: _cb_get_next_scr,
            0x091E9170: lambda q, r: (cb_log.append(("set_nismo", (r[4],))), 0)[1],
            0x091E9134: lambda q, r: (cb_log.append(("set_lapsw", (r[4],))), 0)[1],
            0x08AAAA18: lambda q, r: 0x0C823000,
            0x08A9A618: lambda q, r: 0x0C823100,
            0x08A993AC: lambda q, r: (cb_log.append(("en_widget", (r[4], r[5]))), 0)[1],
            0x091E7E88: lambda q, r: (cb_log.append(("start_timer", (r[4], r[5]))), 0)[1],
            0x091ED6C0: lambda q, r: 0,
            0x091E67C4: lambda q, r: (cb_log.append(("hint_banner", (r[4],))), 0)[1],
            0x08A9A520: lambda q, r: (cb_log.append(("inval", (r[4],))), 0)[1],
            0x08AAADA0: lambda q, r: (cb_log.append(("goto", (r[4], r[5]))), 0)[1],
        }
        for sva in cb_stubs:
            remote.write_memory(sva, b"\x0b\x00\x09\x00")
            remote.insert_breakpoint(sva)

        cb_files = {
            "/dev4/USER/MFD/MTR/MFDLAY.A": mfdlay_a,
            "/dev4/USER/MFD/MTR/MFDBNK.A": mfdbnk_a,
            "/dev4/USER/MFD/MTR/MFDMON.A": mfdmon_a,
        }
        cb_hooks = _PersistentV6Hooks(cb_files, tick=2222, extra_stubs=cb_stubs)
        seed_registers(remote, pc=STAGE0_INIT_ENTRY)
        run_with_hooks(remote, cb_hooks, "cb4e_init")
        seed_registers(remote, pc=EMBEDDED_CODE_VA)
        run_with_hooks(remote, cb_hooks, "cb4e_autoload")
        # HDLMFD_Task MUST NOT have touched /dev4 while 0x0A170CE8 == 0!
        heap_4e = struct.unpack("<I", remote.read_memory(0x0ECCD640, 4))[0]
        assert remote.read_memory(heap_4e + 0x5D80, 1)[0] == 0
        assert struct.unpack("<I", remote.read_memory(MFD_UI_STATE_VA + 0x18, 4))[0] == 0
        assert struct.unpack("<I", remote.read_memory(MFD_MON_STATE_VA + 0x08, 4))[0] == 0

        # Frame 0: mon_main_open_hook -> ui_main_open_hook (0x09EFD1D8) synchronously loads all 3 real modules
        # AND hooks footer_w (0x0C823100 + 0xEC) BEFORE the very first PAINT!
        remote.write_memory(0x0C823100 + 0xEC, struct.pack("<I", 0x091F8FAC))
        mopen_4e = struct.unpack("<I", remote.read_memory(0x09EFD1D8, 4))[0]
        rmi_4e = struct.unpack("<I", remote.read_memory(0x091E8138, 4))[0]
        mra_4e = struct.unpack("<I", remote.read_memory(0x09EFD544, 4))[0]
        cb_log.clear()
        seed_registers(remote, pc=mopen_4e, arguments={4: 0x0C823000, 5: 4, 6: 0, 7: 0})
        _stop, r4e = run_with_hooks(remote, cb_hooks, "cb4e_main_open")
        require_registers_preserved(r4e, special=False, scenario="cb4e_main_open")
        ftr_4e = struct.unpack("<I", remote.read_memory(0x0C823100 + 0xEC, 4))[0]
        assert MFD_MON_VA <= ftr_4e < MFD_MON_VA + MFD_MON_CODE_MAX_SIZE, (
            f"mon_main_open_hook failed to hook footer_w before frame 0: {hex32(ftr_4e)}"
        )
        assert struct.unpack("<I", remote.read_memory(0x0A171784, 4))[0] == 1
        assert remote.read_memory(heap_4e + 0x5D80, 1)[0] == 1  # MFDM hdd_loaded
        assert struct.unpack("<I", remote.read_memory(MFD_UI_STATE_VA + 0x18, 4))[0] == 1  # MFD_UI bnk_boot_done
        assert struct.unpack("<I", remote.read_memory(MFD_UI_STATE_VA + 0x10, 4))[0] == 1  # Bank 2 active!
        assert struct.unpack("<I", remote.read_memory(0x0C821DFC, 4))[0] == 42  # Bank 2 pal0 mounted!
        assert struct.unpack("<I", remote.read_memory(0x0A009D00, 4))[0] == 17  # Bank 1 snapshot from MFDLAY.A!
        assert struct.unpack("<I", remote.read_memory(MFD_MON_STATE_VA + 0x08, 4))[0] == 1  # MFD_MON cfg_boot_done
        assert struct.unpack("<3I", remote.read_memory(MFD_MON_STATE_VA + 0x10, 12)) == (0, 1, 2)
        assert remote.read_memory(MFD_MON_STATE_VA + 0x50, 1)[0] == 7
        assert ("stk_open", (0x0C823000, 4)) in cb_log
        assert ("set_mfd_active", ()) in cb_log
        assert ("xgl_disp_layer", (4, 0)) in cb_log
        assert cb_planes[4] == 0
        assert struct.unpack("<I", remote.read_memory(MFD_UI_STATE_VA + 0x38, 4))[0] == 1
        assert not any(k == "goto" for k, _ in cb_log)

        # METER_READ_ANS -> ui_restore_mtrinfo_hook + ui_meter_read_ans_hook -> ZERO goto flash!
        cb_log.clear()
        seed_registers(remote, pc=rmi_4e, arguments={4: 0, 5: 0, 6: 0, 7: 0})
        _stop, r4e = run_with_hooks(remote, cb_hooks, "cb4e_restore_mtrinfo")
        require_registers_preserved(r4e, special=False, scenario="cb4e_restore_mtrinfo")
        assert ("set_nismo", (1,)) in cb_log and ("set_lapsw", (1,)) in cb_log
        assert struct.unpack("<I", remote.read_memory(0x0C821DFC, 4))[0] == 42  # stale cid=21 NOT copied!
        cb_log.clear()
        seed_registers(remote, pc=mra_4e, arguments={4: 0x0C823000, 5: 0, 6: 0, 7: 0})
        _stop, r4e = run_with_hooks(remote, cb_hooks, "cb4e_meter_read_ans")
        require_registers_preserved(r4e, special=False, scenario="cb4e_meter_read_ans")
        assert not any(k == "goto" for k, _ in cb_log), f"Unexpected flash goto: {cb_log}"
        exp_period = struct.unpack("<H", remote.read_memory(0x0A170CE4, 2))[0]
        assert exp_period == 20, f"expected 50Hz base_period_ms=20, got {exp_period}"
        assert ("start_timer", (0x00010028, exp_period)) in cb_log
        assert ("hint_banner", (1,)) in cb_log
        assert len([1 for k, _ in cb_log if k == "en_widget"]) == 3

        # Screen CLOSE (0x09EFD1F0): internal MFD reload keeps Plane 4 hidden; true exit arms bit 2 and keeps
        # Plane 4 hidden until destination screen finishes Plane 1 render + VSync swap (0x08AE4B48)!
        mclose_4e = struct.unpack("<I", remote.read_memory(0x09EFD1F0, 4))[0]
        pswap_4e = struct.unpack("<I", remote.read_memory(0x08AE4B48, 4))[0]
        cb_next_scr[0] = 0x01A02711
        cb_log.clear()
        seed_registers(remote, pc=mclose_4e, arguments={4: 0x0C823000, 5: 8, 6: 0, 7: 0})
        _stop, r4e = run_with_hooks(remote, cb_hooks, "cb4e_main_close_internal")
        require_registers_preserved(r4e, special=False, scenario="cb4e_main_close_internal")
        assert cb_planes[4] == 0 and not any(k == "xgl_disp_layer" for k, _ in cb_log)
        assert struct.unpack("<I", remote.read_memory(MFD_UI_STATE_VA + 0x38, 4))[0] == 1

        cb_next_scr[0] = 0x01A01025  # Settings
        cb_log.clear()
        seed_registers(remote, pc=mclose_4e, arguments={4: 0x0C823000, 5: 8, 6: 0, 7: 0})
        _stop, r4e = run_with_hooks(remote, cb_hooks, "cb4e_main_close_exit")
        require_registers_preserved(r4e, special=False, scenario="cb4e_main_close_exit")
        # Immediately after CLOSE (while cold-boot Settings is still opening), Plane 4 MUST STAY 0!
        assert cb_planes[4] == 0 and not any(k == "xgl_disp_layer" for k, _ in cb_log)
        assert struct.unpack("<I", remote.read_memory(MFD_UI_STATE_VA + 0x38, 4))[0] == 0x5

        # Mid-transition effect (0x09FE6850 != -1) MUST keep Plane 4 hidden!
        remote.write_memory(0x0BDA0870, struct.pack("<I", 0x01A01025))
        remote.write_memory(0x09FE6870, struct.pack("<I", 0))
        remote.write_memory(0x09FE6850, struct.pack("<I", 4))
        cb_log.clear()
        seed_registers(remote, pc=pswap_4e)
        _stop, r4e = run_with_hooks(remote, cb_hooks, "cb4e_post_swap_mid_effect")
        require_registers_preserved(r4e, special=False, scenario="cb4e_post_swap_mid_effect")
        assert cb_planes[4] == 0 and not any(k == "xgl_disp_layer" for k, _ in cb_log)
        assert struct.unpack("<I", remote.read_memory(MFD_UI_STATE_VA + 0x38, 4))[0] == 0x5

        # Once effect ends (-1) and Settings completes Plane 1 render + VSync swap, 0x08AE4B48 restores Plane 4!
        remote.write_memory(0x09FE6850, struct.pack("<I", 0xFFFFFFFF))
        cb_log.clear()
        seed_registers(remote, pc=pswap_4e)
        _stop, r4e = run_with_hooks(remote, cb_hooks, "cb4e_post_swap_restore")
        require_registers_preserved(r4e, special=False, scenario="cb4e_post_swap_restore")
        assert ("stk_post_swap", ()) in cb_log
        assert ("xgl_disp_layer", (4, 1)) in cb_log and cb_planes[4] == 1
        assert struct.unpack("<I", remote.read_memory(MFD_UI_STATE_VA + 0x38, 4))[0] == 0

        # End-to-end CAN -> MFDM -> EXT_INPUT_VALUE/INPUT_VALUE -> MFD_MON contract parity test!
        # Enable gauge_warnings=1 in MFD_MON (mfdmon_a had warnings=0), then inject real CAN frames
        # into MFS1 mailboxes (0x280 Speed=84.50, 0x6F3 AFR B1=16.1/B2=14.7/Map=3, 0x6F7 Oil=129/Batt=11.44V).
        remote.write_memory(MFD_MON_STATE_VA + 0x10, struct.pack("<I", 1))
        mb_base_4e = struct.unpack("<I", remote.read_memory(0x0ECCD560 + 0x4C, 4))[0]
        can_ids_4e = struct.unpack("<16H", remote.read_memory(0x0ECCD560 + 0x60, 32))
        id_to_mb_4e = {cid: idx for idx, cid in enumerate(can_ids_4e)}
        e2e_frames = {
            0x280: struct.pack(">IH2B", 0, 8450, 0, 0),
            0x6F3: struct.pack(">HHHBB", 8050, 7350, 16384, 0, 2),
            0x6F7: struct.pack(">BBBBHH", 88, 179, 143, 0, 25600, 25600),
        }
        for cid_can, payload in e2e_frames.items():
            mb_va = mb_base_4e + id_to_mb_4e[cid_can] * 40
            gen = (struct.unpack("<I", remote.read_memory(mb_va + 0x20, 4))[0] + 1) & 0xFFFFFFFF
            slot_va = mb_va + (gen & 1) * 16
            remote.write_memory(slot_va, payload + struct.pack("<II", 2222, 8))
            remote.write_memory(mb_va + 0x20, struct.pack("<I", gen))
        seed_registers(remote, pc=STAGE0_WORKER_ENTRY)
        _stop, r4e = run_with_hooks(remote, cb_hooks, "cb4e_e2e_mfdm_mon_tick")
        require_registers_preserved(r4e, special=False, scenario="cb4e_e2e_mfdm_mon_tick")
        assert struct.unpack("<i", remote.read_memory(MFD_MON_STATE_VA + 0x280 + 8 * 4, 4))[0] == 85
        assert struct.unpack("<i", remote.read_memory(MFD_MON_STATE_VA + 0x080 + 8 * 4, 4))[0] == 85
        assert struct.unpack("<i", remote.read_memory(MFD_MON_STATE_VA + 0x280 + 3 * 4, 4))[0] == 129
        assert remote.read_memory(MFD_MON_STATE_VA + 0x400 + 3, 1)[0] == 1
        assert struct.unpack("<i", remote.read_memory(MFD_MON_STATE_VA + 0x280 + 44 * 4, 4))[0] == 114
        assert remote.read_memory(MFD_MON_STATE_VA + 0x400 + 44, 1)[0] == 2  # BATTERY low warn!
        assert struct.unpack("<i", remote.read_memory(MFD_MON_STATE_VA + 0x280 + 45 * 4, 4))[0] == 154
        assert remote.read_memory(MFD_MON_STATE_VA + 0x400 + 45, 1)[0] == 0  # AFR AVG normal!
        assert struct.unpack("<i", remote.read_memory(MFD_MON_STATE_VA + 0x280 + 46 * 4, 4))[0] == 14
        assert remote.read_memory(MFD_MON_STATE_VA + 0x400 + 46, 1)[0] == 1  # AFR DIFF high warn!
        assert struct.unpack("<i", remote.read_memory(MFD_MON_STATE_VA + 0x280 + 50 * 4, 4))[0] == 3
        assert remote.read_memory(MFD_MON_STATE_VA + 0x3C0 + 50, 1)[0] == 0  # ACTIVE MAP skips Peak Hold!
        for ti in range(4):
            assert struct.unpack("<I", remote.read_memory(heap_4e + 0x4200 + (26 + ti) * 12, 4))[0] == 2
        assert struct.unpack("<I", remote.read_memory(heap_4e + 0x4200 + 30 * 12, 4))[0] == 0
        for sva in cb_stubs:
            remote.remove_breakpoint(sva)

        # --- Scenario 5: Guard & Error branches ---
        _reset_ram(remote)
        g_hooks = _PersistentV6Hooks({})
        seed_registers(remote, pc=EMBEDDED_CODE_VA)
        run_with_hooks(remote, g_hooks, "guard_bad_magic")
        assert not [c for c in g_hooks.calls if c["service"] == "malloc"]

        _reset_ram(remote)
        seed_registers(remote, pc=STAGE0_INIT_ENTRY)
        run_with_hooks(remote, _PersistentV6Hooks({}), "err_mfd1_cache_init")
        err1 = _PersistentV6Hooks({}, service_results={"cache_sync": [-1]})
        seed_registers(remote, pc=EMBEDDED_CODE_VA)
        _stop, regs = run_with_hooks(remote, err1, "err_mfd1_cache_fail")
        require_registers_preserved(regs, special=False, scenario="err_mfd1_cache_fail")
        assert struct.unpack("<I", remote.read_memory(CONTROL_BASE + 0x08, 4))[0] == 2
        assert struct.unpack("<I", remote.read_memory(CONTROL_BASE + 0x0C, 4))[0] == 0
        retry_hooks = _PersistentV6Hooks({})
        seed_registers(remote, pc=EMBEDDED_CODE_VA)
        run_with_hooks(remote, retry_hooks, "err_no_retry")
        assert not [c for c in retry_hooks.calls if c["service"] == "cache_sync"]

        _reset_ram(remote)
        seed_registers(remote, pc=STAGE0_INIT_ENTRY)
        run_with_hooks(remote, _PersistentV6Hooks({}), "err_malloc_init")
        err2 = _PersistentV6Hooks({}, service_results={"malloc": [0]})
        seed_registers(remote, pc=EMBEDDED_CODE_VA)
        _stop, regs = run_with_hooks(remote, err2, "err_malloc_fail")
        require_registers_preserved(regs, special=False, scenario="err_malloc_fail")
        assert struct.unpack("<I", remote.read_memory(CONTROL_BASE + 0x0C, 4))[0] == 0

        _reset_ram(remote)
        seed_registers(remote, pc=STAGE0_INIT_ENTRY)
        run_with_hooks(remote, _PersistentV6Hooks({}), "err_mfdm_cache_init")
        err3 = _PersistentV6Hooks({}, service_results={"cache_sync": [0, -1]})
        seed_registers(remote, pc=EMBEDDED_CODE_VA)
        _stop, regs = run_with_hooks(remote, err3, "err_mfdm_cache_fail")
        require_registers_preserved(regs, special=False, scenario="err_mfdm_cache_fail")
        frees3 = [c for c in err3.calls if c["service"] == "free"]
        assert len(frees3) == 1 and frees3[0]["address"] == hex32(MODULE_BASE)
        assert struct.unpack("<I", remote.read_memory(CONTROL_BASE + 0x0C, 4))[0] == 0

        _reset_ram(remote)
        mfdc_va_live = struct.unpack("<I", remote.read_memory(AUTOLOAD_MFDC_VA_LIT_VA, 4))[0]
        remote.write_memory(mfdc_va_live, b"BAD!")
        seed_registers(remote, pc=STAGE0_INIT_ENTRY)
        run_with_hooks(remote, _PersistentV6Hooks({}), "err_prepare_init")
        err4 = _PersistentV6Hooks({})
        seed_registers(remote, pc=EMBEDDED_CODE_VA)
        _stop, regs = run_with_hooks(remote, err4, "err_prepare_fail")
        require_registers_preserved(regs, special=False, scenario="err_prepare_fail")
        frees4 = [c for c in err4.calls if c["service"] == "free"]
        assert any(c["address"] == hex32(MODULE_BASE) for c in frees4)
        assert struct.unpack("<I", remote.read_memory(CONTROL_BASE + 0x0C, 4))[0] == 0

        # --- Scenario 6: Permanent USB PLD dotfile filter, devNo 5/7, chunked read, open, eject reboot ---
        remote.write_memory(STOCK_SYS_LOAD_READ_VA, bytes.fromhex("0b005ae0"))
        path_buf = 0x0C900200
        dotfile_results: dict[str, int] = {}
        for path_str, expected_ret in (
            ("/ZZPROG/X2J/APP/._APP0001", 0),
            ("/ZZPROG/X2J/APP/.DS_Store", 0),
            ("/ZZPROG/X2J/APP/APP0001", 0x5A),
        ):
            remote.write_memory(path_buf, path_str.encode("ascii") + b"\x00")
            seed_registers(
                remote,
                pc=FILTER_DOTFILE_VA,
                arguments={4: 5, 5: path_buf, 6: 0x1C0, 7: 0x100},
            )
            _stop, fregs = run_with_hooks(remote, _PersistentV6Hooks({}), f"dotfile_{path_str}")
            require_registers_preserved(fregs, special=False, scenario=f"dotfile_{path_str}")
            assert fregs[0] == expected_ret
            dotfile_results[path_str] = fregs[0]

        dv_off = amap.address_to_offset(USB_DEV_VALIDATOR_VA)
        remote.write_memory(
            USB_DEV_VALIDATOR_VA,
            persistent_app[dv_off : dv_off + len(USB_DEV_VALIDATOR_PATCHED)],
        )
        for dev_no, expected_ret in ((0, 0xFFFFFFFF), (5, 0), (6, 0xFFFFFFFF), (7, 0)):
            seed_registers(remote, pc=USB_DEV_VALIDATOR_VA, arguments={4: dev_no})
            _stop, vregs = run_with_hooks(remote, _PersistentV6Hooks({}), f"perm_dev_{dev_no}")
            require_registers_preserved(vregs, special=False, scenario=f"perm_dev_{dev_no}")
            assert vregs[0] == expected_ret

        read_state = 0x0C900400
        read_script = 0x0C900420
        read_log = 0x0C900500
        stub_pld_read = bytes.fromhex(
            "09d1126223630843084312500c3342235113621373132360084011533c300260017222210b000900"
        ) + struct.pack("<I", read_state)
        remote.write_memory(STOCK_PLD_READ_VA, stub_pld_read)

        def _run_perm_read(
            label: str, want: int, script_rets: list[int]
        ) -> tuple[int, list[tuple[int, int, int, int]]]:
            remote.write_memory(read_state, struct.pack("<3I", 0, read_script, read_log))
            remote.write_memory(read_script, b"".join(struct.pack("<i", v) for v in script_rets))
            remote.write_memory(read_log, bytes(len(script_rets) * 16 + 16))
            seed_registers(
                remote,
                pc=PLD_READ_CHUNKED_EXACT_VA,
                arguments={4: 5, 5: 0x05010001, 6: 0x0D000000, 7: want},
            )
            _stop, rregs = run_with_hooks(remote, _PersistentV6Hooks({}), label)
            require_registers_preserved(rregs, special=False, scenario=label)
            cnt = struct.unpack("<I", remote.read_memory(read_state, 4))[0]
            raw_log = remote.read_memory(read_log, cnt * 16)
            return rregs[0], [struct.unpack_from("<4I", raw_log, i * 16) for i in range(cnt)]

        r_ok, c_ok = _run_perm_read("perm_read_short", 0x25000, [0x8000, 0x8000, 0x10000, 0x5000])
        assert r_ok == 0x25000 and [c[3] for c in c_ok] == [0x10000, 0x10000, 0x10000, 0x5000]
        r_eof, _ = _run_perm_read("perm_read_eof", 0x200000, [0x4000, 0])
        assert r_eof == 0x4000
        r_err, _ = _run_perm_read("perm_read_err", 0x200000, [-1])
        assert r_err == 0xFFFFFFFF

        remote.write_memory(STOCK_PLD_OPEN_VA, bytes.fromhex("0b0042e0"))
        for label, p_va, p_bytes, expected_open in (
            ("perm_open_null", 0, None, 0xFFFFFFFF),
            ("perm_open_empty", path_buf, b"\x00", 0xFFFFFFFF),
            ("perm_open_valid", path_buf, b"/ZZPROG/X2J/APP/APP0001\x00", 0x42),
        ):
            if p_bytes is not None:
                remote.write_memory(p_va, p_bytes)
            seed_registers(remote, pc=PLD_OPEN_NONEMPTY_VA, arguments={4: 5, 5: p_va, 6: 1})
            _stop, oregs = run_with_hooks(remote, _PersistentV6Hooks({}), label)
            require_registers_preserved(oregs, special=False, scenario=label)
            assert oregs[0] == expected_open

        assert struct.unpack("<I", remote.read_memory(SRAM_BOOT_MAGIC_LIT_VA, 4))[0] == 0xB5FFFF84
        scratch_sram_boot = 0x0C900660
        scratch_cb = 0x0C900668
        scratch_send = 0x0C900680
        remote.write_memory(SRAM_BOOT_MAGIC_LIT_VA, struct.pack("<I", scratch_sram_boot))
        remote.write_memory(SYS_PWR_TASK_PTR_VA, struct.pack("<I", 0xCAFE1234))
        stub_cb_va = 0x0C900700
        stub_cb = bytes.fromhex("02d11260017002210b000900") + struct.pack("<I", scratch_cb)
        remote.write_memory(stub_cb_va, stub_cb)
        remote.write_memory(REBOOT_CB_PTR_VA, struct.pack("<I", stub_cb_va))
        stub_bzero = bytes.fromhex("00e0002401741045fb8b0b000900")
        remote.write_memory(EJECT_BZERO_VA, stub_bzero)
        stub_osm_send = bytes.fromhex(
            "07d11260017002214111621154850d600311535224110b0000e0090009000900"
        ) + struct.pack("<I", scratch_send)
        remote.write_memory(EJECT_OSM_SEND_VA, stub_osm_send)
        remote.write_memory(STOCK_HDDCHECK_STS_VA, bytes.fromhex("0b00ffe0"))

        for label, entry_va, expect_ret, sys_st, sys_obj, expect_send in (
            ("eject_normal_usb", USB_EJECT_REBOOT_WRAPPER_VA, 42, 1, 5, 0),
            ("eject_mid_loading_usb", USB_EJECT_REBOOT_WRAPPER_VA, 42, 12, 5, 0),
            ("eject_comp_dvd", USB_EJECT_REBOOT_WRAPPER_VA, 42, 14, 6, 0),
            ("eject_comp_usb_state14", USB_EJECT_REBOOT_WRAPPER_VA, 42, 14, 5, 1),
            ("eject_comp_usb_state15", USB_EJECT_REBOOT_WRAPPER_VA, 42, 15, 5, 1),
            ("hddcheck_remove_state14", USB_HDDCHECK_REMOVE_WRAPPER_VA, 0xFFFFFFFF, 14, 5, 1),
        ):
            remote.write_memory(scratch_sram_boot, bytes(4))
            remote.write_memory(scratch_cb, bytes(4))
            remote.write_memory(scratch_send, bytes(20))
            remote.write_memory(0x0A6825E4, struct.pack("<I", sys_st))
            remote.write_memory(0x0A6825EC, struct.pack("<I", sys_obj))
            seed_registers(remote, pc=entry_va, arguments={4: 3})
            _stop, eregs = run_with_hooks(remote, _PersistentV6Hooks({}), label)
            require_registers_preserved(eregs, special=False, scenario=label)
            assert eregs[0] == expect_ret
            s_cnt, s_task, s_tmo, s_msg_type, s_msg_tid = struct.unpack(
                "<5I", remote.read_memory(scratch_send, 20)
            )
            assert s_cnt == expect_send
            if expect_send:
                assert struct.unpack("<I", remote.read_memory(scratch_sram_boot, 4))[0] == 0x544F4F42
                assert struct.unpack("<I", remote.read_memory(scratch_cb, 4))[0] == 1
                assert (s_task, s_tmo, s_msg_type, s_msg_tid) == (
                    0xCAFE1234,
                    5000,
                    0x64,
                    0xCAFE1234,
                )
                assert struct.unpack("<I", remote.read_memory(0x0A6825EC, 4))[0] == 0
                seed_registers(remote, pc=USB_EJECT_REBOOT_WRAPPER_VA, arguments={4: 3})
                run_with_hooks(remote, _PersistentV6Hooks({}), f"{label}_second_noop")
                assert struct.unpack("<I", remote.read_memory(scratch_send, 4))[0] == 1

        report = {
            "cold_boot_no_usb": {
                "active_base": hex32(active_base),
                "active_event": hex32(active_event),
                "active_callback": hex32(active_cb),
                "active_generation": active_gen,
                "registered_can_ids": [f"0x{x:03x}" for x in reg_ids],
                "usb_file_open_calls": 0,
                "ram_cursor_cleared": True,
                "custom_strings_bound": len(compiled.str_binds),
                "ram_patches_applied": len(compiled.ram_patches),
            },
            "hmi_slots_decoded": {
                str(k): {"route_state": v[0], "value": v[1]} for k, v in hmi_slots.items()
            },
            "graph_slots_decoded": {str(k): v for k, v in graph_values.items()},
            "dial_digital_fmt_hook": dial_fmt_results,
            "usb_mfdc_hot_reload_verified": True,
            "usb_pld_auto_trigger_verified": True,
            "usb_pld_dotfile_filter": dotfile_results,
            "error_branches_verified": [
                "guard_bad_magic",
                "err_mfd1_cache_fail_single_shot",
                "err_malloc_fail",
                "err_mfdm_cache_fail_frees_buf",
                "err_prepare_fail_frees_buf",
            ],
        }
    return report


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


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(
        description="Build and QEMU-verify the Stage 1 persistent X2J92044 APP.BIN bundle."
    )
    p.add_argument(
        "--config-toml",
        type=Path,
        default=DEFAULT_CUSTOM_TOML,
        help="Declarative TOML config to bake as cold-boot default",
    )
    p.add_argument("--verify-qemu", action="store_true", help="Run full live QEMU SH-4 verification")
    p.add_argument("--qemu", default="qemu-system-sh4")
    p.add_argument(
        "--emit-pld-tree",
        type=Path,
        help="Write PLD tree (MMAIN001.DAT + ZZPROG/X2J/APP/APP0001)",
    )
    p.add_argument(
        "--emit-usb-config",
        type=Path,
        help="Write standalone USB hot-reload MFD/config.bin into directory",
    )
    p.add_argument("--emit-app", type=Path, help="Write standalone APP.BIN file")
    args = p.parse_args(argv)

    app_bytes, meta = compose_persistent_app(config_toml_path=args.config_toml)
    out: dict[str, Any] = {"bundle": meta}

    if args.verify_qemu:
        out["qemu_verification"] = verify_persistent_bundle_in_qemu(
            app_bytes, config_toml_path=args.config_toml, qemu_executable=args.qemu
        )

    if args.emit_pld_tree is not None:
        out["emitted_pld_tree"] = {
            "path": str(args.emit_pld_tree),
            "files": emit_pld_tree(args.emit_pld_tree, app_bytes),
        }

    if args.emit_usb_config is not None:
        compiled = compile_mfd_config_toml(args.config_toml)
        cfg_file = args.emit_usb_config / "MFD" / "config.bin"
        cfg_file.parent.mkdir(parents=True, exist_ok=True)
        cfg_file.write_bytes(compiled.binary)
        out["emitted_usb_config"] = {
            "path": str(cfg_file),
            "size_bytes": len(compiled.binary),
            "sha256": sha256_bytes(compiled.binary),
        }

    if args.emit_app is not None:
        args.emit_app.parent.mkdir(parents=True, exist_ok=True)
        args.emit_app.write_bytes(app_bytes)
        out["emitted_app"] = str(args.emit_app)

    print(json.dumps(out, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
