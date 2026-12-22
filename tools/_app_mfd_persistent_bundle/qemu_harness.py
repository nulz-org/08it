"""QEMU SH-4 bundle context extraction, RAM reset, and breakpoint installation."""

from __future__ import annotations

from dataclasses import dataclass
import struct
from typing import TYPE_CHECKING, Any

from tools._app_mfd_persistent_bundle.constants import (
    DIAL_PCT_D_STR_VA,
    DIAL_STARS_STR_VA,
    EMBEDDED_CODE_VA,
    EMBEDDED_MFDC_VA,
    EMBEDDED_MFDM_VA,
    EMBEDDED_TOML_VA,
    OPTION_A_POOL_END_VA,
    STOCK_DIAL_SNPRINTF_VA,
    resolve_bundle_blob_path,
)
from tools.app_carplay_streamer import (
    CARPLAY_STATE_SIZE,
    CARPLAY_STATE_VA,
    CARPLAY_VA,
    DEFAULT_CARPLAY_BIN,
    load_carplay_blob,
    parse_carplay_header,
)
from tools.app_image import AddressMap
from tools.app_localization_option_a_patch import APP_RUNTIME_BASE
from tools.app_mfd_ecu_control import (
    DEFAULT_ECU_CTRL_BIN,
    ECU_CTRL_STATE_SIZE,
    ECU_CTRL_STATE_VA,
    ECU_CTRL_VA,
    load_ecu_control_blob,
)
from tools.app_mfd_monitor import (
    DEFAULT_MFD_MON_BIN,
    MFD_MON_STATE_SIZE,
    MFD_MON_STATE_VA,
    MFD_MON_VA,
    load_mfd_mon_blob,
)
from tools.app_mfd_phase_c import (
    DEFAULT_PHASE_C_BIN,
    PHASE_C_BSS_END_VA,
    PHASE_C_MLG_HDR_VA,
    PHASE_C_STATE_VA,
    PHASE_C_VA,
    build_mlg_header_blob,
    load_phase_c_blob,
)
from tools.app_mfd_toml_compiler import (
    DEFAULT_TOML_COMPILER_BIN,
    load_toml_compiler_blob,
)
from tools.app_mfd_ui import (
    DEFAULT_MFD_UI_BIN,
    MFD_UI_STATE_SIZE,
    MFD_UI_STATE_VA,
    MFD_UI_VA,
    load_mfd_ui_blob,
)
from tools.mfd_config import (
    ACTIVE_RESOURCES_BASE_VA,
    ACTIVE_SCALES_BASE_VA,
    UI_STRING_TABLE_VA,
)
from tools.qemu_sh4_execution import (
    CONTROL_BASE,
    MODULE_BASE,
    RETURN_SENTINEL,
    STAGE0_BASE,
    STAGE0_STOCK_INIT,
    GdbRemote,
    install_hooks,
)

if TYPE_CHECKING:
    from tools.mfd_config import CompiledMfdConfig

EXT_APP_U32_VAS: tuple[int, ...] = (
    0x091E356C,
    0x091E434C,
    0x091E5848,
    0x091E5A58,
    0x091E5A94,
    0x091E5B54,
    0x091E5BD4,
    0x091E6F84,
    0x091E70CC,
    0x091E7DD4,
    0x091E7E4C,
    0x091E2520,
    0x091E2524,
    0x091E22B4,
    0x091E2854,
    0x091E3004,
    0x091E37CC,
    0x091E38BC,
    0x091E70D8,
)

EXT_APP_U16_VAS: tuple[int, ...] = (
    0x091E5B14,
    0x091E7D94,
    0x091E7DF8,
    0x091E24F4,
    0x091E2E7C,
    0x091E2E7E,
    0x091E7086,
    0x091E7088,
    0x091E76DE,
    0x091E76E6,
    0x091E76EC,
)

LIFO_HOOK_VAS: tuple[int, ...] = (
    0x09990D3C,
    0x09990D40,
    0x09990D44,
    0x09A815BC,
    0x09EFD1D8,
    0x09EFD1F0,
    0x08AE4B48,
    0x09EFD544,
    0x091E8138,
    0x09EFD214,
    0x09EFD424,
    0x09EFD1FC,
    0x09EFD9DC,
    0x09EFD9F4,
    0x09EFDA18,
    0x09EFDA30,
    0x09EFDA48,
    0x09EFC82C,
    0x09EFC838,
    0x09EFC844,
    0x098A4E68,
    0x098A4F28,
    0x08338C30,
    0x0914C664,
    0x091E3BF8,
    0x091E3C20,
    0x091E3C28,
    0x098F1294,
    0x098F12A0,
    0x098F12AC,
    0x098F12B8,
    0x098F12C4,
    0x098F12E8,
    0x098F1300,
    0x098F1318,
    0x098F1330,
    0x091EFBA8,
    0x091F00A0,
    0x09F0CCD8,
    0x091F00A8,
    0x091E7CF8,
)

EXTRA_BREAKPOINTS: tuple[int, ...] = (
    0x0933FAA0,
    0x09338280,
    0x092E2560,
    0x092E2780,
    0x092E2AC0,
    0x0936A360,
    0x0936A6A0,
    0x0936C960,
    0x0936C1E0,
    0x092E6800,
    0x092E65E0,
    0x0936F160,
    0x0936F1E0,
    0x080B66CC,
    0x080B6808,
    0x080B6950,
    0x080B6A4C,
    0x080B72C0,
    0x080B72E0,
    0x080B7340,
    0x080B735C,
    0x08022308,
    0x080223AC,
    0x0846089C,
    0x084C1B08,
    0x084C1F64,
    0x0936DBC0,
    0x09370340,
    0x08338134,
    0x0914C684,
)

_RESET_STOCK_U32S: tuple[tuple[int, int], ...] = (
    (0x09FE670C, 0),  # ImposeMgr ptr = NULL
    (0x09990D28, 0x091EF5D0),
    (0x09A815BC, 0x08B12FF0),
    (0x09EFD1D8, 0x091E2E04),
    (0x09EFD1F0, 0x091E2E04),
    (0x08AE4B48, 0x08A9C370),
    (0x0BDA0870, 0x01A02711),
    (0x09FE6870, 0),
    (0x09FE6850, 0xFFFFFFFF),
    (0x09EFD544, 0x091E38DC),
    (0x091E8138, 0x091E703C),
    (0x0A171784, 0),
    (0x09EFD424, 0x091E38DC),
    (0x09EFD1FC, 0x091E8144),
    (0x09EFD214, 0x091E314C),
    (0x09EFC82C, 0x091E22C4),
    (0x09EFC838, 0x091E22C4),
    (0x09EFC844, 0x091E22C4),
    (0x098F1294, 0x08B03194),
    (0x098F12A0, 0x08B03194),
    (0x098F12AC, 0x08B03430),
    (0x098F12B8, 0x08B034C4),
    (0x098F12C4, 0x08B034C4),
    (0x098F1300, 0x08B034F0),
    (0x098F1318, 0x08B034F0),
    (0x098F1330, 0x08B034F0),
    (0x091F00A8, 0x091FC338),
    (0x091E7CF8, 0x091E7754),
    (0x098A4E68, 0x08A89824),
    (0x098A4F28, 0x08A89C0C),
    (0x091E3BF8, 0x091E6F98),
    (0x091E3C20, 0x091E7E88),
    (0x091E3C28, 0x08A9A59C),
    (0x091EFBA8, 0x091FB590),
    (0x091F00A0, 0x091FB5E8),
    (0x0A171788, 1),
    (0x08338C30, 0x08338134),
    (0x0914C664, 0x0914C684),
    (0x0A170CE8, 1),
)

_RESET_STOCK_U16S: tuple[tuple[int, int], ...] = (
    (0x0A170CE4, 33),
    (0x091F59E4, 0x751F),
    (0x091F59F6, 0xE124),
    (0x091F5A26, 0x008C),
)


@dataclass(frozen=True)
class QemuBundleContext:
    persistent_app: bytes
    compiled: CompiledMfdConfig
    amap: AddressMap
    hmi_base: int
    stage0_bytes: bytes
    emb_bytes: bytes
    mfdm_emb_bytes: bytes
    mfdc_emb_bytes: bytes
    mfd_ui_emb_bytes: bytes
    phase_c_emb_bytes: bytes
    mlg_hdr_emb_bytes: bytes
    ecu_ctrl_emb_bytes: bytes
    mfd_mon_emb_bytes: bytes
    carplay_emb_bytes: bytes
    carplay_hdr: dict[str, Any]
    picker_code_bytes: bytes
    dial_code_bytes: bytes
    stock_scales_bytes: bytes
    stock_res_bytes: bytes
    stock_pkr_bytes: bytes
    stock_pkr_cb_bytes: bytes
    stock_l_tbl_bytes: bytes
    stock_fg_lock_bytes: bytes
    stock_fg_pkr_bytes: bytes
    stock_fw_tbl_bytes: bytes
    stock_title_tbl_bytes: bytes
    stock_ext_u32_vals: dict[int, bytes]
    stock_ext_u16_vals: dict[int, bytes]
    stock_098f12e8: bytes


def extract_qemu_bundle_context(
    persistent_app: bytes, compiled: CompiledMfdConfig
) -> QemuBundleContext:
    amap = AddressMap(APP_RUNTIME_BASE, len(persistent_app))

    def _slice(va: int, size: int) -> bytes:
        off = amap.address_to_offset(va)
        return persistent_app[off : off + size]

    mfdm_emb_off = amap.address_to_offset(EMBEDDED_MFDM_VA)
    mfdm_emb_size = struct.unpack_from("<I", persistent_app, mfdm_emb_off + 8)[0]
    mfdc_emb_off = amap.address_to_offset(EMBEDDED_MFDC_VA)
    toml_len = len(
        load_toml_compiler_blob(
            resolve_bundle_blob_path(
                "DEFAULT_TOML_COMPILER_BIN", DEFAULT_TOML_COMPILER_BIN
            )
        )
    )
    mfdc_emb_end = EMBEDDED_TOML_VA + toml_len
    carplay_emb_bytes = _slice(
        CARPLAY_VA,
        len(
            load_carplay_blob(
                resolve_bundle_blob_path("DEFAULT_CARPLAY_BIN", DEFAULT_CARPLAY_BIN)
            )
        ),
    )

    return QemuBundleContext(
        persistent_app=persistent_app,
        compiled=compiled,
        amap=amap,
        hmi_base=0x0A1709E0,
        stage0_bytes=_slice(STAGE0_BASE, 384),
        emb_bytes=persistent_app[
            amap.address_to_offset(EMBEDDED_CODE_VA) : amap.address_to_offset(
                OPTION_A_POOL_END_VA
            )
        ],
        mfdm_emb_bytes=persistent_app[mfdm_emb_off : mfdm_emb_off + mfdm_emb_size],
        mfdc_emb_bytes=persistent_app[
            mfdc_emb_off : amap.address_to_offset(mfdc_emb_end)
        ],
        mfd_ui_emb_bytes=_slice(
            MFD_UI_VA,
            len(
                load_mfd_ui_blob(
                    resolve_bundle_blob_path("DEFAULT_MFD_UI_BIN", DEFAULT_MFD_UI_BIN)
                )
            ),
        ),
        phase_c_emb_bytes=_slice(
            PHASE_C_VA,
            len(
                load_phase_c_blob(
                    resolve_bundle_blob_path("DEFAULT_PHASE_C_BIN", DEFAULT_PHASE_C_BIN)
                )
            ),
        ),
        mlg_hdr_emb_bytes=_slice(PHASE_C_MLG_HDR_VA, len(build_mlg_header_blob())),
        ecu_ctrl_emb_bytes=_slice(
            ECU_CTRL_VA,
            len(
                load_ecu_control_blob(
                    resolve_bundle_blob_path(
                        "DEFAULT_ECU_CTRL_BIN", DEFAULT_ECU_CTRL_BIN
                    )
                )
            ),
        ),
        mfd_mon_emb_bytes=_slice(
            MFD_MON_VA,
            len(
                load_mfd_mon_blob(
                    resolve_bundle_blob_path("DEFAULT_MFD_MON_BIN", DEFAULT_MFD_MON_BIN)
                )
            ),
        ),
        carplay_emb_bytes=carplay_emb_bytes,
        carplay_hdr=parse_carplay_header(carplay_emb_bytes),
        picker_code_bytes=_slice(0x091E72A8, 0x300),
        dial_code_bytes=_slice(0x091F18F4, 0x2600),
        stock_scales_bytes=_slice(ACTIVE_SCALES_BASE_VA, 33 * 0x24),
        stock_res_bytes=_slice(ACTIVE_RESOURCES_BASE_VA, 10 * 0x30),
        stock_pkr_bytes=_slice(0x0A171790, 0x460),
        stock_pkr_cb_bytes=_slice(0x09EFD9D4, 0x80),
        stock_l_tbl_bytes=_slice(0x09990D3C, 0x10),
        stock_fg_lock_bytes=_slice(0x091E3240, 0x40),
        stock_fg_pkr_bytes=_slice(0x091E42B0, 0x40),
        stock_fw_tbl_bytes=_slice(0x09F0CCCC, 0x20),
        stock_title_tbl_bytes=_slice(0x0A1707E8, 11 * 8),
        stock_ext_u32_vals={va: _slice(va, 4) for va in EXT_APP_U32_VAS},
        stock_ext_u16_vals={va: _slice(va, 2) for va in EXT_APP_U16_VAS},
        stock_098f12e8=_slice(0x098F12E8, 4),
    )


def reset_ram(remote: GdbRemote, ctx: QemuBundleContext) -> None:
    """Restore QEMU SH-4 RAM to a clean cold-boot snapshot of persistent_app."""
    for va, blob in (
        (STAGE0_BASE, ctx.stage0_bytes),
        (EMBEDDED_CODE_VA, ctx.emb_bytes),
        (EMBEDDED_MFDM_VA, ctx.mfdm_emb_bytes),
        (EMBEDDED_MFDC_VA, ctx.mfdc_emb_bytes),
        (MFD_UI_VA, ctx.mfd_ui_emb_bytes),
        (PHASE_C_VA, ctx.phase_c_emb_bytes),
        (PHASE_C_MLG_HDR_VA, ctx.mlg_hdr_emb_bytes),
        (ECU_CTRL_VA, ctx.ecu_ctrl_emb_bytes),
        (MFD_MON_VA, ctx.mfd_mon_emb_bytes),
        (CARPLAY_VA, ctx.carplay_emb_bytes),
    ):
        remote.write_memory(va, blob)

    # Zero all 5 Layer 2 static BSS regions
    for va, sz in (
        (PHASE_C_STATE_VA, PHASE_C_BSS_END_VA - PHASE_C_STATE_VA),
        (MFD_UI_STATE_VA, MFD_UI_STATE_SIZE),
        (ECU_CTRL_STATE_VA, ECU_CTRL_STATE_SIZE),
        (MFD_MON_STATE_VA, MFD_MON_STATE_SIZE),
        (CARPLAY_STATE_VA, CARPLAY_STATE_SIZE),
    ):
        remote.write_memory(va, bytes(sz))

    for va, val_b in ctx.stock_ext_u32_vals.items():
        remote.write_memory(va, val_b)
    for va, val_b in ctx.stock_ext_u16_vals.items():
        remote.write_memory(va, val_b)
    for va, val_u32 in _RESET_STOCK_U32S:
        remote.write_memory(va, struct.pack("<I", val_u32))
    for va, val_u16 in _RESET_STOCK_U16S:
        remote.write_memory(va, struct.pack("<H", val_u16))
    remote.write_memory(0x098F12E8, ctx.stock_098f12e8)

    for va, blob in (
        (0x0A1707E8, ctx.stock_title_tbl_bytes),
        (0x0A171C40, bytes(8)),  # LapLogSw=0, Nismo=0
        (0x0EC46C84, bytes(0x40)),  # HDLMFD_tbl (NO USB)
        (0x091E72A8, ctx.picker_code_bytes),
        (0x091F18F4, ctx.dial_code_bytes),
        (0x09EFD9D4, ctx.stock_pkr_cb_bytes),
        (0x09990D3C, ctx.stock_l_tbl_bytes),
        (0x091E3240, ctx.stock_fg_lock_bytes),
        (0x091E42B0, ctx.stock_fg_pkr_bytes),
        (0x09F0CCCC, ctx.stock_fw_tbl_bytes),
        (0x0C821DFC, bytes(11 * 28)),
        (CONTROL_BASE, bytes(0x1000)),
        (ctx.hmi_base, bytes(33 * 12)),
        (MODULE_BASE, bytes(0x10000)),
        (UI_STRING_TABLE_VA + 0x4589 * 4, bytes((0x48A7 - 0x4589) * 4)),
        (ACTIVE_SCALES_BASE_VA, ctx.stock_scales_bytes),
        (ACTIVE_RESOURCES_BASE_VA, ctx.stock_res_bytes),
        (0x0A171790, ctx.stock_pkr_bytes),
        (0x0A173680, bytes(0x3100)),
    ):
        remote.write_memory(va, blob)


def install_bundle_breakpoints(remote: GdbRemote) -> None:
    """Install ABI and persistent-bundle service breakpoints in QEMU."""
    install_hooks(remote)
    for extra_bp in EXTRA_BREAKPOINTS:
        remote.insert_breakpoint(extra_bp)
        remote.write_memory(extra_bp, b"\x09\x00\x09\x00")
    remote.insert_breakpoint(RETURN_SENTINEL)
    remote.write_memory(RETURN_SENTINEL, b"\x09\x00\x09\x00")
    remote.write_memory(STAGE0_STOCK_INIT, b"\x0b\x00\x00\xe0")
    remote.write_memory(DIAL_STARS_STR_VA, b"***\x00")
    remote.write_memory(DIAL_PCT_D_STR_VA, b"%d\x00\x00")
    remote.insert_breakpoint(STOCK_DIAL_SNPRINTF_VA)
