"""Shared QEMU SH-4 harness and constants for Phase C (Accel Timer + MLVLG) tests."""

from __future__ import annotations

from dataclasses import dataclass
import shutil
import struct
from typing import TYPE_CHECKING
import zlib

import pytest

from tools.app_mfd_phase_c import (
    DEFAULT_PHASE_C_BIN,
    MLG_CAN_IDS,
    PHASE_C_ABI_VERSION,
    PHASE_C_BUF_A_VA,
    PHASE_C_BUF_B_VA,
    PHASE_C_MLG_HDR_VA,
    PHASE_C_STATE_VA,
    PHASE_C_VA,
    build_mlg_header_blob,
    load_phase_c_blob,
    parse_mfd_log_header,
)
from tools.qemu_sh4_execution import (
    REGISTER_PC,
    REGISTER_SR,
    RETURN_SENTINEL,
    SPECIAL_SEEDS,
    AbiHooks,
    install_hooks,
    require_registers_preserved,
    run_with_hooks,
    seed_registers,
    u32,
)

if TYPE_CHECKING:
    from collections.abc import Callable

    from tools.qemu_sh4_execution import GdbRemote

    _HookFn = Callable[[GdbRemote, list[int]], int]

CONTROL_BASE_TEST = 0x0EC87000
MFS1_VA = CONTROL_BASE_TEST + 0x50  # exact stage-1 layout: MFS1 = CONTROL + 0x50
REG_IDS_VA = (
    CONTROL_BASE_TEST + 0xB0
)  # exact stage-1 layout: reg_ids = CONTROL + 0xB0 (MFS1 + 0x60)
MAILBOXES_VA = (
    CONTROL_BASE_TEST + 0x690
)  # exact stage-1 layout: mailboxes = CONTROL + 0x690

LAPLOG_SW_VA = 0x0A171C40
NISMO_MODE_VA = 0x0A171C44
HDLMFD_TBL_VA = 0x0EC46C84
HDLMFD_CURR_VA = 0x0EC45CB4
LAP_REC_VA = 0x0EC44B6C
HMI_LAPLOG_VA = 0x0A171BEE
INPUT_VAL_VA = 0x0A1709E0
V6_RT_BASE_VA = 0x0ECCD630
HEAP_BUF_VA = 0x0ECCE000
HDLMFD_FILE_TASK_PTR_VA = 0x0CBFEB08

HOOK_L1_VA = 0x091EFBA8
HOOK_L2_VA = 0x091F00A0
HOOK_FW_MSGID_VA = 0x09F0CCD4
HOOK_FW_VA = 0x09F0CCD8
HOOK_SOPEN_VA = 0x09EFD214
HOOK_C27_VA = 0x091F00A8
USB_CDC_STATE_VA = 0x09F83E40
USB_CDC_START_VA = 0x084EF81C
SPD_X_VA = 0x091F59E4
SPD_A_VA = 0x091F59F6
SPD_W_VA = 0x091F5A26
CUR_SCENE_VA = 0x0A171788
ECU_CTRL_HDR_VA = 0x0A0CEC00
ECU_CTRL_CMD_STUB_VA = 0x0C700300
DEV4_READY_VA = 0x0A170CE8
CRC32_VA = 0x0905D4E0
ECU_CTRL_RESTORE_STUB_VA = 0x0A010080

STK_PF_BTN_VA = 0x091E22C4
STK_L1_VA = 0x091FB590
STK_L2_VA = 0x091FB5E8
STK_FW_VA = 0x09216874
STK_C27_VA = 0x091FC338
STK_PNUM_VA = 0x091E7754
STK_SYS_OTH_OPEN_VA = 0x08B03194
STK_SYS_OTH_SEL_VA = 0x08B03430
STK_SYS_OTH_FOC_VA = 0x08B034C4
STK_SYS_OTH_BACK_VA = 0x08B034F0
HMS_GETSCR_VA = 0x08AAAA18
HMS_SETBRC_VA = 0x08B0E898
HMI_BEEP_VA = 0x08A83BA8

CACHE_SYNC_VA = 0x092E2E40
OSM_SEND_VA = 0x08209D74
POSIX_OPEN_VA = 0x0933F560
POSIX_UNLINK_VA = 0x0933F820
POSIX_CLOSE_VA = 0x0933F940
POSIX_READ_VA = 0x0933FA40
POSIX_WRITE_VA = 0x0933FAA0
POSIX_MKDIR_VA = 0x09354F80

# HMS / GDI hooks for Footer Menu & L1/L2 rendering tests
HMS_GCHILD_VA = 0x08A9A618
HMS_INVAL_VA = 0x08A9A59C
HMS_GPROP_VA = 0x08A9BA9C
GET_LAP_STATE_VA = 0x091E8228
HMS_SETSEL_VA = 0x08ABC3E8
HMS_DELALL_VA = 0x08AC7614
HMS_INSERT_VA = 0x08A85C60
HMS_SETCHK_VA = 0x08AC7CE8
HMS_SCNT1_VA = 0x08ABD1AC
HMS_SCNT2_VA = 0x08B114A4
HMS_GETSEL_VA = 0x08AC7724
HMS_GETUID_VA = 0x08AC8C30
HMS_ADDROW_VA = 0x08AC72E8
HMS_NEWM_VA = 0x08ACB8B0
HMS_STRNEW_VA = 0x08ADC248
HMS_GETLBL_VA = 0x08ACC974
HMS_SETTXT_VA = 0x08AE2500
HMS_STRDEL_VA = 0x08ADC478
HMS_SETM_VA = 0x08AC9914
HMS_GETM_VA = 0x08AC9A3C
HMS_DELM_VA = 0x08ACB910
HMS_SETUID_VA = 0x08AC7AB4
HMS_GFOC_VA = 0x08A99680
HMS_FPOS_VA = 0x08ABED84
HMS_FIDX_VA = 0x08ABEF9C
HMS_SHNT_VA = 0x08B154A8
GET_LAPLOG_VA = 0x091E9148
SET_LAPLOG_VA = 0x091E9134
SAVE_MTRINFO_VA = 0x091E6FD4

GDI_SCTX_VA = 0x091F9C08
GDI_RCTX_VA = 0x091F9C68
GDI_ISEN_VA = 0x080056EC
GDI_ENBL_VA = 0x080075E4
GDI_DSBL_VA = 0x08007938
GDI_SCOL_VA = 0x091F9E3C
GDI_RECT_VA = 0x08014BDC
GDI_DIMG_VA = 0x091F9CE0
GDI_SFNT_VA = 0x0800A090
GDI_SFSZ_VA = 0x0800A0EC
GDI_DTXT_VA = 0x091F9EC4

ALL_HOOK_VAS = (
    CACHE_SYNC_VA,
    OSM_SEND_VA,
    POSIX_MKDIR_VA,
    POSIX_OPEN_VA,
    POSIX_UNLINK_VA,
    POSIX_CLOSE_VA,
    POSIX_READ_VA,
    POSIX_WRITE_VA,
    GET_LAPLOG_VA,
    SET_LAPLOG_VA,
    SAVE_MTRINFO_VA,
    STK_PF_BTN_VA,
    STK_L1_VA,
    STK_L2_VA,
    STK_FW_VA,
    STK_C27_VA,
    STK_PNUM_VA,
    STK_SYS_OTH_OPEN_VA,
    STK_SYS_OTH_SEL_VA,
    STK_SYS_OTH_FOC_VA,
    STK_SYS_OTH_BACK_VA,
    HMS_GETSCR_VA,
    HMS_SETBRC_VA,
    HMI_BEEP_VA,
    USB_CDC_START_VA,
    HMS_GCHILD_VA,
    HMS_INVAL_VA,
    HMS_GPROP_VA,
    GET_LAP_STATE_VA,
    HMS_SETSEL_VA,
    HMS_DELALL_VA,
    HMS_INSERT_VA,
    HMS_SETCHK_VA,
    HMS_SCNT1_VA,
    HMS_SCNT2_VA,
    HMS_GETSEL_VA,
    HMS_GETUID_VA,
    HMS_ADDROW_VA,
    HMS_NEWM_VA,
    HMS_STRNEW_VA,
    HMS_GETLBL_VA,
    HMS_SETTXT_VA,
    HMS_STRDEL_VA,
    HMS_SETM_VA,
    HMS_GETM_VA,
    HMS_DELM_VA,
    CRC32_VA,
    ECU_CTRL_CMD_STUB_VA,
    ECU_CTRL_RESTORE_STUB_VA,
    HMS_SETUID_VA,
    HMS_GFOC_VA,
    HMS_FPOS_VA,
    HMS_FIDX_VA,
    HMS_SHNT_VA,
    GDI_SCTX_VA,
    GDI_RCTX_VA,
    GDI_ISEN_VA,
    GDI_ENBL_VA,
    GDI_DSBL_VA,
    GDI_SCOL_VA,
    GDI_RECT_VA,
    GDI_DIMG_VA,
    GDI_SFNT_VA,
    GDI_SFSZ_VA,
    GDI_DTXT_VA,
)


def require_qemu() -> str:
    qemu_bin = shutil.which("qemu-system-sh4")
    if qemu_bin is None:
        pytest.skip("qemu-system-sh4 not installed")
    if not DEFAULT_PHASE_C_BIN.exists():
        pytest.skip(f"{DEFAULT_PHASE_C_BIN} not built")
    return qemu_bin


@dataclass
class OpenFd:
    path: str
    writable: bool
    pos: int = 0


class PhaseCHooks(AbiHooks):
    """Virtual 08IT runtime hooks for Phase C QEMU execution."""

    def __init__(self) -> None:
        super().__init__({})
        self.files: dict[str, bytearray] = {}
        self.open_fds: dict[int, OpenFd] = {}
        self.next_fd = 10
        self.osm_queue: list[tuple[int, bytes]] = []
        self.mkdir_calls: list[str] = []
        self.unlink_calls: list[str] = []
        self.stock_passthrough: list[str] = []
        self.drawn_texts: list[str] = []
        self.drawn_imgs: list[int] = []
        self.drawn_colors: list[tuple[int, int]] = []
        self.menu_items: list[tuple[int, int]] = []
        self.menu_checks: dict[int, int] = {}
        self.menu_sel = 0
        self.fail_osm_send = False
        self.usb_cdc_calls: list[int] = []
        self.sys_hint_sids: list[int] = []
        self.sys_focus_row: int = 0
        self.created_mitems: list[int] = []
        self.next_temp_mitem: int = 0x0E770001
        self.attached_mitems: list[tuple[int, int]] = []
        self.live_menu_items: dict[int, int] = {}
        self.next_live_mitem: int = 0x0E790000
        self.mitem_label_sids: dict[int, int] = {}
        self.freed_objs: list[int] = []
        self.ecu_ctrl_calls: list[tuple[int, int, int]] = []
        self.sopen_pc_va: int = 0
        self.inval_calls: list[int] = []
        self.widget_props: dict[tuple[int, int], int] = {}
        self.lap_state: int = 0
        self.breadcrumbs: list[tuple[int, int]] = []
        self._handlers: dict[int, _HookFn] = self._build_handlers()

    def _build_handlers(self) -> dict[int, _HookFn]:
        def zero(_r: GdbRemote, _regs: list[int]) -> int:
            return 0

        return {
            CACHE_SYNC_VA: zero,
            OSM_SEND_VA: self._h_osm_send,
            POSIX_MKDIR_VA: self._h_mkdir,
            POSIX_OPEN_VA: self._h_open,
            POSIX_READ_VA: self._h_read,
            POSIX_WRITE_VA: self._h_write,
            POSIX_CLOSE_VA: self._h_close,
            POSIX_UNLINK_VA: self._h_unlink,
            GET_LAPLOG_VA: lambda r, _regs: struct.unpack(
                "<I", r.read_memory(LAPLOG_SW_VA, 4)
            )[0],
            SET_LAPLOG_VA: self._h_set_laplog,
            SAVE_MTRINFO_VA: self._h_save_mtrinfo,
            STK_PF_BTN_VA: lambda _r, regs: self._pt(f"pf_btn:{regs[5]}"),
            STK_SYS_OTH_BACK_VA: lambda _r, _regs: self._pt("sys_oth_back"),
            HMS_GETSCR_VA: lambda _r, _regs: 0x0E660000,
            HMS_SETBRC_VA: self._h_setbrc,
            HMI_BEEP_VA: self._h_beep,
            STK_L1_VA: lambda _r, _regs: self._pt("l1_cid25"),
            STK_L2_VA: lambda _r, _regs: self._pt("l2_cid25"),
            STK_FW_VA: lambda _r, _regs: self._pt("file_write"),
            STK_C27_VA: lambda _r, _regs: self._pt("l2_cid27"),
            HMS_GCHILD_VA: lambda _r, _regs: 0x0E123400,
            HMS_INVAL_VA: self._h_inval,
            HMS_SETSEL_VA: zero,
            HMS_DELALL_VA: self._h_delall,
            HMS_SCNT1_VA: zero,
            HMS_SCNT2_VA: zero,
            HMS_GPROP_VA: lambda _r, regs: self.widget_props.get((regs[4], regs[5]), 0),
            GET_LAP_STATE_VA: lambda _r, _regs: self.lap_state,
            HMS_INSERT_VA: self._h_insert,
            HMS_SETCHK_VA: self._h_setchk,
            HMS_GETSEL_VA: lambda _r, _regs: self.menu_sel,
            HMS_GETUID_VA: self._h_getuid,
            CRC32_VA: self._h_crc32,
            ECU_CTRL_CMD_STUB_VA: self._h_ecu_ctrl,
            GDI_SCOL_VA: self._h_gdi_scol,
            GDI_SCTX_VA: self._h_gdi_sctx,
            GDI_ISEN_VA: zero,
            GDI_ENBL_VA: zero,
            GDI_DSBL_VA: zero,
            STK_PNUM_VA: lambda _r, regs: self._pt(
                f"pnum:{regs[4]:#x},{regs[5]},{regs[6]}"
            ),
            USB_CDC_START_VA: self._h_usb_cdc,
            STK_SYS_OTH_OPEN_VA: self._h_sys_oth_open,
            STK_SYS_OTH_SEL_VA: self._h_sys_oth_sel,
            STK_SYS_OTH_FOC_VA: lambda _r, _regs: self._pt("sys_oth_foc"),
            HMS_ADDROW_VA: self._h_addrow,
            HMS_NEWM_VA: self._h_newm,
            HMS_STRNEW_VA: lambda _r, regs: 0x0E880000 | (regs[4] & 0xFFFF),
            HMS_GETLBL_VA: lambda _r, regs: regs[4] + 0x100,
            HMS_SETTXT_VA: self._h_settxt,
            HMS_STRDEL_VA: self._h_strdel,
            HMS_DELM_VA: self._h_delm,
            HMS_SETM_VA: self._h_setm,
            HMS_GETM_VA: lambda _r, regs: self.live_menu_items.get(regs[5], 0),
            ECU_CTRL_RESTORE_STUB_VA: self._h_ecu_restore,
            HMS_SETUID_VA: self._h_setuid,
            HMS_GFOC_VA: lambda _r, _regs: 0x0E990001,
            HMS_FPOS_VA: lambda _r, _regs: self.sys_focus_row,
            HMS_FIDX_VA: lambda _r, regs: regs[5],
            HMS_SHNT_VA: self._h_shnt,
            GDI_RCTX_VA: zero,
            GDI_RECT_VA: zero,
            GDI_SFNT_VA: zero,
            GDI_SFSZ_VA: zero,
            GDI_DIMG_VA: self._h_gdi_dimg,
            GDI_DTXT_VA: self._h_gdi_dtxt,
        }

    def read_cstr(self, remote: GdbRemote, va: int, max_len: int = 128) -> str:
        raw = remote.read_memory(va, max_len)
        return raw.split(b"\x00", 1)[0].decode("ascii", "replace")

    def _pt(self, tag: str) -> int:
        self.stock_passthrough.append(tag)
        return 0

    def _h_osm_send(self, remote: GdbRemote, regs: list[int]) -> int:
        if self.fail_osm_send:
            return 0xFFFFFFFF
        self.osm_queue.append((regs[4], remote.read_memory(regs[5], 32)))
        return 0

    def _h_mkdir(self, remote: GdbRemote, regs: list[int]) -> int:
        self.mkdir_calls.append(self.read_cstr(remote, regs[4], 64))
        return 0

    def _h_open(self, remote: GdbRemote, regs: list[int]) -> int:
        path = self.read_cstr(remote, regs[4], 96)
        flags = regs[5]
        if flags == 0:
            if path not in self.files:
                return 0xFFFFFFFF
            fd = self.next_fd
            self.next_fd += 1
            self.open_fds[fd] = OpenFd(path, writable=False)
            return fd
        self.files[path] = bytearray()
        fd = self.next_fd
        self.next_fd += 1
        self.open_fds[fd] = OpenFd(path, writable=True)
        return fd

    def _h_read(self, remote: GdbRemote, regs: list[int]) -> int:
        fd, buf_va, length = regs[4], regs[5], regs[6]
        entry = self.open_fds.get(fd)
        if entry is None:
            return 0xFFFFFFFF
        data = self.files[entry.path]
        chunk = bytes(data[entry.pos : entry.pos + length])
        if chunk:
            remote.write_memory(buf_va, chunk)
            entry.pos += len(chunk)
        return len(chunk)

    def _h_write(self, remote: GdbRemote, regs: list[int]) -> int:
        fd, buf_va, length = regs[4], regs[5], regs[6]
        entry = self.open_fds.get(fd)
        if entry is None or not entry.writable:
            return 0xFFFFFFFF
        self.files[entry.path].extend(remote.read_memory(buf_va, length))
        return length

    def _h_close(self, _remote: GdbRemote, regs: list[int]) -> int:
        self.open_fds.pop(regs[4], None)
        return 0

    def _h_unlink(self, remote: GdbRemote, regs: list[int]) -> int:
        path = self.read_cstr(remote, regs[4], 96)
        self.unlink_calls.append(path)
        if path in self.files:
            del self.files[path]
            return 0
        return 0xFFFFFFFF

    def _h_set_laplog(self, remote: GdbRemote, regs: list[int]) -> int:
        remote.write_memory(LAPLOG_SW_VA, struct.pack("<I", regs[4]))
        return 0

    def _h_save_mtrinfo(self, _remote: GdbRemote, _regs: list[int]) -> int:
        return 0

    def _h_setbrc(self, _remote: GdbRemote, regs: list[int]) -> int:
        self.breadcrumbs.append((regs[5] & 0xFFFF, regs[6] & 0xFFFF))
        return 0

    def _h_beep(self, _remote: GdbRemote, _regs: list[int]) -> int:
        return 0

    def _h_inval(self, _remote: GdbRemote, regs: list[int]) -> int:
        self.inval_calls.append(regs[4])
        return 0

    def _h_delall(self, _remote: GdbRemote, _regs: list[int]) -> int:
        self.menu_items.clear()
        self.live_menu_items.clear()
        return 0

    def _h_insert(self, remote: GdbRemote, regs: list[int]) -> int:
        arr_va, cnt = regs[5], regs[6]
        for i in range(cnt):
            uid, _tpl, sid = struct.unpack(
                "<III", remote.read_memory(arr_va + i * 20, 12)
            )
            self.menu_items.append((uid, sid))
        return 1

    def _h_setchk(self, _remote: GdbRemote, regs: list[int]) -> int:
        self.menu_checks[regs[5]] = regs[6]
        return 0

    def _h_getuid(self, _remote: GdbRemote, regs: list[int]) -> int:
        row = regs[5]
        return (
            self.menu_items[row][0] if 0 <= row < len(self.menu_items) else 0xFFFFFFFF
        )

    def _h_crc32(self, remote: GdbRemote, regs: list[int]) -> int:
        data = remote.read_memory(regs[5], regs[6])
        return zlib.crc32(data, regs[4]) & 0xFFFFFFFF

    def _h_ecu_ctrl(self, _remote: GdbRemote, regs: list[int]) -> int:
        self.ecu_ctrl_calls.append((regs[4], regs[5], regs[6]))
        return regs[5] & 1

    def _h_gdi_scol(self, _remote: GdbRemote, regs: list[int]) -> int:
        self.drawn_colors.append((regs[5], regs[6]))
        return 0

    def _h_gdi_sctx(self, remote: GdbRemote, regs: list[int]) -> int:
        # Stock 0x091F9C08 writes 100 bytes (25 u32s) into ctx_save @ r5!
        remote.write_memory(regs[5], b"\x5a" * 100)
        return 0

    def _h_usb_cdc(self, remote: GdbRemote, regs: list[int]) -> int:
        mode = regs[4]
        self.usb_cdc_calls.append(mode)
        if mode == 2:
            remote.write_memory(USB_CDC_STATE_VA, struct.pack("<I", 2))
        return 0

    def _h_sys_oth_open(self, _remote: GdbRemote, regs: list[int]) -> int:
        self.stock_passthrough.append("sys_oth_open")
        if regs[5] in (4, 8):
            self.menu_items = [(0x00, 0x2B0E), (0x03, 0x128D)]
        return 0

    def _h_sys_oth_sel(self, _remote: GdbRemote, _regs: list[int]) -> int:
        self.stock_passthrough.append("sys_oth_sel")
        return 0

    def _h_addrow(self, _remote: GdbRemote, regs: list[int]) -> int:
        for _ in range(regs[5]):
            self.menu_items.append((0, 0))
        return len(self.menu_items) - 1

    def _h_newm(self, _remote: GdbRemote, regs: list[int]) -> int:
        self.created_mitems.append(regs[4])
        mitem_h = self.next_temp_mitem
        self.next_temp_mitem += 1
        return mitem_h

    def _h_settxt(self, _remote: GdbRemote, regs: list[int]) -> int:
        lbl_handle, str_handle = regs[4], regs[5]
        assert lbl_handle not in self.freed_objs, (
            f"UAF: setText called on freed label 0x{lbl_handle:08x}!"
        )
        self.mitem_label_sids[lbl_handle - 0x100] = str_handle & 0xFFFF
        return 0

    def _h_strdel(self, _remote: GdbRemote, regs: list[int]) -> int:
        self.freed_objs.append(regs[4])
        return 0

    def _h_delm(self, _remote: GdbRemote, regs: list[int]) -> int:
        mitem_h = regs[4]
        self.freed_objs.append(mitem_h)
        self.freed_objs.append(mitem_h + 0x100)
        return 0

    def _h_setm(self, _remote: GdbRemote, regs: list[int]) -> int:
        row_idx, temp_mitem = regs[5], regs[6]
        self.attached_mitems.append((row_idx, temp_mitem))
        live_mitem = self.next_live_mitem
        self.next_live_mitem += 1
        self.live_menu_items[row_idx] = live_mitem
        if temp_mitem in self.mitem_label_sids:
            self.mitem_label_sids[live_mitem] = self.mitem_label_sids[temp_mitem]
        return 0

    def _h_ecu_restore(self, remote: GdbRemote, _regs: list[int]) -> int:
        if self.sopen_pc_va:
            remote.write_memory(HOOK_SOPEN_VA, struct.pack("<I", self.sopen_pc_va))
        return 0

    def _h_setuid(self, _remote: GdbRemote, regs: list[int]) -> int:
        idx, uid = regs[5], regs[6]
        if 0 <= idx < len(self.menu_items):
            _old_uid, sid = self.menu_items[idx]
            self.menu_items[idx] = (uid, sid)
        return 0

    def _h_shnt(self, _remote: GdbRemote, regs: list[int]) -> int:
        self.sys_hint_sids.append(regs[4])
        return 0

    def _h_gdi_dimg(self, _remote: GdbRemote, regs: list[int]) -> int:
        self.drawn_imgs.append(regs[7])
        return 0

    def _h_gdi_dtxt(self, remote: GdbRemote, regs: list[int]) -> int:
        str_va = struct.unpack("<I", remote.read_memory(regs[15] + 8, 4))[0]
        self.drawn_texts.append(self.read_cstr(remote, str_va, 64))
        return 0

    def dispatch(self, remote: GdbRemote, registers: list[int]) -> None:
        pc = registers[REGISTER_PC]
        handler = self._handlers.get(pc)
        if handler is None:
            raise AssertionError(f"Unexpected hook PC 0x{pc:08x}")
        val = handler(remote, registers)
        self.finish_dispatch(remote, registers, val, {"pc": f"0x{pc:08x}"})


def setup_qemu_phase_c(remote: GdbRemote, _hooks: PhaseCHooks) -> dict[str, int]:
    blob = load_phase_c_blob()
    mlg_hdr = build_mlg_header_blob()
    remote.write_memory(PHASE_C_VA, blob)
    remote.write_memory(PHASE_C_MLG_HDR_VA, mlg_hdr)
    remote.write_memory(PHASE_C_STATE_VA, bytes(0x1000))
    remote.write_memory(PHASE_C_BUF_A_VA, bytes(0x100))
    remote.write_memory(PHASE_C_BUF_B_VA, bytes(0x100))
    remote.write_memory(CONTROL_BASE_TEST, bytes(0x100))
    remote.write_memory(CONTROL_BASE_TEST + 0x4C, struct.pack("<I", len(MLG_CAN_IDS)))
    remote.write_memory(MFS1_VA, struct.pack("<I", 0x3153464D))  # "MFS1"
    remote.write_memory(MFS1_VA + 0x4C, struct.pack("<I", MAILBOXES_VA))
    remote.write_memory(REG_IDS_VA, struct.pack(f"<{len(MLG_CAN_IDS)}H", *MLG_CAN_IDS))
    remote.write_memory(MAILBOXES_VA, bytes(len(MLG_CAN_IDS) * 40))
    remote.write_memory(HOOK_L1_VA, struct.pack("<I", STK_L1_VA))
    remote.write_memory(HOOK_L2_VA, struct.pack("<I", STK_L2_VA))
    remote.write_memory(HOOK_FW_MSGID_VA, struct.pack("<I", 0x000011D2))
    remote.write_memory(HOOK_FW_VA, struct.pack("<I", STK_FW_VA))
    remote.write_memory(HOOK_C27_VA, struct.pack("<I", STK_C27_VA))
    remote.write_memory(DEV4_READY_VA, struct.pack("<I", 1))
    remote.write_memory(
        ECU_CTRL_HDR_VA,
        struct.pack(
            "<8I", 0x43554345, PHASE_C_ABI_VERSION, 0, 0, 0, ECU_CTRL_CMD_STUB_VA, 0, 0
        ),
    )
    remote.write_memory(SPD_X_VA, struct.pack("<H", 0x751F))
    remote.write_memory(SPD_A_VA, struct.pack("<H", 0xE124))
    remote.write_memory(SPD_W_VA, struct.pack("<H", 0x008C))
    remote.write_memory(CUR_SCENE_VA, struct.pack("<i", 1))
    remote.write_memory(0x09990EF0, struct.pack("<I", 0x00001234))
    remote.write_memory(V6_RT_BASE_VA + 0x10, struct.pack("<I", HEAP_BUF_VA))
    remote.write_memory(HEAP_BUF_VA + 0x5384, struct.pack("<I", 0))
    remote.write_memory(LAPLOG_SW_VA, struct.pack("<I", 0))
    remote.write_memory(NISMO_MODE_VA, struct.pack("<I", 0))
    remote.write_memory(HDLMFD_FILE_TASK_PTR_VA, struct.pack("<I", 0x00000042))
    remote.write_memory(0x0A176710, struct.pack("<I", 0x00000001))
    remote.write_memory(HDLMFD_TBL_VA, bytes(0x40))
    remote.write_memory(LAP_REC_VA, struct.pack("<H", 0))
    remote.write_memory(HDLMFD_CURR_VA + 0xF74, struct.pack("<H", 0))
    for idx in (8, 16, 20, 21):
        remote.write_memory(INPUT_VAL_VA + idx * 12, struct.pack("<III", 0, 0, 0))
    remote.write_memory(HDLMFD_CURR_VA + 0x0E, struct.pack("<h", 0))
    install_hooks(remote)
    remote.insert_breakpoint(RETURN_SENTINEL)
    remote.write_memory(RETURN_SENTINEL, b"\x09\x00\x09\x00")
    for va in ALL_HOOK_VAS:
        remote.insert_breakpoint(va)
        remote.write_memory(va, b"\x09\x00\x09\x00")
    remote.write_register(REGISTER_SR, SPECIAL_SEEDS[REGISTER_SR])
    hdr = parse_mfd_log_header(blob)
    return {
        "install": hdr["install_va"],
        "restore": hdr["restore_va"],
        "tick": hdr["tick_va"],
        "ctrl": hdr["ctrl_va"],
    }


def dispatch_file_msg(remote: GdbRemote, hooks: PhaseCHooks, msg: bytes) -> None:
    """Dispatch msg via live *(u32*)0x09F0CCD8 (real firmware path, catches C11!)."""
    msg_va = 0x0F010000
    remote.write_memory(msg_va, msg)
    live_fn = struct.unpack("<I", remote.read_memory(HOOK_FW_VA, 4))[0]
    call_sh4(remote, hooks, live_fn, (msg_va,))


def drain_file_queue(remote: GdbRemote, hooks: PhaseCHooks) -> int:
    n = 0
    while hooks.osm_queue:
        task_id, msg = hooks.osm_queue.pop(0)
        assert task_id == 0x42
        assert struct.unpack_from("<H", msg, 8)[0] == 0x11D2
        dispatch_file_msg(remote, hooks, msg)
        n += 1
    return n


def call_sh4(
    remote: GdbRemote,
    hooks: PhaseCHooks,
    entry_va: int,
    args: tuple[int, ...] = (),
    *,
    check_preserved: bool = True,
) -> int:
    seed_registers(
        remote,
        pc=entry_va,
        arguments={4 + i: v for i, v in enumerate(args)},
    )
    _stop, after = run_with_hooks(remote, hooks, f"phase_c_0x{entry_va:08x}")
    if check_preserved:
        require_registers_preserved(
            after, special=False, scenario=f"phase_c_0x{entry_va:08x}"
        )
    return u32(after[0])


def write_can_mailbox(
    remote: GdbRemote, mb_idx: int, payload: bytes, tick: int, gen: int = 1
) -> None:
    assert len(payload) == 8
    mb = MAILBOXES_VA + mb_idx * 40
    slot = mb + (gen & 1) * 16
    remote.write_memory(slot, payload + struct.pack("<II", tick, 8))
    remote.write_memory(mb + 0x20, struct.pack("<I", gen))


def set_usb_ready(
    remote: GdbRemote, ready: bool = True, free_bytes: int = 1_000_000
) -> None:
    if ready:
        remote.write_memory(HDLMFD_TBL_VA + 0x10, struct.pack("<II", 0, free_bytes))
        remote.write_memory(HDLMFD_TBL_VA + 0x18, struct.pack("<I", 2))  # RECOGCOMP
        remote.write_memory(HDLMFD_TBL_VA + 0x20, struct.pack("<I", 0))  # NOERR
        remote.write_memory(HDLMFD_TBL_VA + 0x24, struct.pack("<I", 8))  # USB
    else:
        remote.write_memory(HDLMFD_TBL_VA + 0x18, struct.pack("<I", 0x10))  # NODISC


def build_pcfg_v3(
    seq: int,
    fields: tuple[int, int, int, int],
    *,
    corrupt_crc: bool = False,
) -> bytes:
    accel, usb_auto, ecu_en, auto_usb_ser = fields
    body = struct.pack("<5I", seq, accel, usb_auto, ecu_en, auto_usb_ser)
    crc = zlib.crc32(body) & 0xFFFFFFFF
    if corrupt_crc:
        crc ^= 0xCAFEBABE
    return struct.pack("<3I", 0x33464350, 3, crc) + body
