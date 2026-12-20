"""QEMU SH-4 verification suite for 08IT Phase C (Accel Timer + 44-ch MLVLG v2 Logger)."""

from __future__ import annotations

import math
from pathlib import Path
import shutil
import struct
import sys
from typing import Any
import zlib

import pytest

from tools.app_mfd_phase_c import (
    MLG_CAN_IDS,
    MLG_DATA_BLOCK_SIZE,
    MLG_HEADER_BLOB_SIZE,
    MLG_NUM_FIELDS,
    MLG_RECORD_LENGTH,
    PHASE_C_ABI_VERSION,
    PHASE_C_BUF_A_VA,
    PHASE_C_BUF_B_VA,
    PHASE_C_MAGIC,
    PHASE_C_MLG_HDR_VA,
    PHASE_C_STATE_VA,
    PHASE_C_VA,
    DEFAULT_PHASE_C_BIN,
    build_mlg_header_blob,
    load_phase_c_blob,
    parse_and_validate_mlg,
    parse_mfd_log_header,
)
from tools.qemu_sh4_execution import (
    REGISTER_PC,
    REGISTER_PR,
    REGISTER_SR,
    RETURN_SENTINEL,
    SPECIAL_SEEDS,
    AbiHooks,
    QemuProcess,
    install_hooks,
    require_registers_preserved,
    run_with_hooks,
    seed_registers,
    u32,
)

CONTROL_BASE_TEST = 0x0EC87000
MFS1_VA = CONTROL_BASE_TEST + 0x50       # exact stage-1 layout: MFS1 = CONTROL + 0x50
REG_IDS_VA = CONTROL_BASE_TEST + 0xB0    # exact stage-1 layout: reg_ids = CONTROL + 0xB0 (MFS1 + 0x60)
MAILBOXES_VA = CONTROL_BASE_TEST + 0x690 # exact stage-1 layout: mailboxes = CONTROL + 0x690
STACK_VA = 0x0F03FF00

LAPLOG_SW_VA = 0x0A171C40
NISMO_MODE_VA = 0x0A171C44
HDLMFD_TBL_VA = 0x0EC46C84
HDLMFD_CURR_VA = 0x0EC45CB4
LAP_REC_VA = 0x0EC44B6C
HMI_LAPLOG_VA = 0x0A171BEE
STK_TLOG_VA = 0x0C9E63E8
INPUT_VAL_VA = 0x0A1709E0
V6_RT_BASE_VA = 0x0ECCD630
HEAP_BUF_VA = 0x0ECCE000
HDLMFD_FILE_TASK_PTR_VA = 0x0CBFEB08
UI_STR_TBL_VA = 0x09FE6A60

HOOK_PF_BTN1_VA = 0x09EFC82C
HOOK_PF_BTN2_VA = 0x09EFC838
HOOK_PF_BTN3_VA = 0x09EFC844
HOOK_L1_VA = 0x091EFBA8
HOOK_L2_VA = 0x091F00A0
HOOK_FW_MSGID_VA = 0x09F0CCD4
HOOK_FW_VA = 0x09F0CCD8
HOOK_SOPEN_VA = 0x09EFD214
HOOK_C27_VA = 0x091F00A8
HOOK_PNUM_VA = 0x091E7CF8
HOOK_SYS_OTH_OPEN_VA = 0x098F1294
HOOK_SYS_OTH_REOPEN_VA = 0x098F12A0
HOOK_SYS_OTH_SEL_VA = 0x098F12AC
HOOK_SYS_OTH_FOC_VA = 0x098F12B8
HOOK_SYS_OTH_SCR_VA = 0x098F12C4
HOOK_SYS_OTH_BACK1_VA = 0x098F1300
HOOK_SYS_OTH_BACK2_VA = 0x098F1318
HOOK_SYS_OTH_BACK3_VA = 0x098F1330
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
ECU_PAGE_EN_VA = 0x0A016164
ECU_CTRL_RESTORE_STUB_VA = 0x0A010080

STK_PF_BTN_VA = 0x091E22C4
STK_L1_VA = 0x091FB590
STK_L2_VA = 0x091FB5E8
STK_FW_VA = 0x09216874
STK_SOPEN_VA = 0x091E314C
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
HOOK_PERF_DIV_VA = 0x091E3BF8
HOOK_PERF_RDR_VA = 0x091E3C28
STK_PERF_DIV_VA = 0x091E6F98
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


def _require_qemu() -> str:
    qemu_bin = shutil.which("qemu-system-sh4")
    if qemu_bin is None:
        pytest.skip("qemu-system-sh4 not installed")
    if not DEFAULT_PHASE_C_BIN.exists():
        pytest.skip(f"{DEFAULT_PHASE_C_BIN} not built")
    return qemu_bin


class _PhaseCHooks(AbiHooks):
    """Virtual 08IT runtime hooks for Phase C QEMU execution."""

    def __init__(self) -> None:
        super().__init__({})
        self.files: dict[str, bytearray] = {}
        self.open_fds: dict[int, list[Any]] = {}  # fd -> [path, writable, read_pos]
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
        self.save_mtrinfo_calls = 0
        self.fail_osm_send = False
        self.footer_init_stack_args: tuple[int, int] | None = None
        self.usb_cdc_calls: list[int] = []
        self.sys_sel_passthrough: tuple[int, int, int, int, int] | None = None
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
        self.ecuc_restore_calls: int = 0
        self.sopen_pc_va: int = 0
        self.inval_calls: list[int] = []
        self.widget_props: dict[tuple[int, int], int] = {}
        self.lap_state: int = 0
        self.breadcrumbs: list[tuple[int, int]] = []
        self.beep_count: int = 0

    def read_cstr(self, remote: Any, va: int, max_len: int = 128) -> str:
        raw = remote.read_memory(va, max_len)
        return raw.split(b"\x00", 1)[0].decode("ascii", "replace")

    def _ret(self, remote: Any, registers: list[int], val: int) -> None:
        self.finish_dispatch(remote, registers, val, {"pc": f"0x{registers[REGISTER_PC]:08x}"})

    def dispatch(self, remote: Any, registers: list[int]) -> None:
        pc = registers[REGISTER_PC]
        if pc == CACHE_SYNC_VA:
            self._ret(remote, registers, 0)
            return
        if pc == OSM_SEND_VA:
            if self.fail_osm_send:
                self._ret(remote, registers, 0xFFFFFFFF)
                return
            task_id = registers[4]
            msg_va = registers[5]
            msg_bytes = remote.read_memory(msg_va, 32)
            self.osm_queue.append((task_id, msg_bytes))
            self._ret(remote, registers, 0)
            return
        if pc == POSIX_MKDIR_VA:
            path = self.read_cstr(remote, registers[4], 64)
            self.mkdir_calls.append(path)
            self._ret(remote, registers, 0)
            return
        if pc == POSIX_OPEN_VA:
            path = self.read_cstr(remote, registers[4], 96)
            flags = registers[5]
            if flags == 0:  # O_RDONLY
                if path in self.files:
                    fd = self.next_fd
                    self.next_fd += 1
                    self.open_fds[fd] = [path, False, 0]
                    self._ret(remote, registers, fd)
                else:
                    self._ret(remote, registers, 0xFFFFFFFF)
            else:  # O_CREAT | O_WRONLY | O_TRUNC
                self.files[path] = bytearray()
                fd = self.next_fd
                self.next_fd += 1
                self.open_fds[fd] = [path, True, 0]
                self._ret(remote, registers, fd)
            return
        if pc == POSIX_READ_VA:
            fd = registers[4]
            buf_va = registers[5]
            length = registers[6]
            if fd not in self.open_fds:
                self._ret(remote, registers, 0xFFFFFFFF)
                return
            entry = self.open_fds[fd]
            data = self.files[entry[0]]
            pos = entry[2]
            chunk = bytes(data[pos : pos + length])
            if chunk:
                remote.write_memory(buf_va, chunk)
                entry[2] = pos + len(chunk)
            self._ret(remote, registers, len(chunk))
            return
        if pc == POSIX_WRITE_VA:
            fd = registers[4]
            buf_va = registers[5]
            length = registers[6]
            if fd not in self.open_fds or not self.open_fds[fd][1]:
                self._ret(remote, registers, 0xFFFFFFFF)
                return
            path = self.open_fds[fd][0]
            self.files[path].extend(remote.read_memory(buf_va, length))
            self._ret(remote, registers, length)
            return
        if pc == POSIX_CLOSE_VA:
            fd = registers[4]
            self.open_fds.pop(fd, None)
            self._ret(remote, registers, 0)
            return
        if pc == POSIX_UNLINK_VA:
            path = self.read_cstr(remote, registers[4], 96)
            self.unlink_calls.append(path)
            if path in self.files:
                del self.files[path]
                self._ret(remote, registers, 0)
            else:
                self._ret(remote, registers, 0xFFFFFFFF)
            return
        if pc == GET_LAPLOG_VA:
            val = struct.unpack("<I", remote.read_memory(LAPLOG_SW_VA, 4))[0]
            self._ret(remote, registers, val)
            return
        if pc == SET_LAPLOG_VA:
            remote.write_memory(LAPLOG_SW_VA, struct.pack("<I", registers[4]))
            self._ret(remote, registers, 0)
            return
        if pc == SAVE_MTRINFO_VA:
            self.save_mtrinfo_calls += 1
            self._ret(remote, registers, 0)
            return
        if pc == STK_PF_BTN_VA:
            self.stock_passthrough.append(f"pf_btn:{registers[5]}")
            self._ret(remote, registers, 0)
            return
        if pc == STK_SYS_OTH_BACK_VA:
            self.stock_passthrough.append("sys_oth_back")
            self._ret(remote, registers, 0)
            return
        if pc == HMS_GETSCR_VA:
            self._ret(remote, registers, 0x0E660000)
            return
        if pc == HMS_SETBRC_VA:
            self.breadcrumbs.append((registers[5] & 0xFFFF, registers[6] & 0xFFFF))
            self._ret(remote, registers, 0)
            return
        if pc == HMI_BEEP_VA:
            self.beep_count += 1
            self._ret(remote, registers, 0)
            return
        if pc == STK_L1_VA:
            self.stock_passthrough.append("l1_cid25")
            self._ret(remote, registers, 0)
            return
        if pc == STK_L2_VA:
            self.stock_passthrough.append("l2_cid25")
            self._ret(remote, registers, 0)
            return
        if pc == STK_FW_VA:
            self.stock_passthrough.append("file_write")
            self._ret(remote, registers, 0)
            return
        if pc == STK_C27_VA:
            self.stock_passthrough.append("l2_cid27")
            self._ret(remote, registers, 0)
            return
        if pc == HMS_GCHILD_VA:
            self._ret(remote, registers, 0x0E123400)
            return
        if pc in (HMS_INVAL_VA, HMS_SETSEL_VA, HMS_DELALL_VA, HMS_SCNT1_VA, HMS_SCNT2_VA):
            if pc == HMS_INVAL_VA:
                self.inval_calls.append(registers[4])
            if pc == HMS_DELALL_VA:
                self.menu_items.clear()
                self.live_menu_items.clear()
            self._ret(remote, registers, 0)
            return
        if pc == HMS_GPROP_VA:
            val = self.widget_props.get((registers[4], registers[5]), 0)
            self._ret(remote, registers, val)
            return
        if pc == GET_LAP_STATE_VA:
            self._ret(remote, registers, self.lap_state)
            return
        if pc == HMS_INSERT_VA:
            arr_va = registers[5]
            cnt = registers[6]
            for i in range(cnt):
                uid, _tpl, sid = struct.unpack("<III", remote.read_memory(arr_va + i * 20, 12))
                self.menu_items.append((uid, sid))
            self._ret(remote, registers, 1)
            return
        if pc == HMS_SETCHK_VA:
            self.menu_checks[registers[5]] = registers[6]
            self._ret(remote, registers, 0)
            return
        if pc == HMS_GETSEL_VA:
            self._ret(remote, registers, self.menu_sel)
            return
        if pc == HMS_GETUID_VA:
            row = registers[5]
            uid = self.menu_items[row][0] if 0 <= row < len(self.menu_items) else 0xFFFFFFFF
            self._ret(remote, registers, uid)
            return
        if pc == CRC32_VA:
            data = remote.read_memory(registers[5], registers[6])
            self._ret(remote, registers, zlib.crc32(data, registers[4]) & 0xFFFFFFFF)
            return
        if pc == ECU_CTRL_CMD_STUB_VA:
            self.ecu_ctrl_calls.append((registers[4], registers[5], registers[6]))
            self._ret(remote, registers, registers[5] & 1)
            return
        if pc == GDI_SCOL_VA:
            self.drawn_colors.append((registers[5], registers[6]))
            self._ret(remote, registers, 0)
            return
        if pc == GDI_SCTX_VA:
            # Stock 0x091F9C08 writes 100 bytes (25 u32s) into ctx_save @ r5!
            remote.write_memory(registers[5], b"\x5A" * 100)
            self._ret(remote, registers, 0)
            return
        if pc == GDI_ISEN_VA:
            self._ret(remote, registers, 0)
            return
        if pc in (GDI_ENBL_VA, GDI_DSBL_VA):
            self._ret(remote, registers, 0)
            return
        if pc == STK_PNUM_VA:
            self.stock_passthrough.append(f"pnum:{registers[4]:#x},{registers[5]},{registers[6]}")
            self._ret(remote, registers, 0)
            return
        if pc == USB_CDC_START_VA:
            mode = registers[4]
            self.usb_cdc_calls.append(mode)
            if mode == 2:
                remote.write_memory(USB_CDC_STATE_VA, struct.pack("<I", 2))
            self._ret(remote, registers, 0)
            return
        if pc == STK_SYS_OTH_OPEN_VA:
            self.stock_passthrough.append("sys_oth_open")
            # Real 08IT 0x08B03194 ONLY populates stock rows when r5 == 4 (OPEN) or r5 == 8 (REOPEN)!
            if registers[5] in (4, 8):
                self.menu_items = [(0x00, 0x2B0E), (0x03, 0x128D)]
            self._ret(remote, registers, 0)
            return
        if pc == STK_SYS_OTH_SEL_VA:
            sp = registers[15]
            stk0 = struct.unpack("<I", remote.read_memory(sp, 4))[0]
            self.sys_sel_passthrough = (
                registers[4],
                registers[5],
                registers[6],
                registers[7],
                stk0,
            )
            self.stock_passthrough.append("sys_oth_sel")
            self._ret(remote, registers, 0)
            return
        if pc == STK_SYS_OTH_FOC_VA:
            self.stock_passthrough.append("sys_oth_foc")
            self._ret(remote, registers, 0)
            return
        if pc == HMS_ADDROW_VA:
            delta = registers[5]
            for _ in range(delta):
                self.menu_items.append((0, 0))
            self._ret(remote, registers, len(self.menu_items) - 1)
            return
        if pc == HMS_NEWM_VA:
            tpl = registers[4]
            self.created_mitems.append(tpl)
            mitem_h = self.next_temp_mitem
            self.next_temp_mitem += 1
            self._ret(remote, registers, mitem_h)
            return
        if pc == HMS_STRNEW_VA:
            # Encode SID inside synthetic handle 0x0E880000 | sid
            self._ret(remote, registers, 0x0E880000 | (registers[4] & 0xFFFF))
            return
        if pc == HMS_GETLBL_VA:
            self._ret(remote, registers, registers[4] + 0x100)
            return
        if pc == HMS_SETTXT_VA:
            lbl_handle = registers[4]
            str_handle = registers[5]
            assert lbl_handle not in self.freed_objs, f"UAF: setText called on freed label 0x{lbl_handle:08x}!"
            self.mitem_label_sids[lbl_handle - 0x100] = str_handle & 0xFFFF
            self._ret(remote, registers, 0)
            return
        if pc == HMS_STRDEL_VA:
            self.freed_objs.append(registers[4])
            self._ret(remote, registers, 0)
            return
        if pc == HMS_DELM_VA:
            # Real 08IT 0x08ACB910 destroys mitem AND its owned label_w (0x08AE1794)
            mitem_h = registers[4]
            self.freed_objs.append(mitem_h)
            self.freed_objs.append(mitem_h + 0x100)
            self._ret(remote, registers, 0)
            return
        if pc == HMS_SETM_VA:
            # Real 08IT 0x08AC9914 deep-clones mitem into menu via 0x08ACBCD0
            row_idx, temp_mitem = registers[5], registers[6]
            self.attached_mitems.append((row_idx, temp_mitem))
            live_mitem = self.next_live_mitem
            self.next_live_mitem += 1
            self.live_menu_items[row_idx] = live_mitem
            if temp_mitem in self.mitem_label_sids:
                self.mitem_label_sids[live_mitem] = self.mitem_label_sids[temp_mitem]
            self._ret(remote, registers, 0)
            return
        if pc == HMS_GETM_VA:
            self._ret(remote, registers, self.live_menu_items.get(registers[5], 0))
            return
        if pc == ECU_CTRL_RESTORE_STUB_VA:
            self.ecuc_restore_calls += 1
            # Simulate ecu_ctrl_restore unchaining 0x09EFD214 back to PHASE_C's pc_sheet_open_hook
            if self.sopen_pc_va:
                remote.write_memory(HOOK_SOPEN_VA, struct.pack("<I", self.sopen_pc_va))
            self._ret(remote, registers, 0)
            return
        if pc == HMS_SETUID_VA:
            idx, uid = registers[5], registers[6]
            if 0 <= idx < len(self.menu_items):
                _old_uid, sid = self.menu_items[idx]
                self.menu_items[idx] = (uid, sid)
            self._ret(remote, registers, 0)
            return
        if pc == HMS_GFOC_VA:
            self._ret(remote, registers, 0x0E990001)
            return
        if pc == HMS_FPOS_VA:
            self._ret(remote, registers, self.sys_focus_row)
            return
        if pc == HMS_FIDX_VA:
            self._ret(remote, registers, registers[5])
            return
        if pc == HMS_SHNT_VA:
            self.sys_hint_sids.append(registers[4])
            self._ret(remote, registers, 0)
            return
        if pc in (GDI_RCTX_VA, GDI_RECT_VA, GDI_SFNT_VA, GDI_SFSZ_VA):
            self._ret(remote, registers, 0)
            return
        if pc == GDI_DIMG_VA:
            self.drawn_imgs.append(registers[7])
            self._ret(remote, registers, 0)
            return
        if pc == GDI_DTXT_VA:
            sp = registers[15]
            str_va = struct.unpack("<I", remote.read_memory(sp + 8, 4))[0]
            self.drawn_texts.append(self.read_cstr(remote, str_va, 64))
            self._ret(remote, registers, 0)
            return
        raise AssertionError(f"Unexpected hook PC 0x{pc:08x}")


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


def _setup_qemu_phase_c(remote: Any, hooks: _PhaseCHooks) -> dict[str, int]:
    blob = load_phase_c_blob()
    mlg_hdr = build_mlg_header_blob()
    remote.write_memory(PHASE_C_VA, blob)
    remote.write_memory(PHASE_C_MLG_HDR_VA, mlg_hdr)
    # Zero runtime state & buffers
    remote.write_memory(PHASE_C_STATE_VA, bytes(0x1000))
    remote.write_memory(PHASE_C_BUF_A_VA, bytes(0x100))
    remote.write_memory(PHASE_C_BUF_B_VA, bytes(0x100))
    # Initialize stage-1 CONTROL + MFS1 with exact real 08IT offsets
    remote.write_memory(CONTROL_BASE_TEST, bytes(0x100))
    remote.write_memory(CONTROL_BASE_TEST + 0x4C, struct.pack("<I", len(MLG_CAN_IDS)))
    remote.write_memory(MFS1_VA, struct.pack("<I", 0x3153464D))  # "MFS1"
    remote.write_memory(MFS1_VA + 0x4C, struct.pack("<I", MAILBOXES_VA))
    remote.write_memory(REG_IDS_VA, struct.pack(f"<{len(MLG_CAN_IDS)}H", *MLG_CAN_IDS))
    remote.write_memory(MAILBOXES_VA, bytes(len(MLG_CAN_IDS) * 40))
    # Seed stock hook slots & globals
    remote.write_memory(HOOK_L1_VA, struct.pack("<I", STK_L1_VA))
    remote.write_memory(HOOK_L2_VA, struct.pack("<I", STK_L2_VA))
    remote.write_memory(HOOK_FW_MSGID_VA, struct.pack("<I", 0x000011D2))
    remote.write_memory(HOOK_FW_VA, struct.pack("<I", STK_FW_VA))
    remote.write_memory(HOOK_C27_VA, struct.pack("<I", STK_C27_VA))
    remote.write_memory(DEV4_READY_VA, struct.pack("<I", 1))
    # Fake ECU_CTRL ABI v2.0 header @ 0x0A0CEC00
    remote.write_memory(
        ECU_CTRL_HDR_VA,
        struct.pack("<8I", 0x43554345, PHASE_C_ABI_VERSION, 0, 0, 0, ECU_CTRL_CMD_STUB_VA, 0, 0),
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


def _dispatch_file_msg(remote: Any, hooks: _PhaseCHooks, msg: bytes) -> None:
    """Dispatch msg via live *(u32*)0x09F0CCD8 (real firmware path, catches C11!)."""
    msg_va = 0x0F010000
    remote.write_memory(msg_va, msg)
    live_fn = struct.unpack("<I", remote.read_memory(HOOK_FW_VA, 4))[0]
    _call_sh4(remote, hooks, live_fn, (msg_va,))


def _drain_file_queue(remote: Any, hooks: _PhaseCHooks) -> int:
    n = 0
    while hooks.osm_queue:
        task_id, msg = hooks.osm_queue.pop(0)
        assert task_id == 0x42
        assert struct.unpack_from("<H", msg, 8)[0] == 0x11D2
        _dispatch_file_msg(remote, hooks, msg)
        n += 1
    return n


def _call_sh4(
    remote: Any,
    hooks: _PhaseCHooks,
    entry_va: int,
    args: tuple[int, ...] = (),
    *,
    stack_args: tuple[int, ...] = (),
    check_preserved: bool = True,
) -> int:
    seed_registers(
        remote,
        pc=entry_va,
        arguments={4 + i: v for i, v in enumerate(args)},
    )
    if stack_args:
        sp = remote.read_registers()[15]
        remote.write_memory(sp, struct.pack(f"<{len(stack_args)}I", *stack_args))
    _stop, after = run_with_hooks(remote, hooks, f"phase_c_0x{entry_va:08x}")
    if check_preserved:
        require_registers_preserved(
            after, special=False, scenario=f"phase_c_0x{entry_va:08x}"
        )
    return u32(after[0])


def _write_can_mailbox(
    remote: Any, mb_idx: int, payload: bytes, tick: int, gen: int = 1
) -> None:
    assert len(payload) == 8
    mb = MAILBOXES_VA + mb_idx * 40
    slot = mb + (gen & 1) * 16
    remote.write_memory(slot, payload + struct.pack("<II", tick, 8))
    remote.write_memory(mb + 0x20, struct.pack("<I", gen))


def _set_usb_ready(remote: Any, ready: bool = True, free_bytes: int = 1_000_000) -> None:
    if ready:
        remote.write_memory(HDLMFD_TBL_VA + 0x10, struct.pack("<II", 0, free_bytes))
        remote.write_memory(HDLMFD_TBL_VA + 0x18, struct.pack("<I", 2))  # RECOGCOMP
        remote.write_memory(HDLMFD_TBL_VA + 0x20, struct.pack("<I", 0))  # NOERR
        remote.write_memory(HDLMFD_TBL_VA + 0x24, struct.pack("<I", 8))  # USB
    else:
        remote.write_memory(HDLMFD_TBL_VA + 0x18, struct.pack("<I", 0x10))  # NODISC


def test_phase_c_mlg_header_matches_external_reference() -> None:
    if not DEFAULT_PHASE_C_BIN.is_file():
        pytest.skip(f"{DEFAULT_PHASE_C_BIN} not built")
    blob = load_phase_c_blob()
    hdr_info = parse_mfd_log_header(blob)
    assert hdr_info["magic"] == PHASE_C_MAGIC
    assert hdr_info["abi_ver"] == PHASE_C_ABI_VERSION
    assert hdr_info["state_va"] == PHASE_C_STATE_VA
    hdr = build_mlg_header_blob()
    assert len(hdr) == MLG_HEADER_BLOB_SIZE
    parsed = parse_and_validate_mlg(hdr)
    assert len(parsed["fields"]) == MLG_NUM_FIELDS
    assert parsed["record_length"] == MLG_RECORD_LENGTH


def test_mfd_log_install_warm_reload_ctrl_cmd_and_c11_real_dispatch() -> None:
    """Verify ABI v2.0 install/warm-reload/restore, all 11 ctrl_cmd opcodes, OFF status & C11 real 0x09F0CCD8 dispatch."""
    qemu_bin = _require_qemu()
    with QemuProcess(qemu_bin) as (remote, _caps):
        hooks = _PhaseCHooks()
        fn = _setup_qemu_phase_c(remote, hooks)

        # Cold install(0)
        assert _call_sh4(remote, hooks, fn["install"], (0,)) == 0
        l1_va = struct.unpack("<I", remote.read_memory(HOOK_L1_VA, 4))[0]
        l2_va = struct.unpack("<I", remote.read_memory(HOOK_L2_VA, 4))[0]
        c27_va = struct.unpack("<I", remote.read_memory(HOOK_C27_VA, 4))[0]
        fw_va = struct.unpack("<I", remote.read_memory(HOOK_FW_VA, 4))[0]
        for h_va in (l1_va, l2_va, c27_va, fw_va):
            assert PHASE_C_VA <= h_va < PHASE_C_VA + 0x10000
        # Centered Small SPEED literals patched
        assert struct.unpack("<H", remote.read_memory(SPD_X_VA, 2))[0] == 0x750A
        assert struct.unpack("<H", remote.read_memory(SPD_A_VA, 2))[0] == 0xE122
        assert struct.unpack("<H", remote.read_memory(SPD_W_VA, 2))[0] == 0x00F0

        # ctrl_cmd 1/2 (accel_mode), 4/5 (usb_auto), 8 (GET_ACCEL_HASH), 9/10 (CFG_FLAGS), 7/11 (STATUS)
        assert _call_sh4(remote, hooks, fn["ctrl"], (1, 0, 0)) == 0
        assert _call_sh4(remote, hooks, fn["ctrl"], (8, 0, 0)) == 0  # hash==0 when accel_mode==0
        assert _call_sh4(remote, hooks, fn["ctrl"], (2, 1, 0)) == 1
        assert _call_sh4(remote, hooks, fn["ctrl"], (1, 0, 0)) == 1
        h_idle = _call_sh4(remote, hooks, fn["ctrl"], (8, 0, 0))
        assert (h_idle & 0xC0000000) == 0x40000000  # bit30=active, bit31=0 (not running)
        # Running flag sets bit31 & changing ANY split changes hash!
        remote.write_memory(PHASE_C_STATE_VA + 0x14, struct.pack("<I", 2))  # stand_state = RUNNING
        h_run = _call_sh4(remote, hooks, fn["ctrl"], (8, 0, 0))
        assert (h_run & 0xC0000000) == 0xC0000000
        remote.write_memory(PHASE_C_STATE_VA + 0x48, struct.pack("<I", 1234))  # best_100_200
        h_run2 = _call_sh4(remote, hooks, fn["ctrl"], (8, 0, 0))
        assert h_run2 != h_run

        assert _call_sh4(remote, hooks, fn["ctrl"], (4, 0, 0)) == 1  # usb_auto default 1
        assert _call_sh4(remote, hooks, fn["ctrl"], (5, 0, 0)) == 0
        assert _call_sh4(remote, hooks, fn["ctrl"], (4, 0, 0)) == 0

        # OFF-mode status still reports Syncing / USB Full when LapLogSw == 0!
        remote.write_memory(LAPLOG_SW_VA, struct.pack("<I", 0))
        remote.write_memory(PHASE_C_STATE_VA + 0x22C, struct.pack("<I", 3))  # 3 files
        remote.write_memory(PHASE_C_STATE_VA + 0x244, struct.pack("<I", 1))  # usb_sync_busy = 1
        st_va = _call_sh4(remote, hooks, fn["ctrl"], (7, 0, 0))
        assert st_va == _call_sh4(remote, hooks, fn["ctrl"], (11, 0, 0))
        assert hooks.read_cstr(remote, st_va) == "Status: OFF (HDD 3/32 | Syncing)"
        remote.write_memory(PHASE_C_STATE_VA + 0x244, struct.pack("<I", 0))
        remote.write_memory(PHASE_C_STATE_VA + 0x24C, struct.pack("<I", 1))  # usb_sync_err = 1
        _call_sh4(remote, hooks, fn["ctrl"], (7, 0, 0))
        assert hooks.read_cstr(remote, st_va) == "Status: OFF (HDD 3/32 | USB Full)"
        remote.write_memory(PHASE_C_STATE_VA + 0x24C, struct.pack("<I", 0))
        _call_sh4(remote, hooks, fn["ctrl"], (7, 0, 0))
        assert hooks.read_cstr(remote, st_va) == "Status: OFF (HDD 3/32)"

        # Warm reload (restore(1) -> install(1)) with open mlg_fd keeps 0x09F0CCD8 & mlg_fd intact!
        hooks.open_fds[12] = ["/dev4/USER/MFD/MLOG/MFD_0001.mlg", True, 0]
        hooks.files["/dev4/USER/MFD/MLOG/MFD_0001.mlg"] = bytearray()
        remote.write_memory(PHASE_C_STATE_VA + 0x104, struct.pack("<i", 12))
        assert _call_sh4(remote, hooks, fn["restore"], (1,)) == 0
        assert struct.unpack("<I", remote.read_memory(HOOK_FW_VA, 4))[0] == fw_va
        assert 12 in hooks.open_fds
        assert _call_sh4(remote, hooks, fn["install"], (1,)) == 0
        assert struct.unpack("<i", remote.read_memory(PHASE_C_STATE_VA + 0x104, 4))[0] == 12

        # C11 REAL DISPATCH TEST: flush_busy=1 + open mlg_fd + open usb fds -> restore(0) posts 0x57.
        # Deliver 0x56 FIRST via live *(u32*)0x09F0CCD8 -> 0x09F0CCD8 MUST STAY HOOKED until 0x57 runs!
        hooks.open_fds[20] = ["/dev4/USER/MFD/MLOG/MFD_0001.mlg", False, 0]
        hooks.open_fds[21] = ["/x/MFD/MLOG/MFD_0001.mlg", True, 0]
        remote.write_memory(PHASE_C_STATE_VA + 0x250, struct.pack("<ii", 20, 21))
        remote.write_memory(PHASE_C_STATE_VA + 0x120, struct.pack("<I", 1))
        remote.write_memory(PHASE_C_STATE_VA + 0x124, struct.pack("<III", PHASE_C_BUF_A_VA, 80, 1))
        hooks.osm_queue.clear()
        assert _call_sh4(remote, hooks, fn["restore"], (0,)) == 0
        assert len(hooks.osm_queue) == 1
        _, msg_57 = hooks.osm_queue.pop(0)
        assert struct.unpack_from("<I", msg_57, 16)[0] == 0x57
        # 1) Deliver 0x56 via live *(u32*)0x09F0CCD8
        msg_56 = bytearray(32)
        struct.pack_into("<H", msg_56, 8, 0x11D2)
        struct.pack_into("<I", msg_56, 16, 0x56)
        _dispatch_file_msg(remote, hooks, bytes(msg_56))
        # C11 CHECK: 0x09F0CCD8 MUST STILL BE fw_va so queued 0x57 reaches pc_fw_finalize!
        assert struct.unpack("<I", remote.read_memory(HOOK_FW_VA, 4))[0] == fw_va
        # 2) Deliver 0x57 via live *(u32*)0x09F0CCD8 -> closes USB & MLG fds AND unhooks 0x09F0CCD8!
        _dispatch_file_msg(remote, hooks, msg_57)
        assert 12 not in hooks.open_fds and 20 not in hooks.open_fds and 21 not in hooks.open_fds
        assert struct.unpack("<I", remote.read_memory(HOOK_FW_VA, 4))[0] == STK_FW_VA
        assert struct.unpack("<I", remote.read_memory(HOOK_L1_VA, 4))[0] == STK_L1_VA
        assert struct.unpack("<I", remote.read_memory(HOOK_L2_VA, 4))[0] == STK_L2_VA
        assert struct.unpack("<I", remote.read_memory(HOOK_C27_VA, 4))[0] == STK_C27_VA
        assert struct.unpack("<H", remote.read_memory(SPD_X_VA, 2))[0] == 0x751F
        assert struct.unpack("<H", remote.read_memory(SPD_A_VA, 2))[0] == 0xE124
        assert struct.unpack("<H", remote.read_memory(SPD_W_VA, 2))[0] == 0x008C


def test_phase_c_accel_timer_0_to_200_and_400m_interpolated() -> None:
    qemu_bin = _require_qemu()
    with QemuProcess(qemu_bin) as (remote, _caps):
        hooks = _PhaseCHooks()
        fn = _setup_qemu_phase_c(remote, hooks)
        _call_sh4(remote, hooks, fn["install"], (0,))
        remote.write_memory(PHASE_C_STATE_VA + 0xE0, struct.pack("<III", 1, 0, 1))

        # Standing start at 5.0 m/s^2 = 18.0 km/h/s (0.36 km/h per 20 ms tick = 36 units of 0.01 km/h)
        # Exact analytical physics:
        #   0-60 km/h   = 60 / 18 = 3.333 s -> 333 cs
        #   0-100 km/h  = 100 / 18 = 5.556 s -> 556 cs
        #   100-200 km/h = 100 / 18 = 5.556 s -> 556 cs
        #   0-400 m     = sqrt(2*400/5.0) = 12.649 s -> 1265 cs @ 227.7 km/h
        tick = 1000
        gen = 1
        # 4 ticks stopped -> ARMED
        for _ in range(4):
            _write_can_mailbox(remote, 2, struct.pack(">HHHB", 0, 0, 0, 0) + b"\x00", tick, gen)
            _call_sh4(remote, hooks, fn["tick"], (tick, MFS1_VA))
            tick += 2
            gen += 1
        assert struct.unpack("<I", remote.read_memory(PHASE_C_STATE_VA + 0x14, 4))[0] == 1  # ARMED

        # Accelerate for 13.0 seconds (650 ticks @ 20 ms, dv = 36 * 0.01 km/h per tick)
        # Note launch triggers at >= 2.00 km/h (tick 6 -> ~0.10 s after t=0),
        # so stand_t0_ms is prev_ms (t = 0.10 s, speed 1.80 km/h -> expected elapsed is shifted by ~0.10 s).
        # Let's ramp linearly starting cleanly from 0 -> 2.16 km/h on first launch step so t0 = exact 0.00 s!
        t_launch_sec = 0.0
        for step in range(1, 660):
            t_sec = step * 0.02
            spd_kmh = 18.0 * t_sec
            # Start first step at 2.16 km/h (equivalent to t=0.12s) or smooth from 0:
            # With smooth 0.36 km/h/step, launch triggers on step 6 (2.16 km/h), stand_t0 = step 5 (t=0.10 s).
            spd_u16 = min(34000, int(round(spd_kmh * 100.0)))
            _write_can_mailbox(remote, 2, struct.pack(">4H", 0, 0, spd_u16, 0), tick, gen)
            _call_sh4(remote, hooks, fn["tick"], (tick, MFS1_VA), check_preserved=False)
            if step == 6:
                t_launch_sec = 5 * 0.02  # exact prev_ms when launch crossed >= 2.00 km/h
            tick += 2
            gen += 1

        st = struct.unpack("<26I", remote.read_memory(PHASE_C_STATE_VA, 104))
        stand_state = st[5]
        roll_state = st[10]
        last_0_60, best_0_60 = st[13], st[14]
        last_0_100, best_0_100 = st[15], st[16]
        last_100_200, best_100_200 = st[17], st[18]
        last_400m, best_400m = st[19], st[20]
        last_trap = st[21]

        assert stand_state == 3  # DONE
        assert roll_state == 3   # DONE
        exp_0_60 = round((60.0 / 18.0 - t_launch_sec) * 100)
        exp_0_100 = round((100.0 / 18.0 - t_launch_sec) * 100)
        exp_100_200 = round((100.0 / 18.0) * 100)  # exact 100->200 independent of launch!
        # Distance accumulated from step 6..end: 400m reached at t = sqrt(800/5 + (18*0.1/3.6)^2...) ~= 12.65 s
        exp_400m = round((math.sqrt(2.0 * 400.0 / 5.0) - t_launch_sec) * 100)

        assert abs(last_0_60 - exp_0_60) <= 3, f"0-60 got {last_0_60} vs {exp_0_60}"
        assert abs(last_0_100 - exp_0_100) <= 3, f"0-100 got {last_0_100} vs {exp_0_100}"
        assert abs(last_100_200 - exp_100_200) <= 2, f"100-200 got {last_100_200} vs {exp_100_200}"
        assert abs(last_400m - exp_400m) <= 5, f"0-400m got {last_400m} vs {exp_400m}"
        assert 224 <= last_trap <= 232, f"trap got {last_trap}"
        assert (best_0_60, best_0_100, best_100_200, best_400m) == (
            last_0_60,
            last_0_100,
            last_100_200,
            last_400m,
        )

        # Reset clears all splits cleanly
        _call_sh4(remote, hooks, fn["ctrl"], (3, 0, 0))
        _call_sh4(remote, hooks, fn["tick"], (tick, MFS1_VA))
        st2 = struct.unpack("<26I", remote.read_memory(PHASE_C_STATE_VA, 104))
        assert st2[13:22] == (0,) * 9


def test_phase_c_mlg_full_44ch_stream_and_markers_end_to_end() -> None:
    qemu_bin = _require_qemu()
    with QemuProcess(qemu_bin) as (remote, _caps):
        hooks = _PhaseCHooks()
        fn = _setup_qemu_phase_c(remote, hooks)
        _call_sh4(remote, hooks, fn["install"], (0,))
        remote.write_memory(PHASE_C_STATE_VA + 0xE0, struct.pack("<III", 1, 0, 1))

        # Enable HDD Data Log (50Hz) with NO USB inserted — must log directly to /dev4!
        remote.write_memory(LAPLOG_SW_VA, struct.pack("<I", 1))
        _set_usb_ready(remote, False)

        # Populate ALL 13 CAN mailboxes with realistic known physical values:
        tick = 500
        # 0: 0x002 SteerAngle = -15.5 deg -> raw S16 LE = -155
        _write_can_mailbox(remote, 0, struct.pack("<h6x", -155), tick)
        # 1: 0x180 RPM = 4000 (raw 32000), AccelPedal = 100% (raw 255 @ b5)
        _write_can_mailbox(remote, 1, struct.pack(">H3xB2x", 32000, 255), tick)
        # 2: 0x280 Speed = 105.25 km/h (raw 10525 @ b4..5)
        _write_can_mailbox(remote, 2, struct.pack(">4H", 0, 0, 10525, 0), tick)
        # 3: 0x2A0 LatG = +0.40 G -> raw = 32768 - 100 = 32668; YawRate = -10.0 deg/s -> raw = 32768 + 40 = 32808
        _write_can_mailbox(remote, 3, struct.pack(">BHH3x", 0, 32668, 32808), tick)
        # 4: 0x2B4 BrakePress = 25.0% -> raw = 1250
        _write_can_mailbox(remote, 4, struct.pack(">H6x", 1250), tick)
        # 5: 0x551 Coolant = 92 degC -> raw = 132
        _write_can_mailbox(remote, 5, struct.pack(">B7x", 132), tick)
        # 6: 0x6F0 BFS=8.0ms(16384), Load=100%(128), APC=24deg(86), Ign=22deg(22), Knock=-1.5deg(-384)
        _write_can_mailbox(remote, 6, struct.pack(">BHBBbh", 0, 16384, 128, 86, 22, -384), tick)
        # 7: 0x6F1 MAF=180.50g/s(18050), ThrTgt=1000, ThrAbs=204(80%), FuelInh=0, KnockCnt=2
        _write_can_mailbox(remote, 7, struct.pack(">HHBBBx", 18050, 1000, 204, 0, 2), tick)
        # 8: 0x6F2 InjPW_B1=12.34ms(1234), InjPW_B2=12.40ms(1240)
        _write_can_mailbox(remote, 8, struct.pack(">HH4x", 1234, 1240), tick)
        # 9: 0x6F3 AFR_B1=12.80(6400), AFR_B2=12.90(6450), AFFactor=1.0(16384), ActiveMap=MAP3(raw=2 @ b7)
        _write_can_mailbox(remote, 9, struct.pack(">HHHxB", 6400, 6450, 16384, 2), tick)
        # 10: 0x6F5 CVTC In Tgt/B1/B2 = 20.0/19.5/20.5 deg (raw 168/167/169), Ex = -10.0/-9.5/-10.5 (raw 108/109/107)
        _write_can_mailbox(remote, 10, struct.pack(">BBB2xBBB", 168, 167, 169, 108, 109, 107), tick)
        # 11: 0x6F6 MAF_V B1=4.10V(820), B2=4.15V(830), STFT B1=+2.5%(26240), B2=-1.5%(25216)
        _write_can_mailbox(remote, 11, struct.pack(">HHhh", 820, 830, 26240, 25216), tick)
        # 12: 0x6F7 IAT=35degC(85), Oil=104degC(154), Batt=14.00V(175), LTFT B1=+1.0%(25856), B2=+0.5%(25728)
        _write_can_mailbox(remote, 12, struct.pack(">BBBxhh", 85, 154, 175, 25856, 25728), tick)
        # Gear=3 (INPUT_VALUE_TABLE[20] @ 0x0A170AD0: mode=2, value0=(3|0x40)<<6),
        # GPS Tokyo Station (35.681236, 139.767125).
        # LongG is computed natively over the 5-sample (~100 ms) speed window in PC_STATE+0x6C!
        remote.write_memory(INPUT_VAL_VA + 20 * 12, struct.pack("<III", 2, (0x43 << 6), 0))
        lat_raw = round(35.681236 * 1843200)
        lon_raw = round(139.767125 * 1843200)
        remote.write_memory(HDLMFD_CURR_VA + 0x90, struct.pack("<ii", lat_raw, lon_raw))

        # Run 190 ticks (190 * 80 B = 15,200 B > 14,336 B -> triggers 1st async flush!),
        # toggling stock Lap Timer START/MARKER/STOP along the way!
        flushes = 0
        for i in range(195):
            if i == 10:
                remote.write_memory(LAP_REC_VA, struct.pack("<H", 1))
            elif i == 25:
                remote.write_memory(HDLMFD_CURR_VA + 0xF74, struct.pack("<H", 1))
            elif i == 40:
                remote.write_memory(LAP_REC_VA, struct.pack("<H", 0))
            spd_tick = 10525 + (i * 46 if i < 10 else 10 * 46)
            _write_can_mailbox(remote, 2, struct.pack(">4H", 0, 0, spd_tick, 0), tick, (i % 2) + 1)
            _call_sh4(remote, hooks, fn["tick"], (tick, MFS1_VA), check_preserved=False)
            # Drain any async OSM message by invoking phase_c_file_write (HDLMFD_File task)
            while hooks.osm_queue:
                task_id, msg = hooks.osm_queue.pop(0)
                assert task_id == 0x42
                assert struct.unpack_from("<H", msg, 8)[0] == 0x11D2
                assert struct.unpack_from("<I", msg, 16)[0] == 0x56
                msg_va = 0x0F010000
                remote.write_memory(msg_va, msg)
                _call_sh4(remote, hooks, struct.unpack("<I", remote.read_memory(HOOK_FW_VA, 4))[0], (msg_va,))
                flushes += 1
            tick += 2

        assert flushes >= 1, "expected at least one 14 KB async flush"

        # Turn LapLogSw OFF -> triggers final WRITE_AND_CLOSE!
        remote.write_memory(LAPLOG_SW_VA, struct.pack("<I", 0))
        _call_sh4(remote, hooks, fn["tick"], (tick, MFS1_VA))
        assert len(hooks.osm_queue) == 1
        _tid, msg = hooks.osm_queue.pop(0)
        _dispatch_file_msg(remote, hooks, msg)

        assert hooks.mkdir_calls == ["/dev4/USER/MFD", "/dev4/USER/MFD/MLOG"]
        assert "/dev4/USER/MFD/MLOG/MFD_0001.mlg" in hooks.files
        assert "/dev4/USER/MFD/MLOG/MLGIDX.dat" in hooks.files
        assert not hooks.open_fds  # file cleanly closed!
        # Stock Page F USB LOGGING banner MUST always remain 0
        assert struct.unpack("<H", remote.read_memory(HMI_LAPLOG_VA, 2))[0] == 0

        # Insert USB stick -> verify automatic chunked background offload copies MFD_0001.mlg to /x/MFD/MLOG/!
        _set_usb_ready(remote, True)
        for _ in range(60):  # 50 ticks mount settle + copy chunks
            _call_sh4(remote, hooks, fn["tick"], (tick, MFS1_VA), check_preserved=False)
            while hooks.osm_queue:
                _tid, msg = hooks.osm_queue.pop(0)
                _dispatch_file_msg(remote, hooks, msg)
            tick += 2
        assert "/x/MFD/MLOG/MFD_0001.mlg" in hooks.files
        assert hooks.files["/x/MFD/MLOG/MFD_0001.mlg"] == hooks.files["/dev4/USER/MFD/MLOG/MFD_0001.mlg"]
        assert not hooks.open_fds

        mlg_bytes = bytes(hooks.files["/dev4/USER/MFD/MLOG/MFD_0001.mlg"])
        parsed = parse_and_validate_mlg(mlg_bytes)
        assert len(parsed["records"]) == 195
        assert [m[2] for m in parsed["markers"]] == ["LAP START", "LAP MARKER", "LAP STOP"]

        r0 = parsed["records"][0]
        assert abs(r0["Time"] - 0.0) < 1e-6
        assert abs(r0["Speed"] - 105.25) < 0.01
        assert abs(r0["RPM"] - 4000.0) < 0.5
        assert abs(r0["AccelPedal"] - 100.0) < 0.2
        assert abs(r0["CoolantTemp"] - 92.0) < 0.1
        assert abs(r0["OilTemp"] - 104.0) < 0.1
        assert abs(r0["IAT"] - 35.0) < 0.1
        assert abs(r0["Battery"] - 14.0) < 0.05
        assert abs(r0["BFS"] - 8.0) < 0.01
        assert abs(r0["EngineLoad"] - 100.0) < 0.1
        assert abs(r0["APCTiming"] - 24.0) < 0.1
        assert abs(r0["IgnTiming"] - 22.0) < 0.1
        assert abs(r0["KnockTiming"] - (-1.5)) < 0.01
        assert abs(r0["MAF"] - 180.5) < 0.05
        assert abs(r0["KnockCount"] - 2.0) < 0.1
        assert abs(r0["InjPW_B1"] - 12.34) < 0.01
        assert abs(r0["InjPW_B2"] - 12.40) < 0.01
        assert abs(r0["AFR_B1"] - 12.80) < 0.01
        assert abs(r0["AFR_B2"] - 12.90) < 0.01
        assert abs(r0["ActiveMap"] - 3.0) < 0.1
        assert abs(r0["CVTC_In_B1"] - 19.5) < 0.1
        assert abs(r0["CVTC_Ex_B2"] - (-10.5)) < 0.1
        assert abs(r0["STFT_B1"] - 2.5) < 0.02
        assert abs(r0["STFT_B2"] - (-1.5)) < 0.02
        assert abs(r0["LTFT_B1"] - 1.0) < 0.02
        assert abs(r0["BrakePress"] - 25.0) < 0.1
        assert abs(r0["SteerAngle"] - (-15.5)) < 0.1
        assert abs(r0["LatG"] - 0.40) < 0.01
        assert abs(r0["YawRate"] - (-10.0)) < 0.1
        assert abs(r0["Gear"] - 3.0) < 0.1
        # During the initial +0.46 km/h per 20 ms ramp (+23.0 km/h/s = +0.651 G), record 7 has ~+0.65 G!
        assert abs(parsed["records"][7]["LongG"] - 0.65) < 0.03
        assert abs(r0["GPS_Lat"] - 35.681236) < 1e-4
        assert abs(r0["GPS_Lon"] - 139.767125) < 1e-4


def test_phase_c_l1_l2_stock_passthrough_and_accel_render() -> None:
    qemu_bin = _require_qemu()
    with QemuProcess(qemu_bin) as (remote, _caps):
        hooks = _PhaseCHooks()
        fn = _setup_qemu_phase_c(remote, hooks)
        _call_sh4(remote, hooks, fn["install"], (0,))
        remote.write_memory(PHASE_C_STATE_VA + 0xE0, struct.pack("<III", 1, 0, 1))

        # accel_mode == 0 -> transparent stock passthrough
        _call_sh4(remote, hooks, struct.unpack("<I", remote.read_memory(HOOK_L1_VA, 4))[0], (0x0E001000, 14, 67))
        _call_sh4(remote, hooks, struct.unpack("<I", remote.read_memory(HOOK_L2_VA, 4))[0], (0x0E001000, 14, 67))
        assert hooks.stock_passthrough == ["l1_cid25", "l2_cid25"]

        # Stock HDLMFD_File write (data[1] = 12 MTRINFO) passes through untouched
        remote.write_memory(0x0F010000, struct.pack("<5I", 0, 0, 0x11D2, 0, 12))
        _call_sh4(remote, hooks, struct.unpack("<I", remote.read_memory(HOOK_FW_VA, 4))[0], (0x0F010000,))
        assert "file_write" in hooks.stock_passthrough

        # Switch to accel_mode == 1, seed sample splits & HDD REC status
        remote.write_memory(PHASE_C_STATE_VA + 0x04, struct.pack("<I", 1))
        remote.write_memory(PHASE_C_STATE_VA + 0x14, struct.pack("<I", 1))  # READY
        remote.write_memory(PHASE_C_STATE_VA + 0x34, struct.pack("<8I", 261, 248, 542, 518, 1284, 1215, 1362, 1341))
        remote.write_memory(PHASE_C_STATE_VA + 0x5C, struct.pack("<I", 542))  # hero 5.42 s
        remote.write_memory(PHASE_C_STATE_VA + 0x134, struct.pack("<I", 1))   # HDD REC

        hooks.drawn_colors.clear()
        _call_sh4(remote, hooks, struct.unpack("<I", remote.read_memory(HOOK_L1_VA, 4))[0], (0x0E001000, 14, 67))
        _call_sh4(remote, hooks, struct.unpack("<I", remote.read_memory(HOOK_L2_VA, 4))[0], (0x0E001000, 14, 67))

        assert 0x00800001 in hooks.drawn_imgs
        for expected in (
            "SPLIT", "LAST", "BEST", "0-60 km/h", "0-100 km/h", "100-200", "0-400 m",
            "ACCEL TIMER", "READY", "5.42 s", "2.61", "2.48", "5.42", "5.18",
            "12.84", "12.15", "13.62", "13.41",
        ):
            assert expected in hooks.drawn_texts, f"missing {expected!r} in {hooks.drawn_texts}"
        # Logger badge MUST NOT appear on Page F
        for forbidden in ("MLG REC", "MLG READY", "NO USB", "USB FULL"):
            assert forbidden not in hooks.drawn_texts
        # OEM GT-R palette only: zero neon green (0x20E060), zero bright yellow (0xFFB000), non-zero black fill
        flat_cols = {c for pair in hooks.drawn_colors for c in pair}
        assert 0x0020E060 not in flat_cols
        assert 0x00FFB000 not in flat_cols
        assert 0x00080808 in flat_cols
        assert 0x007BAED6 in flat_cols  # OEM steel-blue for BEST


def test_phase_c_hdd_ring_eviction_16mb_rotation_and_rolling_100_200_abort() -> None:
    qemu_bin = _require_qemu()
    with QemuProcess(qemu_bin) as (remote, _caps):
        hooks = _PhaseCHooks()
        fn = _setup_qemu_phase_c(remote, hooks)
        _call_sh4(remote, hooks, fn["install"], (0,))
        remote.write_memory(PHASE_C_STATE_VA + 0xE0, struct.pack("<III", 1, 0, 1))

        # Seed a full 32-file HDD ring index (512 MB cap): oldest=1, next=33, count=32
        hooks.files["/dev4/USER/MFD/MLOG/MLGIDX.dat"] = bytearray(
            struct.pack("<5I", 0x31494C4D, 33, 1, 32, 0)
        )
        hooks.files["/dev4/USER/MFD/MLOG/MFD_0001.mlg"] = bytearray(b"OLD_SEGMENT")

        # Enable HDD Data Log (50Hz) with NO USB inserted
        remote.write_memory(LAPLOG_SW_VA, struct.pack("<I", 1))
        _set_usb_ready(remote, False)

        # Rolling 100-200 abort test: 99 -> 102 -> 120 -> 140 -> 90 km/h
        tick = 100
        gen = 1
        for spd in (8000, 9900, 10200, 12000, 14000, 9000):
            _write_can_mailbox(remote, 2, struct.pack(">4H", 0, 0, spd, 0), tick, gen)
            _call_sh4(remote, hooks, fn["tick"], (tick, MFS1_VA), check_preserved=False)
            tick += 2
            gen += 1
        assert struct.unpack("<I", remote.read_memory(PHASE_C_STATE_VA + 0x28, 4))[0] == 1  # re-armed
        assert struct.unpack("<I", remote.read_memory(PHASE_C_STATE_VA + 0x44, 4))[0] == 0  # aborted

        # Clean 95 -> 205 km/h rolling pull at 9.0 km/h/s (100-200 = 11.11 s)
        for step in range(1, 630):
            spd_u16 = 9500 + step * 18
            _write_can_mailbox(remote, 2, struct.pack(">4H", 0, 0, min(spd_u16, 22000), 0), tick, gen)
            _call_sh4(remote, hooks, fn["tick"], (tick, MFS1_VA), check_preserved=False)
            while hooks.osm_queue:
                _tid, msg = hooks.osm_queue.pop(0)
                _dispatch_file_msg(remote, hooks, msg)
            tick += 2
            gen += 1

        # Verify oldest MFD_0001.mlg was evicted via unlink & MFD_0033.mlg created (count stays 32!)
        assert "/dev4/USER/MFD/MLOG/MFD_0001.mlg" in hooks.unlink_calls
        assert "/dev4/USER/MFD/MLOG/MFD_0001.mlg" not in hooks.files
        assert "/dev4/USER/MFD/MLOG/MFD_0033.mlg" in hooks.files
        idx = struct.unpack("<5I", bytes(hooks.files["/dev4/USER/MFD/MLOG/MLGIDX.dat"]))
        assert idx[:4] == (0x31494C4D, 34, 2, 32)  # next=34, oldest=2, count=32!

        # Simulate reaching 16 MB segment cap -> next tick rotates cleanly into MFD_0034.mlg!
        remote.write_memory(PHASE_C_STATE_VA + 0x114, struct.pack("<I", 0x01000000))
        _call_sh4(remote, hooks, fn["tick"], (tick, MFS1_VA), check_preserved=False)
        assert struct.unpack("<I", remote.read_memory(PHASE_C_STATE_VA + 0x100, 4))[0] == 0  # closed for rotation
        while hooks.osm_queue:
            _tid, msg = hooks.osm_queue.pop(0)
            _dispatch_file_msg(remote, hooks, msg)

        last_100_200 = struct.unpack("<I", remote.read_memory(PHASE_C_STATE_VA + 0x44, 4))[0]
        assert abs(last_100_200 - 1111) <= 2, f"100-200 got {last_100_200}"
        parsed = parse_and_validate_mlg(bytes(hooks.files["/dev4/USER/MFD/MLOG/MFD_0033.mlg"]))
        assert any(m[2].startswith("100-200: 11.1") for m in parsed["markers"]), parsed["markers"]


def test_phase_c_idempotent_install_and_regression_guards() -> None:
    """Verify hot-reload idempotency, Steering/Speed fallbacks, Hero hold, and OSM_SendMsg error recovery."""
    qemu_bin = _require_qemu()
    with QemuProcess(qemu_bin) as (remote, _caps):
        hooks = _PhaseCHooks()
        fn = _setup_qemu_phase_c(remote, hooks)
        _call_sh4(remote, hooks, fn["install"], (0,))
        remote.write_memory(PHASE_C_STATE_VA + 0xE0, struct.pack("<III", 1, 0, 1))

        # Seed active state: accel_mode=1, mlg_auto_mode=0, open mlg_fd=15, best_0_100=518
        remote.write_memory(PHASE_C_STATE_VA + 0x04, struct.pack("<II", 1, 0))
        remote.write_memory(PHASE_C_STATE_VA + 0x40, struct.pack("<I", 518))
        remote.write_memory(PHASE_C_STATE_VA + 0x104, struct.pack("<I", 15))
        remote.write_memory(PHASE_C_STATE_VA + 0x130, struct.pack("<I", 7))

        # Re-calling phase_c_install() (e.g. during USB hot-reload) MUST preserve PC_STATE & open FD!
        assert _call_sh4(remote, hooks, fn["install"], (1,)) == 0
        assert struct.unpack("<II", remote.read_memory(PHASE_C_STATE_VA + 0x04, 8)) == (1, 0)
        assert struct.unpack("<I", remote.read_memory(PHASE_C_STATE_VA + 0x40, 4))[0] == 518
        assert struct.unpack("<I", remote.read_memory(PHASE_C_STATE_VA + 0x104, 4))[0] == 15
        assert struct.unpack("<I", remote.read_memory(PHASE_C_STATE_VA + 0x130, 4))[0] == 7
        # Restore mlg_fd=-1 before running tick tests so stray-fd closer doesn't fire on synthetic fd=15
        remote.write_memory(PHASE_C_STATE_VA + 0x104, struct.pack("<i", -1))
        remote.write_memory(PHASE_C_STATE_VA + 0x130, struct.pack("<I", 1))

        # Speed fallback from INPUT_VALUE_TABLE[8] (SLOT_KIND_PACKED_PAIR: mode=2, v0=0, v1=centi-km/h)
        # With 0x280 absent and mode=0, spd_valid must stay 0 (NO false 2.00 km/h launch!)
        remote.write_memory(INPUT_VAL_VA + 8 * 12, struct.pack("<III", 0, 0, 0))
        _call_sh4(remote, hooks, fn["tick"], (200, MFS1_VA))
        assert struct.unpack("<I", remote.read_memory(PHASE_C_STATE_VA + 0x64, 4))[0] == 0
        # With mode=2 and value1=12345 (123.45 km/h), fallback reads exact 12345!
        remote.write_memory(INPUT_VAL_VA + 8 * 12, struct.pack("<III", 2, 0, 12345))
        _call_sh4(remote, hooks, fn["tick"], (202, MFS1_VA))
        assert struct.unpack("<I", remote.read_memory(PHASE_C_STATE_VA + 0x64, 4))[0] == 1
        assert struct.unpack("<I", remote.read_memory(PHASE_C_STATE_VA + 0x0C, 4))[0] == 12345

        # Steering fallback: remove 0x002 from mailbox (pub_gen=0), seed stock 0x0EC45CC2 = -245 (-24.5 deg)
        remote.write_memory(MAILBOXES_VA + 0x20, struct.pack("<I", 0))
        remote.write_memory(HDLMFD_CURR_VA + 0x0E, struct.pack("<h", -245))
        # Reset mlg_fd=-1, enable Auto MLG, trigger 1 tick + OSM_SendMsg failure -> busy cleared AND buffer/active preserved!
        remote.write_memory(PHASE_C_STATE_VA + 0x08, struct.pack("<I", 1))
        remote.write_memory(PHASE_C_STATE_VA + 0x104, struct.pack("<i", -1))
        remote.write_memory(LAPLOG_SW_VA, struct.pack("<I", 1))
        _set_usb_ready(remote, True)
        _call_sh4(remote, hooks, fn["tick"], (204, MFS1_VA))
        hooks.fail_osm_send = True
        remote.write_memory(LAPLOG_SW_VA, struct.pack("<I", 0))
        _call_sh4(remote, hooks, fn["tick"], (206, MFS1_VA))
        assert struct.unpack("<I", remote.read_memory(PHASE_C_STATE_VA + 0x120, 4))[0] == 0  # mlg_flush_busy cleared!
        assert struct.unpack("<I", remote.read_memory(PHASE_C_STATE_VA + 0x100, 4))[0] == 1  # mlg_active kept for close retry!
        assert struct.unpack("<I", remote.read_memory(PHASE_C_STATE_VA + 0x11C, 4))[0] == 80 # unsent block preserved!
        # Next tick with OSM_SendMsg healthy retries close cleanly and drains the block
        hooks.fail_osm_send = False
        _call_sh4(remote, hooks, fn["tick"], (208, MFS1_VA))
        assert struct.unpack("<I", remote.read_memory(PHASE_C_STATE_VA + 0x100, 4))[0] == 0
        assert len(hooks.osm_queue) == 1
        _tid, msg = hooks.osm_queue.pop(0)
        _dispatch_file_msg(remote, hooks, msg)
        # Check packed SteerAngle inside flushed buffer A (offset 4 + 0x3A..0x3B) = -245 BE
        steer_raw = struct.unpack(">h", remote.read_memory(PHASE_C_BUF_A_VA + 4 + 0x3A, 2))[0]
        assert steer_raw == -245

        # Race guard: mb_tick slightly ahead of worker now_tick (1000 - 1001 = -1) must be treated as fresh!
        _write_can_mailbox(remote, 2, bytes([0, 0, 0, 0, 0x27, 0x10, 0, 0]), tick=1001, gen=50)  # 100.00 km/h
        remote.write_memory(INPUT_VAL_VA + 8 * 12, struct.pack("<III", 0, 0, 0))
        _call_sh4(remote, hooks, fn["tick"], (1000, MFS1_VA))
        assert struct.unpack("<I", remote.read_memory(PHASE_C_STATE_VA + 0x64, 4))[0] == 1
        assert struct.unpack("<I", remote.read_memory(PHASE_C_STATE_VA + 0x0C, 4))[0] == 10000

        # Speed-loss timeout (> 2.0 s invalid speed) aborts RUNNING stand/roll states and zeroes cur_long_g
        remote.write_memory(PHASE_C_STATE_VA + 0x14, struct.pack("<I", 2))
        remote.write_memory(PHASE_C_STATE_VA + 0x28, struct.pack("<I", 2))
        remote.write_memory(PHASE_C_STATE_VA + 0x6C, struct.pack("<i", 55))
        _call_sh4(remote, hooks, fn["tick"], (1300, MFS1_VA))  # 0x280 stale (1300-1001 > 100) & lost > 200 ticks
        assert struct.unpack("<I", remote.read_memory(PHASE_C_STATE_VA + 0x14, 4))[0] == 0
        assert struct.unpack("<I", remote.read_memory(PHASE_C_STATE_VA + 0x28, 4))[0] == 0
        assert struct.unpack("<i", remote.read_memory(PHASE_C_STATE_VA + 0x6C, 4))[0] == 0

        # Continuous HDD logging: LAP START -> LAP STOP emitted across two sessions cleanly!
        remote.write_memory(LAPLOG_SW_VA, struct.pack("<I", 1))
        for sess in range(2):
            remote.write_memory(LAPLOG_SW_VA, struct.pack("<I", 1))
            remote.write_memory(LAP_REC_VA, struct.pack("<H", 1))
            _call_sh4(remote, hooks, fn["tick"], (1400 + sess * 20, MFS1_VA))
            remote.write_memory(LAP_REC_VA, struct.pack("<H", 0))
            _call_sh4(remote, hooks, fn["tick"], (1402 + sess * 20, MFS1_VA))
            remote.write_memory(LAPLOG_SW_VA, struct.pack("<I", 0))
            _call_sh4(remote, hooks, fn["tick"], (1404 + sess * 20, MFS1_VA))
            while hooks.osm_queue:
                _tid, msg = hooks.osm_queue.pop(0)
                _dispatch_file_msg(remote, hooks, msg)
        p2 = parse_and_validate_mlg(bytes(hooks.files["/dev4/USER/MFD/MLOG/MFD_0002.mlg"]))
        p3 = parse_and_validate_mlg(bytes(hooks.files["/dev4/USER/MFD/MLOG/MFD_0003.mlg"]))
        assert [m[2] for m in p2["markers"]] == ["LAP START", "LAP STOP"]
        assert [m[2] for m in p3["markers"]] == ["LAP START", "LAP STOP"]

        # Deferred unhook & TOCTOU-free 0x57 finalize in phase_c_restore() when async flush is in flight:
        # 0x0A171BEE always stays 0, 0x09F0CCD8 kept until HDLMFD_File drains 0x56 + 0x57!
        remote.write_memory(LAPLOG_SW_VA, struct.pack("<I", 1))
        _call_sh4(remote, hooks, fn["tick"], (1500, MFS1_VA))
        assert struct.unpack("<H", remote.read_memory(HMI_LAPLOG_VA, 2))[0] == 0
        # Simulate an in-flight async flush with an open fd
        open_fd = 10
        hooks.open_fds[open_fd] = ["/dev4/USER/MFD/MLOG/MFD_0999.mlg", True, 0]
        hooks.files["/dev4/USER/MFD/MLOG/MFD_0999.mlg"] = bytearray()
        remote.write_memory(PHASE_C_STATE_VA + 0x104, struct.pack("<i", open_fd))
        remote.write_memory(PHASE_C_STATE_VA + 0x120, struct.pack("<I", 1))  # mlg_flush_busy = 1
        remote.write_memory(PHASE_C_STATE_VA + 0x124, struct.pack("<III", PHASE_C_BUF_A_VA, 80, 1))
        fw_va = struct.unpack("<I", remote.read_memory(HOOK_FW_VA, 4))[0]
        assert PHASE_C_VA <= fw_va < PHASE_C_VA + 0x10000
        hooks.osm_queue.clear()
        _call_sh4(remote, hooks, fn["restore"], (0,))
        assert struct.unpack("<H", remote.read_memory(HMI_LAPLOG_VA, 2))[0] == 0
        assert struct.unpack("<I", remote.read_memory(HOOK_FW_VA, 4))[0] == fw_va  # deferred until 0x57!
        # phase_c_restore() MUST have posted FIFO finalize msg 0x57 to HDLMFD_File
        assert any(struct.unpack_from("<I", m, 16)[0] == 0x57 for _t, m in hooks.osm_queue)
        # Re-install WHILE flush_busy == 1: cold-init magic "MFLG" MUST preserve MLOG_STATE (no wipe of fd/busy!),
        # and stale FIFO 0x57 delivered AFTER re-install MUST be a safe no-op!
        _call_sh4(remote, hooks, fn["install"], (0,))
        remote.write_memory(PHASE_C_STATE_VA + 0xE0, struct.pack("<III", 1, 0, 1))
        assert struct.unpack("<i", remote.read_memory(PHASE_C_STATE_VA + 0x104, 4))[0] == open_fd
        assert struct.unpack("<I", remote.read_memory(PHASE_C_STATE_VA + 0x120, 4))[0] == 1
        msg_57 = bytearray(32)
        struct.pack_into("<H", msg_57, 8, 0x11D2)
        struct.pack_into("<I", msg_57, 16, 0x57)
        remote.write_memory(0x0F010000, bytes(msg_57))
        _call_sh4(remote, hooks, struct.unpack("<I", remote.read_memory(HOOK_FW_VA, 4))[0], (0x0F010000,))
        assert open_fd in hooks.open_fds  # still open because installed == 1!
        assert struct.unpack("<I", remote.read_memory(HOOK_FW_VA, 4))[0] == fw_va
        # Now restore for real, deliver 0x56 + 0x57 -> closes fd & restores 0x09216874!
        hooks.osm_queue.clear()
        _call_sh4(remote, hooks, fn["restore"], (0,))
        assert any(struct.unpack_from("<I", m, 16)[0] == 0x57 for _t, m in hooks.osm_queue)
        msg_11d2 = bytearray(32)
        struct.pack_into("<H", msg_11d2, 8, 0x11D2)
        struct.pack_into("<I", msg_11d2, 16, 0x56)
        remote.write_memory(0x0F010000, bytes(msg_11d2))
        _call_sh4(remote, hooks, struct.unpack("<I", remote.read_memory(HOOK_FW_VA, 4))[0], (0x0F010000,))
        remote.write_memory(0x0F010000, bytes(msg_57))
        _call_sh4(remote, hooks, struct.unpack("<I", remote.read_memory(HOOK_FW_VA, 4))[0], (0x0F010000,))
        assert open_fd not in hooks.open_fds
        assert struct.unpack("<i", remote.read_memory(PHASE_C_STATE_VA + 0x104, 4))[0] == -1
        assert struct.unpack("<I", remote.read_memory(PHASE_C_STATE_VA + 0x120, 4))[0] == 0
        assert struct.unpack("<I", remote.read_memory(HOOK_FW_VA, 4))[0] == STK_FW_VA

        # Re-install and check Hero clock holds 0-100 / RUN 0-400M even while roll_state == RUNNING (2)!
        _call_sh4(remote, hooks, fn["install"], (0,))
        remote.write_memory(PHASE_C_STATE_VA + 0xE0, struct.pack("<III", 1, 0, 1))
        remote.write_memory(PHASE_C_STATE_VA + 0x04, struct.pack("<I", 1))   # accel_mode = 1
        remote.write_memory(PHASE_C_STATE_VA + 0x14, struct.pack("<I", 2))   # stand_state = RUNNING
        remote.write_memory(PHASE_C_STATE_VA + 0x1C, struct.pack("<I", 3))   # flags = 0-60 | 0-100 DONE
        remote.write_memory(PHASE_C_STATE_VA + 0x28, struct.pack("<I", 2))   # roll_state = RUNNING too!
        hooks.drawn_texts.clear()
        _call_sh4(remote, hooks, struct.unpack("<I", remote.read_memory(HOOK_L2_VA, 4))[0], (0x0E001000, 14, 67))
        assert "RUN 0-400M" in hooks.drawn_texts

        # >2.0 s speed loss while ARMED (1) MUST disarm stand_state/roll_state and clear prev_tick
        remote.write_memory(PHASE_C_STATE_VA + 0x10, struct.pack("<I", 2000))  # prev_tick = 2000
        remote.write_memory(PHASE_C_STATE_VA + 0x14, struct.pack("<I", 1))     # stand_state = ARMED
        remote.write_memory(PHASE_C_STATE_VA + 0x28, struct.pack("<I", 1))     # roll_state = ARMED
        remote.write_memory(PHASE_C_STATE_VA + 0x38, struct.pack("<I", 0))     # best_0_100 = 0
        _write_can_mailbox(remote, 2, bytes(8), tick=1000, gen=52)
        _call_sh4(remote, hooks, fn["tick"], (2250, MFS1_VA))
        assert struct.unpack("<I", remote.read_memory(PHASE_C_STATE_VA + 0x14, 4))[0] == 0
        assert struct.unpack("<I", remote.read_memory(PHASE_C_STATE_VA + 0x28, 4))[0] == 0
        assert struct.unpack("<I", remote.read_memory(PHASE_C_STATE_VA + 0x10, 4))[0] == 0

        # USB unplug mid-sync MUST post cmd=6 (USB_SYNC_ABORT) without touching active HDD recording!
        remote.write_memory(PHASE_C_STATE_VA + 0x244, struct.pack("<I", 1))   # usb_sync_busy = 1
        hooks.open_fds[40] = ["/dev4/USER/MFD/MLOG/MFD_0002.mlg", False, 0]
        hooks.open_fds[41] = ["/x/MFD/MLOG/MFD_0002.mlg", True, 0]
        remote.write_memory(PHASE_C_STATE_VA + 0x250, struct.pack("<ii", 40, 41))
        _set_usb_ready(remote, False)
        hooks.osm_queue.clear()
        _call_sh4(remote, hooks, fn["tick"], (2252, MFS1_VA))
        assert len(hooks.osm_queue) == 1
        assert struct.unpack("<I", remote.read_memory(PHASE_C_STATE_VA + 0x12C, 4))[0] == 6  # cmd = USB_ABORT
        _tid, msg = hooks.osm_queue.pop(0)
        _dispatch_file_msg(remote, hooks, msg)
        assert 40 not in hooks.open_fds and 41 not in hooks.open_fds
        assert struct.unpack("<I", remote.read_memory(PHASE_C_STATE_VA + 0x244, 4))[0] == 0



def _build_pcfg_v3(
    seq: int,
    accel: int,
    usb_auto: int,
    ecu_en: int,
    auto_usb_ser: int,
    corrupt_crc: bool = False,
) -> bytes:
    body = struct.pack("<5I", seq, accel, usb_auto, ecu_en, auto_usb_ser)
    crc = zlib.crc32(body) & 0xFFFFFFFF
    if corrupt_crc:
        crc ^= 0xCAFEBABE
    return struct.pack("<3I", 0x33464350, 3, crc) + body


def test_mfd_log_atomic_ab_pcfg_ecu_sync_and_c10_c12_guards() -> None:
    """Verify async A/B PCFG.A/B on HDLMFD_File, ECU RPC sync, C10 atomic sync/rotate, and C12 /dev4 mount guard."""
    qemu_bin = _require_qemu()
    with QemuProcess(qemu_bin) as (remote, _caps):
        hooks = _PhaseCHooks()
        fn = _setup_qemu_phase_c(remote, hooks)

        # Seed valid PCFG.A (seq=2, accel=1, usb_auto=0, ecu_en=0, auto_usb_ser=1)
        # and corrupt newer PCFG.B (seq=3, bad CRC) -> must fall back cleanly to PCFG.A!
        hooks.files["/dev4/USER/MFD/MTR/PCFG.A"] = bytearray(_build_pcfg_v3(2, 1, 0, 0, 1))
        hooks.files["/dev4/USER/MFD/MTR/PCFG.B"] = bytearray(_build_pcfg_v3(3, 0, 1, 1, 0, corrupt_crc=True))

        # Cold install(0) MUST NOT block calling open()!
        assert _call_sh4(remote, hooks, fn["install"], (0,)) == 0
        assert not hooks.osm_queue
        assert _call_sh4(remote, hooks, fn["ctrl"], (9, 0, 0)) == 0x02  # cfg_loaded=0, default ecu_en=1

        # First tick schedules cmd=7 (PCFG_LOAD_AB) on HDLMFD_File
        _call_sh4(remote, hooks, fn["tick"], (100, MFS1_VA))
        assert len(hooks.osm_queue) == 1
        assert struct.unpack("<I", remote.read_memory(PHASE_C_STATE_VA + 0x12C, 4))[0] == 7
        _drain_file_queue(remote, hooks)

        # Loaded PCFG.A cleanly: cfg_loaded=1 (bit4), ecu_en=0 (bit1), auto_usb_ser=1 (bit0) -> 0x11!
        assert _call_sh4(remote, hooks, fn["ctrl"], (9, 0, 0)) == 0x11
        assert _call_sh4(remote, hooks, fn["ctrl"], (1, 0, 0)) == 1  # accel_mode
        assert _call_sh4(remote, hooks, fn["ctrl"], (4, 0, 0)) == 0  # usb_auto

        # Next tick syncs ecu_widgets_en=0 -> ECU_CTRL via typed ctrl_cmd(2, 0)!
        _call_sh4(remote, hooks, fn["tick"], (102, MFS1_VA))
        assert (2, 0, 0) in hooks.ecu_ctrl_calls

        # Toggle auto_usb_serial=0 via ctrl_cmd(10, 0, 0) -> schedules async PCFG_SAVE_AB (cmd=8) -> writes PCFG.B (seq=3)!
        assert _call_sh4(remote, hooks, fn["ctrl"], (10, 0, 0)) == 0
        _call_sh4(remote, hooks, fn["tick"], (104, MFS1_VA))
        assert struct.unpack("<I", remote.read_memory(PHASE_C_STATE_VA + 0x12C, 4))[0] == 8
        _drain_file_queue(remote, hooks)
        saved_b = bytes(hooks.files["/dev4/USER/MFD/MTR/PCFG.B"])
        assert len(saved_b) == 32
        mag, ver, crc, seq, acc, uauto, ecu, usbser = struct.unpack("<8I", saved_b)
        assert (mag, ver, seq, acc, uauto, ecu, usbser) == (0x33464350, 3, 3, 1, 0, 0, 0)
        assert crc == (zlib.crc32(saved_b[12:]) & 0xFFFFFFFF)

        # C10 CHECK: ctrl_cmd(6) (REQUEST_SYNC) does NOT queue OSM message on HMI_menu;
        # HDLMFD_Task rotates active segment cleanly on next tick!
        remote.write_memory(LAPLOG_SW_VA, struct.pack("<I", 1))
        _call_sh4(remote, hooks, fn["tick"], (106, MFS1_VA))
        assert struct.unpack("<I", remote.read_memory(PHASE_C_STATE_VA + 0x100, 4))[0] == 1  # mlg_active=1
        hooks.osm_queue.clear()
        assert _call_sh4(remote, hooks, fn["ctrl"], (6, 0, 0)) == 1
        assert hooks.osm_queue == []  # ZERO direct trigger from HMI_menu!
        _call_sh4(remote, hooks, fn["tick"], (108, MFS1_VA))
        assert len(hooks.osm_queue) == 1
        assert struct.unpack("<I", remote.read_memory(PHASE_C_STATE_VA + 0x12C, 4))[0] == 3  # WRITE_AND_CLOSE
        assert struct.unpack("<I", remote.read_memory(PHASE_C_STATE_VA + 0x100, 4))[0] == 0  # rotated!
        _drain_file_queue(remote, hooks)

        # C12 CHECK: With /dev4 NOT mounted (0x0A170CE8 == 0), pc_fw_load_idx MUST NOT set hdd_idx_loaded=1!
        hooks2 = _PhaseCHooks()
        fn2 = _setup_qemu_phase_c(remote, hooks2)
        remote.write_memory(DEV4_READY_VA, struct.pack("<I", 0))
        _call_sh4(remote, hooks2, fn2["install"], (0,))
        remote.write_memory(PHASE_C_STATE_VA + 0xE0, struct.pack("<III", 1, 0, 1))
        remote.write_memory(LAPLOG_SW_VA, struct.pack("<I", 1))
        # Pack 1 record & force flush while /dev4 unmounted
        _call_sh4(remote, hooks2, fn2["tick"], (200, MFS1_VA))
        _call_sh4(remote, hooks2, fn2["ctrl"], (6, 0, 0))
        _call_sh4(remote, hooks2, fn2["tick"], (202, MFS1_VA))
        _drain_file_queue(remote, hooks2)
        assert struct.unpack("<I", remote.read_memory(PHASE_C_STATE_VA + 0x220, 4))[0] == 0  # hdd_idx_loaded stays 0!

        # HIGH AUDIT FIX: Early user toggle (ctrl_cmd 10, field=1 ecu_widgets_en=0) BEFORE cfg_loaded == 1:
        # 1) While /dev4 unmounted & cfg_loaded == 0, tick MUST NOT send cmd=8 (PCFG_SAVE_AB)!
        # 2) Once /dev4 mounts and cmd=7 loads old PCFG.A (seq=10, ecu_widgets_en=1), user's fresh RAM flag
        #    (ecu_widgets_en=0) MUST be preserved and next tick sends cmd=8 writing PCFG.B (seq=11, ecu=0)!
        hooks3 = _PhaseCHooks()
        fn3 = _setup_qemu_phase_c(remote, hooks3)
        hooks3.files["/dev4/USER/MFD/MTR/PCFG.A"] = bytearray(_build_pcfg_v3(10, 0, 1, 1, 0))
        remote.write_memory(DEV4_READY_VA, struct.pack("<I", 0))
        _call_sh4(remote, hooks3, fn3["install"], (0,))
        assert _call_sh4(remote, hooks3, fn3["ctrl"], (10, 1, 0)) == 0  # user toggles ecu_widgets_en = 0 early!
        _call_sh4(remote, hooks3, fn3["tick"], (300, MFS1_VA))
        assert hooks3.osm_queue == []  # MUST NOT fire cmd=8 while cfg_loaded == 0!
        # Mount /dev4 -> tick fires cmd=7 (PCFG_LOAD_AB) -> preserves ecu=0 & records seq=10!
        remote.write_memory(DEV4_READY_VA, struct.pack("<I", 1))
        _call_sh4(remote, hooks3, fn3["tick"], (302, MFS1_VA))
        assert struct.unpack("<I", remote.read_memory(PHASE_C_STATE_VA + 0x12C, 4))[0] == 7
        _drain_file_queue(remote, hooks3)
        assert _call_sh4(remote, hooks3, fn3["ctrl"], (9, 0, 0)) == 0x10  # cfg_loaded=1, ecu_en=0 preserved!
        # Next tick fires cmd=8 (PCFG_SAVE_AB) -> writes PCFG.B with seq=11 and ecu=0!
        _call_sh4(remote, hooks3, fn3["tick"], (304, MFS1_VA))
        assert struct.unpack("<I", remote.read_memory(PHASE_C_STATE_VA + 0x12C, 4))[0] == 8
        _drain_file_queue(remote, hooks3)
        saved_early = bytes(hooks3.files["/dev4/USER/MFD/MTR/PCFG.B"])
        assert struct.unpack("<8I", saved_early)[3] == 11
        assert struct.unpack("<8I", saved_early)[6] == 0  # ecu_widgets_en=0 persisted!

        # Legacy PCFG.dat ("PCF2", 20 B) fallback verification
        hooks4 = _PhaseCHooks()
        fn4 = _setup_qemu_phase_c(remote, hooks4)
        hooks4.files["/dev4/USER/MFD/MTR/PCFG.dat"] = bytearray(struct.pack("<5I", 0x32464350, 1, 0, 0, 1))
        _call_sh4(remote, hooks4, fn4["install"], (0,))
        _call_sh4(remote, hooks4, fn4["tick"], (400, MFS1_VA))
        _drain_file_queue(remote, hooks4)
        assert _call_sh4(remote, hooks4, fn4["ctrl"], (9, 0, 0)) == 0x11  # cfg_loaded=1, ecu=0, auto_usb_ser=1
        assert _call_sh4(remote, hooks4, fn4["ctrl"], (1, 0, 0)) == 1     # accel=1

        # Fresh machine early Settings (0x0A170CE8 == 0, no PCFG): SET_CFG_FLAG(2, 1) (log_enabled=1)
        # confirms /dev4, persists packed log_en_cfg (bits 1..2 = 0b11 -> word7 = 0x6) in PCFG.B,
        # and restores Nismo=1 + LapLogSw=1 on next cold boot BEFORE MFD Main ever opens!
        hooks5 = _PhaseCHooks()
        fn5 = _setup_qemu_phase_c(remote, hooks5)
        remote.write_memory(DEV4_READY_VA, struct.pack("<I", 0))
        _call_sh4(remote, hooks5, fn5["install"], (0,))
        assert _call_sh4(remote, hooks5, fn5["ctrl"], (10, 2, 1)) == 1
        assert (_call_sh4(remote, hooks5, fn5["ctrl"], (9, 0, 0)) & 0x60) == 0x60
        # Tick 1 fires cmd=7 (PCFG_LOAD_AB -> dev4_confirmed=1 marks cfg_loaded=1); Tick 2 fires cmd=8 (save)!
        _call_sh4(remote, hooks5, fn5["tick"], (500, MFS1_VA))
        assert struct.unpack("<I", remote.read_memory(PHASE_C_STATE_VA + 0x12C, 4))[0] == 7
        _drain_file_queue(remote, hooks5)
        _call_sh4(remote, hooks5, fn5["tick"], (502, MFS1_VA))
        assert struct.unpack("<I", remote.read_memory(PHASE_C_STATE_VA + 0x12C, 4))[0] == 8
        _drain_file_queue(remote, hooks5)
        saved_log_b = bytes(hooks5.files["/dev4/USER/MFD/MTR/PCFG.B"])
        assert struct.unpack("<8I", saved_log_b)[7] == 0x6  # auto_usb=0 | (log_en_saved=1<<1) | (log_en_val=1<<2)

        # Next cold boot (0x0A170CE8 == 0, Nismo=0, LapLogSw=0): PCFG load restores Nismo=1 & LapLogSw=1!
        hooks6 = _PhaseCHooks()
        fn6 = _setup_qemu_phase_c(remote, hooks6)
        hooks6.files["/dev4/USER/MFD/MTR/PCFG.B"] = bytearray(saved_log_b)
        remote.write_memory(DEV4_READY_VA, struct.pack("<I", 0))
        remote.write_memory(0x0A171C40, struct.pack("<II", 0, 0))  # LapLogSw=0, Nismo=0
        _call_sh4(remote, hooks6, fn6["install"], (0,))
        assert _call_sh4(remote, hooks6, fn6["ctrl"], (10, 3, 1)) == 1  # confirm_dev4
        _call_sh4(remote, hooks6, fn6["tick"], (600, MFS1_VA))
        _drain_file_queue(remote, hooks6)
        assert struct.unpack("<II", remote.read_memory(0x0A171C40, 8)) == (1, 1)  # LapLogSw=1, Nismo=1!
        assert (_call_sh4(remote, hooks6, fn6["ctrl"], (9, 0, 0)) & 0x70) == 0x70  # loaded + saved + val=1
