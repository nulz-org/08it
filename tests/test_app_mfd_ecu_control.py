"""QEMU SH-4 executable tests for pure modular ECU_CTRL plugin (ABI v2.0)."""

from __future__ import annotations

import shutil
import struct
from typing import TYPE_CHECKING, Any

import pytest

if TYPE_CHECKING:
    from tools.qemu_sh4_execution import GdbRemote

from tools.app_mfd_ecu_control import (
    DEFAULT_ECU_CTRL_BIN,
    ECU_CTRL_ABI_VERSION,
    ECU_CTRL_INIT_MAGIC,
    ECU_CTRL_MAGIC,
    ECU_CTRL_STATE_SIZE,
    ECU_CTRL_STATE_VA,
    ECU_CTRL_VA,
    ECU_WIDGET_BIG_RECTS,
    ECU_WIDGET_CIDS,
    ECU_WIDGET_SMALL_RECTS,
    build_0x6ff_frame,
    load_ecu_control_blob,
    parse_ecu_control_header,
)
from tools.qemu_sh4_execution import (
    REGISTER_PC,
    REGISTER_PR,
    REGISTER_SR,
    RETURN_SENTINEL,
    SPECIAL_SEEDS,
    QemuProcess,
    require_registers_preserved,
    seed_registers,
)

MFS1_BASE = 0x0ECCD560
MAILBOXES_BASE = 0x0ECCD690
V6_RT_BASE = 0x0ECCD630
EXT_INPUT_PTR_VA = 0x0ECCDB18
HEAP_BUF_VA = 0x0C600000
EDIT_MODE_VA = 0x0A170CF8
UI_STR_BASE_VA = 0x09FE6A60
MFD_SHEET_PTR_VA = 0x09990EF4
WTBL_VA = 0x0C821DB0

# Key ECU_STATE offsets (ECU_CTRL_STATE_VA = 0x0A00B500)
OFF_INIT_MAGIC = 0x00
OFF_INSTALLED = 0x04
OFF_INNER_ACTIVE = 0x10
OFF_TX_HANDLE = 0x1C
OFF_TX_RETRY_CD = 0x20
OFF_INNER_BTN = 0x24
OFF_ACK_STATE = 0x50
OFF_TOUCH_PENDING = 0x60
OFF_TOUCH_CTRL = 0x64
OFF_TOUCH_CID = 0x68
OFF_ACTIVE_MAP = 0x94
OFF_ACK_CLEAR_CD = 0xA0
OFF_ACK_CID = 0xCC
OFF_MFD_MAIN_ON = 0x168
OFF_TOUCH_BTN = 0x1BC
OFF_EAT_REL_KEY = 0x254

STUB_CSYNC = 0x092E2E40
STUB_TIME10 = 0x09370340
STUB_GETSCR = 0x08AAAA18
STUB_INVAL = 0x08A9A520
STUB_GPROP = 0x08A9BA9C
STUB_GSZ = 0x08A982CC
STUB_GFOC = 0x08A99660
STUB_GPRS = 0x08A958DC
STUB_SETDCB = 0x08B3E5A0
STUB_REGIST = 0x08B3E600
STUB_START = 0x08B3EA24
STUB_CANW = 0x08B3EC38
STUB_SCTX = 0x091F9C08
STUB_RCTX = 0x091F9C68
STUB_SFNT = 0x0800A090
STUB_SFTBL = 0x0800A14C
STUB_A1DC = 0x0800A1DC
STUB_A05C = 0x0800A05C
STUB_XGL_ISEN = 0x080056EC
STUB_75E4 = 0x080075E4
STUB_XGL_DIS = 0x08007938
STUB_A498 = 0x0800A498
STUB_A19C = 0x0800A19C
STUB_SBG = 0x091F9EAC
STUB_C364 = 0x0800C364
STUB_SFSZ = 0x0800A0EC
STUB_SCOL = 0x091F9E3C
STUB_RECT = 0x08014BDC
STUB_DTXT = 0x091F9EC4
STUB_DIMG = 0x091F9CE0
STUB_BEEP = 0x08A83BA8

# Non-stock pre-installed chained hook targets (simulating MFD_UI / MFDM below ECU_CTRL)
STUB_CHAIN_L0 = 0x091EF698
STUB_CHAIN_L1 = 0x091EF830
STUB_CHAIN_L2 = 0x091EFCC0
STUB_CHAIN_SOPEN = 0x091E314C
STUB_CHAIN_MSG = 0x091E38DC
STUB_CHAIN_CLOSE = 0x091E8144
STUB_CHAIN_TOUCH = (
    0x0C80EE10  # intentionally NOT stock 0x08338134 -> proves saved_hooks[6] chaining!
)
STUB_CHAIN_SW = (
    0x0C80EE20  # intentionally NOT stock 0x0914C684 -> proves saved_hooks[7] chaining!
)

HOOK_TARGETS: tuple[tuple[int, int], ...] = (
    (0x09990D3C, STUB_CHAIN_L0),
    (0x09990D40, STUB_CHAIN_L1),
    (0x09990D44, STUB_CHAIN_L2),
    (0x09EFD214, STUB_CHAIN_SOPEN),
    (0x09EFD424, STUB_CHAIN_MSG),
    (0x09EFD1FC, STUB_CHAIN_CLOSE),
    (0x08338C30, STUB_CHAIN_TOUCH),
    (0x0914C664, STUB_CHAIN_SW),
)

# 4 CAN mailboxes resolved by ECU_CTRL v2 (0x0280 removed)
MFS1_TEST_IDS: tuple[int, ...] = (0x06F2, 0x06F3, 0x06F7, 0x06F8)


class _EcuCtrlHarness:
    def __init__(self, remote: GdbRemote) -> None:
        self.remote = remote
        self.tick10 = 1000
        self.can_handle = 29
        self.regist_fail = False
        self.can_write_ok = True
        self.tx_frames: list[tuple[int, bytes]] = []
        self.reg_calls: list[dict[str, int]] = []
        self.inval_calls: list[int] = []
        self.drawn_texts: list[tuple[int, int, str]] = []
        self.drawn_rects: list[tuple[int, int, int, int]] = []
        self.drawn_imgs: list[tuple[int, int, int]] = []
        self.drawn_colors: list[int] = []
        self.chained_calls: list[tuple[str, tuple[int, ...]]] = []
        self.widget_cids: dict[int, int] = {}
        self.widget_sizes: dict[int, tuple[int, int]] = {}
        self.focused_widget = 0
        self.pressed_widget = 0
        self.xgl_fill_enabled = False
        self.xgl_enable_calls: list[int] = []
        self.xgl_disable_calls: list[int] = []
        self.stubs: dict[int, Any] = {
            STUB_CSYNC: self._st_nop0,
            STUB_TIME10: lambda _r: self.tick10,
            STUB_GETSCR: lambda _r: 0x0C700000,
            STUB_INVAL: self._st_inval,
            STUB_GPROP: self._st_gprop,
            STUB_GSZ: self._st_gsz,
            STUB_GFOC: lambda _r: self.focused_widget,
            STUB_GPRS: lambda _r: self.pressed_widget,
            STUB_SETDCB: self._st_setdcb,
            STUB_REGIST: self._st_regist,
            STUB_START: self._st_start,
            STUB_CANW: self._st_canw,
            STUB_SCTX: self._st_nop0,
            STUB_RCTX: self._st_nop0,
            STUB_SFNT: self._st_nop0,
            STUB_SFTBL: self._st_nop0,
            STUB_A1DC: self._st_nop0,
            STUB_A05C: self._st_nop0,
            STUB_XGL_ISEN: self._st_xgl_isen,
            STUB_75E4: self._st_xgl_en,
            STUB_XGL_DIS: self._st_xgl_dis,
            STUB_A498: self._st_nop0,
            STUB_A19C: self._st_nop0,
            STUB_SBG: self._st_nop0,
            STUB_C364: self._st_nop0,
            STUB_SFSZ: self._st_nop0,
            STUB_SCOL: self._st_scol,
            STUB_RECT: self._st_rect,
            STUB_DTXT: self._st_dtxt,
            STUB_DIMG: self._st_dimg,
            STUB_BEEP: self._st_beep,
            STUB_CHAIN_L0: lambda r: self._st_chain("chain_l0", r, 0),
            STUB_CHAIN_L1: lambda r: self._st_chain("chain_l1", r, 0),
            STUB_CHAIN_L2: lambda r: self._st_chain("chain_l2", r, 0),
            STUB_CHAIN_SOPEN: lambda r: self._st_chain("chain_sopen", r, 0),
            STUB_CHAIN_MSG: lambda r: self._st_chain("chain_msg", r, 0),
            STUB_CHAIN_CLOSE: lambda r: self._st_chain("chain_close", r, 0),
            STUB_CHAIN_TOUCH: lambda r: self._st_chain("chain_touch", r, 0),
            STUB_CHAIN_SW: lambda r: self._st_chain("chain_sw", r, 1),
        }

    def install_breakpoints(self) -> None:
        self.remote.insert_breakpoint(RETURN_SENTINEL)
        self.remote.write_memory(RETURN_SENTINEL, b"\x09\x00\x09\x00")
        for va in self.stubs:
            self.remote.insert_breakpoint(va)
            self.remote.write_memory(va, b"\x09\x00\x09\x00")

    def setup_environment(self) -> None:
        for va, orig in HOOK_TARGETS:
            self.remote.write_memory(va, struct.pack("<I", orig))
        self.remote.write_memory(0x0C700000, struct.pack("<I", 0x01A02711))
        self.remote.write_memory(MFD_SHEET_PTR_VA, struct.pack("<I", 0x01A02711))
        self.remote.write_memory(EDIT_MODE_VA, struct.pack("<I", 0))

        self.remote.write_memory(HEAP_BUF_VA, bytes(0x6400))
        self.remote.write_memory(V6_RT_BASE + 0x10, struct.pack("<I", HEAP_BUF_VA))
        self.remote.write_memory(
            EXT_INPUT_PTR_VA, struct.pack("<I", HEAP_BUF_VA + 0x4200)
        )
        self.remote.write_memory(UI_STR_BASE_VA + 0x5F08 * 4, bytes(8 * 4))
        for s in range(7):
            w_ptr = 0x0C710000 + s * 0x100
            self.remote.write_memory(WTBL_VA + s * 12, struct.pack("<I", w_ptr))
            self.remote.write_memory(w_ptr + 0x10, struct.pack("<I", 0x0C700000))

        self.remote.write_memory(MFS1_BASE - 4, struct.pack("<I", len(MFS1_TEST_IDS)))
        self.remote.write_memory(MFS1_BASE, struct.pack("<I", 0x3153464D))
        self.remote.write_memory(MFS1_BASE + 0x4C, struct.pack("<I", MAILBOXES_BASE))
        self.remote.write_memory(
            MFS1_BASE + 0x60,
            struct.pack(f"<{len(MFS1_TEST_IDS)}H", *MFS1_TEST_IDS),
        )
        self.remote.write_memory(MAILBOXES_BASE, bytes(len(MFS1_TEST_IDS) * 40))

    def write_mailbox(
        self, can_id: int, payload: bytes, mb_tick: int, gen: int
    ) -> None:
        idx = MFS1_TEST_IDS.index(can_id)
        mb_va = MAILBOXES_BASE + idx * 40
        slot_va = mb_va + (gen & 1) * 16
        assert len(payload) == 8
        self.remote.write_memory(slot_va, payload + struct.pack("<II", mb_tick, 8))
        self.remote.write_memory(mb_va + 0x20, struct.pack("<I", gen))

    def read_u32(self, va: int) -> int:
        return struct.unpack("<I", self.remote.read_memory(va, 4))[0]

    def read_cstr(self, va: int) -> str:
        raw = self.remote.read_memory(va, 64)
        nul = raw.find(0)
        if nul >= 0:
            raw = raw[:nul]
        return raw.decode("ascii", errors="replace")

    def _st_nop0(self, _regs: list[int]) -> int:
        return 0

    def _st_inval(self, regs: list[int]) -> int:
        self.inval_calls.append(regs[4])
        return 0

    def _st_gprop(self, regs: list[int]) -> int:
        return self.widget_cids.get(regs[4], 0) if regs[5] == 0 else 0

    def _st_gsz(self, regs: list[int]) -> int:
        w, h = self.widget_sizes.get(regs[4], (260, 182))
        self.remote.write_memory(regs[5], struct.pack("<h", w))
        self.remote.write_memory(regs[6], struct.pack("<h", h))
        return 0

    def _st_setdcb(self, regs: list[int]) -> int:
        default_words = [
            0,
            1,
            0xFFFFFFFF,
            10,
            0xFFFFFFFF,
            0x30,
            0xFFFFFFFF,
            0xFFFFFFFF,
            0,
            0x30,
        ]
        self.remote.write_memory(regs[4], struct.pack("<10I", *default_words))
        return 0

    def _st_regist(self, regs: list[int]) -> int:
        sp_words = struct.unpack("<10I", self.remote.read_memory(regs[15], 40))
        self.reg_calls.append(
            {
                "generation": sp_words[1],
                "rx_can_id": sp_words[2],
                "tx_can_id": sp_words[4],
            }
        )
        return 0 if self.regist_fail else self.can_handle

    def _st_start(self, regs: list[int]) -> int:
        assert regs[4] == self.can_handle
        return 0

    def _st_canw(self, regs: list[int]) -> int:
        frame = self.remote.read_memory(regs[5], regs[6])
        self.tx_frames.append((regs[4], frame))
        return 8 if self.can_write_ok else 0

    def _st_scol(self, regs: list[int]) -> int:
        self.drawn_colors.append(regs[5])
        return 0

    def _st_rect(self, regs: list[int]) -> int:
        assert regs[4] == 0x0C801000
        y2 = struct.unpack("<I", self.remote.read_memory(regs[15], 4))[0]
        self.drawn_rects.append((regs[5], regs[6], regs[7], y2))
        return 0

    def _st_dtxt(self, regs: list[int]) -> int:
        assert regs[4] == 0x0C801000
        cstr_va = struct.unpack("<I", self.remote.read_memory(regs[15] + 8, 4))[0]
        self.drawn_texts.append((regs[5], regs[6], self.read_cstr(cstr_va)))
        return 0

    def _st_dimg(self, regs: list[int]) -> int:
        assert regs[4] == 0x0C801000
        self.drawn_imgs.append((regs[5], regs[6], regs[7]))
        return 0

    def _st_beep(self, _regs: list[int]) -> int:
        return 0

    def _st_xgl_isen(self, regs: list[int]) -> int:
        if regs[5] == 0x2000:
            return 1 if self.xgl_fill_enabled else 0
        return 0

    def _st_xgl_en(self, regs: list[int]) -> int:
        self.xgl_enable_calls.append(regs[5])
        if regs[5] == 0x2000:
            self.xgl_fill_enabled = True
        return 0

    def _st_xgl_dis(self, regs: list[int]) -> int:
        self.xgl_disable_calls.append(regs[5])
        if regs[5] == 0x2000:
            self.xgl_fill_enabled = False
        return 0

    def _st_chain(self, name: str, regs: list[int], ret: int) -> int:
        self.chained_calls.append((name, (regs[4], regs[5], regs[6], regs[7])))
        return ret

    def call(
        self,
        entry: int,
        *args: int,
        scenario: str = "call",
        max_stops: int = 5000,
    ) -> int:
        r4, r5, r6, r7 = (*args, 0, 0, 0, 0)[:4]
        self.remote.write_register(REGISTER_SR, SPECIAL_SEEDS[REGISTER_SR])
        seed_registers(self.remote, pc=entry)
        self.remote.write_register(4, r4 & 0xFFFFFFFF)
        self.remote.write_register(5, r5 & 0xFFFFFFFF)
        self.remote.write_register(6, r6 & 0xFFFFFFFF)
        self.remote.write_register(7, r7 & 0xFFFFFFFF)
        for _ in range(max_stops):
            self.remote.continue_execution()
            regs = self.remote.read_registers()
            pc = regs[REGISTER_PC]
            if pc == RETURN_SENTINEL:
                require_registers_preserved(regs, special=False, scenario=scenario)
                return regs[0]
            if pc in self.stubs:
                ret = self.stubs[pc](regs) & 0xFFFFFFFF
                self.remote.write_register(0, ret)
                self.remote.write_register(REGISTER_PC, regs[REGISTER_PR])
                continue
            raise AssertionError(f"Unexpected stop at PC=0x{pc:08x} during {scenario}")
        raise AssertionError(f"Exceeded {max_stops} stops during {scenario}")


def test_ecu_control_header_and_modular_widget_geometry() -> None:
    if not DEFAULT_ECU_CTRL_BIN.is_file():
        pytest.skip(f"{DEFAULT_ECU_CTRL_BIN} not built")
    blob = load_ecu_control_blob(DEFAULT_ECU_CTRL_BIN)
    hdr = parse_ecu_control_header(blob)
    assert hdr["magic"] == ECU_CTRL_MAGIC
    assert hdr["abi_ver"] == ECU_CTRL_ABI_VERSION
    assert hdr["state_va"] == ECU_CTRL_STATE_VA
    for key in ("install", "restore", "tick", "ctrl"):
        assert ECU_CTRL_VA <= hdr[key] < ECU_CTRL_VA + len(blob), key

    for table, bw, bh in (
        (ECU_WIDGET_SMALL_RECTS, 260, 182),
        (ECU_WIDGET_BIG_RECTS, 522, 366),
    ):
        assert set(table) == set(ECU_WIDGET_CIDS)
        for cid, rects in table.items():
            for i, (name, x, y, w, h) in enumerate(rects):
                assert x >= 8 and x + w <= bw - 8, f"cid {cid} {name} X OOB"
                assert y >= 40 and y + h <= bh - 10, f"cid {cid} {name} Y OOB"
                for j in range(i + 1, len(rects)):
                    n2, x2, y2, w2, h2 = rects[j]
                    overlap = not (
                        x + w <= x2 or x2 + w2 <= x or y + h <= y2 or y2 + h2 <= y
                    )
                    assert not overlap, f"cid {cid} {name} overlaps {n2}"


@pytest.mark.slow
def test_ecu_control_lifecycle_ctrl_cmd_toml_guard_and_restore() -> None:
    """Verify ABI v2 install, ctrl_cmd(1/2) immediate view_meta sync, TOML collision guard & clean restore."""
    qemu_bin = shutil.which("qemu-system-sh4")
    if qemu_bin is None:
        pytest.skip("qemu-system-sh4 not installed")
    if not DEFAULT_ECU_CTRL_BIN.is_file():
        pytest.skip(f"{DEFAULT_ECU_CTRL_BIN} not built")
    blob = load_ecu_control_blob(DEFAULT_ECU_CTRL_BIN)
    hdr = parse_ecu_control_header(blob)
    with QemuProcess(qemu_bin) as (remote, _):
        remote.write_memory(ECU_CTRL_VA, blob)
        remote.write_memory(ECU_CTRL_STATE_VA, b"\xaa" * ECU_CTRL_STATE_SIZE)
        h = _EcuCtrlHarness(remote)
        h.install_breakpoints()
        h.setup_environment()

        # Pre-populate view_meta[58] as a user TOML widget (widget_type = 0x05 != 0x10)
        vm58_va = HEAP_BUF_VA + 0x4640 + 58 * 32
        toml_vm58 = struct.pack("<BBBB", 58, 1, 0x05, 0) + b"\x77" * 28
        remote.write_memory(vm58_va, toml_vm58)

        # 1. Cold install -> zeroes BSS, installs 8 hooks, binds SIDs 0x5F08..0x5F0F & view_meta[56,57,59] (preserving TOML [58]!)
        assert h.call(hdr["install"], 0, scenario="install_cold") == 0
        assert h.read_u32(ECU_CTRL_STATE_VA + OFF_INIT_MAGIC) == ECU_CTRL_INIT_MAGIC
        assert h.read_u32(ECU_CTRL_STATE_VA + OFF_INSTALLED) == 1
        assert h.call(hdr["ctrl"], 1, scenario="ctrl_get_enabled") == 1
        for va, orig in HOOK_TARGETS:
            assert h.read_u32(va) != orig, f"Hook 0x{va:08x} not installed"

        # TOML view_meta[58] MUST remain untouched!
        assert remote.read_memory(vm58_va, 32) == toml_vm58
        for idx, cid in ((0, 56), (1, 57), (3, 59)):
            vm_va = HEAP_BUF_VA + 0x4640 + cid * 32
            raw_vm = remote.read_memory(vm_va, 32)
            assert raw_vm[0] == cid and raw_vm[2] == 0x10
            picker_sid = struct.unpack_from("<H", raw_vm, 0x18)[0]
            assert picker_sid == 0x5F08 + idx
            assert (
                h.read_cstr(h.read_u32(UI_STR_BASE_VA + picker_sid * 4))
                == ECU_WIDGET_CIDS[cid]
            )

        # 2. ctrl_cmd(2, 0) disables ECU widgets immediately & clears ONLY ECU view_meta cid bytes (leaving TOML [58] intact!)
        assert h.call(hdr["ctrl"], 2, 0, scenario="ctrl_disable") == 0
        assert h.call(hdr["ctrl"], 1, scenario="ctrl_get_disabled") == 0
        assert remote.read_memory(HEAP_BUF_VA + 0x4640 + 56 * 32, 1) == b"\x00"
        assert remote.read_memory(HEAP_BUF_VA + 0x4640 + 57 * 32, 1) == b"\x00"
        assert remote.read_memory(HEAP_BUF_VA + 0x4640 + 59 * 32, 1) == b"\x00"
        assert remote.read_memory(vm58_va, 32) == toml_vm58

        # 3. Clear TOML [58] & ctrl_cmd(2, 1) re-enables all 4 view_meta[56..59] immediately!
        remote.write_memory(vm58_va, bytes(32))
        assert h.call(hdr["ctrl"], 2, 1, scenario="ctrl_enable") == 1
        assert remote.read_memory(vm58_va, 4)[:3] == bytes([58, 1, 0x10])

        # 4. Warm restore (warm=1) unhooks all 8 hooks & clears view_meta while keeping SIDs 0x5F08..0x5F0F
        assert h.call(hdr["restore"], 1, scenario="restore_warm") == 0
        for va, orig in HOOK_TARGETS:
            assert h.read_u32(va) == orig, f"Hook 0x{va:08x} not restored on warm=1"
        assert h.read_u32(UI_STR_BASE_VA + 0x5F08 * 4) != 0

        # 5. Reinstall warm=1 then full DEACTIVATE (warm=0) -> clears SIDs 0x5F08..0x5F0F & restores all 8 hooks!
        assert h.call(hdr["install"], 1, scenario="reinstall_warm") == 0
        assert h.call(hdr["restore"], 0, scenario="restore_cold") == 0
        for va, orig in HOOK_TARGETS:
            assert h.read_u32(va) == orig, f"Hook 0x{va:08x} not restored on warm=0"
        for i in range(8):
            assert h.read_u32(UI_STR_BASE_VA + (0x5F08 + i) * 4) == 0


def _verify_chaining_and_xgl(
    h: _EcuCtrlHarness,
    remote: GdbRemote,
    hdr: dict[str, int],
    hooks: dict[str, int],
) -> tuple[int, int, int]:
    l0_hook = hooks["l0"]
    l1_hook = hooks["l1"]
    l2_hook = hooks["l2"]
    sopen_hook = hooks["sopen"]
    touch_hook = hooks["touch"]
    sw_hook = hooks["sw"]
    sw_msg = 0x0C802100
    out_evt = 0x0C802200

    # Open MFD Main via sopen hook (r5=4 OPEN) -> sets mfd_main_on = 1, clears slot_rects, chains saved_hooks[3]
    # Non-OPEN events (r5 != 4) skip slot_rects reset & chain cleanly.
    remote.write_memory(ECU_CTRL_STATE_VA + 0x1C0, struct.pack("<I", 0xCAFEBABE))
    h.call(sopen_hook, 0, 8, scenario="sopen_non_open_skip")
    assert h.read_u32(ECU_CTRL_STATE_VA + 0x1C0) == 0xCAFEBABE
    h.chained_calls.clear()
    h.call(sopen_hook, 0, 4, scenario="sopen")
    assert h.read_u32(ECU_CTRL_STATE_VA + 0x1C0) == 0
    assert h.read_u32(ECU_CTRL_STATE_VA + OFF_MFD_MAIN_ON) == 1
    assert any(c[0] == "chain_sopen" for c in h.chained_calls)

    # Regular gauge passes through L0/L1/L2 to chained targets
    w_s1, w_s2, w_s3, w_reg = 0x0C710100, 0x0C710200, 0x0C710300, 0x0C710500
    h.widget_cids = {w_s1: 56, w_s2: 57, w_s3: 58, w_reg: 45}
    h.widget_sizes = dict.fromkeys(h.widget_cids, (260, 182))
    h.chained_calls.clear()
    h.call(l0_hook, w_reg, 0x0C801000, 270, 241, scenario="reg_l0")
    h.call(l1_hook, w_reg, 0x0C801000, 270, 241, scenario="reg_l1")
    h.call(l2_hook, w_reg, 0x0C801000, 270, 241, scenario="reg_l2")
    assert [c[0] for c in h.chained_calls] == ["chain_l0", "chain_l1", "chain_l2"]

    # Unhandled touch & SW events MUST chain to saved_hooks[6/7] (STUB_CHAIN_TOUCH / STUB_CHAIN_SW), NOT hardcoded stock!
    h.chained_calls.clear()
    h.call(touch_hook, 0, 750, 440, scenario="touch_chains_saved6")
    remote.write_memory(sw_msg, struct.pack("<IIHHII", 0, 0, 0, 0x4A38, 0x01020202, 0))
    assert h.call(sw_hook, sw_msg, out_evt, scenario="sw_chains_saved7") == 1
    assert [c[0] for c in h.chained_calls] == ["chain_touch", "chain_sw"]

    # Seed CAN mailboxes (Map 3, 0x6F8 v3 ONLINE) & render cid 56 @ (8, 57) and cid 57 @ (270, 57)
    h.write_mailbox(
        0x06F8, bytes([3, 0x94, 0xE7, 0x10, 0, 0, 0, 0]), mb_tick=1000, gen=1
    )
    h.write_mailbox(0x06F3, bytes([0, 0, 0, 0, 0, 0, 0, 2]), mb_tick=1000, gen=1)
    h.write_mailbox(0x06F2, bytes(8), mb_tick=1000, gen=1)
    h.write_mailbox(0x06F7, bytes(8), mb_tick=1000, gen=1)

    # Verify XGL_FILL (0x2000) save/restore across L0/L1/L2 both when initially False and True
    for init_fill in (False, True):
        h.xgl_fill_enabled = init_fill
        h.call(l0_hook, w_s1, 0x0C801000, 8, 57, scenario=f"l0_xgl_{init_fill}")
        assert h.xgl_fill_enabled is init_fill
        h.call(l1_hook, w_s1, 0x0C801000, 8, 57, scenario=f"l1_xgl_{init_fill}")
        assert h.xgl_fill_enabled is init_fill
        h.call(l2_hook, w_s1, 0x0C801000, 8, 57, scenario=f"l2_xgl_{init_fill}")
        assert h.xgl_fill_enabled is init_fill
    h.call(l1_hook, w_s2, 0x0C801000, 270, 57, scenario="l1_s2")
    h.call(l2_hook, w_s2, 0x0C801000, 270, 57, scenario="l2_s2")
    h.call(l1_hook, w_s3, 0x0C801000, 532, 57, scenario="l1_s3")
    h.call(l2_hook, w_s3, 0x0C801000, 532, 57, scenario="l2_s3")
    h.call(hdr["tick"], scenario="tick_poll_initial")
    assert h.read_u32(ECU_CTRL_STATE_VA + OFF_ACTIVE_MAP) == 3
    return w_s1, w_s2, w_s3


def _verify_tx_backoff_and_ack(
    h: _EcuCtrlHarness,
    remote: GdbRemote,
    hdr: dict[str, int],
    touch_hook: int,
) -> None:
    # 1. TX Registration Backoff Retry: first MGR_Can_Regist fails -> tx_retry_cd = 100, no spam during cooldown!
    h.regist_fail = True
    h.reg_calls.clear()
    h.tx_frames.clear()
    # Tap MAP 4 button on w_s1 (8, 57), btn MAP 4 rect = (155, 96, 43, 43) -> screen x=184, y=174
    h.call(touch_hook, 0, 184, 174, scenario="touch_map4_single_pass")
    assert h.read_u32(ECU_CTRL_STATE_VA + OFF_TOUCH_PENDING) == 1
    assert h.read_u32(ECU_CTRL_STATE_VA + OFF_TOUCH_CTRL) == 3  # MAP 4
    assert h.read_u32(ECU_CTRL_STATE_VA + OFF_TOUCH_CID) == 56
    assert h.read_u32(ECU_CTRL_STATE_VA + OFF_TOUCH_BTN) == 3

    h.tick10 += 2
    h.call(hdr["tick"], scenario="tick_tx_regist_fail")
    assert len(h.reg_calls) == 1
    assert h.read_u32(ECU_CTRL_STATE_VA + OFF_TX_HANDLE) == 0
    assert h.read_u32(ECU_CTRL_STATE_VA + OFF_TX_RETRY_CD) == 100
    assert h.read_u32(ECU_CTRL_STATE_VA + OFF_ACK_CID) == 56

    # While tx_retry_cd > 0, another TX attempt MUST NOT spam MGR_Can_Regist
    h.call(touch_hook, 0, 184, 174, scenario="touch_during_backoff")
    h.tick10 += 2
    h.call(hdr["tick"], scenario="tick_during_backoff")
    assert len(h.reg_calls) == 1  # no spam!
    assert h.read_u32(ECU_CTRL_STATE_VA + OFF_TX_RETRY_CD) == 99

    # Fast-forward remaining 99 ticks -> tx_retry_cd reaches 0, MGR_Can_Regist succeeds & transmits 0x6FF!
    h.regist_fail = False
    remote.write_memory(ECU_CTRL_STATE_VA + OFF_TX_RETRY_CD, struct.pack("<I", 1))
    h.tick10 += 10
    h.call(hdr["tick"], scenario="tick_backoff_expires")
    assert h.read_u32(ECU_CTRL_STATE_VA + OFF_TX_RETRY_CD) == 0

    # 2. Tap MAP 4 again -> always sends 0x40 MAP_SELECT with persist=1 (40 03 01 ...), then 0x6F8 ACK -> 3s auto-clear!
    h.call(touch_hook, 0, 184, 174, scenario="touch_map4_ok")
    h.tick10 += 2
    h.call(hdr["tick"], scenario="tick_tx_map4_ok")
    assert h.read_u32(ECU_CTRL_STATE_VA + OFF_TX_HANDLE) == 29
    assert h.tx_frames[-1] == (29, build_0x6ff_frame(bytes.fromhex("400301000000")))
    assert h.read_u32(ECU_CTRL_STATE_VA + OFF_ACK_STATE) == 1  # WAIT_ACK
    assert h.read_u32(ECU_CTRL_STATE_VA + OFF_ACK_CID) == 56

    # Deliver matching 0x6F8 ACK (b4=overruns, b5=aborts, b6=watch_state, b7=(reject_cnt<<4)|err_code=0x00 OK)
    h.tick10 += 5
    h.write_mailbox(
        0x06F8,
        bytes([3, 0x94, 0xE7, 0x10, 0x00, 0x00, 0x00, 0x00]),
        mb_tick=h.tick10,
        gen=2,
    )
    assert h.call(hdr["tick"], scenario="tick_rx_ack") == 0
    assert h.read_u32(ECU_CTRL_STATE_VA + OFF_ACK_STATE) == 2  # ACK OK
    assert h.read_u32(ECU_CTRL_STATE_VA + OFF_ACK_CLEAR_CD) == 150

    # Simulate countdown to 1 then final tick -> auto-clears ack_state & ack_cid to 0!
    remote.write_memory(ECU_CTRL_STATE_VA + OFF_ACK_CLEAR_CD, struct.pack("<I", 1))
    h.tick10 += 2
    assert h.call(hdr["tick"], scenario="tick_ack_autoclear") == 0
    assert h.read_u32(ECU_CTRL_STATE_VA + OFF_ACK_STATE) == 0
    assert h.read_u32(ECU_CTRL_STATE_VA + OFF_ACK_CID) == 0


def _verify_launch_ri_and_nack(
    h: _EcuCtrlHarness,
    remote: GdbRemote,
    hdr: dict[str, int],
    hooks: dict[str, int],
    w_s3: int,
) -> None:
    l2_hook = hooks["l2"]
    touch_hook = hooks["touch"]

    # 2b. Launch Control (cid 57 @ (270, 57)): RPM - / RPM + / RESET send 0x41 opcodes
    for name, dx, dy, prefix_hex in (
        ("lc_rpm_dn", 60, 140, "4100FF000000"),
        ("lc_rpm_up", 180, 140, "410001000000"),
        ("lc_reset", 120, 88, "410100000000"),
    ):
        h.call(touch_hook, 0, 270 + dx, 57 + dy, scenario=f"touch_{name}")
        h.tick10 += 5
        assert h.call(hdr["tick"], scenario=f"tick_{name}") == 0
        assert h.tx_frames[-1] == (29, build_0x6ff_frame(bytes.fromhex(prefix_hex)))

    # 2c. Rotational Idle (cid 58 @ (532, 57)): UI & command follow live 0x6F8[3] bit 6 (0x40)!
    # Initially 0x6F8[3] = 0x10 (bit 6 clear) -> renders "OFF", no LED, tap sends 0x42 0x01 (ON)
    h.drawn_texts.clear()
    h.drawn_imgs.clear()
    h.call(l2_hook, w_s3, 0x0C801000, 532, 57, scenario="l2_ri_off")
    assert "OFF" in [t for _, _, t in h.drawn_texts]
    assert 0x0180000F not in [img for _, _, img in h.drawn_imgs]
    h.call(touch_hook, 0, 532 + 120, 57 + 88, scenario="touch_ri_on")
    h.tick10 += 5
    assert h.call(hdr["tick"], scenario="tick_ri_on") == 0
    assert h.tx_frames[-1] == (29, build_0x6ff_frame(bytes.fromhex("420100000000")))

    # ECU confirms Rotational Idle active via 0x6F8[3] = 0x50 (bit 6 set) -> renders "ACTIVE" + LED, tap sends 0x42 0x00 (OFF)!
    h.tick10 += 5
    h.write_mailbox(
        0x06F8,
        bytes([3, 0x94, 0xE7, 0x50, 0x00, 0x00, 0x00, 0x00]),
        mb_tick=h.tick10,
        gen=3,
    )
    assert h.call(hdr["tick"], scenario="tick_ri_active_rx") == 0
    h.drawn_texts.clear()
    h.drawn_imgs.clear()
    h.call(l2_hook, w_s3, 0x0C801000, 532, 57, scenario="l2_ri_active")
    assert "ACTIVE" in [t for _, _, t in h.drawn_texts]
    assert 0x0180000F in [img for _, _, img in h.drawn_imgs]
    h.call(touch_hook, 0, 532 + 120, 57 + 88, scenario="touch_ri_off")
    h.tick10 += 5
    assert h.call(hdr["tick"], scenario="tick_ri_off") == 0
    assert h.tx_frames[-1] == (29, build_0x6ff_frame(bytes.fromhex("420000000000")))

    # 3b. Negative 0x6F8 ACK (reject_cnt incremented 0 -> 1, err_code=2 -> ack_state=4) + overlay touch_captured reset!
    h.call(touch_hook, 0, 184, 174, scenario="touch_map4_for_nack")
    assert h.read_u32(ECU_CTRL_STATE_VA + 0x6C) == 1  # touch_captured = 1
    # Simulate camera/overlay interrupting touch before RELEASE -> msg_hook MUST clear touch_captured!
    remote.write_memory(0x0C700000, struct.pack("<I", 0x01A09999))
    h.call(h.read_u32(0x09EFD424), scenario="overlay_clears_touch_captured")
    assert h.read_u32(ECU_CTRL_STATE_VA + OFF_MFD_MAIN_ON) == 0
    assert h.read_u32(ECU_CTRL_STATE_VA + 0x6C) == 0  # NOT stuck!
    remote.write_memory(0x0C700000, struct.pack("<I", 0x01A02711))
    h.call(h.read_u32(0x09EFD424), scenario="return_to_mfd_main")

    h.tick10 += 5
    assert h.call(hdr["tick"], scenario="tick_tx_for_nack") == 0
    assert h.read_u32(ECU_CTRL_STATE_VA + OFF_ACK_STATE) == 1
    h.tick10 += 5
    h.write_mailbox(
        0x06F8,
        bytes([3, 0x94, 0xE7, 0x10, 0x00, 0x00, 0x00, 0x12]),
        mb_tick=h.tick10,
        gen=4,
    )
    assert h.call(hdr["tick"], scenario="tick_rx_nack") == 0
    assert (
        h.read_u32(ECU_CTRL_STATE_VA + OFF_ACK_STATE) == 4
    )  # reject err_code=2 -> ack_state 4
    assert h.read_u32(ECU_CTRL_STATE_VA + OFF_ACK_CLEAR_CD) == 150


def _verify_inner_focus_and_disabled_card(
    h: _EcuCtrlHarness,
    remote: GdbRemote,
    hdr: dict[str, int],
    hooks: dict[str, int],
    w_s1: int,
) -> None:
    l2_hook = hooks["l2"]
    sw_hook = hooks["sw"]
    sw_msg = 0x0C802100
    out_evt = 0x0C802200

    # 4. Inner Control Focus: ENTER enters, ALL 4 diagonals (incl. UP-LEFT 0x01020207!) absorbed,
    #    BACK exits & arms eat_rel_key=0x01020001, unknown hard key exits & chains saved_hooks[7]!
    h.focused_widget = w_s1
    remote.write_memory(EDIT_MODE_VA, struct.pack("<I", 1))
    remote.write_memory(sw_msg, struct.pack("<IIHHII", 0, 0, 0, 0x4A38, 0x01020000, 0))
    assert h.call(sw_hook, sw_msg, out_evt, scenario="enter_inner") == 0
    assert h.read_u32(ECU_CTRL_STATE_VA + OFF_INNER_ACTIVE) == 1
    assert (
        h.read_u32(ECU_CTRL_STATE_VA + OFF_INNER_BTN) == 2
    )  # active_map 3 (from 0x6F3[7]=2) -> idx 2

    # Diagonal UP-LEFT (0x01020207) MUST be cleanly absorbed (NOT treated as unknown hard key)!
    h.chained_calls.clear()
    remote.write_memory(sw_msg, struct.pack("<IIHHII", 0, 0, 0, 0x4A38, 0x01020207, 0))
    assert h.call(sw_hook, sw_msg, out_evt, scenario="inner_diag_ul_absorbed") == 0
    assert h.read_u32(ECU_CTRL_STATE_VA + OFF_INNER_ACTIVE) == 1
    assert h.chained_calls == []

    # BACK PUSH exits inner focus & arms eat_rel_key = 0x01020001; paired RELEASE is swallowed!
    h.chained_calls.clear()
    remote.write_memory(sw_msg, struct.pack("<IIHHII", 0, 0, 0, 0x4A38, 0x01020001, 0))
    assert h.call(sw_hook, sw_msg, out_evt, scenario="inner_back_push") == 0
    assert h.read_u32(ECU_CTRL_STATE_VA + OFF_INNER_ACTIVE) == 0
    assert h.read_u32(ECU_CTRL_STATE_VA + OFF_EAT_REL_KEY) == 0x01020001
    remote.write_memory(sw_msg, struct.pack("<IIHHII", 0, 0, 0, 0x4A38, 0x01020001, 2))
    assert h.call(sw_hook, sw_msg, out_evt, scenario="inner_back_rel_eaten") == 0
    assert h.read_u32(ECU_CTRL_STATE_VA + OFF_EAT_REL_KEY) == 0
    assert h.chained_calls == []

    # Re-enter inner focus -> unknown system hard key (MAP 0x01010001) clears inner_active & chains saved_hooks[7]!
    remote.write_memory(sw_msg, struct.pack("<IIHHII", 0, 0, 0, 0x4A38, 0x01020000, 0))
    assert h.call(sw_hook, sw_msg, out_evt, scenario="reenter_inner") == 0
    assert h.read_u32(ECU_CTRL_STATE_VA + OFF_INNER_ACTIVE) == 1
    h.chained_calls.clear()
    remote.write_memory(sw_msg, struct.pack("<IIHHII", 0, 0, 0, 0x4A38, 0x01010001, 0))
    assert h.call(sw_hook, sw_msg, out_evt, scenario="inner_hardkey_chains") == 1
    assert h.read_u32(ECU_CTRL_STATE_VA + OFF_INNER_ACTIVE) == 0
    assert any(c[0] == "chain_sw" for c in h.chained_calls)

    # 5. Disabled card shows GT-R MFD Settings hint & ENTER passes through to chained handler (stock Picker)!
    assert h.call(hdr["ctrl"], 2, 0, scenario="disable_for_render") == 0
    h.drawn_texts.clear()
    h.call(l2_hook, w_s1, 0x0C801000, 8, 57, scenario="l2_disabled")
    txts = [t for _, _, t in h.drawn_texts]
    assert "DISABLED" in txts and "GT-R MFD Settings" in txts
    h.chained_calls.clear()
    remote.write_memory(sw_msg, struct.pack("<IIHHII", 0, 0, 0, 0x4A38, 0x01020000, 0))
    assert h.call(sw_hook, sw_msg, out_evt, scenario="disabled_enter_passthrough") == 1
    assert any(c[0] == "chain_sw" for c in h.chained_calls)


@pytest.mark.slow
def test_ecu_control_chaining_touch_tx_backoff_ack_clear_and_xgl() -> None:
    """Verify saved_hooks chaining, single-pass touch, 0x40..0x42 wire opcodes, live RI bit 6, 3s ACK clear, TX backoff & XGL_FILL."""
    qemu_bin = shutil.which("qemu-system-sh4")
    if qemu_bin is None:
        pytest.skip("qemu-system-sh4 not installed")
    if not DEFAULT_ECU_CTRL_BIN.is_file():
        pytest.skip(f"{DEFAULT_ECU_CTRL_BIN} not built")
    blob = load_ecu_control_blob(DEFAULT_ECU_CTRL_BIN)
    hdr = parse_ecu_control_header(blob)
    with QemuProcess(qemu_bin) as (remote, _):
        remote.write_memory(ECU_CTRL_VA, blob)
        remote.write_memory(ECU_CTRL_STATE_VA, bytes(ECU_CTRL_STATE_SIZE))
        h = _EcuCtrlHarness(remote)
        h.install_breakpoints()
        h.setup_environment()
        assert h.call(hdr["install"], 0, scenario="install") == 0

        hooks = {
            "l0": h.read_u32(0x09990D3C),
            "l1": h.read_u32(0x09990D40),
            "l2": h.read_u32(0x09990D44),
            "sopen": h.read_u32(0x09EFD214),
            "touch": h.read_u32(0x08338C30),
            "sw": h.read_u32(0x0914C664),
        }
        w_s1, _w_s2, w_s3 = _verify_chaining_and_xgl(h, remote, hdr, hooks)
        _verify_tx_backoff_and_ack(h, remote, hdr, hooks["touch"])
        _verify_launch_ri_and_nack(h, remote, hdr, hooks, w_s3)
        _verify_inner_focus_and_disabled_card(h, remote, hdr, hooks, w_s1)
