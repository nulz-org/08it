"""VehicleType formatter evaluation and downstream side-effect verification."""

from __future__ import annotations

from typing import Any

from tools._app_platform_contracts.common import (
    UI_STR_IDX_TABLE_VA,
    UI_STR_PTR_TABLE_VA,
    r16,
    r32,
    read_cstr,
    s8,
    s12,
    site_digest,
)


def _exec_formatter_op(
    app: bytes, va: int, r9: int, r1: int, t: int
) -> tuple[int, int]:
    op = r16(app, va)
    hi = (op >> 12) & 0xF
    n = (op >> 8) & 0xF
    m = (op >> 4) & 0xF
    lo = op & 0xF
    d8 = op & 0xFF
    if hi == 0x9 and n == 1:
        v = r16(app, va + 4 + d8 * 2)
        return (v if v < 0x8000 else v - 0x10000), t
    if hi == 0x7 and n == 1:
        next_r1 = (r1 + s8(d8)) & 0xFFFFFFFF
        if next_r1 >= 0x80000000:
            next_r1 -= 0x100000000
        return next_r1, t
    if hi == 0x3 and lo == 0 and n == 9 and m == 1:
        return r1, 1 if r9 == r1 else 0
    if hi == 0x3 and lo == 7 and n == 9 and m == 1:
        return r1, 1 if r9 > r1 else 0
    if op == 0x0009:
        return r1, t
    raise ValueError(f"Unexpected SH-4 op 0x{op:04x} at 0x{va:08x}")


def _step_formatter_pc(
    app: bytes, pc: int, r9: int, r1: int, t: int
) -> tuple[int, int, int]:
    op = r16(app, pc)
    op_hi8 = op >> 8
    d8 = op & 0xFF
    if op_hi8 == 0x89:
        return (pc + 4 + s8(d8) * 2 if t else pc + 2), r1, t
    if op_hi8 == 0x8B:
        return (pc + 4 + s8(d8) * 2 if not t else pc + 2), r1, t
    if op_hi8 in (0x8D, 0x8F):
        tgt = pc + 4 + s8(d8) * 2
        taken = bool(t) if op_hi8 == 0x8D else not bool(t)
        r1, t = _exec_formatter_op(app, pc + 2, r9, r1, t)
        return (tgt if taken else pc + 4), r1, t
    if ((op >> 12) & 0xF) == 0xA:
        tgt = pc + 4 + s12(op & 0xFFF) * 2
        r1, t = _exec_formatter_op(app, pc + 2, r9, r1, t)
        return tgt, r1, t
    r1, t = _exec_formatter_op(app, pc, r9, r1, t)
    return pc + 2, r1, t


def eval_vehicle_type_formatter(app: bytes, vt_u16: int) -> tuple[int, int, str] | None:
    """Exact SH-4 instruction evaluator over the VehicleType label switch [0x084f846e, 0x084f8750)."""
    r9 = vt_u16 if vt_u16 < 0x8000 else vt_u16 - 0x10000
    r1 = 0
    t = 0
    pc = 0x084F846E

    for _ in range(200):
        if pc == 0x084F8750:
            return None
        if 0x084F85C2 <= pc <= 0x084F874E:
            op2 = r16(app, pc + 2)
            assert (op2 >> 12) == 0xD
            assert ((op2 >> 8) & 0xF) == 4
            ea = (((pc + 2) + 4) & ~3) + (op2 & 0xFF) * 4
            str_va = r32(app, ea)
            return (pc, str_va, read_cstr(app, str_va))
        pc, r1, t = _step_formatter_pc(app, pc, r9, r1, t)
    raise RuntimeError("Exceeded step bound in VehicleType formatter")


def lookup_ui_string(app: bytes, sid: int) -> dict[str, Any]:
    str_ptr = r32(app, UI_STR_PTR_TABLE_VA + sid * 4)
    idx_ptr = r32(app, UI_STR_IDX_TABLE_VA + sid * 4)
    return {
        "string_id": f"0x{sid:04x}",
        "string_id_dec": sid,
        "index_key": read_cstr(app, idx_ptr, "ascii"),
        "text_jp": read_cstr(app, str_ptr, "euc-jp"),
        "text_va": f"0x{str_ptr:08x}",
    }


def build_vehicle_type_tails(app: bytes) -> dict[str, Any]:
    vt_entries = []
    for code in range(0x10000):
        res = eval_vehicle_type_formatter(app, code)
        if res is not None:
            blk_va, str_va, label = res
            vt_entries.append(
                {
                    "vehicle_type": f"0x{code:04x}",
                    "bcd_platform": f"{code >> 8:02x}",
                    "ascii_suffix": chr(code & 0xFF),
                    "branch_block_va": f"0x{blk_va:08x}",
                    "string_va": f"0x{str_va:08x}",
                    "label": label,
                }
            )
    vt_map = {e["vehicle_type"]: e["label"] for e in vt_entries}
    assert len(vt_entries) == 26
    assert vt_map["0x5245"] == "D52E"
    assert vt_map["0x5341"] == "L53A,D53A,E53A"
    assert vt_map["0x4244"] == "P42D,E42D"
    assert vt_map["0x6141"] == "X61A"
    assert vt_map["0x6142"] == "X61B"

    # Hidden INFO kind-7 sheet 0x01a011d3 -> EcoScore and sub-sheet 0x01a011d1.
    assert r32(app, 0x099D5B58) == 0x01A011D3
    assert r32(app, 0x099D5B50) == 0x01A011D1
    assert r16(app, 0x0928EE38) == 0x21BA
    assert read_cstr(app, r32(app, 0x0928EE60)) == "/ 100"
    assert r16(app, 0x0928CE6C) == 0x21B5
    assert r16(app, 0x0928CE6E) == 0x21C3
    assert r16(app, 0x08EE494A) == 0x8807
    assert r32(app, 0x08EE4BE4) == 0x08A841F0
    assert [r16(app, 0x08EE4956 + i * 2) for i in range(4)] == [
        0x2008,
        0x61BA,
        0x611B,
        0x2819,
    ]

    s_info = lookup_ui_string(app, 0x21B5)
    s_ecoscore = lookup_ui_string(app, 0x21BA)
    s_ecoscore_hist = lookup_ui_string(app, 0x21C3)
    assert s_ecoscore["text_jp"] == "エコスコア"
    assert s_ecoscore_hist["text_jp"] == "エコスコア履歴"

    # IOM_Sns_filterPls (0x0836171c) & IOM_Sns_filterTimerSet (0x08361840).
    assert r32(app, 0x083617C8) == 0x09F7CD0A
    assert r32(app, 0x083617D0) == 0x09F7CD0C
    assert r32(app, 0x083617D4) == 0x083616A8
    assert r16(app, 0x0836179E) == 0x78FF
    assert r32(app, 0x083617E4) == 0x083617E8
    assert r16(app, 0x08361886) == 0x03E8
    assert r32(app, 0x0835B948) == 0x0836171C
    assert r32(app, 0x0835B960) == 0x0965AF74
    assert r16(app, 0x0835FD3C) == 0x0100
    assert r32(app, 0x0835FD54) == 0x08361840
    assert r16(app, 0x08361684) == 0x5245

    return {
        "vehicle_type_formatter": {
            "switch_range": ["0x084f846e", "0x084f8750"],
            "total_matched_values": len(vt_entries),
            "r35_gtr_proof": {
                "vehicle_type": "0x5245",
                "derivation": "mov.w @(0x084f864c),r1 (=0x5248 'UpperEnd') -> add #-3,r1 at 0x084f8556 -> 0x5245 -> bra 0x084f86ac -> mov.l @(0x084f8a50),r4 (=0x096c8a04 'D52E')",
                "label": "D52E",
            },
            "entries": vt_entries,
            "evidence_anchor": site_digest(app, 0x084F846E, 0x084F8758 - 0x084F846E),
        },
        "hidden_info_kind7_sheet": {
            "resource_global_va": "0x099d5b58",
            "resource_id": "0x01a011d3",
            "info_record_kind": 7,
            "filter_site_va": "0x08ee4950",
            "predicate_va": "0x08a841f0",
            "polarity": "SHOWS INFO kind 7 when (VehicleType == 0x5245 and HevType == 0) is true (r8 &= -1); HIDES when false (r8 &= 0)",
            "visible_title": s_ecoscore,
            "score_suffix": "/ 100",
            "handler_va": "0x0928ed74",
            "update_timer_handler_va": "0x0928ee78",
            "history_button_handler_va": "0x0928f078",
            "history_sheet": {
                "resource_global_va": "0x099d5b50",
                "resource_id": "0x01a011d1",
                "handler_va": "0x0928ce14",
                "parent_title": s_info,
                "visible_title": s_ecoscore_hist,
            },
            "evidence_anchors": {
                "sheet_handler": site_digest(app, 0x0928ED74, 194),
                "history_handler": site_digest(app, 0x0928CE14, 0x78),
                "info_filter_site": site_digest(app, 0x08EE4946, 0x1A),
            },
        },
        "iom_sns_filter_pls": {
            "init_va": "0x08361584",
            "filter_pls_va": "0x0836171c",
            "timer_cancel_va": "0x083617e8",
            "timer_set_va": "0x08361840",
            "ign_reader_va": "0x083616a8",
            "physical_signal": "Hardware vehicle speed pulse count (SPD pulse forwarded to navigation dead-reckoning sensor manager 'msg->A/sns' via 0x0835b87e)",
            "filter_logic": "When enable flag *(u16*)0x09f7cd0a == 1 and either the 1000 ms (0x03e8) post-IGN-transition timer (0x09f7cd0c) is active or IOM_Sns_ReadSignalIgn (0x083616a8) reports IGN-OFF (0), a non-zero pulse count is decremented by 1 (add #-1, r8 at 0x0836179e) and the timer is canceled.",
            "timer_arm_trigger": "IGN status bit 0x0100 transition at 0x0835fc6c..0x0835fc7c calls IOM_Sns_filterTimerSet (0x08361840).",
            "bypass_condition": "NaviType_Const == 3 (M3H/PREMIUM) with HevType == 1 OR VehicleType in {0x5245 (D52E), 0x5231, 0x5232} sets *(u16*)0x09f7cd0a = 0, passing raw speed pulses unmodified.",
            "v36_activation_impact": "Low-risk side effect: switching a non-HEV V36 (0x5341) with Navi family 3 to 0x5245 only stops subtracting 1 spurious hardware speed pulse during an IGN-OFF/ON transient; normal driving speed pulses and CAN/MFD metrics are unaffected.",
            "evidence_anchors": {
                "filter_init": site_digest(app, 0x08361584, 256),
                "filter_pls": site_digest(app, 0x0836171C, 0x9C),
                "filter_timer_set": site_digest(app, 0x08361840, 0x6C),
            },
        },
    }
