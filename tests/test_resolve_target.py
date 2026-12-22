"""Tests for multi-target 08IT APP.BIN symbol resolution and patch templating."""

from __future__ import annotations

import json
import re
import tomllib
from typing import TYPE_CHECKING, Any

import pytest

from tools.patch_template import (
    load_target_map,
    rewrite_assembly,
)
from tools.patch_template import main as patch_template_main
from tools.resolve_target import (
    FIRMWARE_IMAGES_PATH,
    LOCAL_APP_IMAGES,
    PARITY_PAIRS,
    ROOT,
    SFL1_PRIMITIVES,
    SIGNATURES_PATH,
    TARGETS_DIR,
    check_all_tracked_targets,
    format_target_toml,
    load_signatures,
    resolve_app_image,
)
from tools.resolve_target import main as resolve_target_main

if TYPE_CHECKING:
    from pathlib import Path

SFL1_ASM_PATH = ROOT / "patches" / "app-serial-flasher.s"
MRL1_ASM_PATH = ROOT / "patches" / "app-serial-miniloader.s"
ALL_RELEASES = tuple(rel for rel, _ in LOCAL_APP_IMAGES)


def _load_firmware_registry() -> dict[str, dict[str, Any]]:
    with FIRMWARE_IMAGES_PATH.open("rb") as stream:
        doc = tomllib.load(stream)
    return {
        row["release"]: row
        for row in doc.get("image", [])
        if row.get("component") == "APP" and row.get("role") == "executable"
    }


def test_signatures_database_offline_contract() -> None:
    assert SIGNATURES_PATH.is_file()
    sigs = json.loads(SIGNATURES_PATH.read_text(encoding="utf-8"))
    assert sigs["schema_version"] == 1
    assert sigs["reference_release"] == "X2J92044"
    assert len(sigs["reference_sha256"]) == 64
    for sym in SFL1_PRIMITIVES:
        assert sym in sigs["functions"]
        assert sigs["functions"][sym]["category"] == "sfl1_primitives"
        assert len(sigs["functions"][sym]["sig"]) >= 2
    assert len(sigs["globals"]) >= 18


def test_all_tracked_targets_pass_offline_check() -> None:
    ok, errors = check_all_tracked_targets(TARGETS_DIR)
    assert ok, f"offline target check failed: {errors}"


def _assert_target_layout_invariants(
    release: str, doc: dict[str, Any], img: dict[str, Any], st: dict[str, Any]
) -> None:
    caves = doc["caves"]
    lay = doc["layout"]
    assert lay["fixed_ram_va"] == img["bss_end"]
    if release == "X2J92044":
        assert st["support_tier"] == "hardware_verified"
        assert st["layer2_struct_delta"] is False
        assert lay["fixed_ram_va"] == 0x0ECCD510
        assert lay["input_value_slots"] == 33
        assert lay["scene_count"] == 11
        assert lay["mtrinfo_size_bytes"] == 124
        assert lay["hdlmfd_curr_gps_offset"] == 0x90
        assert caves["stage0_nop_cave"]["start_va"] == 0x082D9680
        assert caves["vmenu_tts_tail"]["present"] is True
        assert caves["vmenu_tts_tail"]["size_bytes"] == 395104
        assert doc["unresolved"] == {}
    else:
        assert st["support_tier"] == "experimental_qemu"
        assert st["layer2_struct_delta"] is True
        assert caves["vmenu_tts_tail"]["present"] is False
        assert doc["unresolved"] == {"Vmenu_IFC_chkUSBMedia": "absent"}
        if release in ("X2ED2001", "X3E82004", "X1EH2001"):
            assert lay["fixed_ram_va"] == 0x0E1043E0
            assert lay["input_value_slots"] == 33
            assert lay["scene_count"] == 11
            assert lay["mtrinfo_size_bytes"] == 152
            assert lay["hdlmfd_curr_gps_offset"] == 0x90
            assert caves["stage0_nop_cave"]["start_va"] == 0x081EAA80
        else:
            assert lay["fixed_ram_va"] == 0x0E2BB3D0
            assert lay["input_value_slots"] == 36
            assert lay["scene_count"] == 12
            assert lay["mtrinfo_size_bytes"] == 156
            assert lay["hdlmfd_curr_gps_offset"] == 0x94
            assert caves["stage0_nop_cave"]["start_va"] == 0x081EA680


@pytest.mark.parametrize("release", ALL_RELEASES)
def test_tracked_target_matches_registry_and_invariants(release: str) -> None:
    registry = _load_firmware_registry()
    assert release in registry
    reg = registry[release]

    doc = load_target_map(release, targets_dir=TARGETS_DIR)
    img = doc["image"]
    assert img["release"] == release
    assert img["family"] == reg["family"]
    assert img["size_bytes"] == reg["size_bytes"]
    assert img["sha256"] == reg["sha256"]
    assert img["runtime_base"] == reg["runtime_base"] == 0x08002000
    assert img["trailing_checksum_valid"] is True

    # 100% SFL1/MRL1 + reboot primitives resolved on every image
    st = doc["status"]
    assert st["sfl1_ready"] is True
    assert st["sfl1_resolved"] == 17
    assert st["sfl1_total"] == 17
    assert set(doc["sfl1_primitives"].keys()) == set(SFL1_PRIMITIVES.keys())

    # Exact ioLib spacing invariant across all 7 builds
    sfl = doc["sfl1_primitives"]
    close_va = sfl["close"]
    assert sfl["open"] - close_va == -0x3E0
    assert sfl["unlink"] - close_va == -0x120
    assert sfl["rename"] - close_va == 0x60
    assert sfl["read"] - close_va == 0x100
    assert sfl["write"] - close_va == 0x160
    assert sfl["ioctl"] - close_va == 0x1C0
    assert sfl["lseek"] - close_va == 0x1E0

    # Caves present on all 7 builds
    caves = doc["caves"]
    assert caves["stage0_nop_cave"]["size_bytes"] == 384
    index_total = (
        caves["index_str_pool"]["size_bytes"] + caves["index_ptr_table"]["size_bytes"]
    )
    assert 165_000 <= index_total <= 180_000
    _assert_target_layout_invariants(release, doc, img, st)


@pytest.mark.parametrize(("rel_a", "rel_b"), PARITY_PAIRS)
def test_exact_code_map_parity_pairs(rel_a: str, rel_b: str) -> None:
    doc_a = load_target_map(rel_a, targets_dir=TARGETS_DIR)
    doc_b = load_target_map(rel_b, targets_dir=TARGETS_DIR)
    assert doc_a["image"]["family"] != doc_b["image"]["family"]
    assert doc_a["image"]["sha256"] != doc_b["image"]["sha256"]
    for section in (
        "sfl1_primitives",
        "functions",
        "globals",
        "layout",
        "caves",
        "unresolved",
    ):
        assert doc_a[section] == doc_b[section], (
            f"{rel_a} vs {rel_b} diverged in [{section}]"
        )


def test_patch_template_x2j92044_identity_noop() -> None:
    ref_doc = load_target_map("X2J92044", targets_dir=TARGETS_DIR)
    for asm_path in (SFL1_ASM_PATH, MRL1_ASM_PATH):
        source = asm_path.read_text(encoding="utf-8")
        report = rewrite_assembly(source, ref_doc, ref_doc)
        assert report.is_clean
        assert report.rewritten_source == source
        assert report.replaced_paths == []


@pytest.mark.parametrize(
    "release",
    ["X2ED2001", "X3E82004", "X1EH2001", "X2EC2001", "X3E52005", "X1EG2001"],
)
def test_patch_template_rewrites_sfl1_and_mrl1_cleanly(release: str) -> None:
    ref_doc = load_target_map("X2J92044", targets_dir=TARGETS_DIR)
    dst_doc = load_target_map(release, targets_dir=TARGETS_DIR)
    dst_family = dst_doc["image"]["family"]

    # 1. SFL1: all 14+ functions and all 3 /dev1/<FAMILY>/APP/APP.{BIN,BAK,TMP} paths
    sfl_src = SFL1_ASM_PATH.read_text(encoding="utf-8")
    sfl_rep = rewrite_assembly(sfl_src, dst_doc, ref_doc)
    assert sfl_rep.is_clean, sfl_rep.summary_dict()
    assert sfl_rep.summary_dict()["unique_replaced_symbols"] >= 14
    assert sfl_rep.summary_dict()["replaced_symbol_count"] >= 24
    assert len(sfl_rep.replaced_paths) == 3
    rewritten_paths = {p["rewritten"] for p in sfl_rep.replaced_paths}
    assert rewritten_paths == {
        f"/dev1/{dst_family}/APP/APP.BIN",
        f"/dev1/{dst_family}/APP/APP.BAK",
        f"/dev1/{dst_family}/APP/APP.TMP",
    }

    # Zero residual X2J92044 SFL1 function literals remain in rewritten code
    for sym, x2j_va in ref_doc["sfl1_primitives"].items():
        if dst_doc["sfl1_primitives"][sym] != x2j_va:
            assert f".long 0x{x2j_va:08X}" not in sfl_rep.rewritten_source
            assert f".long 0x{x2j_va:08x}" not in sfl_rep.rewritten_source

    # 2. MRL1: all 3 functions (ioctl, read, write) rewritten cleanly
    mrl_src = MRL1_ASM_PATH.read_text(encoding="utf-8")
    mrl_rep = rewrite_assembly(mrl_src, dst_doc, ref_doc)
    assert mrl_rep.is_clean, mrl_rep.summary_dict()
    assert mrl_rep.summary_dict()["unique_replaced_symbols"] == 3
    assert mrl_rep.summary_dict()["replaced_symbol_count"] == 3
    for sym in ("ioctl", "read", "write"):
        assert f"0x{dst_doc['sfl1_primitives'][sym]:08X}" in mrl_rep.rewritten_source
        assert (
            f"0x{ref_doc['sfl1_primitives'][sym]:08X}" not in mrl_rep.rewritten_source
        )


def _extract_byte_stream(asm_source: str) -> bytes:
    out = bytearray()
    for line in asm_source.splitlines():
        code = line.split("//", 1)[0].strip()
        if code.startswith(".byte "):
            for tok in re.findall(r"0[xX]([0-9a-fA-F]{1,2})\b", code[6:]):
                out.append(int(tok, 16))
    return bytes(out)


def test_patch_template_rewritten_byte_streams_and_cli(tmp_path: Path) -> None:
    ref_doc = load_target_map("X2J92044", targets_dir=TARGETS_DIR)
    for release in ("X2ED2001", "X1EH2001", "X2EC2001", "X1EG2001"):
        dst_doc = load_target_map(release, targets_dir=TARGETS_DIR)
        fam = dst_doc["image"]["family"]

        out_sfl = tmp_path / f"sfl1-{release}.s"
        rc = patch_template_main(
            [
                "--target",
                release,
                "--input",
                str(SFL1_ASM_PATH),
                "--output",
                str(out_sfl),
                "--strict",
            ]
        )
        assert rc == 0
        rendered_sfl = out_sfl.read_text(encoding="utf-8")
        raw_bytes = _extract_byte_stream(rendered_sfl)
        for suffix in ("BIN", "BAK", "TMP"):
            assert f"/dev1/{fam}/APP/APP.{suffix}\x00".encode("ascii") in raw_bytes
        assert b"/dev1/X2J/" not in raw_bytes

        for sym in (
            "OSM_Malloc",
            "OSM_Free",
            "CONSOLE_co_lock",
            "CONSOLE_cf_unlock",
            "APP_crc32Update",
            "open",
            "unlink",
            "close",
            "rename",
            "read",
            "write",
            "ioctl",
            "lseek",
            "taskDelay",
        ):
            assert f".long 0x{dst_doc['sfl1_primitives'][sym]:08X}" in rendered_sfl
            if dst_doc["sfl1_primitives"][sym] != ref_doc["sfl1_primitives"][sym]:
                assert (
                    f".long 0x{ref_doc['sfl1_primitives'][sym]:08X}" not in rendered_sfl
                )

    assert resolve_target_main(["--check"]) == 0


def test_patch_template_at_sym_placeholders_and_fixed_ram_relocation() -> None:
    ref_doc = load_target_map("X2J92044", targets_dir=TARGETS_DIR)
    dst_doc = load_target_map("X2EC2001", targets_dir=TARGETS_DIR)
    template = (
        ".org 0x082D9680\n"
        "mov.l r8,@-r15\n"
        "mov.l @r1,r0\n"
        "jsr @r1\n"
        "mov.l @r15+,r8\n"
        ".long @OSM_Malloc\n"
        ".long @INPUT_VALUE_TABLE\n"
        ".long 0x0ECCD560\n"
        ".long @Vmenu_IFC_chkUSBMedia\n"
    )
    rep = rewrite_assembly(template, dst_doc, ref_doc, rewrite_org=True)
    # SH-4 register indirect operands are untouched
    assert "mov.l r8,@-r15" in rep.rewritten_source
    assert "mov.l @r1,r0" in rep.rewritten_source
    assert "jsr @r1" in rep.rewritten_source
    assert "mov.l @r15+,r8" in rep.rewritten_source
    # .org stage0_nop_cave relocated
    assert (
        f".org 0x{dst_doc['caves']['stage0_nop_cave']['start_va']:08X}"
        in rep.rewritten_source
    )
    # @SYM substituted
    assert (
        f".long 0x{dst_doc['sfl1_primitives']['OSM_Malloc']:08X}"
        in rep.rewritten_source
    )
    assert (
        f".long 0x{dst_doc['globals']['INPUT_VALUE_TABLE']:08X}" in rep.rewritten_source
    )
    # fixed_ram + 0x50 relocated from 0x0ECCD510+0x50 -> 0x0E2BB3D0+0x50
    assert ".long 0x0E2BB420" in rep.rewritten_source
    # Absent EU symbol reported cleanly as unresolved
    assert not rep.is_clean
    assert [u["symbol"] for u in rep.unresolved_symbols] == ["Vmenu_IFC_chkUSBMedia"]


@pytest.mark.slow
def test_live_reresolution_reproduces_tracked_tomls() -> None:
    missing = [
        rel_path for _, rel_path in LOCAL_APP_IMAGES if not (ROOT / rel_path).is_file()
    ]
    if missing:
        pytest.skip(f"local APP images absent under work/: {missing[0]}")

    sigs = load_signatures(SIGNATURES_PATH)
    for release, rel_path in LOCAL_APP_IMAGES:
        img_bytes = (ROOT / rel_path).read_bytes()
        resolved = resolve_app_image(img_bytes, sigs)
        rendered = format_target_toml(resolved)
        tracked = (TARGETS_DIR / f"{release}.toml").read_text(encoding="utf-8")
        assert rendered == tracked, (
            f"live re-resolution of {release} diverged from defs/targets/{release}.toml"
        )
