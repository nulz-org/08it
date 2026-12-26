"""Offline tests for cold-boot BOT FAT32 USB packaging, validation, and staging."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
import struct

import pytest

from tools import build_firmware as bf
from tools._build_firmware import blobs as blobs_mod
from tools._build_firmware import bot_usb
from tools.app_mfd_stage1 import DEFAULT_STAGE1_MFD1


def _make_valid_bot_usb_app(
    *,
    family: bytes = b"X2J",
    version: bytes = b"X2J92044",
    size: int = 4096,
    entry_va: int = 0x08002500,
) -> bytes:
    buf = bytearray(size)
    struct.pack_into("<4I", buf, 0x00, 0xFFFFFFFF, entry_va, 0, 0xFFFFFFFF)
    struct.pack_into(
        "<6I",
        buf,
        0x10,
        0x08002000,
        0x09000000,
        0x09000000,
        0x09800000,
        0x09800000,
        0x0D000000,
    )
    buf[0x110 : 0x110 + len(family)] = family
    buf[0x160 : 0x160 + len(version)] = version
    total = 0
    for (word,) in struct.iter_unpack("<I", buf[4:-4]):
        total += word
    while total > 0xFFFFFFFF:
        total = (total & 0xFFFFFFFF) + (total >> 32)
    struct.pack_into("<I", buf, size - 4, (-total) & 0xFFFFFFFF)
    return bytes(buf)


def test_validate_cold_boot_usb_app_accepts_valid_image() -> None:
    img = _make_valid_bot_usb_app(family=b"X2J", version=b"X2J92044")
    info = bot_usb.validate_cold_boot_usb_app(img, expected_family="X2J")
    assert info["family"] == "X2J"
    assert info["version"] == "X2J92044"
    assert info["size_bytes"] == len(img)
    assert info["entry_va"] == "0x08002500"
    assert info["sha256"] == hashlib.sha256(img).hexdigest()
    assert info["eac_valid"] is True


def test_validate_cold_boot_usb_app_rejects_bad_size_header_checksum_and_family() -> (
    None
):
    with pytest.raises(bf.BuildError, match="outside BOT cold-boot USB bounds"):
        bot_usb.validate_cold_boot_usb_app(b"\x00" * 0x40)

    with pytest.raises(bf.BuildError, match="not 4-byte aligned"):
        bot_usb.validate_cold_boot_usb_app(b"\x00" * 0x202)

    valid = bytearray(_make_valid_bot_usb_app())
    bad_hdr = bytearray(valid)
    struct.pack_into("<I", bad_hdr, 0x04, 0x07000000)
    with pytest.raises(bf.BuildError, match=r"Invalid APP\.BIN header"):
        bot_usb.validate_cold_boot_usb_app(bytes(bad_hdr))

    bad_sum = bytearray(valid)
    bad_sum[0x200] ^= 0x01
    with pytest.raises(bf.BuildError, match="end-around-carry checksum"):
        bot_usb.validate_cold_boot_usb_app(bytes(bad_sum))

    with pytest.raises(bf.BuildError, match="family mismatch"):
        bot_usb.validate_cold_boot_usb_app(bytes(valid), expected_family="X2E")

    bad_fam = _make_valid_bot_usb_app(family=b"x2!")
    with pytest.raises(bf.BuildError, match=r"Invalid APP\.BIN family"):
        bot_usb.validate_cold_boot_usb_app(bad_fam)


def test_emit_bot_usb_tree_and_receipt_isolation(tmp_path: Path) -> None:
    app_bytes = _make_valid_bot_usb_app(family=b"X2J", version=b"X2J92044")
    tree_dir = tmp_path / "bot-usb-install"

    emitted = bot_usb.emit_bot_usb_tree(tree_dir, app_bytes, role="install")
    app_file = tree_dir / "X2J" / "APP" / "APP0001"
    receipt = Path(emitted["receipt_path"])

    assert app_file.is_file()
    assert app_file.read_bytes() == app_bytes
    # Receipt sits next to tree_dir so tree_dir stays clean for FAT32 copying
    assert receipt.parent == tmp_path
    assert receipt.name == "bot-usb-install.sha256.json"
    assert not any(tree_dir.glob("*.json"))

    receipt_data = json.loads(receipt.read_text(encoding="utf-8"))
    assert receipt_data["role"] == "install"
    assert receipt_data["app"]["sha256"] == hashlib.sha256(app_bytes).hexdigest()

    # Refuses to emit into a runtime PLD usb-update directory
    pld_dir = tmp_path / "usb-update"
    pld_dir.mkdir()
    (pld_dir / "MMAIN001.DAT").write_bytes(b"PLD")
    with pytest.raises(bf.BuildError, match="Refusing to mix cold-boot BOT USB tree"):
        bot_usb.emit_bot_usb_tree(pld_dir, app_bytes)


def test_verify_bot_usb_tree_rejects_bot_skin_pld_appledouble_and_extra_files(
    tmp_path: Path,
) -> None:
    app_bytes = _make_valid_bot_usb_app(family=b"X2J")
    tree_dir = tmp_path / "tree"
    bot_usb.emit_bot_usb_tree(tree_dir, app_bytes)

    # 1. Hidden macOS AppleDouble file inside X2J/APP/ breaks usb_first_regular_file
    appledouble = tree_dir / "X2J" / "APP" / "._APP0001"
    appledouble.write_bytes(b"\x00\x05\x16\x07")
    with pytest.raises(bf.BuildError, match="AppleDouble"):
        bot_usb.verify_bot_usb_tree(tree_dir)
    appledouble.unlink()

    # 2. Extra file in X2J/APP/
    extra = tree_dir / "X2J" / "APP" / "APP0002"
    extra.write_bytes(app_bytes)
    with pytest.raises(bf.BuildError, match="Expected exactly one APP binary"):
        bot_usb.verify_bot_usb_tree(tree_dir)
    extra.unlink()

    # 3. Forbidden BOT/ or SKIN/ directories
    for forbidden in ("BOT", "SKIN", "DSP"):
        fdir = tree_dir / "X2J" / forbidden
        fdir.mkdir()
        with pytest.raises(bf.BuildError, match="Forbidden BOT component"):
            bot_usb.verify_bot_usb_tree(tree_dir)
        fdir.rmdir()

    # 4. Runtime PLD files in the same tree
    mmain = tree_dir / "MMAIN001.DAT"
    mmain.write_bytes(b"PLD")
    with pytest.raises(bf.BuildError, match="conflicting runtime PLD"):
        bot_usb.verify_bot_usb_tree(tree_dir)
    mmain.unlink()

    # 5. Foreign second family directory
    foreign = tree_dir / "X2E"
    foreign.mkdir()
    with pytest.raises(bf.BuildError, match="Expected exactly one 3-character family"):
        bot_usb.verify_bot_usb_tree(tree_dir)
    foreign.rmdir()

    # 6. Clean again -> passes
    verified = bot_usb.verify_bot_usb_tree(
        tree_dir,
        expected_family="X2J",
        expected_sha256=hashlib.sha256(app_bytes).hexdigest(),
    )
    assert verified["verified"] is True


def test_stage_bot_usb_to_volume_dry_run_write_cleanup_and_conflict_guards(
    tmp_path: Path,
) -> None:
    app_bytes = _make_valid_bot_usb_app(family=b"X2J")
    tree_dir = tmp_path / "bot-usb-install"
    bot_usb.emit_bot_usb_tree(tree_dir, app_bytes)

    usb_vol = tmp_path / "USB_FAT32"
    usb_vol.mkdir()
    # Typical macOS volume-root metadata directories must be tolerated
    (usb_vol / ".Spotlight-V100").mkdir()
    (usb_vol / ".fseventsd").mkdir()

    # Dry run does not write anything
    dry = bot_usb.stage_bot_usb_to_volume(tree_dir, usb_vol, dry_run=True)
    assert dry["action"] == "dry_run"
    assert not (usb_vol / "X2J").exists()

    # Pre-existing stale AppleDouble inside X2J/APP/ gets cleared on stage
    (usb_vol / "X2J" / "APP").mkdir(parents=True)
    (usb_vol / "X2J" / "APP" / "._OLD").write_bytes(b"junk")

    staged = bot_usb.stage_bot_usb_to_volume(tree_dir, usb_vol, dry_run=False)
    assert staged["action"] == "written_and_verified"
    assert staged["sha256"] == hashlib.sha256(app_bytes).hexdigest()
    assert sorted(p.name for p in (usb_vol / "X2J" / "APP").iterdir()) == ["APP0001"]

    # Refuse staging onto a volume containing runtime PLD or BOT/SKIN or foreign family
    (usb_vol / "X2J" / "BOT").mkdir()
    with pytest.raises(bf.BuildError, match="forbidden X2J/BOT"):
        bot_usb.stage_bot_usb_to_volume(tree_dir, usb_vol)
    (usb_vol / "X2J" / "BOT").rmdir()

    (usb_vol / "ZZPROG").mkdir()
    with pytest.raises(bf.BuildError, match="runtime PLD"):
        bot_usb.stage_bot_usb_to_volume(tree_dir, usb_vol)
    (usb_vol / "ZZPROG").rmdir()

    (usb_vol / "X2E").mkdir()
    with pytest.raises(bf.BuildError, match="different family directory"):
        bot_usb.stage_bot_usb_to_volume(tree_dir, usb_vol)


def test_build_firmware_bot_usb_flag_and_cli_modes(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    fake_root = tmp_path / "repo"
    (fake_root / "configs").mkdir(parents=True)
    cfg = fake_root / "configs" / "custom-mfd.toml"
    cfg.write_text("# cfg\n", encoding="utf-8")
    for spec in bf.iter_modules(include_carplay=True):
        out = fake_root / spec.output_path
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_bytes(b"\x00" * 64)
    mfd1_out = fake_root / DEFAULT_STAGE1_MFD1
    mfd1_out.parent.mkdir(parents=True, exist_ok=True)
    mfd1_out.write_bytes(b"MFD1" + b"\x00" * 64)

    stock_app = _make_valid_bot_usb_app(family=b"X2J", version=b"X2J92044")
    patched_app = _make_valid_bot_usb_app(family=b"X2J", version=b"X2J92044_L2")
    stock_path = tmp_path / "stock_APP.BIN"
    stock_path.write_bytes(stock_app)

    monkeypatch.setattr(
        blobs_mod,
        "compose_persistent_app",
        lambda **_kwargs: (
            patched_app,
            {
                "trailing_checksum": {"valid_as_complete_descriptor_region": True},
                "mfd_vehicle_type_gate_patch": {"enabled": True},
            },
        ),
    )

    out_dir = tmp_path / "out"
    summary = bf.build_firmware(
        app_path=stock_path,
        config_path=cfg,
        output_dir=out_dir,
        emit_bot_usb=True,
        root=fake_root,
    )
    assert summary["bypass_mfd_vehicle_type_gate"] is True
    assert summary["bot_usb_install"]["family"] == "X2J"
    assert (
        summary["bot_usb_install"]["sha256"] == hashlib.sha256(patched_app).hexdigest()
    )
    assert summary["bot_usb_rollback"]["family"] == "X2J"
    assert (
        summary["bot_usb_rollback"]["sha256"] == hashlib.sha256(stock_app).hexdigest()
    )
    assert (out_dir / "usb-update" / "MMAIN001.DAT").is_file()
    assert (out_dir / "bot-usb-install" / "X2J" / "APP" / "APP0001").is_file()
    assert (out_dir / "bot-usb-rollback" / "X2J" / "APP" / "APP0001").is_file()

    # Exercise --verify-bot-usb and --write-bot-usb CLI modes
    assert bf.main(["--verify-bot-usb", str(out_dir / "bot-usb-install")]) == 0
    v_out = json.loads(capsys.readouterr().out)
    assert v_out["verified"] is True

    usb_vol = tmp_path / "USB_MOUNT"
    usb_vol.mkdir()
    assert (
        bf.main(
            [
                "--write-bot-usb",
                str(usb_vol),
                "--bot-usb-tree",
                str(out_dir / "bot-usb-rollback"),
            ]
        )
        == 0
    )
    w_out = json.loads(capsys.readouterr().out)
    assert w_out["action"] == "written_and_verified"
    assert w_out["sha256"] == hashlib.sha256(stock_app).hexdigest()
