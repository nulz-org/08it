"""Offline tests for cold-boot BOT FAT32 USB packaging, validation, and staging."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
import struct
from typing import Any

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
    with pytest.raises(bf.BuildError, match="Expected exactly one 08IT family"):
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
    with pytest.raises(bf.BuildError, match="Forbidden BOT component"):
        bot_usb.stage_bot_usb_to_volume(tree_dir, usb_vol)
    (usb_vol / "X2J" / "BOT").rmdir()

    (usb_vol / "ZZPROG").mkdir()
    with pytest.raises(bf.BuildError, match="runtime PLD"):
        bot_usb.stage_bot_usb_to_volume(tree_dir, usb_vol)
    (usb_vol / "ZZPROG").rmdir()

    (usb_vol / "X2E").mkdir()
    with pytest.raises(bf.BuildError, match="different family directory"):
        bot_usb.stage_bot_usb_to_volume(tree_dir, usb_vol)
    (usb_vol / "X2E").rmdir()

    # Lowercase FAT32 foreign family (x2e/) must also be rejected
    (usb_vol / "x2e").mkdir()
    with pytest.raises(bf.BuildError, match="different family directory"):
        bot_usb.stage_bot_usb_to_volume(tree_dir, usb_vol)
    (usb_vol / "x2e").rmdir()


def test_stage_bot_usb_preflight_atomicity_mfd_compat_and_cleanup(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    app_bytes = _make_valid_bot_usb_app(family=b"X2J")
    tree_dir = tmp_path / "bot-usb-install"
    bot_usb.emit_bot_usb_tree(tree_dir, app_bytes)

    # 1. /MFD/config.bin hot-reload dir must coexist cleanly on FAT32 USB volume
    usb_vol = tmp_path / "USB_WITH_MFD"
    (usb_vol / "MFD").mkdir(parents=True)
    (usb_vol / "MFD" / "config.bin").write_bytes(b"MFDC")
    staged = bot_usb.stage_bot_usb_to_volume(tree_dir, usb_vol, dry_run=False)
    assert staged["action"] == "written_and_verified"
    assert staged["family"] == "X2J"
    assert (usb_vol / "MFD" / "config.bin").read_bytes() == b"MFDC"
    assert not list(usb_vol.glob(".08it-bot-usb-stage-*.tmp"))

    # 2. Unexpected file X2J/README.txt fails preflight before dry_run AND leaves no APP0001
    dirty_vol = tmp_path / "USB_DIRTY"
    (dirty_vol / "X2J").mkdir(parents=True)
    (dirty_vol / "X2J" / "README.txt").write_text("notes\n", encoding="utf-8")
    with pytest.raises(
        bf.BuildError, match=r"Unexpected entry inside .*X2J: 'README\.txt'"
    ):
        bot_usb.stage_bot_usb_to_volume(tree_dir, dirty_vol, dry_run=True)
    with pytest.raises(
        bf.BuildError, match=r"Unexpected entry inside .*X2J: 'README\.txt'"
    ):
        bot_usb.stage_bot_usb_to_volume(tree_dir, dirty_vol, dry_run=False)
    assert not (dirty_vol / "X2J" / "APP").exists()

    # 3. Hidden file in X2J/, hidden root entry, or non-directory X2J/APP fail preflight
    (dirty_vol / "X2J" / "README.txt").unlink()
    (dirty_vol / "X2J" / ".hidden").write_bytes(b"x")
    with pytest.raises(bf.BuildError, match="Hidden/AppleDouble entry forbidden"):
        bot_usb.stage_bot_usb_to_volume(tree_dir, dirty_vol, dry_run=True)
    (dirty_vol / "X2J" / ".hidden").unlink()

    (dirty_vol / "X2J" / "APP").write_bytes(b"not-a-dir")
    with pytest.raises(bf.BuildError, match="must be a regular directory"):
        bot_usb.stage_bot_usb_to_volume(tree_dir, dirty_vol, dry_run=True)
    (dirty_vol / "X2J" / "APP").unlink()

    (dirty_vol / ".unexpected_root").write_bytes(b"x")
    with pytest.raises(bf.BuildError, match="Unexpected hidden entry at root"):
        bot_usb.stage_bot_usb_to_volume(tree_dir, dirty_vol, dry_run=True)
    (dirty_vol / ".unexpected_root").unlink()

    # 4. If final verify_bot_usb_tree raises after os.replace, dst APP0001 and tmp are cleaned up
    fail_vol = tmp_path / "USB_FAIL_VERIFY"
    fail_vol.mkdir()
    real_verify = bot_usb.verify_bot_usb_tree
    calls = {"n": 0}

    def _fail_on_second(
        path: Path,
        *,
        expected_family: str | None = None,
        expected_sha256: str | None = None,
        allow_foreign_top_level: bool = False,
    ) -> dict[str, Any]:
        calls["n"] += 1
        if calls["n"] == 2:
            raise bf.BuildError("simulated post-replace readback failure")
        return real_verify(
            path,
            expected_family=expected_family,
            expected_sha256=expected_sha256,
            allow_foreign_top_level=allow_foreign_top_level,
        )

    monkeypatch.setattr(bot_usb, "verify_bot_usb_tree", _fail_on_second)
    with pytest.raises(bf.BuildError, match="simulated post-replace readback failure"):
        bot_usb.stage_bot_usb_to_volume(tree_dir, fail_vol, dry_run=False)
    assert not (fail_vol / "X2J" / "APP" / "APP0001").exists()
    assert not list(fail_vol.glob(".08it-bot-usb-stage-*.tmp"))


def test_verify_bot_usb_cli_strict_local_vs_volume_flag_and_lowercase_fat32(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    app_bytes = _make_valid_bot_usb_app(family=b"X2J")
    tree_dir = tmp_path / "local-tree"
    bot_usb.emit_bot_usb_tree(tree_dir, app_bytes)

    # Local tree verification (no --volume) must reject extra.txt, .DS_Store, ._X2J
    for stray in ("extra.txt", ".DS_Store", "._X2J"):
        stray_path = tree_dir / stray
        stray_path.write_bytes(b"junk")
        assert bf.main(["--verify-bot-usb", str(tree_dir)]) == 1
        capsys.readouterr()
        stray_path.unlink()

    assert bf.main(["--verify-bot-usb", str(tree_dir)]) == 0
    assert json.loads(capsys.readouterr().out)["verified"] is True

    # Mounted FAT32 volume (--volume) accepts lowercase x2j/app/ + MFD/ + .DS_Store
    vol_dir = tmp_path / "fat32-vol"
    (vol_dir / "x2j" / "app").mkdir(parents=True)
    (vol_dir / "x2j" / "app" / "APP0001").write_bytes(app_bytes)
    (vol_dir / "MFD").mkdir()
    (vol_dir / ".DS_Store").write_bytes(b"mac")
    assert bf.main(["--verify-bot-usb", str(vol_dir), "--volume"]) == 0
    out = json.loads(capsys.readouterr().out)
    assert out["verified"] is True
    assert out["family"] == "X2J"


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


def test_stage_bot_usb_prunes_root_family_appledouble_preserves_foreign(
    tmp_path: Path,
) -> None:
    app_bytes = _make_valid_bot_usb_app(family=b"X2J")
    tree_dir = tmp_path / "tree"
    bot_usb.emit_bot_usb_tree(tree_dir, app_bytes)

    usb_vol = tmp_path / "FAT32"
    (usb_vol / "X2J" / "APP").mkdir(parents=True)
    (usb_vol / "._X2J").write_bytes(b"appledouble-x2j")
    (usb_vol / "._OTHER.DAT").write_bytes(b"appledouble-other")

    res = bot_usb.stage_bot_usb_to_volume(tree_dir, usb_vol)
    assert res["action"] == "written_and_verified"
    assert not (usb_vol / "._X2J").exists()
    assert (usb_vol / "._OTHER.DAT").exists()
    assert str(usb_vol / "._X2J") in res["pruned_hidden_files"]
    assert any("black" in step and "3-5 minutes" in step for step in res["next_steps"])
