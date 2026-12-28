"""Offline unit tests for tools/build_firmware.py, tools/install.py, and CI workflow.

Requires zero proprietary images in work/, zero Ghidra installation, and zero
serial hardware.
"""

from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import stat
import struct
from typing import TYPE_CHECKING, Any
import zipfile

import pytest

from tools import build_firmware as bf
from tools import install as inst
from tools._bench_dump.discovery import DiscoveredTarget, LiveAppHeader
from tools.app_console_serial_adapter import ConsoleResponseSessionError
from tools.app_mfd_stage1 import DEFAULT_STAGE1_MFD1
from tools.bench_serial_flash import (
    PROBE_TARGET_BIN,
    SerialFlashError,
    Sfr1Response,
    crc32_u32,
)

if TYPE_CHECKING:
    from collections.abc import Sequence

ROOT = Path(__file__).resolve().parents[1]


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _make_fake_blobs_workspace(
    root: Path, *, include_carplay: bool = False
) -> dict[str, bytes]:
    """Populate a temporary workspace root with synthetic SH-4 blobs + MFD1."""
    blobs: dict[str, bytes] = {}
    for idx, spec in enumerate(bf.iter_modules(include_carplay=include_carplay)):
        data = struct.pack("<4I", 0x54534554, idx, spec.origin_va, spec.end_va) + (
            bytes([(idx * 17 + i) & 0xFF for i in range(64)])
        )
        out = root / spec.output_path
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_bytes(data)
        blobs[spec.archive_name] = data

    mfd1_data = b"MFD1" + struct.pack("<II", 76, 0x12345678) + b"\x09\x00" * 32
    mfd1_out = root / DEFAULT_STAGE1_MFD1
    mfd1_out.parent.mkdir(parents=True, exist_ok=True)
    mfd1_out.write_bytes(mfd1_data)
    blobs[DEFAULT_STAGE1_MFD1.name] = mfd1_data
    return blobs


class _FakeTransport:
    def __init__(self) -> None:
        self.writes: list[bytes] = []
        self.closed = False

    def write(self, data: bytes) -> int:
        self.writes.append(data)
        return len(data)

    def read(self, max_bytes: int, timeout_seconds: float) -> bytes:
        return b""

    def close(self) -> None:
        self.closed = True


class _FakeSfl1Client:
    def __init__(self, live_image: bytes) -> None:
        self.live_image = live_image
        self.probe_calls: list[int] = []

    def probe(
        self, target: int = PROBE_TARGET_BIN, *, timeout_seconds: float = 90.0
    ) -> tuple[int, int]:
        self.probe_calls.append(target)
        return len(self.live_image), crc32_u32(self.live_image)


def _make_synthetic_app(tag: bytes = b"TEST", family: bytes = b"X2J") -> bytes:
    """Create a small valid-trailing-checksum synthetic image for mocked tests."""
    buf = bytearray(4096)
    buf[0x110 : 0x110 + len(family)] = family
    buf[0x160 : 0x160 + len(tag)] = tag
    # Compute valid 08IT trailing end-around-carry checksum over words [4 .. len-4)
    total = 0
    for (w,) in struct.iter_unpack("<I", buf[4:-4]):
        total += w
    while total > 0xFFFFFFFF:
        total = (total & 0xFFFFFFFF) + (total >> 32)
    struct.pack_into("<I", buf, len(buf) - 4, (-total) & 0xFFFFFFFF)
    return bytes(buf)


# ---------------------------------------------------------------------------
# 1. SH4_MODULES manifest & build_firmware.py offline tests
# ---------------------------------------------------------------------------


def test_sh4_modules_manifest_integrity() -> None:
    assert len(bf.SH4_MODULES) == 15
    all_specs = bf.iter_modules(include_carplay=True)
    assert len(all_specs) == 15
    assert "bench_can_feeder" not in bf.BUILD_REQUIRED_IDS
    assert "bench_can_feeder" not in bf.FLASHER_REQUIRED_IDS
    assert "universal_dumper" in bf.DUMPER_REQUIRED_IDS
    assert "universal_miniloader" in bf.DUMPER_REQUIRED_IDS

    ids: set[str] = set()
    outputs: set[Path] = set()
    archives: set[str] = set()
    sources: set[Path] = set()

    for spec in all_specs:
        assert spec.id not in ids, f"Duplicate module id: {spec.id}"
        ids.add(spec.id)
        assert spec.output_path not in outputs, (
            f"Duplicate output path: {spec.output_path}"
        )
        outputs.add(spec.output_path)
        assert spec.archive_name not in archives, (
            f"Duplicate archive name: {spec.archive_name}"
        )
        archives.add(spec.archive_name)
        assert spec.source not in sources, f"Duplicate source: {spec.source}"
        sources.add(spec.source)

        src_file = ROOT / spec.source
        assert src_file.is_file(), f"Missing SH-4 assembly source: {spec.source}"
        assert spec.source.suffix == ".s"
        assert 0 <= spec.origin_va < spec.end_va <= 0xFFFFFFFF
        assert spec.origin_va % 2 == 0, (
            f"{spec.id}: unaligned origin {spec.origin_va:#x}"
        )
        assert spec.end_va % 2 == 0, f"{spec.id}: unaligned end {spec.end_va:#x}"
        assert len(spec.fill_pattern) == 4
        bytes.fromhex(spec.fill_pattern)
        assert spec.trim_mode in ("fixed", "trim_zero_u32", "used_align4")


def test_list_cli_outputs_valid_manifest_json(
    capsys: pytest.CaptureFixture[str],
) -> None:
    rc = bf.main(["--list"])
    assert rc == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["module_count"] == 15
    assert len(payload["modules"]) == 15
    assert all(m["source_exists"] for m in payload["modules"])
    assert any(
        m["id"] == "carplay_streamer" and not m["optional"] for m in payload["modules"]
    )
    assert payload["mfd1_container"]["archive_name"] == "MFD1"

    rc_cp = bf.main(["--list", "--include-carplay"])
    assert rc_cp == 0
    payload_cp = json.loads(capsys.readouterr().out)
    assert payload_cp["module_count"] == 15
    assert any(m["id"] == "carplay_streamer" for m in payload_cp["modules"])


def test_dynamic_default_config_lookup(tmp_path: Path) -> None:
    cfg_dir = tmp_path / "configs"
    cfg_dir.mkdir()
    default_cfg = cfg_dir / "custom-mfd.toml"
    default_cfg.write_text("# custom\n", encoding="utf-8")
    assert bf.resolve_default_config_toml(tmp_path) == default_cfg


def test_config_only_compiles_default_toml(tmp_path: Path) -> None:
    out_bin = tmp_path / "usb" / "MFD" / "config.bin"
    summary = bf.build_config_only(output_path=out_bin)
    assert out_bin.is_file()
    raw = out_bin.read_bytes()
    assert raw[:4] == b"MFDC"
    assert summary["size_bytes"] == len(raw)
    assert summary["sha256"] == hashlib.sha256(raw).hexdigest()
    assert summary["descriptor_count"] > 0


# ---------------------------------------------------------------------------
# 2. --package-blobs / --blobs-dir roundtrip & SHA-256 tamper rejection
# ---------------------------------------------------------------------------


def test_package_blobs_and_blobs_dir_roundtrip(tmp_path: Path) -> None:
    fake_root = tmp_path / "repo"
    expected_blobs = _make_fake_blobs_workspace(fake_root, include_carplay=False)
    out_zip = tmp_path / "dist" / "08it-sh4-blobs.zip"

    pkg = bf.package_blobs(out_zip, include_carplay=False, root=fake_root)
    assert out_zip.is_file()
    assert (
        pkg["file_count"] == 16
    )  # 15 active SH-4 modules (incl. CarPlay, DFED, URD1, UMRL) + MFD1
    assert set(pkg["manifest"]["files"].keys()) == set(expected_blobs.keys())

    # Roundtrip directly from zip archive
    with bf.resolved_blobs_context(out_zip, root=fake_root) as resolved:
        assert resolved.manifest is not None
        for spec in bf.SH4_MODULES:
            p = resolved.path_for(spec.id)
            assert p.is_file()
            assert p.read_bytes() == expected_blobs[spec.archive_name]
        assert resolved.path_for("mfd1").read_bytes() == expected_blobs["MFD1"]

    # Roundtrip from extracted directory
    extracted = tmp_path / "extracted"
    with zipfile.ZipFile(out_zip, "r") as zf:
        zf.extractall(extracted)
    with bf.resolved_blobs_context(extracted, root=fake_root) as resolved:
        assert resolved.manifest is not None
        assert (
            resolved.path_for("mfd_ui").read_bytes() == expected_blobs["app-mfd-ui.bin"]
        )


def test_package_blobs_with_carplay_and_missing_error(tmp_path: Path) -> None:
    fake_root = tmp_path / "repo"
    _make_fake_blobs_workspace(fake_root, include_carplay=True)
    # Deleting the carplay blob must fail cleanly
    (fake_root / bf.CARPLAY_MODULE.output_path).unlink()
    with pytest.raises(bf.BuildError, match="missing compiled artifacts"):
        bf.package_blobs(tmp_path / "fail.zip", include_carplay=True, root=fake_root)

    _make_fake_blobs_workspace(fake_root, include_carplay=True)
    pkg = bf.package_blobs(
        tmp_path / "with-cp.zip", include_carplay=True, root=fake_root
    )
    assert pkg["file_count"] == 16
    assert "app-carplay-streamer.bin" in pkg["manifest"]["files"]


def test_blobs_dir_rejects_sha256_tamper_and_missing_files(tmp_path: Path) -> None:
    fake_root = tmp_path / "repo"
    _make_fake_blobs_workspace(fake_root)
    out_zip = tmp_path / "blobs.zip"
    bf.package_blobs(out_zip, root=fake_root)

    # Tamper 1 byte in extracted directory -> SHA-256 rejection
    extracted = tmp_path / "extracted"
    with zipfile.ZipFile(out_zip, "r") as zf:
        zf.extractall(extracted)
    target = extracted / "app-mfd-ui.bin"
    raw = bytearray(target.read_bytes())
    raw[0] ^= 0xFF
    target.write_bytes(bytes(raw))

    with (
        pytest.raises(bf.BuildError, match="SHA-256 mismatch"),
        bf.resolved_blobs_context(extracted, root=fake_root),
    ):
        pass

    # Tamper inside a zip archive -> SHA-256 rejection
    tampered_zip = tmp_path / "tampered.zip"
    with zipfile.ZipFile(tampered_zip, "w") as zf:
        for item in sorted(extracted.iterdir()):
            zf.write(item, item.name)
    with (
        pytest.raises(bf.BuildError, match="SHA-256 mismatch"),
        bf.resolved_blobs_context(tampered_zip, root=fake_root),
    ):
        pass

    # Remove a manifest-listed file -> missing blob rejection
    target.unlink()
    with (
        pytest.raises(bf.BuildError, match=r"is missing: app-mfd-ui\.bin"),
        bf.resolved_blobs_context(extracted, root=fake_root),
    ):
        pass


def test_blobs_zip_rejects_path_traversal(tmp_path: Path) -> None:
    evil_zip = tmp_path / "evil.zip"
    with zipfile.ZipFile(evil_zip, "w") as zf:
        zf.writestr("../escape.bin", b"pwned")
    with (
        pytest.raises(bf.BuildError, match="path traversal"),
        bf.resolved_blobs_context(evil_zip),
    ):
        pass


# ---------------------------------------------------------------------------
# 3. tools/install.py mocked USB CDC & firmware validation flows
# ---------------------------------------------------------------------------


def _patch_build_and_flash_mocks(
    monkeypatch: pytest.MonkeyPatch,
    state: dict[str, Any],
    *,
    target_image: bytes,
    out_dir: Path,
    classify_override: dict[str, str] | None,
) -> None:
    def _fake_build(
        *,
        app_path: Path,
        config_path: Path | None = None,
        output_dir: Path = out_dir,
        blobs_dir: Path | None = None,
        full_en: bool = True,
        **_kwargs: object,
    ) -> dict[str, object]:
        state["build_calls"].append(
            {
                "app_path": str(app_path),
                "blobs_dir": str(blobs_dir) if blobs_dir else None,
                "full_en": full_en,
            }
        )
        output_dir.mkdir(parents=True, exist_ok=True)
        app_out = output_dir / "APP0001"
        app_out.write_bytes(target_image)
        return {
            "output_app": str(app_out),
            "size_bytes": len(target_image),
            "sha256": hashlib.sha256(target_image).hexdigest(),
            "crc32": f"0x{crc32_u32(target_image):08x}",
            "trailing_checksum_valid": True,
        }

    def _fake_flash(
        client: _FakeSfl1Client,
        target_bytes: bytes,
        *,
        base_candidates: Sequence[Path] = (),
        stage_only: bool = False,
        **_kwargs: object,
    ) -> dict[str, object]:
        state["flash_calls"].append(
            {
                "target_size": len(target_bytes),
                "base_candidates": [str(p) for p in base_candidates],
                "stage_only": stage_only,
            }
        )
        promoted = not stage_only
        return {
            "action": "flashed" if promoted else "staged_only",
            "mode": "delta",
            "promoted": promoted,
        }

    monkeypatch.setattr(inst, "build_firmware", _fake_build)
    monkeypatch.setattr(inst, "execute_flash_session", _fake_flash)
    monkeypatch.setattr(
        inst, "DEFAULT_LAST_FLASHED_CACHE", out_dir / "last-flashed-cache.bin"
    )

    if classify_override is not None:
        orig_classify = inst.classify_app_image

        def _wrapped_classify(data: bytes) -> dict[str, Any]:
            res = orig_classify(data)
            sha = res["sha256"]
            if sha in classify_override:
                res["status"] = classify_override[sha]
            return res

        monkeypatch.setattr(inst, "classify_app_image", _wrapped_classify)


def _patch_installer_mocks(  # noqa: PLR0913
    monkeypatch: pytest.MonkeyPatch,
    *,
    live_image: bytes,
    target_image: bytes,
    out_dir: Path,
    classify_override: dict[str, str] | None = None,
    live_release: str = "X2J92044",
    live_family: str = "X2J",
) -> dict[str, Any]:
    """Wire deterministic mocks for serial transport, SFL1/URD1, build_firmware, and reboot."""
    state: dict[str, Any] = {
        "transport": None,
        "transports": [],
        "client": None,
        "sfl1_stage_calls": 0,
        "urd1_stage_calls": 0,
        "dump_calls": 0,
        "dump_preprobed": [],
        "build_calls": [],
        "flash_calls": [],
        "exit_calls": 0,
        "exit_keep_ui": [],
        "reboot_calls": 0,
    }

    monkeypatch.setattr(
        inst,
        "find_default_08it_device",
        lambda _error_cls=Exception: "/dev/cu.usbmodemMOCK08IT",
    )

    def _fake_open(port: str, **_kwargs: object) -> _FakeTransport:
        tr = _FakeTransport()
        state["transport"] = tr
        state["transports"].append(tr)
        return tr

    def _fake_read_hdr(_transport: _FakeTransport) -> LiveAppHeader:
        return LiveAppHeader(
            family=live_family,
            release=live_release,
            entry_va=0x08002500,
            text_start=0x08002000,
            text_end=0x09C00000,
            data_start=0x09C00000,
            data_end=0x09F00000,
            bss_start=0x09F00000,
            bss_end=0x0DF00000,
        )

    def _fake_discover(_transport: _FakeTransport) -> DiscoveredTarget:
        return DiscoveredTarget(
            family=live_family,
            release=live_release,
            entry_va=0x08002500,
            text_start=0x08002000,
            text_end=0x09C00000,
            data_start=0x09C00000,
            data_end=0x09F00000,
            bss_start=0x09F00000,
            bss_end=0x0DF00000,
            usr_init_va=0x08F00000,
            usr_root_va=0x08F00100,
            cache_lib_vtable_va=0x09D10000,
            malloc_va=0x08FA0FA0,
            free_va=0x08FA0FC0,
            cache_text_update_va=0x08F3E080,
            open_va=0x08F9A000,
            close_va=0x08F9A3E0,
            read_va=0x08F9A4E0,
            write_va=0x08F9A540,
            ioctl_va=0x08F9A5A0,
            lseek_va=0x08F9A5C0,
            task_delay_va=0x08FCA020,
            path_bin=f"/dev1/{live_family}/APP/APP.BIN",
            path_bak=f"/dev1/{live_family}/APP/APP.BAK",
        )

    def _fake_stage(
        transport: _FakeTransport,
        stager_blob: bytes,
        *,
        miniloader_blob: bytes | None = None,
        progress_cb: object = None,
    ) -> tuple[int, _FakeSfl1Client, Sfr1Response]:
        state["sfl1_stage_calls"] = int(state["sfl1_stage_calls"]) + 1
        client = _FakeSfl1Client(live_image)
        state["client"] = client
        return (
            0x0E100000,
            client,
            Sfr1Response(cmd=0, seq=0, status=0, val0=0x00010000, val1=1024),
        )

    def _fake_stage_urd1(
        transport: _FakeTransport,
        target: DiscoveredTarget,
        dumper_blob: bytes,
        miniloader_blob: bytes,
        **_kwargs: object,
    ) -> tuple[int, _FakeSfl1Client, Sfr1Response]:
        state["urd1_stage_calls"] = int(state["urd1_stage_calls"]) + 1
        client = _FakeSfl1Client(live_image)
        state["client"] = client
        return (
            0x0E100000,
            client,
            Sfr1Response(cmd=0, seq=0, status=0, val0=0x00010001, val1=0x0F),
        )

    def _fake_dump(
        client: _FakeSfl1Client, out_path: Path, **kwargs: object
    ) -> dict[str, object]:
        state["dump_calls"] = int(state["dump_calls"]) + 1
        state["dump_preprobed"].append(kwargs.get("preprobed"))
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_bytes(client.live_image)
        return {"out_path": str(out_path), "size_bytes": len(client.live_image)}

    def _fake_exit(
        transport: _FakeTransport,
        client: _FakeSfl1Client,
        alloc_va: int,
        *,
        keep_ui: bool = False,
    ) -> int:
        state["exit_calls"] = int(state["exit_calls"]) + 1
        state["exit_keep_ui"].append(keep_ui)
        return 0

    def _fake_exit_urd1(
        transport: _FakeTransport,
        client: _FakeSfl1Client,
        alloc_va: int,
        free_va: int,
    ) -> int:
        state["exit_calls"] = int(state["exit_calls"]) + 1
        return 0

    def _fake_reboot(transport: _FakeTransport) -> None:
        state["reboot_calls"] = int(state["reboot_calls"]) + 1

    monkeypatch.setattr(inst, "open_serial_transport", _fake_open)
    monkeypatch.setattr(inst, "read_live_app_header", _fake_read_hdr)
    monkeypatch.setattr(inst, "discover_target_primitives", _fake_discover)
    monkeypatch.setattr(inst, "stage_and_enter_sfl1", _fake_stage)
    monkeypatch.setattr(inst, "stage_and_enter_urd1", _fake_stage_urd1)
    monkeypatch.setattr(inst, "dump_base_app", _fake_dump)
    monkeypatch.setattr(inst, "exit_and_free_sfl1", _fake_exit)
    monkeypatch.setattr(inst, "exit_and_free_urd1", _fake_exit_urd1)
    monkeypatch.setattr(inst, "trigger_normal_reboot", _fake_reboot)
    _patch_build_and_flash_mocks(
        monkeypatch,
        state,
        target_image=target_image,
        out_dir=out_dir,
        classify_override=classify_override,
    )
    return state


def test_install_backup_only_and_cache_reuse(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    fake_root = tmp_path / "repo"
    _make_fake_blobs_workspace(fake_root)
    blobs_zip = tmp_path / "blobs.zip"
    bf.package_blobs(blobs_zip, root=fake_root)

    live_img = _make_synthetic_app(b"STOCK_X2J92044")
    target_img = _make_synthetic_app(b"PATCHED_V36")
    backup_dir = tmp_path / "backups"
    out_dir = tmp_path / "out"

    state = _patch_installer_mocks(
        monkeypatch,
        live_image=live_img,
        target_image=target_img,
        out_dir=out_dir,
        classify_override={hashlib.sha256(live_img).hexdigest(): "stock_x2j92044"},
    )

    logs: list[str] = []
    report1 = inst.run_installer(
        blobs_dir=blobs_zip,
        backup_dir=backup_dir,
        out_dir=out_dir,
        backup_only=True,
        log=logs.append,
    )
    assert report1["action"] == "backup_only"
    assert report1["backup_reused"] is False
    assert report1["flashed"] is False
    assert report1["rebooted"] is False
    assert state["urd1_stage_calls"] == 1
    assert state["sfl1_stage_calls"] == 0
    assert state["dump_calls"] == 1
    assert state["build_calls"] == []
    assert state["flash_calls"] == []
    assert state["exit_calls"] == 1
    assert state["reboot_calls"] == 0
    assert state["transport"].closed is True

    backup_path = Path(report1["backup_path"])
    receipt_path = Path(report1["receipt_path"])
    assert backup_path.is_file()
    assert receipt_path.is_file()
    assert backup_path.read_bytes() == live_img
    # Verify backup is marked read-only (no owner write bit on POSIX)
    if os.name != "nt":
        assert (backup_path.stat().st_mode & stat.S_IWUSR) == 0
    receipt = json.loads(receipt_path.read_text(encoding="utf-8"))
    assert receipt["sha256"] == hashlib.sha256(live_img).hexdigest()
    assert receipt["trailing_checksum_valid"] is True

    # Second run reuses CRC-verified cached backup without re-streaming
    report2 = inst.run_installer(
        blobs_dir=blobs_zip,
        backup_dir=backup_dir,
        out_dir=out_dir,
        backup_only=True,
        log=logs.append,
    )
    assert report2["backup_reused"] is True
    assert state["dump_calls"] == 1  # unchanged!


def test_install_full_mocked_usb_cdc_flash_and_reboot(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    fake_root = tmp_path / "repo"
    _make_fake_blobs_workspace(fake_root)
    blobs_zip = tmp_path / "blobs.zip"
    bf.package_blobs(blobs_zip, root=fake_root)

    live_img = _make_synthetic_app(b"STOCK_X2J92044")
    target_img = _make_synthetic_app(b"PATCHED_L2_EN")
    backup_dir = tmp_path / "backups"
    out_dir = tmp_path / "out"

    state = _patch_installer_mocks(
        monkeypatch,
        live_image=live_img,
        target_image=target_img,
        out_dir=out_dir,
        classify_override={hashlib.sha256(live_img).hexdigest(): "stock_x2j92044"},
    )

    logs: list[str] = []
    report = inst.run_installer(
        blobs_dir=blobs_zip,
        backup_dir=backup_dir,
        out_dir=out_dir,
        yes=True,
        log=logs.append,
    )
    assert report["action"] == "flashed"
    assert report["flashed"] is True
    assert report["rebooted"] is True
    assert state["dump_calls"] == 1
    assert len(state["build_calls"]) == 1
    assert state["build_calls"][0]["full_en"] is True
    assert len(state["flash_calls"]) == 1
    assert state["flash_calls"][0]["stage_only"] is False
    # Backup must be passed as a delta base candidate
    assert report["backup_path"] in state["flash_calls"][0]["base_candidates"]
    assert state["exit_calls"] == 1
    assert state["reboot_calls"] == 1
    assert state["transport"].closed is True


def test_install_dry_run_stage_only_and_confirm_decline(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    fake_root = tmp_path / "repo"
    _make_fake_blobs_workspace(fake_root)
    blobs_zip = tmp_path / "blobs.zip"
    bf.package_blobs(blobs_zip, root=fake_root)

    live_img = _make_synthetic_app(b"STOCK_X2J92044")
    target_img = _make_synthetic_app(b"PATCHED_L2_EN")
    backup_dir = tmp_path / "backups"
    out_dir = tmp_path / "out"

    state = _patch_installer_mocks(
        monkeypatch,
        live_image=live_img,
        target_image=target_img,
        out_dir=out_dir,
        classify_override={hashlib.sha256(live_img).hexdigest(): "stock_x2j92044"},
    )

    # 1. Dry-run builds but never flashes or reboots
    dry = inst.run_installer(
        blobs_dir=blobs_zip,
        backup_dir=backup_dir,
        out_dir=out_dir,
        dry_run=True,
        log=lambda _m: None,
    )
    assert dry["action"] == "dry_run"
    assert dry["flashed"] is False
    assert state["flash_calls"] == []
    assert state["reboot_calls"] == 0
    assert state["exit_calls"] == 1

    # 2. Interactive confirmation declined -> aborts cleanly without flashing
    declined = inst.run_installer(
        blobs_dir=blobs_zip,
        backup_dir=backup_dir,
        out_dir=out_dir,
        yes=False,
        confirm_fn=lambda _prompt: False,
        log=lambda _m: None,
    )
    assert declined["action"] == "aborted_by_user"
    assert declined["flashed"] is False
    assert state["flash_calls"] == []
    assert state["reboot_calls"] == 0
    assert state["exit_calls"] == 2

    # 3. --stage-only flashes APP.TMP without promoting or rebooting
    staged = inst.run_installer(
        blobs_dir=blobs_zip,
        backup_dir=backup_dir,
        out_dir=out_dir,
        stage_only=True,
        yes=True,
        log=lambda _m: None,
    )
    assert staged["action"] == "staged_only"
    assert staged["flashed"] is False
    assert staged["rebooted"] is False
    assert len(state["flash_calls"]) == 1
    assert state["flash_calls"][0]["stage_only"] is True
    assert state["reboot_calls"] == 0


def test_install_refuses_unrecognized_firmware_and_preserves_backup(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    fake_root = tmp_path / "repo"
    _make_fake_blobs_workspace(fake_root)
    blobs_zip = tmp_path / "blobs.zip"
    bf.package_blobs(blobs_zip, root=fake_root)

    unknown_img = _make_synthetic_app(b"X2E99999", family=b"X2E")
    target_img = _make_synthetic_app(b"PATCHED")
    backup_dir = tmp_path / "backups"
    out_dir = tmp_path / "out"

    state = _patch_installer_mocks(
        monkeypatch,
        live_image=unknown_img,
        target_image=target_img,
        out_dir=out_dir,
        live_release="X2E99999",
        live_family="X2E",
    )

    with pytest.raises(inst.InstallError) as exc_info:
        inst.run_installer(
            blobs_dir=blobs_zip,
            backup_dir=backup_dir,
            out_dir=out_dir,
            yes=True,
            log=lambda _m: None,
        )

    assert exc_info.value.exit_code == 2
    msg = str(exc_info.value)
    assert "Unrecognized firmware image" in msg
    assert "tools/resolve_target.py" in msg

    # Non-X2J92044 unit must use universal URD1 (never X2J92044-hardcoded SFL1!)
    assert state["urd1_stage_calls"] == 1
    assert state["sfl1_stage_calls"] == 0

    # Read-only backup + SHA-256 receipt must stay intact; zero builds or flashes; SFL1 exited cleanly
    saved_bins = list(backup_dir.glob("APP_*.bin"))
    assert len(saved_bins) == 1
    assert saved_bins[0].read_bytes() == unknown_img
    assert saved_bins[0].with_name(saved_bins[0].name + ".sha256.json").is_file()
    assert state["build_calls"] == []
    assert state["flash_calls"] == []
    assert state["reboot_calls"] == 0
    assert state["exit_calls"] == 1
    assert state["transport"].closed is True


def test_install_detects_already_patched_cleanly(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    fake_root = tmp_path / "repo"
    _make_fake_blobs_workspace(fake_root)
    blobs_zip = tmp_path / "blobs.zip"
    bf.package_blobs(blobs_zip, root=fake_root)

    patched_img = _make_synthetic_app(b"ALREADY_PATCHED")
    target_img = _make_synthetic_app(b"NEW_PATCHED")
    backup_dir = tmp_path / "backups"
    out_dir = tmp_path / "out"

    state = _patch_installer_mocks(
        monkeypatch,
        live_image=patched_img,
        target_image=target_img,
        out_dir=out_dir,
        classify_override={
            hashlib.sha256(patched_img).hexdigest(): "already_patched_x2j92044"
        },
    )
    monkeypatch.setattr(inst, "_find_local_stock_backup", lambda _bd, root=ROOT: None)

    report = inst.run_installer(
        blobs_dir=blobs_zip,
        backup_dir=backup_dir,
        out_dir=out_dir,
        yes=True,
        log=lambda _m: None,
    )
    assert report["action"] == "already_patched"
    assert report["flashed"] is False
    assert state["flash_calls"] == []
    assert state["exit_calls"] == 1


def test_install_missing_blobs_without_ghidra_gives_clear_guidance(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    empty_root = tmp_path / "clean_repo"
    (empty_root / "configs").mkdir(parents=True)
    (empty_root / "configs" / "custom-mfd.toml").write_text("# cfg\n", encoding="utf-8")

    monkeypatch.setattr(
        inst, "check_ghidra_available", lambda _r=ROOT: (False, "no ghidra")
    )
    monkeypatch.setattr(
        inst,
        "find_default_08it_device",
        lambda _error_cls=Exception: "/dev/cu.usbmodemMOCK",
    )

    with pytest.raises(inst.InstallError) as exc_info:
        inst.run_installer(
            blobs_dir=None,
            backup_dir=tmp_path / "backups",
            out_dir=tmp_path / "out",
            backup_only=True,
            log=lambda _m: None,
            root=empty_root,
        )
    msg = str(exc_info.value)
    assert "--blobs-dir" in msg
    assert "tools/build_firmware.py --assemble" in msg


# ---------------------------------------------------------------------------
# 4. .github/workflows/verify.yml structural sanity check
# ---------------------------------------------------------------------------


def test_github_actions_verify_workflow_structure() -> None:
    wf_path = ROOT / ".github" / "workflows" / "verify.yml"
    assert wf_path.is_file(), "Missing .github/workflows/verify.yml"
    text = wf_path.read_text(encoding="utf-8")

    for required_token in (
        "push:",
        "master",
        "pull_request:",
        "workflow_dispatch:",
        "concurrency:",
        "ubuntu-24.04",
        "astral-sh/setup-uv",
        "uv sync --frozen",
        "make check",
        "make test-full",
        "--assemble --synthetic-project",
        "--package-blobs",
        "sh4-blobs.zip",
    ):
        assert required_token in text, f"verify.yml missing {required_token!r}"


def test_github_actions_release_workflow_structure() -> None:
    wf_path = ROOT / ".github" / "workflows" / "release-artifacts.yml"
    assert wf_path.is_file(), "Missing .github/workflows/release-artifacts.yml"
    text = wf_path.read_text(encoding="utf-8")

    for required_token in (
        "workflow_run:",
        "workflows: [Verify]",
        "workflow_dispatch:",
        "contents: write",
        "gh run download",
        "tools/ci/release_notes.py",
        "sh4-blobs.zip",
        "SHA256SUMS.txt",
        "gh release create",
    ):
        assert required_token in text, (
            f"release-artifacts.yml missing {required_token!r}"
        )


def test_trim_assembled_blob_used_align4_uses_listing_high_water(
    tmp_path: Path,
) -> None:
    spec = bf.module_by_id("serial_flasher")
    raw = bytes((i * 7 + 3) & 0xFF for i in range(600))
    lst = tmp_path / "sfl.lst"
    # Simulate .align holes: used=500, but final 5-byte glyph sits at 0x01FA..0x01FE (high_water=511 -> align4=512)
    lst.write_text(
        "00000000 00090009 nop\n000001fa 0102030405 .byte ...\n",
        encoding="utf-8",
    )
    trimmed = bf._trim_assembled_blob(
        raw,
        spec,
        "V36_ASM status=PASS used=500\n",
        lst_path=lst,
    )
    assert len(trimmed) == 512
    assert trimmed == raw[:512]


def test_unrecognized_guidance_includes_resolve_target_input_flag(
    tmp_path: Path,
) -> None:
    msg = inst._format_unrecognized_guidance(
        {
            "pld_family": "X2E",
            "pld_version": "X2ED2001",
            "size_bytes": 33_309_140,
            "crc32": "0x12345678",
            "sha256": "a" * 64,
        },
        tmp_path / "APP_12345678.bin",
    )
    assert "tools/resolve_target.py --input " in msg


def test_install_explicit_app_refuses_non_x2j92044_live_unit(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    fake_root = tmp_path / "repo"
    _make_fake_blobs_workspace(fake_root)
    blobs_zip = tmp_path / "blobs.zip"
    bf.package_blobs(blobs_zip, root=fake_root)

    stock_img = _make_synthetic_app(b"STOCK_X2J92044")
    target_img = _make_synthetic_app(b"PATCHED_L2")
    app_file = tmp_path / "stock_APP.BIN"
    app_file.write_bytes(stock_img)

    state = _patch_installer_mocks(
        monkeypatch,
        live_image=stock_img,
        target_image=target_img,
        out_dir=tmp_path / "out",
        classify_override={hashlib.sha256(stock_img).hexdigest(): "stock_x2j92044"},
        live_release="X1G22061",
        live_family="X1G",
    )

    with pytest.raises(inst.InstallError) as exc_info:
        inst.run_installer(
            app_path=app_file,
            blobs_dir=blobs_zip,
            backup_dir=tmp_path / "backups",
            out_dir=tmp_path / "out",
            yes=True,
            log=lambda _m: None,
        )
    assert exc_info.value.exit_code == 2
    assert "X1G22061" in str(exc_info.value)
    assert state["sfl1_stage_calls"] == 0
    assert state["flash_calls"] == []
    assert state["transport"].closed is True


def test_install_live_probe_closes_tty_before_auto_assemble_for_non_x2j(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    empty_root = tmp_path / "repo"
    (empty_root / "configs").mkdir(parents=True)
    (empty_root / "configs" / "custom-mfd.toml").write_text("# cfg\n", encoding="utf-8")

    unknown_img = _make_synthetic_app(b"X1G22061", family=b"X1G")
    target_img = _make_synthetic_app(b"PATCHED")
    state = _patch_installer_mocks(
        monkeypatch,
        live_image=unknown_img,
        target_image=target_img,
        out_dir=tmp_path / "out",
        live_release="X1G22061",
        live_family="X1G",
    )

    assemble_calls: list[dict[str, object]] = []
    monkeypatch.setattr(inst, "check_ghidra_available", lambda _r=ROOT: (True, "mock"))

    def _fake_assemble_all(
        *,
        app_path: Path | None = None,
        module_ids: tuple[str, ...] | None = None,
        synthetic_project: bool = False,
        root: Path = ROOT,
    ) -> dict[str, object]:
        # TTY opened for live header probe must already be closed before Ghidra runs!
        assert state["transports"]
        assert all(t.closed for t in state["transports"])
        assemble_calls.append(
            {
                "app_path": app_path,
                "module_ids": module_ids,
                "synthetic_project": synthetic_project,
            }
        )
        for mod_id in module_ids or ():
            spec = bf.module_by_id(mod_id)
            out = root / spec.output_path
            out.parent.mkdir(parents=True, exist_ok=True)
            out.write_bytes(b"\x09\x00" * 16)
        return {"assembled_count": len(module_ids or ())}

    monkeypatch.setattr(inst, "assemble_all", _fake_assemble_all)

    with pytest.raises(inst.InstallError) as exc_info:
        inst.run_installer(
            blobs_dir=None,
            backup_dir=tmp_path / "backups",
            out_dir=tmp_path / "out",
            yes=True,
            log=lambda _m: None,
            root=empty_root,
        )
    assert exc_info.value.exit_code == 2
    assert assemble_calls == [
        {
            "app_path": None,
            "module_ids": bf.DUMPER_REQUIRED_IDS,
            "synthetic_project": True,
        }
    ]
    assert state["urd1_stage_calls"] == 1
    assert state["sfl1_stage_calls"] == 0
    assert state["dump_preprobed"] == [(len(unknown_img), crc32_u32(unknown_img))]
    assert all(t.closed for t in state["transports"])


def test_install_backup_propagates_urd1_teardown_error_and_cli_catches_wire_error(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    fake_root = tmp_path / "repo"
    _make_fake_blobs_workspace(fake_root)
    blobs_zip = tmp_path / "blobs.zip"
    bf.package_blobs(blobs_zip, root=fake_root)

    live_img = _make_synthetic_app(b"X1G22061", family=b"X1G")
    _patch_installer_mocks(
        monkeypatch,
        live_image=live_img,
        target_image=live_img,
        out_dir=tmp_path / "out",
        live_release="X1G22061",
        live_family="X1G",
    )

    def _fail_exit(*_args: object) -> int:
        raise SerialFlashError("URD1 teardown failed")

    monkeypatch.setattr(inst, "exit_and_free_urd1", _fail_exit)
    with pytest.raises(SerialFlashError, match="URD1 teardown failed"):
        inst.run_installer(
            blobs_dir=blobs_zip,
            backup_dir=tmp_path / "backups",
            out_dir=tmp_path / "out",
            backup_only=True,
            log=lambda _m: None,
        )

    monkeypatch.setattr(
        inst,
        "run_installer",
        lambda **_kw: (_ for _ in ()).throw(
            ConsoleResponseSessionError("corrupt console line")
        ),
    )
    assert inst.main([]) == 1
    assert "corrupt console line" in capsys.readouterr().err
