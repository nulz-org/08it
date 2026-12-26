"""Live 08IT bench orchestrator for reproducible multi-scene demo GIF capture."""

from __future__ import annotations

import contextlib
from dataclasses import dataclass
import struct
import time
from typing import TYPE_CHECKING, Any

from tools._bench_demo_gif.feeder import (
    RamCanFeederSession,
    _read_u32_words,
)
from tools._bench_demo_gif.gif_encoder import encode_demo_gif
from tools._bench_demo_gif.scenarios import (
    BANK_STORE_SIZE,
    DEMO_SCENES,
    DEMO_TABLES_BYTES,
    HEADER_TAB_X,
    HEADER_TAB_Y_BU,
    DemoSceneSpec,
    build_demo_bank_store_bytes,
    generate_scene_schedule,
)
from tools._bench_serial_flash.session import call_u32, upload_ram_bytes
from tools.app_console_serial_adapter import (
    ConsoleResponseFrameBuffer,
    _encode_console_line,
    _read_until_root_prompt,
)
from tools.bench_screenshot import ScreenshotSession
from tools.mfd_abi import ABI

if TYPE_CHECKING:
    from collections.abc import Sequence
    from pathlib import Path

    from tools.serial_transport import ByteTransport

MFD_UI_CODE_VA = int(ABI["slots"]["mfd_ui_code"]["start_va"])
MFD_UI_STATE_VA = int(ABI["slots"]["mfd_ui_state"]["start_va"])  # 0x0A009500
MFD_UI_BANK1_VA = 0x0A009F80  # bank_store[1] (Bank 2, 640 B)
MFD_LOG_CODE_VA = int(ABI["slots"]["mfd_log_code"]["start_va"])
MFD_MON_CODE_VA = int(ABI["slots"]["mfd_mon_code"]["start_va"])
MFD_MON_STATE_VA = int(ABI["slots"]["mfd_mon_state"]["start_va"])  # 0x0A00E500
MFD_MON_TABLES_VA = MFD_MON_STATE_VA + 0x50  # u8 tables[4][6] (24 B)
MFD_MON_TBL_DIRTY_VA = MFD_MON_STATE_VA + 0x70

OFF_MFD_MAIN_ON = 0x08
OFF_BANK_REQ = 0x0C
OFF_ACTIVE_BANK = 0x10
OFF_BANK_COUNT = 0x1C

UI_CMD_SET_BANK_COUNT = 2

LOG_CMD_GET_ACCEL_MODE = 1
LOG_CMD_SET_ACCEL_MODE = 2
LOG_CMD_RESET_ACCEL = 3

MON_CMD_GET_WARNINGS = 1
MON_CMD_SET_WARNINGS = 2
MON_CMD_GET_BEEP_MODE = 3
MON_CMD_SET_BEEP_MODE = 4
MON_CMD_GET_PEAK_MODE = 5
MON_CMD_SET_PEAK_MODE = 6
MON_CMD_RESET_PEAK = 10


@dataclass(frozen=True)
class RecordConfig:
    port: str | None
    output_gif: Path
    frames_dir: Path
    scenes: tuple[DemoSceneSpec, ...] = DEMO_SCENES
    fps: int = 10
    can_source: str = "ram"  # "ram" | "external"
    header_icons: bool = True
    clock_utc_hour: int = 3  # 03:00 UTC -> 12:00 JST on X2J92044
    clock_utc_minute: int = 0
    use_current_layout: bool = False


def _console_cmd(transport: ByteTransport, line: str, wait_s: float = 0.25) -> bytes:
    while transport.read(4096, 0.03):
        pass
    frames = ConsoleResponseFrameBuffer()
    transport.write(b"\r")
    _read_until_root_prompt(transport, frames, timeout_seconds=5.0)
    transport.write(_encode_console_line(line))
    out = _read_until_root_prompt(transport, frames, timeout_seconds=5.0)
    if wait_s > 0:
        time.sleep(wait_s)
    return out


def _read_bytes(transport: ByteTransport, addr: int, size: int) -> bytes:
    if size % 4 != 0:
        raise ValueError("size must be divisible by 4")
    words: list[int] = []
    for off in range(0, size, 64):
        n_words = min(16, (size - off) // 4)
        words.extend(_read_u32_words(transport, addr + off, n_words, 4))
    return struct.pack(f"<{len(words)}I", *words)


def _write_u32(transport: ByteTransport, addr: int, value: int) -> None:
    upload_ram_bytes(
        transport,
        addr,
        struct.pack("<I", value),
        mini_va=None,
        verify_crc=False,
        sync_icache=False,
    )


def _wait_bank(
    transport: ByteTransport, target_bank: int, timeout_s: float = 3.0
) -> None:
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        cur = _read_u32_words(transport, MFD_UI_STATE_VA + OFF_ACTIVE_BANK, 1, 4)[0]
        if cur == target_bank:
            time.sleep(0.35)
            return
        time.sleep(0.1)
    raise RuntimeError(f"Timed out switching active_bank to {target_bank}")


def _switch_to_bank(transport: ByteTransport, target_bank: int) -> None:
    cur = _read_u32_words(transport, MFD_UI_STATE_VA + OFF_ACTIVE_BANK, 1, 4)[0]
    if cur == target_bank:
        return
    _write_u32(transport, MFD_UI_STATE_VA + OFF_BANK_REQ, target_bank + 1)
    _wait_bank(transport, target_bank)


def _tap_header_tab(transport: ByteTransport, page_index: int) -> None:
    tx = HEADER_TAB_X[page_index]
    _console_cmd(transport, f"swm 105 81 {tx} {HEADER_TAB_Y_BU} 49", wait_s=0.45)


def _configure_header_icons(
    transport: ByteTransport,
    *,
    enabled: bool,
    utc_hour: int,
    utc_minute: int,
) -> None:
    if enabled:
        _console_cmd(transport, "dspset 2 1", wait_s=0.15)
        _console_cmd(transport, f"dspset 3 {utc_hour} {utc_minute}", wait_s=0.15)
        _console_cmd(transport, "obj 16 1 3 4", wait_s=0.15)
        _console_cmd(transport, "obj 16 1 6 3", wait_s=0.15)
    else:
        _console_cmd(transport, "dspset 2 0", wait_s=0.15)
        _console_cmd(transport, "obj 16 1 3 1", wait_s=0.15)


@dataclass
class _SavedBenchState:
    active_bank: int
    bank_count: int
    bank1_backup: bytes
    mon_tables_backup: bytes
    ui_ctrl_va: int
    log_ctrl_va: int
    mon_ctrl_va: int
    accel_mode: int
    warnings: int
    beep_mode: int
    peak_mode: int


def _snapshot_bench_state(transport: ByteTransport) -> _SavedBenchState:
    ui_ctrl_va = _read_u32_words(transport, MFD_UI_CODE_VA + 0x14, 1, 4)[0]
    log_ctrl_va = _read_u32_words(transport, MFD_LOG_CODE_VA + 0x14, 1, 4)[0]
    mon_ctrl_va = _read_u32_words(transport, MFD_MON_CODE_VA + 0x14, 1, 4)[0]
    for name, va in (
        ("MFD_UI", ui_ctrl_va),
        ("MFD_LOG", log_ctrl_va),
        ("MFD_MON", mon_ctrl_va),
    ):
        if va in (0, 0xFFFFFFFF) or (va & 1) != 0:
            raise RuntimeError(
                f"{name} plugin ctrl_cmd unavailable (0x{va:08x}); "
                "custom 08IT Layer 2 firmware is required"
            )
    active_bank = _read_u32_words(transport, MFD_UI_STATE_VA + OFF_ACTIVE_BANK, 1, 4)[0]
    bank_count = _read_u32_words(transport, MFD_UI_STATE_VA + OFF_BANK_COUNT, 1, 4)[0]
    bank1_backup = _read_bytes(transport, MFD_UI_BANK1_VA, BANK_STORE_SIZE)
    mon_tables_backup = _read_bytes(transport, MFD_MON_TABLES_VA, 24)
    accel_mode = call_u32(transport, log_ctrl_va, LOG_CMD_GET_ACCEL_MODE, 0, 0)
    warnings = call_u32(transport, mon_ctrl_va, MON_CMD_GET_WARNINGS, 0, 0)
    beep_mode = call_u32(transport, mon_ctrl_va, MON_CMD_GET_BEEP_MODE, 0, 0)
    peak_mode = call_u32(transport, mon_ctrl_va, MON_CMD_GET_PEAK_MODE, 0, 0)
    return _SavedBenchState(
        active_bank=active_bank,
        bank_count=bank_count,
        bank1_backup=bank1_backup,
        mon_tables_backup=mon_tables_backup,
        ui_ctrl_va=ui_ctrl_va,
        log_ctrl_va=log_ctrl_va,
        mon_ctrl_va=mon_ctrl_va,
        accel_mode=accel_mode,
        warnings=warnings,
        beep_mode=beep_mode,
        peak_mode=peak_mode,
    )


def _apply_demo_bank1_layout(
    transport: ByteTransport,
    bank1_bytes: bytes,
    *,
    mini_va: int | None,
) -> None:
    cur = _read_u32_words(transport, MFD_UI_STATE_VA + OFF_ACTIVE_BANK, 1, 4)[0]
    if cur == 1:
        _switch_to_bank(transport, 0)
    upload_ram_bytes(
        transport,
        MFD_UI_BANK1_VA,
        bank1_bytes,
        mini_va=mini_va,
        verify_crc=True,
        sync_icache=False,
        label="Bank2 layout",
    )
    _switch_to_bank(transport, 1)


def _restore_bench_state(
    transport: ByteTransport,
    saved: _SavedBenchState,
    *,
    restore_layout: bool,
    restore_icons: bool,
    mini_va: int | None,
) -> None:
    # Restore MFD_MON table rows BEFORE SET_WARNINGS/BEEP/PEAK so mon_save_cfg_ab()
    # persists the original tables (not DEMO_TABLES_BYTES) to MFDMON.A/B.
    if restore_layout:
        with contextlib.suppress(Exception):
            upload_ram_bytes(
                transport,
                MFD_MON_TABLES_VA,
                saved.mon_tables_backup,
                mini_va=mini_va,
                verify_crc=False,
                sync_icache=False,
            )
            dirty_rev = _read_u32_words(transport, MFD_MON_TBL_DIRTY_VA, 1, 4)[0]
            _write_u32(transport, MFD_MON_TBL_DIRTY_VA, dirty_rev + 1)
    with contextlib.suppress(Exception):
        call_u32(transport, saved.mon_ctrl_va, MON_CMD_SET_WARNINGS, saved.warnings, 0)
        call_u32(
            transport, saved.mon_ctrl_va, MON_CMD_SET_BEEP_MODE, saved.beep_mode, 0
        )
        call_u32(
            transport, saved.mon_ctrl_va, MON_CMD_SET_PEAK_MODE, saved.peak_mode, 0
        )
        call_u32(
            transport, saved.log_ctrl_va, LOG_CMD_SET_ACCEL_MODE, saved.accel_mode, 0
        )
    if restore_icons:
        with contextlib.suppress(Exception):
            _console_cmd(transport, "dspset 2 0", wait_s=0.1)
            _console_cmd(transport, "obj 16 1 3 1", wait_s=0.1)
    if restore_layout:
        with contextlib.suppress(Exception):
            cur = _read_u32_words(transport, MFD_UI_STATE_VA + OFF_ACTIVE_BANK, 1, 4)[0]
            if cur == 1:
                _switch_to_bank(transport, 0)
            upload_ram_bytes(
                transport,
                MFD_UI_BANK1_VA,
                saved.bank1_backup,
                mini_va=mini_va,
                verify_crc=True,
                sync_icache=False,
                label="Bank2 restore",
            )
            if saved.active_bank == 1:
                _switch_to_bank(transport, 1)
            else:
                # Re-sync MFDBNK.A/B on HDD with original Bank 2 bytes, then return
                _switch_to_bank(transport, 1)
                _switch_to_bank(transport, saved.active_bank)
    else:
        with contextlib.suppress(Exception):
            _switch_to_bank(transport, saved.active_bank)
    if saved.bank_count < 2:
        with contextlib.suppress(Exception):
            call_u32(
                transport, saved.ui_ctrl_va, UI_CMD_SET_BANK_COUNT, saved.bank_count, 0
            )


def _record_one_scene(  # noqa: PLR0913
    session: ScreenshotSession,
    feeder: RamCanFeederSession | None,
    saved: _SavedBenchState,
    scene: DemoSceneSpec,
    *,
    scene_idx: int,
    frames_dir: Path,
) -> tuple[list[Path], dict[str, Any]]:
    t = session.transport
    if scene.enable_accel:
        call_u32(t, saved.log_ctrl_va, LOG_CMD_SET_ACCEL_MODE, 1, 0)
    if scene.reset_accel:
        call_u32(t, saved.log_ctrl_va, LOG_CMD_RESET_ACCEL, 0, 0)
    if scene.reset_peaks:
        call_u32(t, saved.mon_ctrl_va, MON_CMD_RESET_PEAK, 0, 0)

    _tap_header_tab(t, scene.page_index)
    if scene.reset_peaks:
        call_u32(t, saved.mon_ctrl_va, MON_CMD_RESET_PEAK, 0, 0)

    if feeder is not None:
        schedule = generate_scene_schedule(scene)
        delay_ticks = max(1, round(100 / scene.sample_hz))
        feeder.start_schedule(
            schedule,
            delay_ticks=delay_ticks,
            loop_mode=scene.loop_mode,
        )

    try:
        if scene.warmup_seconds > 0:
            print(
                f"  [{scene.name}] warming up {scene.warmup_seconds:.1f}s "
                f"(page_idx={scene.page_index})..."
            )
            time.sleep(scene.warmup_seconds)

        scene_paths: list[Path] = []
        t0 = time.monotonic()
        for f_idx in range(scene.frame_count):
            fname = f"{scene_idx:02d}_{scene.name}_{f_idx:03d}.png"
            out_png = frames_dir / fname
            session.capture_png(out_png)
            scene_paths.append(out_png)
        elapsed = time.monotonic() - t0
        print(
            f"  [{scene.name}] captured {len(scene_paths)} frames in {elapsed:.1f}s "
            f"({elapsed / len(scene_paths):.2f}s/frame)"
        )
        return scene_paths, {
            "scene": scene.name,
            "page_index": scene.page_index,
            "frames": len(scene_paths),
            "capture_seconds": round(elapsed, 2),
        }
    finally:
        if feeder is not None:
            feeder.stop_schedule()


def record_demo_gif(config: RecordConfig) -> dict[str, Any]:
    """Record all configured scenes live on 08IT hardware and encode demo.gif."""
    if not 1 <= config.fps <= 50:
        raise ValueError(f"fps must be in 1..50, got {config.fps}")

    all_frames: list[Path] = []
    scene_reports: list[dict[str, Any]] = []

    with ScreenshotSession(config.port, plane=1, freeze=True) as session:
        t = session.transport
        _console_cmd(t, "mfd 2 0", wait_s=0.8)
        saved = _snapshot_bench_state(t)

        feeder_cm: contextlib.AbstractContextManager[RamCanFeederSession | None]
        if config.can_source == "ram":
            feeder_cm = RamCanFeederSession(t)
        else:
            feeder_cm = contextlib.nullcontext(None)

        with feeder_cm as feeder:
            mini_va = feeder._mini_va if feeder is not None else None  # noqa: SLF001
            config.frames_dir.mkdir(parents=True, exist_ok=True)
            for old_png in config.frames_dir.glob("*.png"):
                old_png.unlink()
            try:
                # Enable warnings + session peaks, mute bench warning buzzer during capture
                call_u32(t, saved.mon_ctrl_va, MON_CMD_SET_WARNINGS, 1, 0)
                call_u32(t, saved.mon_ctrl_va, MON_CMD_SET_BEEP_MODE, 0, 0)
                call_u32(t, saved.mon_ctrl_va, MON_CMD_SET_PEAK_MODE, 1, 0)

                # Ensure Bank 2 is addressable even if unit was configured to 1 bank
                if saved.bank_count < 2:
                    call_u32(t, saved.ui_ctrl_va, UI_CMD_SET_BANK_COUNT, 3, 0)

                if not config.use_current_layout:
                    upload_ram_bytes(
                        t,
                        MFD_MON_TABLES_VA,
                        DEMO_TABLES_BYTES,
                        mini_va=mini_va,
                        verify_crc=False,
                        sync_icache=False,
                    )
                    dirty_rev = _read_u32_words(t, MFD_MON_TBL_DIRTY_VA, 1, 4)[0]
                    _write_u32(t, MFD_MON_TBL_DIRTY_VA, dirty_rev + 1)
                    demo_bank1 = build_demo_bank_store_bytes()
                    _apply_demo_bank1_layout(t, demo_bank1, mini_va=mini_va)
                else:
                    _switch_to_bank(t, 1)

                _configure_header_icons(
                    t,
                    enabled=config.header_icons,
                    utc_hour=config.clock_utc_hour,
                    utc_minute=config.clock_utc_minute,
                )

                for idx, scene in enumerate(config.scenes):
                    paths, rep = _record_one_scene(
                        session,
                        feeder,
                        saved,
                        scene,
                        scene_idx=idx,
                        frames_dir=config.frames_dir,
                    )
                    all_frames.extend(paths)
                    scene_reports.append(rep)
            finally:
                stop_err: Exception | None = None
                if feeder is not None:
                    try:
                        feeder.stop_schedule()
                    except Exception as err:  # noqa: BLE001
                        stop_err = err
                _restore_bench_state(
                    t,
                    saved,
                    restore_layout=not config.use_current_layout,
                    restore_icons=config.header_icons,
                    mini_va=mini_va,
                )
                if stop_err is not None:
                    raise stop_err

    gif_info = encode_demo_gif(all_frames, config.output_gif, fps=config.fps)
    return {
        **gif_info,
        "frames_dir": str(config.frames_dir),
        "can_source": config.can_source,
        "header_icons": config.header_icons,
        "scenes": scene_reports,
    }


def resolve_scenes(scene_names: Sequence[str] | None) -> tuple[DemoSceneSpec, ...]:
    if scene_names is None or len(scene_names) == 0:
        return DEMO_SCENES
    by_name = {s.name: s for s in DEMO_SCENES}
    out: list[DemoSceneSpec] = []
    for raw in scene_names:
        name = raw.strip().lower()
        if name not in by_name:
            valid = ", ".join(by_name)
            raise ValueError(f"Unknown scene {name!r}; expected one of: {valid}")
        out.append(by_name[name])
    return tuple(out)
