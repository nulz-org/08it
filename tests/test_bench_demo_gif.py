"""Offline and QEMU SH7751R tests for reproducible bench demo GIF tooling."""

from __future__ import annotations

from dataclasses import dataclass
import hashlib
from pathlib import Path
import shutil
import struct

from PIL import Image
import pytest

from tools._bench_demo_gif import feeder as feeder_mod
from tools._bench_demo_gif import runner as runner_mod
from tools._mfd_config.types import evaluate_descriptor_fixed_point
from tools.bench_demo_gif import (
    BANK_STORE_SIZE,
    DEFAULT_CAN_FEEDER_BIN,
    DEMO_PAGES,
    DEMO_SCENES,
    DEMO_TABLES_BYTES,
    DFED_MAGIC_U32,
    DFED_RECORD_SIZE,
    EXPECTED_CAN_FEEDER_SHA256,
    EXPECTED_CAN_FEEDER_SIZE,
    TelemetrySample,
    build_arg_parser,
    build_demo_bank_store_bytes,
    collect_png_frames,
    encode_demo_gif,
    encode_telemetry_frames,
    generate_scene_schedule,
    load_can_feeder_blob,
    pack_feeder_ctx,
    pack_feeder_records,
    resolve_scenes,
)
from tools.mfd_config import compile_mfd_config_toml
from tools.qemu_sh4_execution import (
    REGISTER_PC,
    RETURN_SENTINEL,
    AbiHooks,
    GdbRemote,
    QemuProcess,
    require_registers_preserved,
    run_with_hooks,
    seed_registers,
)

ROOT = Path(__file__).resolve().parents[1]


def test_can_encoder_roundtrips_custom_mfd_config() -> None:
    compiled = compile_mfd_config_toml(ROOT / "configs" / "custom-mfd.toml")
    sample = TelemetrySample(
        rpm=4800.0,
        speed_kmh=142.35,
        gear=4,
        throttle_pct=82.0,
        brake_pct=12.0,
        water_temp_c=93.0,
        oil_temp_c=126.0,
        iat_c=39.0,
        battery_v=14.08,
        engine_load_pct=106.25,
        ign_timing_deg=18.0,
        maf_gs=248.5,
        knock_count=2,
        inj_pw_b1_ms=13.4,
        inj_pw_b2_ms=13.6,
        afr_b1=10.8,
        afr_b2=10.7,
        stft_b1_pct=-6.5,
        stft_b2_pct=-6.0,
        ltft_b1_pct=3.5,
        ltft_b2_pct=3.75,
        cvtc_in_deg=24.5,
        active_map=3,
        launch_phase=1,
        rot_idle_active=True,
        autostart_enabled=True,
        ecu_online=True,
    )
    frame_map = dict(encode_telemetry_frames(sample))
    assert 0x6F8 in frame_map
    assert frame_map[0x6F8][0] == 3
    assert struct.unpack_from(">H", frame_map[0x6F8], 1)[0] == 0x94E7
    assert frame_map[0x6F8][3] == (0x01 | 0x10 | 0x40)
    assert frame_map[0x6F2][7] == 1  # launch_phase ACTIVE
    assert frame_map[0x6F3][7] == 2  # active_map 3 -> wire index 2

    # Verify round-trip fixed-point decode against compiled MFDC descriptors (1-based ext_id = cid + 1)
    by_slot = {
        d.target_ext_id: d
        for d in compiled.descriptors
        if not (d.flags & 0x10) and d.target_ext_id != 0
    }
    checks = [
        (3, 93, 1),  # water_temp (int degC)
        (4, 126, 1),  # eng_oil_temp (int degC)
        (5, 106, 2),  # eng_oil_pres -> engine_load (%)
        (6, 108, 1),  # tm_oil_pres -> afr_b1 (dec1 = 10.8 -> 108)
        (7, 39, 1),  # tm_oil_temp -> iat (degC)
        (8, 18, 1),  # boost -> final_timing (deg)
        (9, 14235, 1),  # speed (0.01 km/h)
        (23, 12, 1),  # brake (%)
        (35, 107, 1),  # cid 34: afr_b2 (dec1 = 10.7 -> 107)
        (36, 249, 2),  # cid 35: maf_flow (g/s)
        (37, 82, 2),  # cid 36: throttle (%)
        (38, -65, 2),  # cid 37: stft_b1 (dec1 = -6.5 -> -65)
        (40, 35, 2),  # cid 39: ltft_b1 (dec1 = 3.5 -> 35)
        (42, 2, 0),  # cid 41: knock_cnt
        (43, 245, 2),  # cid 42: cvtc_in (dec1 = 24.5 -> 245)
        (44, 134, 2),  # cid 43: inj_pw_b1 (dec1 = 13.4 -> 134)
        (45, 141, 2),  # cid 44: battery_v (dec1 = 14.1 -> 141)
        (51, 3, 0),  # cid 50: active_map (1..5)
    ]
    for ext_id, expected, tol in checks:
        desc = by_slot[ext_id]
        ok, decoded = evaluate_descriptor_fixed_point(desc, frame_map[desc.can_id])
        assert ok, f"slot {ext_id} decoded invalid"
        assert abs(decoded - expected) <= tol, (
            f"slot {ext_id}: decoded={decoded} expected={expected} (tol={tol})"
        )


def test_demo_bank_store_and_scene_schedules() -> None:
    raw = build_demo_bank_store_bytes()
    assert len(raw) == BANK_STORE_SIZE
    pals = struct.unpack_from("<77I", raw, 0)
    svs = list(raw[308:385])
    lks = list(raw[385:396])
    titles = [
        raw[396 + i * 20 : 396 + (i + 1) * 20].split(b"\x00", 1)[0].decode("ascii")
        for i in range(11)
    ]

    assert len(DEMO_PAGES) == 6
    assert len(DEMO_TABLES_BYTES) == 24
    assert titles[:6] == [
        "STREET",
        "TRACK",
        "FUEL & TUNING",
        "MONITOR",
        "ECU CONTROL",
        "ACCEL TIMER",
    ]
    # Page 5 (Tab B): Big Accel Timer (25) + Small SPEED (8) + Small GEAR (20)
    assert pals[5 * 7 : 6 * 7] == (25, 0, 0, 8, 0, 0, 20)
    assert svs[5 * 7 : 6 * 7] == [5, 0, 0, 5, 0, 0, 5]
    assert lks[5] == 0
    # Unconfigured pages 6..10 stay clean blank 6-gauge grids
    for p in range(6, 11):
        assert pals[p * 7 : (p + 1) * 7] == (0, 1, 1, 1, 1, 1, 1)
        assert lks[p] == 1
        assert titles[p] == ""

    assert len(DEMO_SCENES) == 6
    assert [s.name for s in resolve_scenes(["street", "accel_timer"])] == [
        "street",
        "accel_timer",
    ]
    with pytest.raises(ValueError, match="Unknown scene"):
        resolve_scenes(["nonexistent"])

    # Every scene generates non-empty 20 Hz schedules that pack cleanly into DFED records
    can_id_to_mb = {
        0x174: 0,
        0x180: 1,
        0x280: 2,
        0x2A0: 3,
        0x2B4: 4,
        0x421: 5,
        0x551: 6,
        0x6F0: 7,
        0x6F1: 8,
        0x6F2: 9,
        0x6F3: 10,
        0x6F4: 11,
        0x6F5: 12,
        0x6F6: 13,
        0x6F7: 14,
        0x6F8: 15,
    }
    for scene in DEMO_SCENES:
        sched = generate_scene_schedule(scene)
        assert len(sched) == round(scene.duration_seconds * scene.sample_hz)
        packed, fpt = pack_feeder_records(sched, can_id_to_mb)
        assert fpt == 15
        assert len(packed) == len(sched) * fpt * DFED_RECORD_SIZE

    # Accel timer schedule starts at 0.0 km/h (ARMED) and exceeds 200 km/h
    accel_sched = generate_scene_schedule(DEMO_SCENES[-1])
    spd_first = struct.unpack_from(">H", dict(accel_sched[0])[0x280], 4)[0]
    spd_last = struct.unpack_from(">H", dict(accel_sched[-1])[0x280], 4)[0]
    assert spd_first == 0
    assert spd_last >= 20000


def test_encode_demo_gif_ffmpeg_and_pillow(tmp_path: Path) -> None:
    frames_dir = tmp_path / "frames"
    frames_dir.mkdir()
    colors = [
        (18, 18, 22),
        (180, 20, 20),
        (230, 160, 20),
        (40, 120, 210),
        (220, 220, 230),
        (12, 12, 16),
    ]
    for idx, col in enumerate(colors):
        img = Image.new("RGB", (800, 480), col)
        img.save(frames_dir / f"00_test_{idx:03d}.png")

    paths = collect_png_frames(frames_dir)
    assert len(paths) == 6

    gif_pil = tmp_path / "out_pil.gif"
    info_pil = encode_demo_gif(paths, gif_pil, fps=10, prefer_ffmpeg=False)
    assert info_pil["encoder"] == "pillow"
    assert info_pil["width"] == 800
    assert info_pil["height"] == 480
    assert info_pil["frames"] == 6
    assert info_pil["duration_seconds"] == 0.6
    assert gif_pil.stat().st_size > 0

    if shutil.which("ffmpeg") is not None:
        gif_ff = tmp_path / "out_ff.gif"
        info_ff = encode_demo_gif(paths, gif_ff, fps=10, prefer_ffmpeg=True)
        assert info_ff["encoder"] == "ffmpeg"
        assert info_ff["width"] == 800
        assert info_ff["height"] == 480
        assert info_ff["frames"] == 6
        assert gif_ff.stat().st_size > 0

    args = build_arg_parser().parse_args(
        ["--scenes", "street,track", "--fps", "12", "--clock-utc", "03:15"]
    )
    assert args.fps == 12
    assert args.clock_utc == "03:15"


@dataclass(frozen=True)
class _SpawnCall:
    name: bytes
    prio: int
    opts: int
    stack: int
    entry: int
    arg1: int
    rest: tuple[int, ...]


@dataclass(frozen=True)
class _DfedMemMap:
    code_va: int = 0x0C501000
    ctx_va: int = 0x0C502000
    data_va: int = 0x0C502100
    mb_base: int = 0x0C504000
    fn_spawn: int = 0x0C508000
    fn_delay: int = 0x0C508010
    fn_tick: int = 0x0C508020


class _DfedMockEnv(AbiHooks):
    """QEMU SH-4 hook environment stubbing taskSpawn, taskDelay, and tickGet."""

    def __init__(self, mem: _DfedMemMap, *, stop_after_delays: int) -> None:
        super().__init__({})
        self.mem = mem
        self.stop_after_delays = stop_after_delays
        self.tick_counter = 1000
        self.spawn_calls: list[_SpawnCall] = []
        self.delay_calls: list[int] = []

    def dispatch(self, remote: GdbRemote, registers: list[int]) -> None:
        pc = registers[REGISTER_PC]
        if pc == self.mem.fn_spawn:
            name = remote.read_memory(registers[4], 4)
            stack_args = struct.unpack("<11I", remote.read_memory(registers[15], 44))
            self.spawn_calls.append(
                _SpawnCall(
                    name=name,
                    prio=registers[5],
                    opts=registers[6],
                    stack=registers[7],
                    entry=stack_args[0],
                    arg1=stack_args[1],
                    rest=stack_args[2:],
                )
            )
            ret = 0x77112233
        elif pc == self.mem.fn_tick:
            self.tick_counter += 1
            ret = self.tick_counter
        elif pc == self.mem.fn_delay:
            self.delay_calls.append(registers[4])
            if len(self.delay_calls) >= self.stop_after_delays:
                remote.write_memory(self.mem.ctx_va + 4, struct.pack("<I", 1))
            ret = 0
        else:
            raise RuntimeError(f"Unexpected hook PC {pc:#x}")
        self.finish_dispatch(remote, registers, ret, {"service": f"{pc:#x}"})


def _verify_dfed_start_guards(
    remote: GdbRemote, mem: _DfedMemMap, valid_ctx: bytes
) -> None:
    bad_cases = [
        ("null_ctx", 0, None),
        ("bad_magic", mem.ctx_va, struct.pack("<I", 0x12345678) + valid_ctx[4:]),
        (
            "zero_ticks",
            mem.ctx_va,
            valid_ctx[:0x10] + struct.pack("<I", 0) + valid_ctx[0x14:],
        ),
        (
            "zero_fpt",
            mem.ctx_va,
            valid_ctx[:0x14] + struct.pack("<I", 0) + valid_ctx[0x18:],
        ),
        (
            "too_many_fpt",
            mem.ctx_va,
            valid_ctx[:0x14] + struct.pack("<I", 18) + valid_ctx[0x18:],
        ),
        (
            "zero_data",
            mem.ctx_va,
            valid_ctx[:0x30] + struct.pack("<I", 0) + valid_ctx[0x34:],
        ),
    ]
    for label, arg_ctx, payload in bad_cases:
        if payload is not None:
            remote.write_memory(mem.ctx_va, payload)
        env = _DfedMockEnv(mem, stop_after_delays=1)
        seed_registers(remote, pc=mem.code_va, arguments={4: arg_ctx})
        _stop, regs = run_with_hooks(remote, env, label)
        require_registers_preserved(regs, special=False, scenario=label)
        assert regs[0] == 0xFFFFFFFF, f"{label}: got {regs[0]:#x}"
        assert not env.spawn_calls


def _run_dfed_worker_case(
    remote: GdbRemote,
    mem: _DfedMemMap,
    worker_va: int,
    *,
    loop_mode: bool,
) -> tuple[_DfedMockEnv, bytes, tuple[int, ...]]:
    rec_t0 = struct.pack(
        "<BBHIIBBHIIBBHII",
        2,
        8,
        0,
        0x11223344,
        0x55667788,
        15,
        8,
        0,
        0x51E79403,
        0x00000000,
        0xFF,
        8,
        0,
        0xDEADBEEF,
        0xCAFEBABE,
    )
    rec_t1 = struct.pack(
        "<BBHIIBBHIIBBHII",
        2,
        8,
        0,
        0xAABBCCDD,
        0x12345678,
        15,
        6,
        0,
        0x01020304,
        0x00000506,
        3,
        9,
        0,
        0xBAD0BAD0,
        0xBAD1BAD1,
    )
    remote.write_memory(mem.mb_base, b"\x00" * (17 * 40))
    remote.write_memory(mem.data_va, rec_t0 + rec_t1)

    ctx = pack_feeder_ctx(
        num_ticks=2,
        frames_per_tick=3,
        delay_ticks=5,
        loop_mode=loop_mode,
        data_ptr=mem.data_va,
        fn_task_spawn=mem.fn_spawn,
        fn_task_delay=mem.fn_delay,
        fn_tick_get=mem.fn_tick,
        mailboxes_base=mem.mb_base,
    )
    remote.write_memory(mem.ctx_va, ctx)
    env = _DfedMockEnv(mem, stop_after_delays=4)
    seed_registers(remote, pc=worker_va, arguments={4: mem.ctx_va})
    _stop, regs = run_with_hooks(remote, env, f"dfed_worker_loop{int(loop_mode)}")
    require_registers_preserved(regs, special=False, scenario="dfed_worker")
    assert regs[0] == 0
    assert regs[REGISTER_PC] == RETURN_SENTINEL
    ctx_words = struct.unpack("<15I", remote.read_memory(mem.ctx_va, 60))
    mb_mem = remote.read_memory(mem.mb_base, 17 * 40)
    return env, mb_mem, ctx_words


@pytest.mark.skipif(
    shutil.which("qemu-system-sh4") is None,
    reason="qemu-system-sh4 not installed",
)
def test_dfed_can_feeder_qemu_execution() -> None:
    if not DEFAULT_CAN_FEEDER_BIN.is_file():
        pytest.skip(f"{DEFAULT_CAN_FEEDER_BIN} not built")
    qemu_exe = shutil.which("qemu-system-sh4")
    assert qemu_exe is not None
    blob = load_can_feeder_blob(DEFAULT_CAN_FEEDER_BIN, auto_assemble=False)
    assert len(blob) == EXPECTED_CAN_FEEDER_SIZE
    assert hashlib.sha256(blob).hexdigest() == EXPECTED_CAN_FEEDER_SHA256

    mem = _DfedMemMap()
    valid_ctx = pack_feeder_ctx(
        num_ticks=2,
        frames_per_tick=3,
        delay_ticks=5,
        loop_mode=True,
        data_ptr=mem.data_va,
        fn_task_spawn=mem.fn_spawn,
        fn_task_delay=mem.fn_delay,
        fn_tick_get=mem.fn_tick,
        mailboxes_base=mem.mb_base,
    )

    with QemuProcess(qemu_exe) as (remote, _version):
        remote.write_memory(mem.code_va, blob)
        for bp in (RETURN_SENTINEL, mem.fn_spawn, mem.fn_delay, mem.fn_tick):
            remote.insert_breakpoint(bp)

        _verify_dfed_start_guards(remote, mem, valid_ctx)

        remote.write_memory(mem.ctx_va, valid_ctx)
        env_start = _DfedMockEnv(mem, stop_after_delays=1)
        seed_registers(remote, pc=mem.code_va, arguments={4: mem.ctx_va})
        _stop, regs = run_with_hooks(remote, env_start, "dfed_start_ok")
        require_registers_preserved(regs, special=False, scenario="dfed_start_ok")
        assert regs[0] == 0x77112233
        assert len(env_start.spawn_calls) == 1
        call = env_start.spawn_calls[0]
        assert call.name == b"DFD\x00"
        assert (call.prio, call.opts, call.stack) == (125, 0, 4096)
        assert mem.code_va < call.entry < mem.code_va + len(blob)
        assert call.arg1 == mem.ctx_va
        assert call.rest == (0,) * 9
        assert (
            struct.unpack("<I", remote.read_memory(mem.ctx_va + 0x34, 4))[0]
            == 0x77112233
        )

        env_l1, mb_l1, cw_l1 = _run_dfed_worker_case(
            remote, mem, call.entry, loop_mode=True
        )
        assert env_l1.delay_calls == [5, 5, 5, 5]
        assert (cw_l1[2], cw_l1[3], cw_l1[14]) == (2, 0, 4)
        mb2 = mb_l1[2 * 40 : 3 * 40]
        assert struct.unpack("<9I", mb2[:36]) == (
            0xAABBCCDD,
            0x12345678,
            1004,
            8,
            0x11223344,
            0x55667788,
            1003,
            8,
            4,
        )
        mb15 = mb_l1[15 * 40 : 16 * 40]
        assert struct.unpack_from("<4I", mb15, 0) == (0x01020304, 0x00000506, 1004, 6)
        assert struct.unpack_from("<I", mb15, 0x20)[0] == 4
        assert mb_l1[3 * 40 : 4 * 40] == b"\x00" * 40

        _env_l0, mb_l0, cw_l0 = _run_dfed_worker_case(
            remote, mem, call.entry, loop_mode=False
        )
        assert (cw_l0[2], cw_l0[3], cw_l0[14]) == (2, 1, 4)
        mb2_l0 = mb_l0[2 * 40 : 3 * 40]
        assert struct.unpack_from("<4I", mb2_l0, 0) == (
            0xAABBCCDD,
            0x12345678,
            1004,
            8,
        )
        assert struct.unpack_from("<4I", mb2_l0, 16) == (
            0xAABBCCDD,
            0x12345678,
            1003,
            8,
        )
        assert DFED_MAGIC_U32 == 0x44454644


def test_feeder_stop_schedule_delays_before_free_and_refuses_uaf_on_timeout(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    class _DummyTransport:
        def read(self, max_bytes: int, timeout_seconds: float) -> bytes:
            del max_bytes, timeout_seconds
            return b""

        def write(self, data: bytes) -> int:
            return len(data)

        def close(self) -> None:
            pass

    calls: list[tuple[int, tuple[int, ...]]] = []

    def _fake_call_u32(
        _transport: object, fn_va: int, *args: int, timeout_seconds: float = 10.0
    ) -> int:
        del timeout_seconds
        calls.append((fn_va, args))
        return 0

    monkeypatch.setattr(feeder_mod, "call_u32", _fake_call_u32)
    monkeypatch.setattr(feeder_mod, "upload_ram_bytes", lambda *_a, **_kw: None)

    sess = feeder_mod.RamCanFeederSession(_DummyTransport(), feeder_blob=b"\x00" * 16)
    sess._mini_va = 0x0EF00100
    sess._buf_va = 0x0EF01000
    sess._ctx_va = 0x0EF01100
    sess._active = True
    monkeypatch.setattr(sess, "read_status", lambda: {"state": 2, "cycles_done": 5})

    sess.stop_schedule()
    assert calls == [
        (feeder_mod.TASK_DELAY_VA, (2,)),
        (feeder_mod.OSM_FREE_VA, (0x0EF01000,)),
    ]
    assert sess._active is False
    assert sess._buf_va == 0

    # Timeout path: must NOT call OSM_Free(buf_va), must raise, and close() still frees mini_va
    calls.clear()
    sess._buf_va = 0x0EF02000
    sess._ctx_va = 0x0EF02100
    sess._active = True
    sess._delay_ticks = 5
    monkeypatch.setattr(sess, "read_status", lambda: {"state": 1, "cycles_done": 5})
    clock = iter([0.0, 0.5, 5.0])
    monkeypatch.setattr(feeder_mod.time, "monotonic", lambda: next(clock, 10.0))
    monkeypatch.setattr(feeder_mod.time, "sleep", lambda _s: None)

    with pytest.raises(RuntimeError, match="did not exit"):
        sess.close()
    assert sess._buf_va == 0x0EF02000
    assert sess._active is True
    assert sess._mini_va == 0
    assert calls == [(feeder_mod.OSM_FREE_VA, (0x0EF00100,))]


def test_runner_restore_order_and_early_validation(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    class _DummyTransport:
        def read(self, max_bytes: int, timeout_seconds: float) -> bytes:
            del max_bytes, timeout_seconds
            return b""

        def write(self, data: bytes) -> int:
            return len(data)

        def close(self) -> None:
            pass

    # 1. Invalid fps fails before touching existing PNGs or opening serial port
    frames_dir = tmp_path / "frames"
    frames_dir.mkdir()
    existing = frames_dir / "keep.png"
    existing.write_bytes(b"png")
    opened = False

    def _boom_session(*_a: object, **_kw: object) -> object:
        nonlocal opened
        opened = True
        raise AssertionError("ScreenshotSession must not open on invalid fps")

    monkeypatch.setattr(runner_mod, "ScreenshotSession", _boom_session)
    with pytest.raises(ValueError, match="fps"):
        runner_mod.record_demo_gif(
            runner_mod.RecordConfig(
                port=None,
                output_gif=tmp_path / "demo.gif",
                frames_dir=frames_dir,
                fps=0,
            )
        )
    assert existing.is_file()
    assert opened is False

    # 2. _snapshot_bench_state rejects zero ctrl_va before call_u32
    monkeypatch.setattr(runner_mod, "_read_u32_words", lambda *_a, **_kw: (0,))
    monkeypatch.setattr(
        runner_mod,
        "call_u32",
        lambda *_a, **_kw: (_ for _ in ()).throw(
            AssertionError("call_u32 called on 0")
        ),
    )
    with pytest.raises(RuntimeError, match="ctrl_cmd unavailable"):
        runner_mod._snapshot_bench_state(_DummyTransport())

    # 3. _restore_bench_state restores tables BEFORE SET_*, resets dspset 2 0,
    #    restores active_bank before SET_BANK_COUNT, and uses UI ctrl_cmd for bank_count
    events: list[tuple[object, ...]] = []
    monkeypatch.setattr(
        runner_mod,
        "upload_ram_bytes",
        lambda _t, addr, data, **_kw: events.append(("upload", addr, len(data))),
    )
    monkeypatch.setattr(
        runner_mod,
        "_read_u32_words",
        lambda _t, addr, *_a: (
            (1,)
            if addr == runner_mod.MFD_UI_STATE_VA + runner_mod.OFF_ACTIVE_BANK
            else (0,)
        ),
    )
    monkeypatch.setattr(
        runner_mod,
        "_write_u32",
        lambda _t, addr, val: events.append(("write_u32", addr, val)),
    )
    monkeypatch.setattr(
        runner_mod,
        "call_u32",
        lambda _t, fn, *args: events.append(("call", fn, args)) or 0,
    )
    monkeypatch.setattr(
        runner_mod,
        "_console_cmd",
        lambda _t, line, **_kw: events.append(("cmd", line)) or b"",
    )
    monkeypatch.setattr(
        runner_mod,
        "_switch_to_bank",
        lambda _t, b: events.append(("bank", b)),
    )

    saved = runner_mod._SavedBenchState(
        active_bank=0,
        bank_count=1,
        bank1_backup=b"\x01" * runner_mod.BANK_STORE_SIZE,
        mon_tables_backup=b"\x02" * 24,
        ui_ctrl_va=0x0A0AECCC,
        log_ctrl_va=0x0A0BECCC,
        mon_ctrl_va=0x0A0DECCC,
        accel_mode=0,
        warnings=1,
        beep_mode=1,
        peak_mode=2,
    )
    runner_mod._restore_bench_state(
        _DummyTransport(),
        saved,
        restore_layout=True,
        restore_icons=True,
        mini_va=None,
    )
    tbl_idx = events.index(("upload", runner_mod.MFD_MON_TABLES_VA, 24))
    warn_idx = events.index(
        ("call", saved.mon_ctrl_va, (runner_mod.MON_CMD_SET_WARNINGS, 1, 0))
    )
    assert tbl_idx < warn_idx, (
        "MFD_MON tables must be restored before SET_WARNINGS saves MFDMON.A/B"
    )
    assert ("cmd", "dspset 2 0") in events
    assert ("cmd", "obj 16 1 3 1") in events
    bank0_idx = len(events) - 1 - events[::-1].index(("bank", 0))
    sbc_idx = events.index(
        ("call", saved.ui_ctrl_va, (runner_mod.UI_CMD_SET_BANK_COUNT, 1, 0))
    )
    assert bank0_idx < sbc_idx

    # 4. --use-current-layout (restore_layout=False) still returns to saved.active_bank
    events.clear()
    runner_mod._restore_bench_state(
        _DummyTransport(),
        saved,
        restore_layout=False,
        restore_icons=False,
        mini_va=None,
    )
    assert ("bank", 0) in events
    assert (
        "call",
        saved.ui_ctrl_va,
        (runner_mod.UI_CMD_SET_BANK_COUNT, 1, 0),
    ) in events
