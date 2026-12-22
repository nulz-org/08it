"""QEMU SH-4 process manager, GDB remote client, and register harness helpers."""

from __future__ import annotations

from pathlib import Path
import shutil
import socket
import subprocess
import tempfile
import time
from typing import Any
import zlib

from tools._qemu_sh4_execution.constants import (
    PROTECTED_GENERAL,
    REGISTER_FPSCR,
    REGISTER_GBR,
    REGISTER_MACH,
    REGISTER_MACL,
    REGISTER_PC,
    REGISTER_PR,
    RETURN_SENTINEL,
    SPECIAL_SEEDS,
    STACK_TOP,
)
from tools._qemu_sh4_execution.coverage import (
    InstructionCoverageTrace,
    QemuExecutionError,
    decode_u32_words,
    hex32,
    le32,
    sha256_bytes,
)


class GdbRemote:
    """Minimal acknowledged-mode GDB remote client for QEMU's SH-4 stub."""

    def __init__(self, connection: socket.socket) -> None:
        self.connection = connection
        self.breakpoint_counts: dict[int, int] = {}
        self.coverage_trace: InstructionCoverageTrace | None = None

    @staticmethod
    def frame(payload: bytes) -> bytes:
        checksum = sum(payload) & 0xFF
        return b"$" + payload + b"#" + f"{checksum:02x}".encode("ascii")

    @staticmethod
    def unescape(payload: bytes) -> bytes:
        result = bytearray()
        escaped = False
        for byte in payload:
            if escaped:
                result.append(byte ^ 0x20)
                escaped = False
            elif byte == 0x7D:
                escaped = True
            else:
                result.append(byte)
        if escaped:
            raise QemuExecutionError("truncated GDB escape sequence")
        return bytes(result)

    def receive_packet(self) -> bytes:
        while True:
            marker = self.connection.recv(1)
            if not marker:
                raise QemuExecutionError("QEMU closed the GDB connection")
            if marker == b"$":
                break
            if marker == b"-":
                raise QemuExecutionError("QEMU rejected a GDB packet checksum")

        encoded = bytearray()
        while True:
            byte = self.connection.recv(1)
            if not byte:
                raise QemuExecutionError("QEMU closed a partial GDB packet")
            if byte == b"#":
                break
            encoded.extend(byte)

        checksum_bytes = self.connection.recv(2)
        if len(checksum_bytes) != 2:
            raise QemuExecutionError("QEMU omitted a GDB packet checksum")
        expected = int(checksum_bytes, 16)
        actual = sum(encoded) & 0xFF
        if actual != expected:
            self.connection.sendall(b"-")
            raise QemuExecutionError(
                f"GDB packet checksum mismatch: expected {expected:02x}, got {actual:02x}"
            )
        self.connection.sendall(b"+")
        return self.unescape(bytes(encoded))

    def request(self, payload: str) -> bytes:
        self.connection.sendall(self.frame(payload.encode("ascii")))
        return self.receive_packet()

    def require_ok(self, payload: str) -> None:
        reply = self.request(payload)
        if reply != b"OK":
            raise QemuExecutionError(
                f"GDB request {payload.split(':', 1)[0]!r} returned {reply!r}"
            )

    def write_memory(self, address: int, data: bytes) -> None:
        chunk_size = 16384
        for off in range(0, len(data), chunk_size):
            chunk = data[off : off + chunk_size]
            self.require_ok(f"M{address + off:x},{len(chunk):x}:{chunk.hex()}")

    def read_memory(self, address: int, size: int) -> bytes:
        reply = self.request(f"m{address:x},{size:x}")
        if reply.startswith(b"E"):
            raise QemuExecutionError(
                f"GDB memory read at {address:#x} returned {reply.decode()}"
            )
        try:
            data = bytes.fromhex(reply.decode("ascii"))
        except ValueError as error:
            raise QemuExecutionError(
                "invalid hexadecimal GDB memory response"
            ) from error
        if len(data) != size:
            raise QemuExecutionError(
                f"GDB returned {len(data)} bytes instead of {size} at {address:#x}"
            )
        return data

    def write_register(self, index: int, value: int) -> None:
        self.require_ok(f"P{index:x}={le32(value)}")

    def read_registers(self) -> list[int]:
        reply = self.request("g")
        try:
            data = bytes.fromhex(reply.decode("ascii"))
        except ValueError as error:
            raise QemuExecutionError(
                "invalid hexadecimal GDB register response"
            ) from error
        if len(data) != 236:
            raise QemuExecutionError(
                f"unexpected SH-4 register packet size {len(data)}, expected 236"
            )
        return decode_u32_words(data)

    def insert_breakpoint(self, address: int) -> None:
        count = self.breakpoint_counts.get(address, 0)
        if count == 0:
            self.require_ok(f"Z0,{address:x},2")
        self.breakpoint_counts[address] = count + 1

    def remove_breakpoint(self, address: int) -> None:
        count = self.breakpoint_counts.get(address, 0)
        if count == 0:
            raise QemuExecutionError(
                f"attempted to remove absent breakpoint at {address:#x}"
            )
        if count == 1:
            self.require_ok(f"z0,{address:x},2")
            del self.breakpoint_counts[address]
        else:
            self.breakpoint_counts[address] = count - 1

    def set_coverage_trace(self, trace: InstructionCoverageTrace) -> None:
        if self.coverage_trace is not None:
            raise QemuExecutionError("QEMU coverage trace is already configured")
        self.coverage_trace = trace

    def set_coverage_scope(self, name: str | None) -> None:
        if self.coverage_trace is None:
            if name is not None:
                raise QemuExecutionError("QEMU coverage trace is not configured")
            return
        self.coverage_trace.activate(name)

    def single_step_execution(self) -> str:
        reply = self.request("s").decode("ascii")
        if not reply.startswith(("T05", "S05")):
            raise QemuExecutionError(f"unexpected QEMU step reply {reply!r}")
        return reply

    def continue_with_trace(self) -> str:
        if self.coverage_trace is None or self.coverage_trace.active_name is None:
            raise QemuExecutionError("QEMU coverage scope is not active")
        registers = self.read_registers()
        address = registers[REGISTER_PC]
        for _ in range(1000000):
            stop = self.single_step_execution()
            next_registers = self.read_registers()
            next_address = next_registers[REGISTER_PC]
            self.coverage_trace.record_step(address, next_address)
            if next_address in self.breakpoint_counts:
                return stop
            address = next_address
        raise QemuExecutionError("QEMU single-step continuation limit exceeded")

    def continue_execution(self) -> str:
        if (
            self.coverage_trace is not None
            and self.coverage_trace.active_name is not None
        ):
            return self.continue_with_trace()
        reply = self.request("c").decode("ascii")
        if not reply.startswith(("T05", "S05")):
            raise QemuExecutionError(f"unexpected QEMU stop reply {reply!r}")
        return reply


def build_mfd1(payload: bytes) -> bytes:
    total_size = 12 + len(payload)
    return (
        b"MFD1"
        + total_size.to_bytes(4, "little")
        + (zlib.crc32(payload) & 0xFFFFFFFF).to_bytes(4, "little")
        + payload
    )


class QemuProcess:
    def __init__(self, executable: str) -> None:
        resolved = shutil.which(executable)
        if resolved is None:
            raise QemuExecutionError(f"QEMU executable not found: {executable}")
        self.executable = resolved
        self.temp_directory: tempfile.TemporaryDirectory[str] | None = None
        self.process: subprocess.Popen[bytes] | None = None
        self.connection: socket.socket | None = None

    def version(self) -> str:
        completed = subprocess.run(  # noqa: S603
            [self.executable, "--version"],
            check=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
        )
        return completed.stdout.splitlines()[0]

    def __enter__(self) -> tuple[GdbRemote, str]:
        self.temp_directory = tempfile.TemporaryDirectory(prefix="v36mfd-qemu-")
        socket_path = str(Path(self.temp_directory.name) / "gdb.sock")
        command = [
            self.executable,
            "-M",
            "none",
            "-cpu",
            "sh7751r",
            "-m",
            "512M",
            "-S",
            "-display",
            "none",
            "-serial",
            "none",
            "-monitor",
            "none",
            "-gdb",
            f"unix:{socket_path},server=on,wait=off",
        ]
        self.process = subprocess.Popen(  # noqa: S603
            command,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )

        deadline = time.monotonic() + 10.0
        connection = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        connection.settimeout(10.0)
        while True:
            try:
                connection.connect(socket_path)
                break
            except (FileNotFoundError, ConnectionRefusedError) as error:
                if self.process.poll() is not None:
                    stderr = (
                        self.process.stderr.read().decode("utf-8", "replace")
                        if self.process.stderr is not None
                        else ""
                    )
                    raise QemuExecutionError(
                        f"QEMU exited before GDB connection: {stderr.strip()}"
                    ) from error
                if time.monotonic() >= deadline:
                    raise QemuExecutionError(
                        "timed out waiting for QEMU GDB socket"
                    ) from error
                time.sleep(0.01)

        # QEMU's acknowledged SH-4 stub expects the initial client ACK before
        # the first request. Without it, the first reply remains pending.
        connection.sendall(b"+")
        self.connection = connection
        remote = GdbRemote(connection)
        supported = remote.request("qSupported:multiprocess+").decode("ascii")
        if "PacketSize=" not in supported:
            connection.close()
            raise QemuExecutionError(f"unexpected qSupported response {supported!r}")
        return remote, supported

    def __exit__(self, _exc_type: object, _exc: object, _traceback: object) -> None:
        if self.connection is not None:
            self.connection.close()
        if self.process is not None:
            self.process.terminate()
            try:
                self.process.wait(timeout=5.0)
            except subprocess.TimeoutExpired:
                self.process.kill()
                self.process.wait(timeout=5.0)
        if self.temp_directory is not None:
            self.temp_directory.cleanup()


def require_artifact(path: Path, size: int, expected_sha256: str, label: str) -> bytes:
    data = path.read_bytes()
    actual_sha256 = sha256_bytes(data)
    if len(data) != size:
        raise QemuExecutionError(
            f"{label} size mismatch: expected {size}, got {len(data)}"
        )
    if actual_sha256 != expected_sha256:
        raise QemuExecutionError(
            f"{label} SHA-256 mismatch: expected {expected_sha256}, got {actual_sha256}"
        )
    return data


def seed_registers(
    remote: GdbRemote,
    *,
    pc: int,
    arguments: dict[int, int] | None = None,
    r0: int = 0,
    special_seeds: dict[int, int] | None = None,
) -> None:
    values = dict.fromkeys(range(16), 0)
    values[0] = r0
    values.update(PROTECTED_GENERAL)
    values[15] = STACK_TOP
    if arguments is not None:
        values.update(arguments)
    values.update(SPECIAL_SEEDS if special_seeds is None else special_seeds)
    values[REGISTER_PC] = pc
    values[REGISTER_PR] = RETURN_SENTINEL
    for index, value in values.items():
        remote.write_register(index, value)


def require_registers_preserved(
    registers: list[int],
    *,
    special: bool,
    scenario: str,
    special_seeds: dict[int, int] | None = None,
) -> None:
    for index, expected in PROTECTED_GENERAL.items():
        if registers[index] != expected:
            raise QemuExecutionError(
                f"{scenario}: r{index} changed from {expected:#x} to {registers[index]:#x}"
            )
    if registers[15] != STACK_TOP:
        raise QemuExecutionError(
            f"{scenario}: stack changed from {STACK_TOP:#x} to {registers[15]:#x}"
        )
    if registers[REGISTER_PC] != RETURN_SENTINEL:
        raise QemuExecutionError(
            f"{scenario}: returned to {registers[REGISTER_PC]:#x} instead of sentinel"
        )
    if registers[REGISTER_PR] != RETURN_SENTINEL:
        raise QemuExecutionError(
            f"{scenario}: PR changed to {registers[REGISTER_PR]:#x}"
        )
    if special:
        expected_special = SPECIAL_SEEDS if special_seeds is None else special_seeds
        for index in (REGISTER_GBR, REGISTER_MACH, REGISTER_MACL, REGISTER_FPSCR):
            expected = expected_special[index]
            if registers[index] != expected:
                raise QemuExecutionError(
                    f"{scenario}: special register {index} changed from "
                    f"{expected:#x} to {registers[index]:#x}"
                )


def run_to_sentinel(remote: GdbRemote, scenario: str) -> tuple[str, list[int]]:
    stop = remote.continue_execution()
    registers = remote.read_registers()
    if registers[REGISTER_PC] != RETURN_SENTINEL:
        raise QemuExecutionError(
            f"{scenario}: breakpoint stopped at {registers[REGISTER_PC]:#x}"
        )
    return stop, registers


def scenario_result(
    scenario_id: str,
    stop: str,
    registers: list[int],
    checks: list[str],
    **details: object,
) -> dict[str, Any]:
    return {
        "id": scenario_id,
        "status": "PASS",
        "stop_reply": stop,
        "return": {
            "r0": hex32(registers[0]),
            "sp": hex32(registers[15]),
            "pc": hex32(registers[REGISTER_PC]),
            "pr": hex32(registers[REGISTER_PR]),
        },
        "checks": checks,
        **details,
    }
