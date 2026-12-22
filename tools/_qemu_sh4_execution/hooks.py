"""Deterministic APP service boundary hooks and hook execution loops."""

from __future__ import annotations

from typing import TYPE_CHECKING, Any
import zlib

from tools._qemu_sh4_execution.constants import (
    CONTROL_BASE,
    HOOK_ADDRESSES,
    MODULE_BASE,
    REGISTER_PC,
    REGISTER_PR,
    RETURN_SENTINEL,
    STAGE1_SERVICE_TABLE,
)
from tools._qemu_sh4_execution.coverage import (
    QemuExecutionError,
    decode_u32_words,
    hex32,
    u32,
)

if TYPE_CHECKING:
    from tools._qemu_sh4_execution.gdb_remote import GdbRemote


class AbiHooks:
    """Deterministic APP service boundary executed between QEMU stops."""

    def __init__(  # noqa: PLR0913
        self,
        files: dict[str, bytes],
        can_payload: bytes | None = None,
        *,
        service_results: dict[str, int | list[int]] | None = None,
        read_results: dict[str, list[int]] | None = None,
        allow_read_beyond_request: set[str] | None = None,
        dynamic_event_entries: dict[int, tuple[str, int]] | None = None,
        dynamic_event_callbacks: dict[int, Any] | None = None,
        dynamic_callback_entries: dict[int, tuple[str, int]] | None = None,
        write_can_payload_on_zero: bool = False,
        read_chunk_limits: dict[str, int] | None = None,
        can_copy_limit: int | None = None,
    ) -> None:
        self.files = files
        self.can_payload = can_payload
        self.service_results = {
            name: list(value) if isinstance(value, list) else value
            for name, value in (service_results or {}).items()
        }
        self.service_result_indices: dict[str, int] = {}
        self.read_results = {
            path: list(values) for path, values in (read_results or {}).items()
        }
        self.read_result_indices: dict[str, int] = {}
        self.allow_read_beyond_request = set(allow_read_beyond_request or ())
        self.dynamic_event_entries = dict(dynamic_event_entries or {})
        self.dynamic_event_callbacks = dict(dynamic_event_callbacks or {})
        self.dynamic_callback_entries = dict(dynamic_callback_entries or {})
        self.write_can_payload_on_zero = write_can_payload_on_zero
        self.read_chunk_limits = dict(read_chunk_limits or {})
        self.can_copy_limit = can_copy_limit
        self.open_files: dict[int, dict[str, Any]] = {}
        self.next_fd = 7
        self.calls: list[dict[str, Any]] = []
        self.tick = 0x100
        self.next_can_handle = 1
        self.caller_clobber_sequence = 0
        self.dynamic_events: list[str] = []

    def configured_result(self, name: str, default: int) -> int:
        configured = self.service_results.get(name)
        if configured is None:
            return default
        if isinstance(configured, int):
            return configured
        index = self.service_result_indices.get(name, 0)
        if index >= len(configured):
            raise QemuExecutionError(f"no scripted result remains for {name}")
        self.service_result_indices[name] = index + 1
        return configured[index]

    def configured_read_result(self, path: str, default: int) -> int:
        configured = self.read_results.get(path)
        if configured is None:
            return default
        index = self.read_result_indices.get(path, 0)
        if index >= len(configured):
            raise QemuExecutionError(f"no scripted read result remains for {path}")
        self.read_result_indices[path] = index + 1
        return configured[index]

    def require_scripts_consumed(self, scenario: str) -> None:
        for name, configured in self.service_results.items():
            if isinstance(configured, list):
                consumed = self.service_result_indices.get(name, 0)
                if consumed != len(configured):
                    raise QemuExecutionError(
                        f"{scenario}: consumed {consumed} of {len(configured)} "
                        f"scripted {name} results"
                    )
        for path, configured in self.read_results.items():
            consumed = self.read_result_indices.get(path, 0)
            if consumed != len(configured):
                raise QemuExecutionError(
                    f"{scenario}: consumed {consumed} of {len(configured)} "
                    f"scripted reads for {path}"
                )

    @staticmethod
    def read_c_string(remote: GdbRemote, address: int, maximum: int = 128) -> str:
        data = remote.read_memory(address, maximum)
        terminator = data.find(b"\x00")
        if terminator < 0:
            raise QemuExecutionError(f"unterminated string at {address:#x}")
        return data[:terminator].decode("ascii")

    def _dispatch_dynamic_event(
        self,
        remote: GdbRemote,
        registers: list[int],
        address: int,
        dynamic_event: tuple[str, int],
    ) -> None:
        module_name, module_base = dynamic_event
        r4, r5, r6, r7 = registers[4:8]
        if r5 != module_base or r6 != STAGE1_SERVICE_TABLE or r7 != CONTROL_BASE:
            raise QemuExecutionError(
                f"{module_name} event ABI differs: event={r4:#x}, "
                f"base={r5:#x}, services={r6:#x}, control={r7:#x}"
            )
        event_name = f"{module_name}:{r4}"
        self.dynamic_events.append(event_name)
        result = self.configured_result(event_name, 0)
        callback = self.dynamic_event_callbacks.get(address)
        if callback is not None:
            callback(remote, registers, result)
        self.finish_dispatch(
            remote,
            registers,
            result,
            {
                "service": event_name,
                "module_base": hex32(module_base),
                "event": r4,
            },
        )

    def _dispatch_dynamic_callback(
        self,
        remote: GdbRemote,
        registers: list[int],
        dynamic_callback: tuple[str, int],
    ) -> None:
        module_name, module_base = dynamic_callback
        if (
            registers[0] != module_base
            or registers[1] != STAGE1_SERVICE_TABLE
            or registers[2] != CONTROL_BASE
        ):
            raise QemuExecutionError(
                f"{module_name} callback ABI differs: base={registers[0]:#x}, "
                f"services={registers[1]:#x}, control={registers[2]:#x}"
            )
        event_name = f"{module_name}:callback"
        self.dynamic_events.append(event_name)
        self.finish_dispatch(
            remote,
            registers,
            self.configured_result(event_name, 0),
            {
                "service": event_name,
                "module_base": hex32(module_base),
                "arguments": [hex32(value) for value in registers[4:8]],
            },
        )

    def _service_open(
        self, remote: GdbRemote, registers: list[int], detail: dict[str, Any]
    ) -> int:
        r4, r5, r6 = registers[4:7]
        path = self.read_c_string(remote, r4)
        if r5 != 0 or r6 != 0:
            raise QemuExecutionError(
                f"open for {path!r} used flags={r5:#x}, mode={r6:#x}"
            )
        default = -1 if path not in self.files else self.next_fd
        result = self.configured_result("open", default)
        if result >= 0:
            if path not in self.files:
                raise QemuExecutionError(
                    f"open returned descriptor {result} for absent {path!r}"
                )
            self.next_fd = max(self.next_fd, result + 1)
            self.open_files[result] = {"path": path, "offset": 0}
        detail.update({"path": path, "fd": u32(result)})
        return result

    def _service_read(
        self, remote: GdbRemote, registers: list[int], detail: dict[str, Any]
    ) -> int:
        r4, r5, r6 = registers[4:7]
        state = self.open_files.get(r4)
        if state is None:
            raise QemuExecutionError(f"read used unknown fd {r4}")
        path = str(state["path"])
        offset = int(state["offset"])
        payload = self.files[path]
        limits = {
            "/x/MFD1": 5,
            "/x/MFDM": 257,
            "/x/V36MFD/mfd-parameters.app.bin": 61,
        }
        limits.update(self.read_chunk_limits)
        default = min(r6, limits.get(path, r6), len(payload) - offset)
        result = self.configured_read_result(path, default)
        if result > 0:
            if result > r6:
                if path not in self.allow_read_beyond_request:
                    raise QemuExecutionError(
                        f"scripted read {result} exceeds request {r6} for {path!r}"
                    )
            elif offset + result > len(payload):
                raise QemuExecutionError(
                    f"scripted read exceeds available bytes for {path!r}"
                )
            else:
                remote.write_memory(r5, payload[offset : offset + result])
                state["offset"] = offset + result
        detail.update(
            {
                "path": path,
                "requested": r6,
                "offset": offset,
                "returned": u32(result),
            }
        )
        return result

    def _service_can_read(
        self, remote: GdbRemote, registers: list[int], detail: dict[str, Any]
    ) -> int:
        r4, r5 = registers[4:6]
        default = -1 if self.can_payload is None else len(self.can_payload)
        result = self.configured_result("can_read", default)
        if result > 0 or (
            result == 0
            and self.write_can_payload_on_zero
            and self.can_payload is not None
        ):
            if self.can_payload is None:
                raise QemuExecutionError(
                    f"CAN read returned unavailable payload length {result}"
                )
            write_size = result if result > 0 else len(self.can_payload)
            if self.can_copy_limit is not None:
                write_size = min(write_size, self.can_copy_limit)
            if write_size > len(self.can_payload):
                raise QemuExecutionError(
                    f"CAN read returned unavailable payload length {write_size}"
                )
            remote.write_memory(r5, self.can_payload[:write_size])
        detail.update({"handle": r4, "buffer": hex32(r5), "returned": u32(result)})
        return result

    def _service_simple(
        self,
        name: str,
        remote: GdbRemote,
        registers: list[int],
        detail: dict[str, Any],
    ) -> int:
        r4, r5, r6 = registers[4:7]
        if name == "stock_warning":
            detail["selector"] = r4
            result = self.configured_result(name, 42)
        elif name == "stock_worker":
            result = self.configured_result(name, 42)
        elif name == "malloc":
            if r4 != 0x10000:
                raise QemuExecutionError(f"malloc requested unexpected size {r4:#x}")
            detail["size"] = r4
            result = self.configured_result(name, MODULE_BASE)
        elif name == "free":
            detail["address"] = hex32(r4)
            result = self.configured_result(name, 0)
        elif name == "delay":
            detail["milliseconds"] = r4
            result = self.configured_result(name, 0)
        elif name == "usb_eligible":
            result = self.configured_result(name, 0)
        elif name == "close":
            state = self.open_files.pop(r4, None)
            if state is None:
                raise QemuExecutionError(f"close used unknown fd {r4}")
            detail["path"] = state["path"]
            result = self.configured_result(name, 0)
        else:
            result = self._service_extended(
                name, remote, registers, detail, (r4, r5, r6)
            )
        return result

    def _service_extended(
        self,
        name: str,
        remote: GdbRemote,
        registers: list[int],
        detail: dict[str, Any],
        args: tuple[int, int, int],
    ) -> int:
        r4, r5, r6 = args
        if name == "crc32":
            payload = remote.read_memory(r5, r6)
            default = zlib.crc32(payload, r4) & 0xFFFFFFFF
            result = self.configured_result(name, default)
            detail.update(
                {
                    "seed": hex32(r4),
                    "address": hex32(r5),
                    "size": r6,
                    "result": hex32(result),
                }
            )
            return result
        if name == "cache_sync":
            detail.update({"address": hex32(r4), "size": r5})
            return self.configured_result(name, 0)
        if name == "raw_tick":
            result = self.configured_result(name, self.tick)
            self.tick = u32(self.tick + 1)
            detail["result"] = hex32(result)
            return result
        if name == "can_register":
            result = self.configured_result(name, self.next_can_handle)
            if result >= 0:
                self.next_can_handle = max(self.next_can_handle, result + 1)
            request = remote.read_memory(registers[15], 40)
            detail.update(
                {
                    "handle": result,
                    "request_words": [
                        hex32(value) for value in decode_u32_words(request)
                    ],
                }
            )
            return result
        if name == "can_start":
            detail["handle"] = r4
            return self.configured_result(name, 0)
        if name == "can_clear":
            detail.update({"handle": r4, "can_id": hex32(r5)})
            return self.configured_result(name, 0)
        raise QemuExecutionError(f"unimplemented ABI hook {name}")

    def dispatch(self, remote: GdbRemote, registers: list[int]) -> None:
        address = registers[REGISTER_PC]
        dynamic_event = self.dynamic_event_entries.get(address)
        if dynamic_event is not None:
            self._dispatch_dynamic_event(remote, registers, address, dynamic_event)
            return

        dynamic_callback = self.dynamic_callback_entries.get(address)
        if dynamic_callback is not None:
            self._dispatch_dynamic_callback(remote, registers, dynamic_callback)
            return

        name = HOOK_ADDRESSES.get(address)
        if name is None:
            raise QemuExecutionError(f"no ABI hook for stop at {address:#x}")
        detail: dict[str, Any] = {"service": name}
        if name == "open":
            result = self._service_open(remote, registers, detail)
        elif name == "read":
            result = self._service_read(remote, registers, detail)
        elif name == "can_read":
            result = self._service_can_read(remote, registers, detail)
        else:
            result = self._service_simple(name, remote, registers, detail)
        self.finish_dispatch(remote, registers, result, detail)

    def finish_dispatch(
        self,
        remote: GdbRemote,
        registers: list[int],
        result: int,
        detail: dict[str, Any],
    ) -> None:
        self.calls.append(detail)
        self.caller_clobber_sequence += 1
        for index in range(1, 8):
            poison = 0xA0000000 | (self.caller_clobber_sequence << 8) | index
            remote.write_register(index, poison)
        remote.write_register(0, result)
        remote.write_register(REGISTER_PC, registers[REGISTER_PR])


def install_hooks(remote: GdbRemote) -> None:
    for address in sorted(HOOK_ADDRESSES):
        remote.insert_breakpoint(address)


def run_with_hooks(
    remote: GdbRemote, hooks: AbiHooks, scenario: str
) -> tuple[str, list[int]]:
    for _ in range(10000):
        try:
            stop = remote.continue_execution()
        except TimeoutError as error:
            raise QemuExecutionError(
                f"{scenario}: QEMU did not reach a service or return breakpoint"
            ) from error
        registers = remote.read_registers()
        if registers[REGISTER_PC] == RETURN_SENTINEL:
            return stop, registers
        hooks.dispatch(remote, registers)
    raise QemuExecutionError(f"{scenario}: hook limit exceeded")


def run_with_temporary_hooks(
    remote: GdbRemote,
    hooks: AbiHooks,
    scenario: str,
    *,
    memory_mutations: dict[int, tuple[int, int]] | None = None,
    register_mutations: dict[int, tuple[int, int]] | None = None,
) -> tuple[str, list[int], list[int]]:
    mutations = dict(memory_mutations or {})
    register_changes = dict(register_mutations or {})
    dynamic_addresses = {
        *hooks.dynamic_event_entries,
        *hooks.dynamic_callback_entries,
    }
    active_breakpoints = dynamic_addresses | set(mutations) | set(register_changes)
    for address in sorted(active_breakpoints):
        remote.insert_breakpoint(address)

    applied_mutations: list[int] = []
    try:
        for _ in range(10000):
            try:
                stop = remote.continue_execution()
            except TimeoutError as error:
                raise QemuExecutionError(
                    f"{scenario}: QEMU did not reach a service, mutation, or return breakpoint"
                ) from error
            registers = remote.read_registers()
            pc = registers[REGISTER_PC]
            if pc == RETURN_SENTINEL:
                return stop, registers, applied_mutations
            mutation = mutations.get(pc)
            if mutation is not None:
                target, value = mutation
                remote.write_memory(target, value.to_bytes(4, "little"))
                remote.remove_breakpoint(pc)
                active_breakpoints.remove(pc)
                applied_mutations.append(pc)
                continue
            register_change = register_changes.get(pc)
            if register_change is not None:
                register_index, value = register_change
                remote.write_register(register_index, value)
                remote.remove_breakpoint(pc)
                active_breakpoints.remove(pc)
                applied_mutations.append(pc)
                continue
            hooks.dispatch(remote, registers)
    finally:
        for address in sorted(active_breakpoints):
            remote.remove_breakpoint(address)
    raise QemuExecutionError(f"{scenario}: hook limit exceeded")
