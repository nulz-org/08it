"""Software-equivalent stage-1 loader, transition, and callback lifetime model."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import TYPE_CHECKING

from tools._app_mfd_stage1.constants import (
    CAN_RECEIVE_EVENT,
    DYNAMIC_MODULE_ALLOCATION_SIZE,
    MAX_CAN_IDS,
    MODULE_EVENT_ACTIVATE,
    MODULE_EVENT_DEACTIVATE,
    MODULE_EVENT_PREPARE,
    MODULE_EVENT_WORKER,
    UINT32_MASK,
    CallbackLease,
    DynamicModuleImage,
    ModuleAllocation,
    Stage1AbiError,
)
from tools._app_mfd_stage1.format import parse_dynamic_module

if TYPE_CHECKING:
    from collections.abc import Callable


@dataclass
class Stage1RuntimeModel:
    """Software-equivalent loader, transition, and callback lifetime model."""

    active: ModuleAllocation | None = None
    pending: ModuleAllocation | None = None
    registered_ids: tuple[int, ...] = ()
    registration_set_locked: bool = False
    handles: list[int] = field(default_factory=lambda: [0] * MAX_CAN_IDS)
    started_count: int = 0
    callback_blocked: bool = False
    callback_inflight: int = 0
    active_generation: int = 0
    pending_generation: int = 0
    load_count: int = 0
    swap_count: int = 0
    reject_count: int = 0
    callback_drop_count: int = 0
    last_error: str | None = None
    next_pointer: int = 0x10000000
    next_handle: int = 1
    next_lease: int = 1
    registration_failures: dict[int, int] = field(default_factory=dict)
    start_failures: dict[int, int] = field(default_factory=dict)
    event_results: dict[tuple[int, int], int] = field(default_factory=dict)
    event_observer: Callable[[ModuleAllocation, int], None] | None = None
    allocations: dict[int, ModuleAllocation] = field(default_factory=dict)
    leases: dict[int, CallbackLease] = field(default_factory=dict)
    event_log: list[tuple[int, int]] = field(default_factory=list)
    operation_log: list[str] = field(default_factory=list)

    def _allocate(self, image: DynamicModuleImage) -> ModuleAllocation:
        pointer = self.next_pointer
        self.next_pointer += DYNAMIC_MODULE_ALLOCATION_SIZE
        allocation = ModuleAllocation(pointer=pointer, image=image)
        self.allocations[pointer] = allocation
        self.operation_log.append(f"allocate:{pointer:08x}")
        return allocation

    def _free(self, allocation: ModuleAllocation) -> None:
        if allocation.freed:
            raise Stage1AbiError("dynamic module allocation freed twice")
        if any(lease.pointer == allocation.pointer for lease in self.leases.values()):
            raise Stage1AbiError("dynamic module freed while callback is in flight")
        allocation.freed = True
        self.operation_log.append(f"free:{allocation.pointer:08x}")

    def _event(self, allocation: ModuleAllocation, event: int) -> int:
        self.event_log.append((allocation.image.build_id, event))
        if self.event_observer is not None:
            self.event_observer(allocation, event)
        return self.event_results.get((allocation.image.build_id, event), 0)

    def _is_callback_blocked(self) -> bool:
        return self.callback_blocked

    def usb_load(self, data: bytes, *, eligible: bool = True) -> str:
        """Validate and publish one pending candidate from USB context."""

        if not eligible:
            self.last_error = "usb_ineligible"
            return "usb_ineligible"
        if self.pending is not None:
            self.last_error = "pending_busy"
            return "pending_busy"
        try:
            image = parse_dynamic_module(data)
        except Stage1AbiError:
            self.reject_count += 1
            self.last_error = "invalid_module"
            return "invalid_module"
        allocation = self._allocate(image)
        if self.registration_set_locked and image.can_ids != self.registered_ids:
            self.reject_count += 1
            self.last_error = "can_set_changed"
            self._free(allocation)
            return "can_set_changed"
        if self._event(allocation, MODULE_EVENT_PREPARE) != 0:
            self.reject_count += 1
            self.last_error = "prepare_failed"
            self._free(allocation)
            return "prepare_failed"
        self.pending_generation = (self.active_generation + 1) & UINT32_MASK
        self.pending = allocation
        self.load_count += 1
        self.last_error = None
        self.operation_log.append("publish_pending_base_last")
        return "staged"

    def _ensure_registrations(self, image: DynamicModuleImage) -> bool:
        if not self.registration_set_locked:
            self.registered_ids = image.can_ids
            self.registration_set_locked = True
            self.operation_log.append("lock_can_set")
        if image.can_ids != self.registered_ids:
            raise Stage1AbiError("pending module bypassed immutable CAN set check")
        for index in range(self.started_count, len(self.registered_ids)):
            if not self.handles[index]:
                remaining = self.registration_failures.get(index, 0)
                if remaining:
                    self.registration_failures[index] = remaining - 1
                    self.last_error = f"registration_failed_{index}"
                    return False
                if self.next_handle > 63:
                    self.last_error = "manager_capacity"
                    return False
                self.handles[index] = self.next_handle
                self.next_handle += 1
                self.operation_log.append(f"register_can:{index}")
            remaining = self.start_failures.get(index, 0)
            if remaining:
                self.start_failures[index] = remaining - 1
                self.last_error = f"start_failed_{index}"
                return False
            self.started_count = index + 1
            self.operation_log.append(f"start_can:{index}")
        return True

    def _reject_pending(self, candidate: ModuleAllocation, reason: str) -> str:
        self.pending = None
        self.callback_blocked = False
        self.reject_count += 1
        self.last_error = reason
        self._free(candidate)
        return reason

    def _commit_pending(
        self, candidate: ModuleAllocation, previous: ModuleAllocation | None
    ) -> str:
        self.operation_log.extend(
            [
                "publish_active_metadata",
                "publish_active_base_last",
                "clear_pending_base",
            ]
        )
        self.active = candidate
        self.pending = None
        self.active_generation = self.pending_generation
        self.swap_count += 1
        self.callback_blocked = False
        self.last_error = None
        if previous is not None:
            self._free(previous)
        return "activated"

    def _transition_pending(self, candidate: ModuleAllocation) -> str:
        if self._event(candidate, MODULE_EVENT_ACTIVATE) != 0:
            return self._reject_pending(candidate, "activate_failed")
        previous = self.active
        if previous is not None and self._event(previous, MODULE_EVENT_DEACTIVATE) != 0:
            self._event(candidate, MODULE_EVENT_DEACTIVATE)
            return self._reject_pending(candidate, "deactivate_failed")
        return self._commit_pending(candidate, previous)

    def worker_tick(self) -> str:
        """Run one worker-owned transition and then the active worker event."""

        transition = "idle"
        if self.pending is not None:
            self.callback_blocked = True
            self.operation_log.append("block_callbacks")
            if self.callback_inflight:
                self.last_error = "callback_inflight"
                return "deferred_inflight"
            candidate = self.pending
            if not self._ensure_registrations(candidate.image):
                return "deferred_registration"
            transition = self._transition_pending(candidate)
        if self.active is not None:
            self._event(self.active, MODULE_EVENT_WORKER)
        return transition

    def _registered_index(self, can_id: int) -> int | None:
        try:
            return self.registered_ids.index(can_id)
        except ValueError:
            return None

    def begin_callback(
        self,
        can_id: int,
        *,
        event: int = CAN_RECEIVE_EVENT,
        after_increment: Callable[[], None] | None = None,
    ) -> CallbackLease | None:
        """Acquire one active-module lease or drain a blocked receive event."""

        index = self._registered_index(can_id)
        if index is None or not self.handles[index]:
            self.last_error = "unknown_can_id"
            return None
        if self.callback_blocked or self.active is None:
            if event == CAN_RECEIVE_EVENT:
                self.callback_drop_count += 1
                self.operation_log.append(f"drain_receive:{can_id:03x}")
            return None
        self.callback_inflight += 1
        if after_increment is not None:
            after_increment()
        if self._is_callback_blocked():
            self.callback_inflight -= 1
            if event == CAN_RECEIVE_EVENT:
                self.callback_drop_count += 1
                self.operation_log.append(f"drain_receive:{can_id:03x}")
            return None
        active = self.active
        if active is None:
            self.callback_inflight -= 1
            raise Stage1AbiError("active module disappeared without callback block")
        token = self.next_lease
        self.next_lease += 1
        lease = CallbackLease(token=token, pointer=active.pointer, can_id=can_id)
        self.leases[token] = lease
        self.operation_log.append(
            f"module_callback:{active.image.build_id}:{can_id:03x}"
        )
        return lease

    def finish_callback(self, lease: CallbackLease) -> None:
        actual = self.leases.pop(lease.token, None)
        if actual != lease:
            raise Stage1AbiError("callback lease is not active")
        self.callback_inflight -= 1
        if self.callback_inflight < 0:
            raise Stage1AbiError("callback in-flight count underflow")

    def dispatch_callback(self, can_id: int) -> str:
        lease = self.begin_callback(can_id)
        if lease is None:
            return "drained_or_rejected"
        self.finish_callback(lease)
        return "dispatched"
