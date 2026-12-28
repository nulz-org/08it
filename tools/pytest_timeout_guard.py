"""End a pytest run whose fast test blocks, with the stack of every thread.

Each test without the ``slow`` marker arms the faulthandler watchdog for
``fast_test_timeout`` seconds. When a test exceeds it, the watchdog thread
writes the traceback of every Python thread, which names the test file and
function, to the original standard error and ends the process with status 1.
The watchdog is a C thread and does not need the GIL, so it also fires while
the test waits in a system call, such as on a blocked child process.

The ``slow`` integration checks of the full tier keep no limit. The process
has one faulthandler watchdog, which the pytest faulthandler plugin arms when
``faulthandler_timeout`` is set; that setting therefore excludes this one.
"""

from __future__ import annotations

import faulthandler
import os
import sys
import time
from typing import TYPE_CHECKING
import unittest

import pytest

if TYPE_CHECKING:
    from collections.abc import Generator

TIMEOUT = pytest.StashKey[float]()
BUDGET = pytest.StashKey[float]()
STDERR = pytest.StashKey[int]()
_REAL_MONOTONIC = time.monotonic


def pytest_addoption(parser: pytest.Parser) -> None:
    parser.addini(
        "fast_test_timeout",
        "seconds after which a test without the slow marker dumps every thread "
        "stack and ends the run with status 1; 0 disables the limit",
        default="0",
    )
    parser.addini(
        "fast_test_budget",
        "seconds allowed for the call phase of a test without the slow or graph "
        "marker before failing cleanly; 0 disables the budget",
        default="0",
    )


def pytest_configure(config: pytest.Config) -> None:
    timeout = float(config.getini("fast_test_timeout") or 0)
    if timeout < 0:
        raise pytest.UsageError("fast_test_timeout must not be negative")
    budget = float(config.getini("fast_test_budget") or 0)
    if budget < 0:
        raise pytest.UsageError("fast_test_budget must not be negative")
    if timeout and float(config.getini("faulthandler_timeout") or 0):
        raise pytest.UsageError(
            "fast_test_timeout and faulthandler_timeout both arm the one "
            "faulthandler watchdog of the process; set one of them to 0"
        )
    config.stash[TIMEOUT] = timeout
    config.stash[BUDGET] = budget
    if timeout:
        # Output capture replaces descriptor 2 during a test, and the watchdog
        # ends the process without restoring it, so it writes to a copy.
        stderr = sys.__stderr__
        if stderr is None:
            raise pytest.UsageError(
                "original stderr is unavailable for fast_test_timeout"
            )
        config.stash[STDERR] = os.dup(stderr.fileno())


def pytest_unconfigure(config: pytest.Config) -> None:
    if STDERR in config.stash:
        os.close(config.stash[STDERR])
        del config.stash[STDERR]


@pytest.hookimpl(tryfirst=True)
def pytest_collection_modifyitems(items: list[pytest.Item]) -> None:
    """Keep graph tests serialized and avoid splitting class setUpClass across xdist workers."""
    graph_group = pytest.mark.xdist_group("graph")
    base_setup = unittest.TestCase.setUpClass.__func__
    for item in items:
        if item.get_closest_marker("xdist_group") is not None:
            continue
        if item.get_closest_marker("graph") is not None:
            item.add_marker(graph_group)
            continue
        cls = getattr(item, "cls", None)
        if (
            cls is not None
            and issubclass(cls, unittest.TestCase)
            and getattr(cls.setUpClass, "__func__", None) is not base_setup
        ):
            item.add_marker(
                pytest.mark.xdist_group(f"class:{cls.__module__}.{cls.__qualname__}")
            )


@pytest.hookimpl(wrapper=True)
def pytest_runtest_call(item: pytest.Item) -> Generator[None, object, object]:
    budget = item.config.stash.get(BUDGET, 0)
    if (
        not budget
        or item.get_closest_marker("slow") is not None
        or item.get_closest_marker("graph") is not None
    ):
        return (yield)
    started = _REAL_MONOTONIC()
    result = yield
    elapsed = _REAL_MONOTONIC() - started
    if elapsed > budget:
        pytest.fail(
            f"fast test exceeded fast_test_budget ({elapsed:.2f}s > {budget:.2f}s); "
            "reuse session fixtures, narrow scope, or mark @pytest.mark.slow",
            pytrace=False,
        )
    return result


@pytest.hookimpl(wrapper=True)
def pytest_runtest_protocol(item: pytest.Item) -> Generator[None, object, object]:
    timeout = item.config.stash.get(TIMEOUT, 0)
    if not timeout or item.get_closest_marker("slow") is not None:
        return (yield)
    faulthandler.dump_traceback_later(
        timeout, file=item.config.stash[STDERR], exit=True
    )
    try:
        return (yield)
    finally:
        faulthandler.cancel_dump_traceback_later()
