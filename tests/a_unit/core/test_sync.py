"""`run_sync`: NeoZen's coroutines run from synchronous code, on one loop."""

from __future__ import annotations

import asyncio
import os
import threading

import pytest

from neozen.core.sync import run_sync


def test_run_sync_runs_every_thread_on_one_loop() -> None:
    """Pooled async connections belong to a loop: all threads share it."""
    both_running = threading.Barrier(2, timeout=5)
    errors: list[BaseException] = []
    loops: list[asyncio.AbstractEventLoop] = []

    async def work() -> int:
        loops.append(asyncio.get_running_loop())
        await asyncio.to_thread(both_running.wait)  # both at once
        return 1

    def request_thread() -> None:
        try:
            assert run_sync(work()) == 1
        except BaseException as e:  # ken: BLE001 collect for the main thread
            errors.append(e)

    threads = [threading.Thread(target=request_thread) for _ in range(2)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()

    assert errors == []
    assert loops[0] is loops[1]


def test_run_sync_raises_the_coroutines_exception() -> None:
    async def fail() -> None:
        msg = "boom"
        raise ValueError(msg)

    with pytest.raises(ValueError, match="boom"):
        run_sync(fail())


@pytest.mark.anyio
async def test_run_sync_works_inside_a_running_loop() -> None:
    """From an async view or an async test: the caller's loop waits."""

    async def answer() -> int:
        return 42

    assert run_sync(answer()) == 42


def test_run_sync_from_neozens_own_loop_raises() -> None:
    """It would wait for itself forever."""

    async def nested() -> None:
        async def inner() -> None:
            pass

        run_sync(inner())

    with pytest.raises(RuntimeError, match="await it instead"):
        run_sync(nested())


@pytest.mark.skipif(not hasattr(os, "fork"), reason="needs fork")
@pytest.mark.filterwarnings(  # ken: forking with NeoZen's loop thread alive is the case under test
    "ignore:This process .* is multi-threaded:DeprecationWarning"
)
def test_run_sync_works_in_a_forked_child() -> None:
    """A child gets its own loop: the parent's thread didn't survive."""

    async def answer() -> int:
        return 42

    run_sync(answer())  # the parent's loop is running
    pid = os.fork()
    if pid == 0:  # the child
        os._exit(0 if run_sync(answer()) == 42 else 1)
    _, status = os.waitpid(pid, 0)
    assert os.waitstatus_to_exitcode(status) == 0
