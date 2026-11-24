"""Run works at the same time, in a test."""

from __future__ import annotations

from collections.abc import Awaitable, Callable

import anyio


async def at_once(*works: Callable[[], Awaitable[None]]) -> None:
    """Run the works together, each to its end, and raise what they raise.

    In a plain task group, a failure cancels the others. Cancelled in the
    middle of a statement, aiosqlite's thread stays, and the tests never end.
    """

    async def run(work: Callable[[], Awaitable[None]]) -> None:
        with anyio.CancelScope(shield=True):
            await work()

    async with anyio.create_task_group() as tasks:
        for work in works:
            tasks.start_soon(run, work)
