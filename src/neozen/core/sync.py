"""Running NeoZen's coroutines from synchronous code: a Flask view, a
command, a job, or a sync handler of another framework.
"""

from __future__ import annotations

import asyncio
import os
import threading
import typing
from dataclasses import dataclass, field


@dataclass
class _BackgroundLoop:
    """NeoZen's event loop for this process, and the thread running it."""

    lock: threading.Lock = field(default_factory=threading.Lock)
    loop: asyncio.AbstractEventLoop | None = None
    thread: threading.Thread | None = None

    def get(self) -> asyncio.AbstractEventLoop:
        """The loop, started on first use."""
        with self.lock:
            if self.loop is None:
                self.loop = asyncio.new_event_loop()
                self.thread = threading.Thread(
                    target=self.loop.run_forever, name="neozen-loop", daemon=True
                )
                self.thread.start()
            return self.loop

    def reset(self) -> None:
        """Forget the loop: a forked child has it, not the thread running it."""
        self.lock = threading.Lock()
        self.loop = None
        self.thread = None


_background = _BackgroundLoop()
os.register_at_fork(after_in_child=_background.reset)


def run_sync[T](coro: typing.Coroutine[typing.Any, typing.Any, T]) -> T:
    """Run a coroutine from synchronous code and return its result.

    Every coroutine of the process runs on one event loop, in a
    background thread, so an async engine's pooled connections are all
    opened and used on that loop, whichever thread calls. The calling
    thread waits. The coroutine doesn't see the caller's context: pass
    it what it needs, the request's data included.
    """
    loop = _background.get()
    if threading.current_thread() is _background.thread:
        coro.close()
        msg = "run_sync called from a coroutine on NeoZen's loop: await it instead"
        raise RuntimeError(msg)
    return asyncio.run_coroutine_threadsafe(coro, loop).result()
