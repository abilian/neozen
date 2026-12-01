"""The SQL rate-limit store under concurrent requests.

A lock or a window that ends is seen by every request that reads it: none
may wipe what the others counted since, and of failures reaching the limit
together one locks.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any

import anyio
import pyotp
import pytest
from sqlalchemy import update
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from neozen.core.factors.totp import (
    InvalidTOTPCodeError,
    TOTPConfig,
    TOTPFactor,
    TOTPLockedError,
)
from neozen.core.security.lockout import LockoutConfig, LockoutManager
from neozen.core.security.rate_limit import RateLimitConfig, RateLimiter
from neozen.core.security.rate_limit_store import RateLimitEntry
from neozen.storage.sqlalchemy.security_models import LoginAttempt, RateLimitLock
from neozen.storage.sqlalchemy.security_repositories import SQLAlchemyRateLimitStore
from tests.concurrency import at_once

pytestmark = pytest.mark.anyio

type Sessions = async_sessionmaker[AsyncSession]


class MeetingStore(SQLAlchemyRateLimitStore):
    """Once `waiting` is set, holds that many reads until all have read.
    With `late_clear`, the second request to clear the key does so once the
    first has counted its attempt."""

    def __init__(self, session_factory: Sessions) -> None:
        super().__init__(session_factory)
        self.waiting = 0
        self.met = anyio.Event()
        self.late_clear = False
        self.clears = 0
        self.counted = anyio.Event()

    async def get(self, key: str) -> RateLimitEntry | None:
        entry = await super().get(key)
        if self.waiting:
            self.waiting -= 1
            if not self.waiting:
                self.met.set()
            await self.met.wait()
        return entry

    async def increment(self, key: str) -> RateLimitEntry:
        entry = await super().increment(key)
        self.counted.set()
        return entry

    async def delete(self, key: str) -> None:
        await self._clearing()
        await super().delete(key)

    async def forget(self, key: str, before: datetime) -> None:
        await self._clearing()
        await super().forget(key, before)

    async def _clearing(self) -> None:
        if self.late_clear:
            self.clears += 1
            if self.clears == 2:
                await self.counted.wait()


class Notifier:
    def __init__(self) -> None:
        self.calls = 0

    async def on_lockout(self, subject_id: str, **_: Any) -> None:
        self.calls += 1


@dataclass
class TOTPSubject:
    id: str
    totp_secret: str
    totp_enabled: bool = True
    totp_confirmed_at: datetime | None = None
    totp_last_counter: int | None = None


async def end_locks(session_factory: Sessions) -> None:
    """The locks end: their time passes, after the attempts that locked."""
    now = datetime.now(UTC)
    async with session_factory() as session:
        await session.execute(
            update(LoginAttempt).values(timestamp=now - timedelta(minutes=31))
        )
        await session.execute(
            update(RateLimitLock).values(locked_until=now - timedelta(seconds=1))
        )
        await session.commit()


async def test_a_burst_when_a_lock_ends_gets_the_limit_of_guesses(
    session_factory: Sessions,
) -> None:
    """Each request that read the ended lock used to delete the key, and with
    it the attempts others had just counted."""
    lockout = LockoutManager(
        LockoutConfig(max_failed_attempts=5), SQLAlchemyRateLimitStore(session_factory)
    )
    # Wrong codes only: nothing written to the subject.
    unused: Any = None
    totp = TOTPFactor(config=TOTPConfig(), subject_repository=unused, lockout=lockout)
    secret = pyotp.random_base32()
    subject = TOTPSubject(id="s1", totp_secret=secret)
    now = datetime.now(UTC)
    valid = {
        pyotp.TOTP(secret).at(now + timedelta(seconds=30 * d)) for d in range(-2, 3)
    }
    wrong = next(f"{i:06d}" for i in range(10**6) if f"{i:06d}" not in valid)
    for _ in range(5):
        await lockout.record_failed_attempt("totp:s1")
    await end_locks(session_factory)
    checked = 0

    async def guess() -> None:
        nonlocal checked
        try:
            await totp.authenticate(subject, wrong)  # type: ignore[arg-type]
        except TOTPLockedError:
            pass
        except InvalidTOTPCodeError:
            checked += 1

    await at_once(*[guess] * 30)

    assert checked <= 5


async def test_a_lock_ends_with_its_attempts(session_factory: Sessions) -> None:
    """Any failed sign-in deletes the locks that ended: their attempts went on
    counting, and one more failure locked again."""
    store = SQLAlchemyRateLimitStore(session_factory)
    lockout = LockoutManager(
        LockoutConfig(max_failed_attempts=2, progressive=False), store
    )
    for _ in range(2):
        await lockout.record_failed_attempt("ann@example.com")
    await end_locks(session_factory)
    await store.increment("login:ip:192.0.2.1")  # someone else's failure

    status = await lockout.record_failed_attempt("ann@example.com")

    assert not status.is_locked
    assert status.failed_attempts == 1


async def test_attempts_after_a_lock_ends_all_count(session_factory: Sessions) -> None:
    store = MeetingStore(session_factory)
    lockout = LockoutManager(LockoutConfig(max_failed_attempts=2), store)
    for _ in range(2):
        await lockout.record_failed_attempt("bob")
    await end_locks(session_factory)
    store.waiting = 2
    store.late_clear = True

    async def count() -> None:
        await lockout.count_attempt("bob")

    await at_once(count, count)

    assert await lockout.get_failed_attempts("bob") == 2


async def test_failures_reaching_the_limit_together_lock_once(
    session_factory: Sessions,
) -> None:
    store = MeetingStore(session_factory)
    notifier = Notifier()
    lockout = LockoutManager(LockoutConfig(max_failed_attempts=2), store, notifier)
    for _ in range(2):
        await store.increment("lockout:cid")
    store.waiting = 2

    async def lock() -> None:
        await lockout.lock_if_reached("cid")

    await at_once(lock, lock)

    assert notifier.calls == 1
    assert (await lockout.is_locked("cid")).is_locked
    # One lock counted: the next is the second (progressive lockout).
    locks = await store.get("lockout-count:cid")
    assert locks is not None
    assert locks.attempts == 1


async def test_a_burst_in_a_new_window_gets_the_limit(
    session_factory: Sessions,
) -> None:
    """Each request that read the ended window used to delete the key."""
    limiter = RateLimiter(
        RateLimitConfig(max_attempts=2, window=timedelta(minutes=15)),
        SQLAlchemyRateLimitStore(session_factory),
    )
    key = "sign_in:sub:dan@example.com"
    await limiter.check(key, increment=True)
    async with session_factory() as session:  # the window ends
        await session.execute(
            update(LoginAttempt).values(
                timestamp=datetime.now(UTC) - timedelta(hours=1)
            )
        )
        await session.commit()
    allowed = 0

    async def attempt() -> None:
        nonlocal allowed
        allowed += (await limiter.check(key, increment=True)).allowed

    await at_once(*[attempt] * 20)

    assert allowed <= 2
