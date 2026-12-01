"""Account lockout management for NeoZen.

Provides account lockout functionality after multiple failed login attempts.
"""

from __future__ import annotations

import logging
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Protocol, runtime_checkable

from neozen.core.security.rate_limit_store import RateLimitEntry, RateLimitStore

_log = logging.getLogger(__name__)


@runtime_checkable
class LockoutNotifierProtocol(Protocol):
    """Notifier called when an account transitions to locked.

    Implement this to send a notification (email, SMS, push, log)
    when a lockout fires. The default `LockoutManager` accepts an
    optional notifier; it is called only on the locking transition,
    not on every failed attempt.
    """

    async def on_lockout(
        self,
        subject_id: str,
        *,
        locked_until: datetime,
        failed_attempts: int,
        ip_address: str | None = None,
    ) -> None: ...


@dataclass(frozen=True)
class LockoutConfig:
    """Configuration for account lockout.

    Attributes:
        max_failed_attempts: Maximum failed attempts before lockout.
        lockout_duration: Initial lockout duration.
        progressive: Whether to increase lockout duration progressively.
        max_lockout_duration: Maximum lockout duration (for progressive).
        progression_multiplier: Multiplier for progressive lockout.
    """

    max_failed_attempts: int = 5
    lockout_duration: timedelta = timedelta(minutes=30)
    progressive: bool = True
    max_lockout_duration: timedelta = timedelta(hours=24)
    progression_multiplier: float = 2.0


@dataclass(frozen=True)
class LockoutStatus:
    """Account lockout status.

    Attributes:
        is_locked: Whether the account is currently locked.
        failed_attempts: Number of consecutive failed attempts.
        locked_until: When the lockout expires (if locked).
        remaining_lockout: Time remaining until unlock (if locked).
        lockout_count: Number of times the account has been locked.
    """

    is_locked: bool
    failed_attempts: int
    locked_until: datetime | None = None
    remaining_lockout: timedelta | None = None
    lockout_count: int = 0


class LockoutManager:
    """Manages account lockout state.

    Tracks failed login attempts per subject and locks accounts
    after too many failures. Supports progressive lockout where
    each subsequent lockout is longer.

    Example:
        config = LockoutConfig(max_failed_attempts=5)
        store = InMemoryRateLimitStore()
        manager = LockoutManager(config, store)

        # Check if account is locked
        status = await manager.is_locked("user123")
        if status.is_locked:
            raise AccountLocked(until=status.locked_until)

        # Record failed attempt
        status = await manager.record_failed_attempt("user123")
        if status.is_locked:
            # Account just got locked
            send_lockout_notification(user)

        # Record successful login
        await manager.record_success("user123")
    """

    def __init__(
        self,
        config: LockoutConfig,
        store: RateLimitStore,
        notifier: LockoutNotifierProtocol | None = None,
    ) -> None:
        """Initialize lockout manager.

        Args:
            config: Lockout configuration.
            store: Storage backend for lockout data.
            notifier: Optional notifier called when an account just
                got locked. Failures from the notifier are logged but
                never block the lockout itself.
        """
        self.config = config
        self.store = store
        self.notifier = notifier

    def _make_key(self, subject_id: str) -> str:
        """Create storage key for subject."""
        return f"lockout:{subject_id}"

    def _make_locks_key(self, subject_id: str) -> str:
        """Key counting the subject's locks since its last success."""
        return f"lockout-count:{subject_id}"

    async def _clear(self, subject_id: str) -> None:
        await self.store.delete(self._make_key(subject_id))
        await self.store.delete(self._make_locks_key(subject_id))

    def _calculate_lockout_duration(self, lockout_count: int) -> timedelta:
        """Calculate lockout duration based on lockout count.

        For progressive lockout, each subsequent lockout is longer.
        """
        if not self.config.progressive or lockout_count <= 1:
            return self.config.lockout_duration

        # Progressive: multiply by progression_multiplier for each lockout
        multiplier = self.config.progression_multiplier ** (lockout_count - 1)
        duration = self.config.lockout_duration * multiplier

        # Cap at max duration
        if duration > self.config.max_lockout_duration:
            return self.config.max_lockout_duration

        return duration

    async def is_locked(self, subject_id: str) -> LockoutStatus:
        """Check if account is locked.

        Args:
            subject_id: Subject identifier.

        Returns:
            LockoutStatus with current state.
        """
        now = datetime.now(UTC)
        key = self._make_key(subject_id)
        entry = await self.store.get(key)

        if entry is None:
            return LockoutStatus(
                is_locked=False,
                failed_attempts=0,
            )

        # Check if locked
        if entry.locked_until and entry.locked_until > now:
            remaining = entry.locked_until - now
            return LockoutStatus(
                is_locked=True,
                failed_attempts=entry.attempts,
                locked_until=entry.locked_until,
                remaining_lockout=remaining,
            )

        # Lockout expired or not locked
        return LockoutStatus(
            is_locked=False,
            failed_attempts=entry.attempts,
        )

    async def record_failed_attempt(
        self,
        subject_id: str,
        *,
        ip_address: str | None = None,
    ) -> LockoutStatus:
        """Record failed login attempt.

        Args:
            subject_id: Subject identifier.
            ip_address: Requester IP, forwarded to the notifier when
                a lockout fires. Optional.

        Returns:
            Updated lockout status.
        """
        status = await self.count_attempt(subject_id)
        if status.is_locked:
            return status
        return await self.lock_if_reached(subject_id, ip_address=ip_address)

    async def count_attempt(self, subject_id: str) -> LockoutStatus:
        """Count an attempt whose outcome isn't known yet; lock nothing.

        Counted before a code is checked, concurrent guesses can't all
        pass a count none of them is in yet. `lock_if_reached` locks once
        the attempt turns out to have failed; `record_success` clears.
        """
        now = datetime.now(UTC)
        key = self._make_key(subject_id)
        entry = await self.store.get(key)
        if entry and entry.locked_until:
            if entry.locked_until > now:  # counted, but the lock isn't extended
                counted = await self.store.increment(key)
                return LockoutStatus(
                    is_locked=True,
                    failed_attempts=counted.attempts,
                    locked_until=entry.locked_until,
                    remaining_lockout=entry.locked_until - now,
                )
            # The lock ended: count afresh, keeping what others counted since.
            await self.store.forget(key, entry.locked_until)
        entry = await self.store.increment(key)
        return LockoutStatus(is_locked=False, failed_attempts=entry.attempts)

    async def lock_if_reached(
        self, subject_id: str, *, ip_address: str | None = None
    ) -> LockoutStatus:
        """Lock, and notify, if the counted failures reached the limit.

        Args:
            subject_id: Subject identifier.
            ip_address: Requester IP, forwarded to the notifier.
        """
        now = datetime.now(UTC)
        key = self._make_key(subject_id)
        entry = await self.store.get(key) or RateLimitEntry()
        if entry.locked_until and entry.locked_until > now:  # locked already
            return LockoutStatus(
                is_locked=True,
                failed_attempts=entry.attempts,
                locked_until=entry.locked_until,
                remaining_lockout=entry.locked_until - now,
            )
        if entry.attempts < self.config.max_failed_attempts:
            return LockoutStatus(is_locked=False, failed_attempts=entry.attempts)

        # Locks since the last success, kept across locks for progression
        locks_key = self._make_locks_key(subject_id)
        locks = await self.store.get(locks_key)
        lockout_count = (locks.attempts if locks else 0) + 1
        duration = self._calculate_lockout_duration(lockout_count)
        locked_until = now + duration
        # Of failures reaching the limit together, one locks and notifies.
        if not await self.store.lock(key, locked_until):
            return await self.is_locked(subject_id)
        await self.store.increment(locks_key)

        # Fire notifier on the locking transition. Failures here
        # never block the lockout itself.
        if self.notifier is not None:
            try:
                await self.notifier.on_lockout(
                    subject_id,
                    locked_until=locked_until,
                    failed_attempts=entry.attempts,
                    ip_address=ip_address,
                )
            except Exception:
                _log.exception("Lockout notifier failed for subject %s", subject_id)

        return LockoutStatus(
            is_locked=True,
            failed_attempts=entry.attempts,
            locked_until=locked_until,
            remaining_lockout=duration,
            lockout_count=lockout_count,
        )

    async def record_success(self, subject_id: str) -> None:
        """Record successful login: resets the failures and the lock count.

        Args:
            subject_id: Subject identifier.
        """
        await self._clear(subject_id)

    async def unlock(self, subject_id: str) -> None:
        """Manually unlock an account (admin action).

        Args:
            subject_id: Subject identifier.
        """
        await self._clear(subject_id)

    async def get_failed_attempts(self, subject_id: str) -> int:
        """Get the number of failed attempts for a subject.

        Args:
            subject_id: Subject identifier.

        Returns:
            Number of failed attempts.
        """
        key = self._make_key(subject_id)
        entry = await self.store.get(key)
        return entry.attempts if entry else 0


__all__ = [
    "LockoutConfig",
    "LockoutManager",
    "LockoutNotifierProtocol",
    "LockoutStatus",
]
