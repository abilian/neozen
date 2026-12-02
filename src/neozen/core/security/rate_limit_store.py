"""Rate limit storage backends for NeoZen.

Provides storage abstraction for rate limiting data.
"""

from __future__ import annotations

from dataclasses import dataclass, replace
from datetime import UTC, datetime, timedelta
from typing import Protocol


@dataclass
class RateLimitEntry:
    """Rate limit entry tracking attempts."""

    attempts: int = 0
    first_attempt_at: datetime | None = None
    last_attempt_at: datetime | None = None
    locked_until: datetime | None = None


# How long an attempt is kept, if nothing shortens it: keys can be chosen
# by an attacker (sprayed names, rotating addresses).
MAX_IDLE = timedelta(days=1)


class RateLimitStore(Protocol):
    """Storage interface for rate limiting."""

    async def get(self, key: str) -> RateLimitEntry | None:
        """Get rate limit entry for key."""
        ...

    async def set(
        self,
        key: str,
        entry: RateLimitEntry,
        ttl: timedelta | None = None,
    ) -> None:
        """Set the entry's lock. When it ends (or after `ttl`), the attempts
        counted until then go with it."""
        ...

    async def lock(self, key: str, until: datetime) -> bool:
        """Lock `key` until `until`, unless it is locked already; whether
        this call did. Of concurrent calls, one does."""
        ...

    async def increment(self, key: str) -> RateLimitEntry:
        """Increment attempt count and return updated entry, with the
        key's lock: it may have been locked since it was read."""
        ...

    async def forget(self, key: str, before: datetime) -> None:
        """Forget the attempts made before `before`, and a lock that ended by
        then. Unlike `delete`, it keeps what concurrent requests counted
        since: two requests starting a new window both count. An attempt
        made before `before` but written after doesn't count either; its
        `increment` returns a lock ending after the attempt."""
        ...

    async def delete(self, key: str) -> None:
        """Delete rate limit entry."""
        ...


class InMemoryRateLimitStore:
    """In-memory rate limit store.

    Suitable for single-instance deployments and testing.
    For multi-instance deployments, use Redis or database-backed store.
    """

    def __init__(self) -> None:
        self._entries: dict[str, RateLimitEntry] = {}
        self._expirations: dict[str, datetime] = {}

    async def get(self, key: str) -> RateLimitEntry | None:
        """Get rate limit entry for key."""
        self._cleanup_expired()
        return self._entries.get(key)

    async def set(
        self,
        key: str,
        entry: RateLimitEntry,
        ttl: timedelta | None = None,
    ) -> None:
        """Set rate limit entry with optional TTL."""
        self._entries[key] = entry
        if ttl:
            self._expirations[key] = datetime.now(UTC) + ttl
        elif key in self._expirations:
            del self._expirations[key]

    async def lock(self, key: str, until: datetime) -> bool:
        """Lock `key` until `until`, unless it is locked already."""
        now = datetime.now(UTC)
        entry = await self.get(key)
        if entry is not None and entry.locked_until and entry.locked_until > now:
            return False
        locked = replace(entry or RateLimitEntry(), locked_until=until)
        await self.set(key, locked, ttl=until - now)
        return True

    async def increment(self, key: str) -> RateLimitEntry:
        """Increment attempt count and return updated entry."""
        now = datetime.now(UTC)
        entry = self._entries.get(key)

        if entry is None:
            entry = RateLimitEntry(
                attempts=1,
                first_attempt_at=now,
                last_attempt_at=now,
            )
        else:
            entry = RateLimitEntry(
                attempts=entry.attempts + 1,
                first_attempt_at=entry.first_attempt_at or now,
                last_attempt_at=now,
                locked_until=entry.locked_until,
            )

        self._entries[key] = entry
        # Keys can be attacker-chosen: nothing stays forever.
        self._expirations.setdefault(key, now + MAX_IDLE)
        return entry

    async def forget(self, key: str, before: datetime) -> None:
        """Forget the entry if nothing in it is at or after `before`; it
        keeps no time per attempt, so it can't forget some only."""
        entry = self._entries.get(key)
        if entry is None:
            return
        last = entry.last_attempt_at
        if (last is None or last < before) and (
            entry.locked_until is None or entry.locked_until <= before
        ):
            await self.delete(key)

    async def delete(self, key: str) -> None:
        """Delete rate limit entry."""
        self._entries.pop(key, None)
        self._expirations.pop(key, None)

    def _cleanup_expired(self) -> None:
        """Remove expired entries."""
        now = datetime.now(UTC)
        expired_keys = [
            key for key, exp_time in self._expirations.items() if exp_time <= now
        ]
        for key in expired_keys:
            self._entries.pop(key, None)
            self._expirations.pop(key, None)


__all__ = [
    "InMemoryRateLimitStore",
    "RateLimitEntry",
    "RateLimitStore",
]
