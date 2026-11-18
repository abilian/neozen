"""SQLAlchemy repositories for security models."""

from __future__ import annotations

import typing
import uuid
from datetime import UTC, datetime, timedelta

from sqlalchemy import delete, func, select, update
from sqlalchemy.ext.asyncio import AsyncSession

from neozen.core.security.rate_limit_store import MAX_IDLE, RateLimitEntry
from neozen.core.utils import ensure_utc
from neozen.storage.sqlalchemy.repositories import NeoZenRepository
from neozen.storage.sqlalchemy.security_models import (
    AccountLockout,
    AuditLog,
    LoginAttempt,
    MagicLinkToken,
    PasswordResetToken,
    RateLimitLock,
)

if typing.TYPE_CHECKING:
    from sqlalchemy.engine import CursorResult

    from neozen.core import factors, verification
    from neozen.core.recovery import password_reset
    from neozen.storage.sqlalchemy.models import EmailVerificationToken
    from neozen.storage.sqlalchemy.repositories import (
        EmailVerificationTokenRepository,
    )


class LoginAttemptRepository(NeoZenRepository[LoginAttempt]):
    """Repository for login attempts."""

    model_type = LoginAttempt


class AccountLockoutRepository(NeoZenRepository[AccountLockout]):
    """Repository for account lockouts."""

    model_type = AccountLockout


class AuditLogRepository(NeoZenRepository[AuditLog]):
    """Repository for audit logs."""

    model_type = AuditLog


class PasswordResetTokenRepository(NeoZenRepository[PasswordResetToken]):
    """Repository for password reset tokens."""

    model_type = PasswordResetToken


class MagicLinkTokenRepository(NeoZenRepository[MagicLinkToken]):
    """Repository for magic link tokens."""

    model_type = MagicLinkToken


# =============================================================================
# Rate Limit Store (SQLAlchemy Implementation)
# =============================================================================


class SQLAlchemyRateLimitStore:
    """SQLAlchemy-backed rate limit store.

    Uses the LoginAttempt model to track rate limiting data.
    """

    def __init__(self, session_factory: typing.Callable[[], AsyncSession]) -> None:
        """Initialize with session factory."""
        self._session_factory = session_factory

    async def get(self, key: str) -> RateLimitEntry | None:
        """Get rate limit entry for key."""
        async with self._session_factory() as session:
            # Get the count of attempts for this key
            stmt = select(
                func.count(LoginAttempt.id).label("attempts"),
                func.min(LoginAttempt.timestamp).label("first_attempt"),
                func.max(LoginAttempt.timestamp).label("last_attempt"),
            ).where(LoginAttempt.key == key)

            row = (await session.execute(stmt)).one()
            # A lock outlives its attempts: they may be purged first.
            lock = await session.get(RateLimitLock, key)
            locked_until = ensure_utc(lock.locked_until) if lock else None
            if row.attempts == 0:
                return RateLimitEntry(locked_until=locked_until) if lock else None

            return RateLimitEntry(
                attempts=row.attempts,
                first_attempt_at=ensure_utc(row.first_attempt),
                last_attempt_at=ensure_utc(row.last_attempt),
                locked_until=locked_until,
            )

    async def set(
        self,
        key: str,
        entry: RateLimitEntry,
        ttl: timedelta | None = None,
    ) -> None:
        """Record the entry's lock; attempts are rows kept by `increment`.

        ``ttl`` is not needed: the lock ends at ``entry.locked_until``.
        """
        async with self._session_factory() as session:
            if entry.locked_until is None:
                await session.execute(
                    delete(RateLimitLock).where(RateLimitLock.key == key)
                )
            else:
                await session.merge(
                    RateLimitLock(key=key, locked_until=entry.locked_until)
                )
            await session.commit()

    async def increment(self, key: str) -> RateLimitEntry:
        """Increment attempt count."""
        async with self._session_factory() as session:
            now = datetime.now(UTC)
            attempt = LoginAttempt(
                key=key,
                success=False,
                timestamp=now,
            )
            session.add(attempt)
            # Nothing else deletes the attempts on a key nobody tries again.
            await session.execute(
                delete(LoginAttempt).where(LoginAttempt.timestamp < now - MAX_IDLE)
            )
            await session.execute(
                delete(RateLimitLock).where(RateLimitLock.locked_until < now)
            )
            await session.commit()

            # Get updated count
            stmt = select(
                func.count(LoginAttempt.id).label("attempts"),
                func.min(LoginAttempt.timestamp).label("first_attempt"),
                func.max(LoginAttempt.timestamp).label("last_attempt"),
            ).where(LoginAttempt.key == key)

            result = await session.execute(stmt)
            row = result.one()

            return RateLimitEntry(
                attempts=row.attempts,
                first_attempt_at=ensure_utc(row.first_attempt),
                last_attempt_at=ensure_utc(row.last_attempt),
            )

    async def delete(self, key: str) -> None:
        """Delete rate limit entry."""
        async with self._session_factory() as session:
            await session.execute(delete(LoginAttempt).where(LoginAttempt.key == key))
            await session.execute(delete(RateLimitLock).where(RateLimitLock.key == key))
            await session.commit()


# =============================================================================
# Single-use token repositories (password reset, magic link)
# =============================================================================


class _SingleUseTokenRepository[Token: (PasswordResetToken, MagicLinkToken)]:
    """SQL store for single-use tokens, each in its own session.

    A subclass names the token's model and its `NeoZenRepository`.
    """

    _model: type[Token]
    _repository: type[NeoZenRepository[Token]]

    def __init__(self, session_factory: typing.Callable[[], AsyncSession]) -> None:
        """Initialize with session factory."""
        self._session_factory = session_factory

    async def create(self, **kwargs: typing.Any) -> Token:
        """Create a new token."""
        async with self._session_factory() as session:
            token = self._model(id=str(uuid.uuid4()), **kwargs)
            session.add(token)
            await session.commit()
            await session.refresh(token)
            return token

    async def get_by_hash(self, token_hash: str) -> Token | None:
        """Get token by hash."""
        async with self._session_factory() as session:
            stmt = select(self._model).where(self._model.token_hash == token_hash)
            result = await session.execute(stmt)
            return result.scalar_one_or_none()

    async def mark_used(self, token_id: str, used_at: datetime) -> bool:
        """Mark token as used; False if it already was."""
        async with self._session_factory() as session:
            token = await session.get(self._model, token_id)
            claimed = token is not None and await self._repository(
                session=session
            ).claim(token, "used_at", used_at)
            await session.commit()
            return claimed

    async def count_pending(
        self,
        subject_id: str,
        since: datetime,
    ) -> int:
        """Count pending (unused, unexpired) tokens for subject since time."""
        async with self._session_factory() as session:
            now = datetime.now(UTC)
            stmt = select(func.count(self._model.id)).where(
                self._model.subject_id == subject_id,
                self._model.created_at >= since,
                self._model.used_at.is_(None),
                self._model.expires_at > now,
            )
            result = await session.execute(stmt)
            return result.scalar() or 0

    async def invalidate_all(self, subject_id: str) -> int:
        """Invalidate all pending tokens for subject."""
        async with self._session_factory() as session:
            stmt = (
                update(self._model)
                .where(
                    self._model.subject_id == subject_id,
                    self._model.used_at.is_(None),
                )
                .values(used_at=datetime.now(UTC))
            )
            result = typing.cast(
                "CursorResult[typing.Any]", await session.execute(stmt)
            )
            await session.commit()
            return result.rowcount


class SQLAlchemyPasswordResetTokenRepository(
    _SingleUseTokenRepository[PasswordResetToken]
):
    """SQLAlchemy-backed password reset token repository.

    Implements the PasswordResetTokenRepository protocol.
    """

    _model = PasswordResetToken
    _repository = PasswordResetTokenRepository


class SQLAlchemyMagicLinkTokenRepository(_SingleUseTokenRepository[MagicLinkToken]):
    """SQLAlchemy-backed magic link token repository.

    Implements the MagicLinkTokenRepository protocol.
    """

    _model = MagicLinkToken
    _repository = MagicLinkTokenRepository


if typing.TYPE_CHECKING:

    def _stores_satisfy_the_core(
        session_factory: typing.Callable[[], AsyncSession], session: AsyncSession
    ) -> None:
        """The SQL stores, as the core services take them: never called.

        Applications wire the core services to these stores, which NeoZen's
        own code doesn't; the type checkers check the wiring here.
        """
        reset: password_reset.PasswordResetTokenRepository = (
            SQLAlchemyPasswordResetTokenRepository(session_factory)
        )
        magic_link: factors.MagicLinkTokenRepository = (
            SQLAlchemyMagicLinkTokenRepository(session_factory)
        )
        verification.EmailVerificationService[EmailVerificationToken](
            EmailVerificationTokenRepository(session=session), "key"
        )
        del reset, magic_link


__all__ = [
    "AccountLockoutRepository",
    "AuditLogRepository",
    "LoginAttemptRepository",
    "MagicLinkTokenRepository",
    "PasswordResetTokenRepository",
    "SQLAlchemyMagicLinkTokenRepository",
    "SQLAlchemyPasswordResetTokenRepository",
    "SQLAlchemyRateLimitStore",
]
