"""SQLAlchemy repositories for security models."""

from __future__ import annotations

import json
import typing
import uuid
from datetime import UTC, datetime, timedelta

from sqlalchemy import delete, exists, func, select, update
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession

from neozen.core.audit.types import AuditLogEntry
from neozen.core.security.rate_limit_store import MAX_IDLE, RateLimitEntry
from neozen.core.utils import ensure_utc
from neozen.storage.sqlalchemy.repositories import NeoZenRepository
from neozen.storage.sqlalchemy.security_models import (
    AccountLockout,
    AuditLog,
    EmailOTPCode,
    LoginAttempt,
    MagicLinkToken,
    PasswordResetToken,
    RateLimitLock,
)

if typing.TYPE_CHECKING:
    from sqlalchemy import ColumnElement
    from sqlalchemy.engine import CursorResult

    from neozen.core import factors, verification
    from neozen.core.email import ConsoleEmailSender, NotificationService
    from neozen.core.factors.email_otp import (
        EmailOTPCodeRepository as EmailOTPCodeRepositoryProtocol,
    )
    from neozen.core.groups import GroupService, InvitationConfig, InvitationService
    from neozen.core.recovery import password_reset
    from neozen.storage.sqlalchemy.models import (
        EmailChangeToken,
        EmailVerificationToken,
        Subject,
    )
    from neozen.storage.sqlalchemy.repositories import (
        EmailChangeTokenRepository,
        EmailVerificationTokenRepository,
        GroupMembershipRepository,
        GroupRepository,
        InvitationRepository,
        SubjectRepository,
    )
    from neozen.storage.sqlalchemy.superadmins import AnySession


class LoginAttemptRepository(NeoZenRepository[LoginAttempt]):
    """Repository for login attempts."""

    model_type = LoginAttempt


class AccountLockoutRepository(NeoZenRepository[AccountLockout]):
    """Repository for account lockouts."""

    model_type = AccountLockout


class AuditLogRepository(NeoZenRepository[AuditLog]):
    """Repository for audit logs."""

    model_type = AuditLog


class SQLAlchemyAuditRecorder:
    """An `AuditRecorder` on `audit_logs`, in the caller's session."""

    def __init__(self, session: AnySession) -> None:
        self.session = session

    async def record(self, entry: AuditLogEntry) -> None:
        """Add the entry's row; the caller commits."""
        self.session.add(
            AuditLog(
                id=entry.id,
                timestamp=entry.timestamp,
                event_type=entry.event_type,
                action=entry.action,
                outcome=entry.outcome,
                subject_id=entry.subject_id,
                actor_id=entry.actor_id,
                ip_address=entry.ip_address,
                user_agent=entry.user_agent,
                resource_type=entry.resource_type,
                resource_id=entry.resource_id,
                details=json.dumps(entry.details) if entry.details else None,
                request_id=entry.request_id,
            )
        )
        await self.session.flush()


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
            return await self._entry(session, key)

    async def _entry(self, session: AsyncSession, key: str) -> RateLimitEntry | None:
        """The key's attempts and lock, in one statement.

        Attempts made before a lock that ended don't count, even those
        written since: their request read the time before the lock ended (or
        the window, `forget`) and wrote after.
        """
        void = exists().where(
            RateLimitLock.key == key,
            RateLimitLock.locked_until <= datetime.now(UTC),
            LoginAttempt.timestamp < RateLimitLock.locked_until,
        )
        lock = select(RateLimitLock.locked_until).where(RateLimitLock.key == key)
        stmt = select(
            func.count(LoginAttempt.id).label("attempts"),
            func.min(LoginAttempt.timestamp).label("first_attempt"),
            func.max(LoginAttempt.timestamp).label("last_attempt"),
            lock.scalar_subquery().label("locked_until"),
        ).where(LoginAttempt.key == key, ~void)
        row = (await session.execute(stmt)).one()
        # A lock outlives its attempts: they may be purged first.
        locked_until = ensure_utc(row.locked_until) if row.locked_until else None
        if row.attempts == 0:
            return RateLimitEntry(locked_until=locked_until) if locked_until else None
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
                await session.commit()
                return
            await self._put_lock(session, key, entry.locked_until)

    async def increment(self, key: str) -> RateLimitEntry:
        """Increment attempt count; the entry has the key's lock."""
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
            # A lock that ended goes with the attempts it counted, as in
            # `InMemoryRateLimitStore`, whose entry expires with its lock:
            # left, they would lock again at the next failure. The lock
            # stays: attempts made before it ended may be written yet.
            ended = (
                RateLimitLock.key == LoginAttempt.key,
                RateLimitLock.locked_until < now,
            )
            await session.execute(
                delete(LoginAttempt).where(
                    exists().where(
                        *ended, LoginAttempt.timestamp < RateLimitLock.locked_until
                    )
                )
            )
            await session.execute(
                delete(RateLimitLock).where(RateLimitLock.locked_until < now - MAX_IDLE)
            )
            await session.commit()
            # Cleared meanwhile (`delete`): none.
            return await self._entry(session, key) or RateLimitEntry()

    async def lock(self, key: str, until: datetime) -> bool:
        """Lock `key` until `until`, unless it is locked already."""
        async with self._session_factory() as session:
            return await self._put_lock(
                session, key, until, RateLimitLock.locked_until <= datetime.now(UTC)
            )

    async def forget(self, key: str, before: datetime) -> None:
        """Forget the attempts made before `before`, and a lock that ended by
        then; see `RateLimitStore.forget`."""
        async with self._session_factory() as session:
            # A lock ended at `before` voids those written later (`_entry`).
            lock = select(RateLimitLock.locked_until).where(RateLimitLock.key == key)
            until = (await session.execute(lock)).scalar_one_or_none()
            if until is None or ensure_utc(until) < before:
                await self._put_lock(
                    session, key, before, RateLimitLock.locked_until < before
                )
            await session.execute(
                delete(LoginAttempt).where(
                    LoginAttempt.key == key, LoginAttempt.timestamp < before
                )
            )
            await session.commit()

    async def _put_lock(
        self,
        session: AsyncSession,
        key: str,
        until: datetime,
        *where: ColumnElement[bool],
    ) -> bool:
        """Insert the key's lock, else update it if `where`; whether done.

        Of two requests locking one key at once, the second insert waits for
        the first, fails, and updates. (Updating first deadlocks on MariaDB:
        its gap locks.)
        """
        session.add(RateLimitLock(key=key, locked_until=until))
        try:
            await session.commit()
        except IntegrityError:
            await session.rollback()
        else:
            return True
        result = await session.execute(
            update(RateLimitLock)
            .where(RateLimitLock.key == key, *where)
            .values(locked_until=until)
        )
        await session.commit()
        return typing.cast("CursorResult[typing.Any]", result).rowcount == 1

    async def delete(self, key: str) -> None:
        """Delete rate limit entry."""
        async with self._session_factory() as session:
            await session.execute(delete(LoginAttempt).where(LoginAttempt.key == key))
            await session.execute(delete(RateLimitLock).where(RateLimitLock.key == key))
            await session.commit()


# =============================================================================
# Single-use secrets: password reset and magic link tokens, email OTP codes
# =============================================================================


class _SingleUseRepository[Secret: (PasswordResetToken, MagicLinkToken, EmailOTPCode)]:
    """SQL store for single-use secrets, each call in its own session.

    A subclass names the secret's model and its `NeoZenRepository`.
    """

    _model: type[Secret]
    _repository: type[NeoZenRepository[Secret]]

    def __init__(self, session_factory: typing.Callable[[], AsyncSession]) -> None:
        """Initialize with session factory."""
        self._session_factory = session_factory

    async def create(self, **kwargs: typing.Any) -> Secret:
        """Create a new one."""
        async with self._session_factory() as session:
            secret = self._model(id=str(uuid.uuid4()), **kwargs)
            session.add(secret)
            await session.commit()
            await session.refresh(secret)
            return secret

    async def _claim_used(self, secret_id: str, used_at: datetime) -> bool:
        """Mark it used; False if it already was, or has expired since the
        caller checked (at `used_at`, before its other awaits)."""
        async with self._session_factory() as session:
            secret = await session.get(self._model, secret_id)
            if secret is None or ensure_utc(secret.expires_at) <= datetime.now(UTC):
                return False
            claimed = await self._repository(session=session).claim(
                secret, "used_at", used_at
            )
            await session.commit()
            return claimed

    async def count_pending(self, subject_id: str, since: datetime) -> int:
        """The subject's unused ones created since `since`, expired or not.

        Expired ones count: the limit is on what was sent, and otherwise
        each expiry would make room for another email, or more guesses.
        """
        async with self._session_factory() as session:
            stmt = select(func.count(self._model.id)).where(
                self._model.subject_id == subject_id,
                self._model.created_at >= since,
                self._model.used_at.is_(None),
            )
            return await session.scalar(stmt) or 0

    async def invalidate_all(self, subject_id: str) -> int:
        """Mark all of the subject's unused ones used."""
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


class _SingleUseTokenRepository[Token: (PasswordResetToken, MagicLinkToken)](
    _SingleUseRepository[Token]
):
    """Tokens sent in a link, found again by their hash."""

    async def mark_used(self, token_id: str, used_at: datetime) -> bool:
        """Mark token as used; False if it already was, or expired."""
        return await self._claim_used(token_id, used_at)

    async def get_by_hash(self, token_hash: str) -> Token | None:
        """Get token by hash."""
        async with self._session_factory() as session:
            stmt = select(self._model).where(self._model.token_hash == token_hash)
            result = await session.execute(stmt)
            return result.scalar_one_or_none()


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


class EmailOTPCodeRepository(NeoZenRepository[EmailOTPCode]):
    """Repository for EmailOTPCode model."""

    model_type = EmailOTPCode


class SQLAlchemyEmailOTPCodeRepository(_SingleUseRepository[EmailOTPCode]):
    """SQLAlchemy-backed email OTP code repository.

    Implements the EmailOTPCodeRepository protocol.
    """

    _model = EmailOTPCode
    _repository = EmailOTPCodeRepository

    async def mark_used(self, code_id: str, used_at: datetime) -> bool:
        """Mark code as used; False if it already was, or expired."""
        return await self._claim_used(code_id, used_at)

    async def get_latest_pending(
        self, subject_id: str, now: datetime
    ) -> EmailOTPCode | None:
        """The subject's newest unused, unexpired code."""
        async with self._session_factory() as session:
            stmt = (
                select(EmailOTPCode)
                .where(
                    EmailOTPCode.subject_id == subject_id,
                    EmailOTPCode.used_at.is_(None),
                    EmailOTPCode.expires_at > now,
                )
                .order_by(EmailOTPCode.created_at.desc())
                .limit(1)
            )
            return (await session.execute(stmt)).scalar_one_or_none()

    async def arm(self, code_id: str) -> bool:
        """Let the code be guessed, if it is still unused."""
        async with self._session_factory() as session:
            result = await session.execute(
                update(EmailOTPCode)
                .where(EmailOTPCode.id == code_id, EmailOTPCode.used_at.is_(None))
                .values(attempts=0)
            )
            await session.commit()
            return typing.cast("CursorResult[typing.Any]", result).rowcount == 1

    async def increment_attempts(self, code_id: str) -> int:
        """Count one guess in the database, not in Python: none is lost."""
        async with self._session_factory() as session:
            await session.execute(
                update(EmailOTPCode)
                .where(EmailOTPCode.id == code_id)
                .values(attempts=EmailOTPCode.attempts + 1)
            )
            # Read in the same transaction, which holds the row's lock.
            attempts = await session.scalar(
                select(EmailOTPCode.attempts).where(EmailOTPCode.id == code_id)
            )
            await session.commit()
            return attempts or 0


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
        otp_codes: EmailOTPCodeRepositoryProtocol = SQLAlchemyEmailOTPCodeRepository(
            session_factory
        )
        verification.EmailVerificationService[EmailVerificationToken](
            EmailVerificationTokenRepository(session=session), "key"
        )
        verification.EmailChangeService[EmailChangeToken, Subject](
            EmailChangeTokenRepository(session=session),
            SubjectRepository(session=session),
            "key",
            email_sender=NotificationService(ConsoleEmailSender()),
        )
        GroupService(
            GroupRepository(session=session), GroupMembershipRepository(session=session)
        )
        InvitationService(
            InvitationConfig(), InvitationRepository(session=session), "key"
        )
        del reset, magic_link, otp_codes


__all__ = [
    "AccountLockoutRepository",
    "AuditLogRepository",
    "EmailOTPCodeRepository",
    "LoginAttemptRepository",
    "MagicLinkTokenRepository",
    "PasswordResetTokenRepository",
    "SQLAlchemyAuditRecorder",
    "SQLAlchemyEmailOTPCodeRepository",
    "SQLAlchemyMagicLinkTokenRepository",
    "SQLAlchemyPasswordResetTokenRepository",
    "SQLAlchemyRateLimitStore",
]
