"""Session service for NeoZen."""

from __future__ import annotations

import typing
from datetime import UTC, datetime, timedelta

from neozen.core.crypto import generate_token_hash_pair, get_token_hash
from neozen.core.repository import DoesNotExist, RepositoryProtocol
from neozen.core.session.models import SessionModel
from neozen.core.utils import ensure_utc

DEFAULT_SESSION_LIFETIME = timedelta(days=7)
DEFAULT_SESSION_TOKEN_PREFIX = "nz_session_"


class SessionError(Exception):
    """Base exception for session errors."""

    message: str

    def __init__(self, message: str) -> None:
        self.message = message
        super().__init__(message)


class SessionNotFoundError(SessionError):
    """Raised when session is not found."""

    def __init__(self) -> None:
        super().__init__("Session not found or invalid.")


class SessionExpiredError(SessionError):
    """Raised when session has expired."""

    def __init__(self) -> None:
        super().__init__("Session has expired.")


class SessionRevokedError(SessionError):
    """Raised when session has been revoked."""

    def __init__(self) -> None:
        super().__init__("Session has been revoked.")


class SessionService[S: SessionModel]:
    """Service for managing user sessions.

    This service handles:
    - Creating new sessions with secure tokens
    - Validating session tokens
    - Revoking sessions (single or all for a subject)
    - Listing active sessions
    - Expiry: a fixed lifetime, or an inactivity window inside it

    Expiry. Without a sliding window, a session lasts
    ``lifetime`` from sign-in, whatever its use. With one,
    it expires after ``inactivity_timeout`` without use: it starts with
    that much, and each validation extends it to that much from now, never
    beyond ``lifetime`` after sign-in, the absolute maximum.

    Session tokens use the same secure generation as other NeoZen tokens:
    - CRC32 checksum for quick validation
    - HMAC-SHA256 hash stored in database
    - Configurable prefix (default: nz_session_)

    Example:
        service = SessionService(storage=session_storage, hash_key="secret-key")

        # Create session
        token = await service.create_session(
            subject_id="user_123",
            ip_address="127.0.0.1",
            user_agent="Mozilla/5.0...",
        )

        # Validate session
        session = await service.validate_session(token)

        # Revoke session
        await service.revoke_session(session.token_hash)

    """

    def __init__(
        self,
        storage: RepositoryProtocol[S],
        hash_key: str,
        *,
        token_prefix: str = DEFAULT_SESSION_TOKEN_PREFIX,
        lifetime: timedelta = DEFAULT_SESSION_LIFETIME,
        inactivity_timeout: timedelta | None = None,
        max_sessions_per_subject: int | None = None,
    ) -> None:
        """Initialize the session service.

        Args:
            storage: Storage backend for sessions.
            hash_key: Secret key for HMAC hashing.
            token_prefix: Prefix for session tokens (default: "nz_session_").
            lifetime: The longest a session lasts after sign-in
                (default: 7 days).
            inactivity_timeout: The inactivity timeout: a
                session unused this long expires. None (the default) for
                none: the session lasts its whole lifetime.
            max_sessions_per_subject: Maximum active sessions per subject.
                Creating one more revokes the oldest.
                Set to None for unlimited.

        """
        self.storage = storage
        self.hash_key = hash_key
        self.token_prefix = token_prefix
        self.lifetime = lifetime
        self.inactivity_timeout = inactivity_timeout
        self.max_sessions_per_subject = max_sessions_per_subject

    async def create_session(
        self,
        subject_id: typing.Any,
        *,
        ip_address: str | None = None,
        user_agent: str | None = None,
        password_stamp: str | None = None,
    ) -> str:
        """Create a new session for a subject.

        Args:
            subject_id: The ID of the subject to create session for.
            ip_address: Client IP address (optional).
            user_agent: Client user agent (optional).
            password_stamp: The stamp of the password the sign-in checked
                (`subject_stamp`), kept in the session (optional).

        Returns:
            The plaintext session token to send to the client.

        """
        now = datetime.now(UTC)
        expires_at = now + min(self.lifetime, self.inactivity_timeout or self.lifetime)

        if self.max_sessions_per_subject is not None:
            # Make room for the new session by ending the oldest ones.
            active = sorted(
                await self.list_sessions(subject_id), key=lambda s: s.created_at
            )
            excess = len(active) - self.max_sessions_per_subject + 1
            for old in active[: max(excess, 0)]:
                await self.storage.update_obj(old, revoked_at=now)

        # Generate token
        token, token_hash = generate_token_hash_pair(
            self.hash_key, prefix=self.token_prefix
        )

        # Without a stamp, a session model without the column takes it.
        stamp = {} if password_stamp is None else {"password_stamp": password_stamp}
        await self.storage.create(
            token_hash=token_hash,
            subject_id=subject_id,
            ip_address=ip_address,
            user_agent=user_agent,
            created_at=now,
            expires_at=expires_at,
            last_activity_at=now,
            revoked_at=None,
            **stamp,
        )

        return token

    async def validate_session(
        self,
        token: str,
        *,
        update_activity: bool = True,
    ) -> S:
        """Validate a session token.

        Args:
            token: The plaintext session token.
            update_activity: Whether to update last_activity_at and
                extend expiration via sliding window.

        Returns:
            The session record if valid.

        Raises:
            SessionNotFoundError: If session not found.
            SessionExpiredError: If session has expired.
            SessionRevokedError: If session has been revoked.

        """
        token_hash = get_token_hash(token, key=self.hash_key)

        try:
            session = await self.storage.get_one_by(token_hash=token_hash)
        except DoesNotExist as e:
            raise SessionNotFoundError from e

        # Check if revoked
        if session.revoked_at is not None:
            raise SessionRevokedError

        # Check expiration
        now = datetime.now(UTC)
        expires_at = ensure_utc(session.expires_at)
        if expires_at < now:
            raise SessionExpiredError

        # Update activity and extend expiration if enabled
        if update_activity:
            updates: dict[str, typing.Any] = {"last_activity_at": now}

            if self.inactivity_timeout:
                new_expires = now + self.inactivity_timeout
                # Don't extend beyond original max lifetime
                max_expires = ensure_utc(session.created_at) + self.lifetime
                # Only ever extend: this session may have longer left already.
                updates["expires_at"] = max(expires_at, min(new_expires, max_expires))

            await self.storage.update_obj(session, **updates)

        return session

    async def stamp_session(self, token_hash: str, password_stamp: str) -> None:
        """Let a session stand for a new password: its owner's, who just
        changed it from that session.

        Raises:
            SessionNotFoundError: If session not found.
        """
        try:
            session = await self.storage.get_one_by(token_hash=token_hash)
        except DoesNotExist as e:
            raise SessionNotFoundError from e
        await self.storage.update_obj(session, password_stamp=password_stamp)

    async def revoke_session(self, token_hash: str) -> None:
        """Revoke a specific session.

        Args:
            token_hash: The hash of the session token to revoke.

        Raises:
            SessionNotFoundError: If session not found.

        """
        try:
            session = await self.storage.get_one_by(token_hash=token_hash)
        except DoesNotExist as e:
            raise SessionNotFoundError from e

        now = datetime.now(UTC)
        await self.storage.update_obj(session, revoked_at=now)

    async def revoke_session_by_token(self, token: str) -> None:
        """Revoke a session by its plaintext token.

        Args:
            token: The plaintext session token to revoke.

        Raises:
            SessionNotFoundError: If session not found.

        """
        token_hash = get_token_hash(token, key=self.hash_key)
        await self.revoke_session(token_hash)

    async def revoke_all_sessions(
        self,
        subject_id: typing.Any,
        *,
        except_token_hash: str | None = None,
    ) -> int:
        """Revoke all sessions for a subject.

        Args:
            subject_id: The ID of the subject.
            except_token_hash: Optional token hash to exclude (keep current session).

        Returns:
            Number of sessions revoked.

        """
        now = datetime.now(UTC)
        sessions = await self.storage.get_many_by(
            subject_id=subject_id, revoked_at=None
        )
        revoked = [s for s in sessions if s.token_hash != except_token_hash]
        for session in revoked:
            await self.storage.update_obj(session, revoked_at=now)
        return len(revoked)

    async def list_sessions(
        self,
        subject_id: typing.Any,
        *,
        include_expired: bool = False,
        include_revoked: bool = False,
    ) -> list[S]:
        """List all sessions for a subject.

        Args:
            subject_id: The ID of the subject.
            include_expired: Include expired sessions.
            include_revoked: Include revoked sessions.

        Returns:
            List of session records.

        """
        now = datetime.now(UTC)
        sessions = await self.storage.get_many_by(subject_id=subject_id)

        result = []
        for s in sessions:
            if not include_revoked and s.revoked_at is not None:
                continue
            if not include_expired and ensure_utc(s.expires_at) <= now:
                continue
            result.append(s)

        return result


__all__ = [
    "DEFAULT_SESSION_LIFETIME",
    "DEFAULT_SESSION_TOKEN_PREFIX",
    "SessionError",
    "SessionExpiredError",
    "SessionNotFoundError",
    "SessionRevokedError",
    "SessionService",
]
