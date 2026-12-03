"""Account recovery service for NeoZen.

Provides unified account recovery functionality with multiple recovery methods.
"""

from __future__ import annotations

import hmac
import secrets
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any, Literal, Protocol

from neozen.core.api_tokens.models import ApiTokenRevoker
from neozen.core.crypto import generate_token_hash_pair, get_token_hash
from neozen.core.recovery.password_reset import (
    OAuthTokenRevoker,
    PasswordChanger,
    PasswordValidator,
    RecoverableSubject,
    SessionRevoker,
    SubjectLookup as EmailSubjectLookup,
    default_password_validator,
    remember_password,
)
from neozen.core.recovery.types import RecoveryMethod, RecoveryOption
from neozen.core.utils import ensure_utc


class RecoveryKeyModel(Protocol):
    """Protocol for recovery key storage model."""

    id: str
    subject_id: str
    key_hash: str
    created_at: datetime
    used_at: datetime | None


class RecoverySessionModel(Protocol):
    """Protocol for recovery session storage model."""

    id: str
    subject_id: str
    method: str
    created_at: datetime
    expires_at: datetime
    verified_at: datetime | None
    code_tried_at: datetime | None  # an emailed or backup code gets one try
    completed_at: datetime | None
    ip_address: str | None


class RecoveryKeyRepository(Protocol):
    """Repository protocol for recovery keys."""

    async def create(self, **kwargs: Any) -> RecoveryKeyModel:
        """Create a new recovery key."""
        ...

    async def get_by_hash(self, key_hash: str) -> RecoveryKeyModel | None:
        """Get recovery key by hash."""
        ...

    async def mark_used(self, key_id: str, used_at: datetime) -> bool:
        """Mark recovery key as used; False if it already was."""
        ...

    async def get_for_subject(self, subject_id: str) -> RecoveryKeyModel | None:
        """Get active recovery key for subject."""
        ...

    async def delete_for_subject(self, subject_id: str) -> int:
        """Delete all recovery keys for subject."""
        ...


class RecoverySessionRepository(Protocol):
    """Repository protocol for recovery sessions."""

    async def create(self, **kwargs: Any) -> RecoverySessionModel:
        """Create a new recovery session."""
        ...

    async def get_by_id(self, session_id: str) -> RecoverySessionModel | None:
        """Get recovery session by ID."""
        ...

    async def count_started(self, subject_id: str, since: datetime) -> int:
        """Count the subject's sessions created since `since`, in any state."""
        ...

    async def update(
        self,
        session_id: str,
        **kwargs: Any,
    ) -> None:
        """Update recovery session."""
        ...

    async def claim(
        self,
        session_id: str,
        field: Literal["code_tried_at", "completed_at"],
        at: datetime,
    ) -> bool:
        """Set ``field`` to ``at`` if it is still None; False if it was not.

        Decided in the database: of two concurrent calls, one gets True.
        """
        ...


class SubjectLookup(EmailSubjectLookup, Protocol):
    """Protocol for looking up subjects, by email or by ID."""

    async def get_by_id(self, subject_id: str) -> RecoverableSubject | None:
        """An active subject by ID; None if unknown or disabled."""
        ...


class BackupCodeChecker(Protocol):
    """Protocol for checking backup codes."""

    async def verify_backup_code(
        self,
        subject_id: str,
        code: str,
    ) -> bool:
        """Verify and consume a backup code."""
        ...


class EmailSender(Protocol):
    """Protocol for sending recovery emails."""

    async def send_recovery_email(
        self,
        email: str,
        session_id: str,
        code: str,
        expires_at: datetime,
    ) -> bool:
        """Send recovery email with verification code."""
        ...


# The methods whose codes are short enough to guess.
_ONE_GUESS = {RecoveryMethod.EMAIL, RecoveryMethod.BACKUP_CODES}


@dataclass(frozen=True)
class AccountRecoveryConfig:
    """Configuration for account recovery.

    Attributes:
        session_lifetime: How long recovery sessions are valid.
        email_code_length: Length of email verification codes.
        recovery_key_prefix: Prefix for generated recovery keys.
        max_requests: Recoveries a subject may start per `rate_limit_window`.
            A session allows one guess at an emailed or backup code, so
            this bounds the guesses, and the emails sent.
        rate_limit_window: The window `max_requests` counts in.
    """

    session_lifetime: timedelta = timedelta(hours=1)
    email_code_length: int = 6
    recovery_key_prefix: str = "nz_rk_"
    max_requests: int = 5
    rate_limit_window: timedelta = timedelta(hours=24)


@dataclass(frozen=True)
class RecoveryInitiation:
    """Result of initiating recovery."""

    session_id: str
    method: RecoveryMethod
    expires_at: datetime
    hint: str | None = None


@dataclass(frozen=True)
class RecoveryVerification:
    """Result of verifying recovery."""

    verified: bool
    session_id: str
    error: str | None = None


class AccountRecoveryService:
    """Unified account recovery service.

    Supports multiple recovery methods:
    - EMAIL: Send verification code to registered email
    - BACKUP_CODES: Use TOTP backup codes
    - RECOVERY_KEY: Use pre-generated recovery key

    Example:
        service = AccountRecoveryService(
            config=AccountRecoveryConfig(),
            subject_lookup=subject_lookup,
            session_repository=session_repo,
            recovery_key_repository=key_repo,
            password_changer=password_service,
            token_hash_key="secret",
            sessions=session_service,
            api_tokens=None,  # or ApiTokenServiceFactory(...), if it issues any
            oauth_tokens=None,  # or OAuthTokenRevokerFactory(...), for a provider
        )

        # Get available recovery options
        options = await service.get_recovery_options("user@example.com")

        # Initiate recovery
        initiation = await service.initiate_recovery(
            identifier="user@example.com",
            method=RecoveryMethod.EMAIL,
        )

        # Verify (if required)
        verification = await service.verify_recovery(
            session_id=initiation.session_id,
            code="123456",
        )

        # Complete recovery
        success = await service.complete_recovery(
            session_id=initiation.session_id,
            new_password="new_secure_password",
        )
    """

    def __init__(
        self,
        config: AccountRecoveryConfig,
        subject_lookup: SubjectLookup,
        session_repository: RecoverySessionRepository,
        recovery_key_repository: RecoveryKeyRepository,
        password_changer: PasswordChanger,
        token_hash_key: str,
        *,
        sessions: SessionRevoker,
        api_tokens: ApiTokenRevoker | None,
        oauth_tokens: OAuthTokenRevoker | None,
        password_validator: PasswordValidator | None = None,
        backup_code_checker: BackupCodeChecker | None = None,
        email_sender: EmailSender | None = None,
    ) -> None:
        """Initialize account recovery service.

        `sessions` revokes the subject's sessions once its password is
        changed, `api_tokens` its API tokens, and `oauth_tokens` its OAuth
        tokens: whoever held the account keeps no way in. Both are
        required, `None` where the host issues no such tokens.
        `password_validator` holds the new password to the app's rules,
        the default policy (`PasswordPolicy()`) when None.
        """
        self.config = config
        self.subject_lookup = subject_lookup
        self.session_repository = session_repository
        self.recovery_key_repository = recovery_key_repository
        self.password_changer = password_changer
        self.token_hash_key = token_hash_key
        self.sessions = sessions
        self.api_tokens = api_tokens
        self.oauth_tokens = oauth_tokens
        self.password_validator = password_validator or default_password_validator()
        self.backup_code_checker = backup_code_checker
        self.email_sender = email_sender

    def _email_code(self, session_id: str) -> str:
        """The code emailed for a recovery session.

        Derived from the session ID with the secret key, so it needs no
        storage: only the mailbox owner sees it.
        """
        message = f"recovery-email:{session_id}".encode()
        digest = hmac.new(self.token_hash_key.encode(), message, "sha256").digest()
        length = self.config.email_code_length
        return str(int.from_bytes(digest[:8]) % 10**length).zfill(length)

    def _mask_email(self, email: str) -> str:
        """Mask an email address for display."""
        parts = email.split("@")
        if len(parts) != 2:
            return "***"

        local = parts[0]
        domain = parts[1]

        if len(local) <= 2:
            masked_local = local[0] + "*"
        else:
            masked_local = local[0] + "*" * (len(local) - 2) + local[-1]

        return f"{masked_local}@{domain}"

    async def get_recovery_options(
        self,
        identifier: str,
    ) -> list[RecoveryOption]:
        """Get available recovery options for account.

        Args:
            identifier: Email address or username.

        Returns:
            List of available recovery options.
        """
        subject = await self.subject_lookup.get_by_email(identifier)
        if subject is None:
            # What an account without MFA gets: no enumeration.
            return [
                RecoveryOption(
                    method=RecoveryMethod.EMAIL,
                    identifier=self._mask_email(identifier.lower()),
                    available=True,
                )
            ]

        options: list[RecoveryOption] = []

        # Email recovery (always available if we have email)
        email = subject.email
        if email:
            options.append(
                RecoveryOption(
                    method=RecoveryMethod.EMAIL,
                    identifier=self._mask_email(email),
                    available=True,
                )
            )

        # Backup codes, if the subject's model has TOTP and it is on
        totp_enabled = getattr(subject, "totp_enabled", False)
        if totp_enabled and self.backup_code_checker:
            options.append(
                RecoveryOption(
                    method=RecoveryMethod.BACKUP_CODES,
                    identifier="Backup codes",
                    available=True,
                    hint="8-character codes from TOTP setup",
                )
            )

        # Recovery key (if one exists)
        recovery_key = await self.recovery_key_repository.get_for_subject(subject.id)
        if recovery_key and recovery_key.used_at is None:
            options.append(
                RecoveryOption(
                    method=RecoveryMethod.RECOVERY_KEY,
                    identifier="Recovery key",
                    available=True,
                    hint="Pre-generated recovery key",
                )
            )

        return options

    async def initiate_recovery(
        self,
        identifier: str,
        method: RecoveryMethod,
        *,
        ip_address: str | None = None,
    ) -> RecoveryInitiation:
        """Initiate account recovery.

        Args:
            identifier: Email address or username.
            method: Recovery method to use.
            ip_address: Client IP address.

        Returns:
            RecoveryInitiation with session details.
        """
        subject = await self.subject_lookup.get_by_email(identifier)
        if subject is not None:
            # A disabled account gets the answer an unknown one does
            # (`get_by_id` returns active subjects only).
            subject = await self.subject_lookup.get_by_id(subject.id)
        now = datetime.now(UTC)
        expires_at = now + self.config.session_lifetime
        # A session nobody can use, for an unknown or a limited account, that
        # reads like a real one.
        unusable = RecoveryInitiation(
            session_id=secrets.token_urlsafe(32),
            method=method,
            expires_at=expires_at,
            hint=self._hint(method, identifier.lower()),
        )
        if subject is None:
            return unusable

        session = await self.session_repository.create(
            subject_id=subject.id,
            method=method.value,
            created_at=now,
            expires_at=expires_at,
            verified_at=None,
            code_tried_at=None,
            completed_at=None,
            ip_address=ip_address,
        )
        # Counted once stored, so that requests at once count one another:
        # each session is a guess at a short code.
        since = now - self.config.rate_limit_window
        started = await self.session_repository.count_started(subject.id, since)
        if started > self.config.max_requests:
            await self.session_repository.claim(session.id, "code_tried_at", now)
            await self.session_repository.claim(session.id, "completed_at", now)
            return unusable

        email = subject.email
        if method == RecoveryMethod.EMAIL and email and self.email_sender:
            await self.email_sender.send_recovery_email(
                email=email,
                session_id=session.id,
                code=self._email_code(session.id),
                expires_at=expires_at,
            )

        return RecoveryInitiation(
            session_id=session.id,
            method=method,
            expires_at=expires_at,
            hint=self._hint(method, email),
        )

    def _hint(self, method: RecoveryMethod, email: str | None) -> str | None:
        """What the user is told to do next."""
        match method:
            case RecoveryMethod.EMAIL:
                return f"Code sent to {self._mask_email(email)}" if email else None
            case RecoveryMethod.BACKUP_CODES:
                return "Enter one of your backup codes"
            case RecoveryMethod.RECOVERY_KEY:
                return "Enter your recovery key"

    async def verify_recovery(
        self,
        session_id: str,
        code: str,
    ) -> RecoveryVerification:
        """Verify recovery attempt.

        Args:
            session_id: Recovery session ID.
            code: Verification code, backup code, or recovery key.

        Returns:
            RecoveryVerification indicating success or failure.
        """
        session = await self.session_repository.get_by_id(session_id)
        if session is None:
            return RecoveryVerification(
                verified=False,
                session_id=session_id,
                error="Invalid or expired recovery session",
            )

        # Check expiration
        now = datetime.now(UTC)
        if ensure_utc(session.expires_at) <= now:
            return RecoveryVerification(
                verified=False,
                session_id=session_id,
                error="Recovery session has expired",
            )

        # Check if already verified or completed
        if session.completed_at:
            return RecoveryVerification(
                verified=False,
                session_id=session_id,
                error="Recovery already completed",
            )

        verified = await self._check_code(session, code, now)
        if verified:
            await self.session_repository.update(session_id, verified_at=now)

        return RecoveryVerification(
            verified=verified,
            session_id=session_id,
            error=None if verified else "Verification failed",
        )

    async def _check_code(
        self, session: RecoverySessionModel, code: str, now: datetime
    ) -> bool:
        """Whether ``code`` proves the session's recovery method."""
        method = RecoveryMethod(session.method)
        # One guess per session at a short code, even for guesses sent at
        # once, and `max_requests` sessions: it can't be brute-forced.
        if method in _ONE_GUESS and not await self.session_repository.claim(
            session.id, "code_tried_at", now
        ):
            return False
        match method:
            case RecoveryMethod.EMAIL:
                expected = self._email_code(session.id)
                return hmac.compare_digest(code.encode(), expected.encode())
            case RecoveryMethod.BACKUP_CODES:
                if self.backup_code_checker is None:
                    return False
                return await self.backup_code_checker.verify_backup_code(
                    session.subject_id, code
                )
            case RecoveryMethod.RECOVERY_KEY:
                key_hash = get_token_hash(code, self.token_hash_key)
                key = await self.recovery_key_repository.get_by_hash(key_hash)
                if key is None or key.subject_id != session.subject_id:
                    return False
                return await self.recovery_key_repository.mark_used(key.id, now)

    async def complete_recovery(
        self,
        session_id: str,
        new_password: str,
    ) -> bool:
        """Complete recovery by setting new password.

        Args:
            session_id: Recovery session ID.
            new_password: The new password.

        Returns:
            True if recovery completed successfully. A session completes
            once, even if the password change then fails.

        Raises:
            PasswordPolicyViolation: If the new password breaks the rules;
                the session stays open for another try.
        """
        session = await self.session_repository.get_by_id(session_id)
        if session is None:
            return False

        # Check expiration
        now = datetime.now(UTC)
        if ensure_utc(session.expires_at) <= now:
            return False

        # Without this, anyone knowing an email could set its password.
        if session.verified_at is None:
            return False

        # Check if already completed
        if session.completed_at:
            return False

        await self.password_validator.validate(new_password, session.subject_id)

        # An account disabled since the recovery began.
        if await self.subject_lookup.get_by_id(session.subject_id) is None:
            return False

        # Claim the session first: of two concurrent requests, one gets through.
        if not await self.session_repository.claim(session_id, "completed_at", now):
            return False

        changed = await self.password_changer.change_password(
            session.subject_id,
            new_password,
        )

        if changed:
            await remember_password(
                self.password_validator, session.subject_id, new_password
            )
            await self.sessions.revoke_all_sessions(session.subject_id)
            if self.api_tokens is not None:
                await self.api_tokens.revoke_all(
                    session.subject_id, actor_id=session.subject_id
                )
            if self.oauth_tokens is not None:
                await self.oauth_tokens.revoke_all_oauth_tokens(session.subject_id)

        return changed

    async def generate_recovery_key(
        self,
        subject_id: str,
    ) -> str:
        """Generate a new recovery key for a subject.

        Invalidates any existing recovery keys.

        Args:
            subject_id: Subject ID.

        Returns:
            The plain-text recovery key (only shown once).
        """
        # Delete existing recovery keys
        await self.recovery_key_repository.delete_for_subject(subject_id)

        # Generate new key
        key, key_hash = generate_token_hash_pair(
            self.token_hash_key,
            prefix=self.config.recovery_key_prefix,
        )

        now = datetime.now(UTC)
        await self.recovery_key_repository.create(
            subject_id=subject_id,
            key_hash=key_hash,
            created_at=now,
            used_at=None,
        )

        return key


__all__ = [
    "AccountRecoveryConfig",
    "AccountRecoveryService",
    "BackupCodeChecker",
    "EmailSender",
    "PasswordChanger",
    "RecoveryInitiation",
    "RecoveryKeyModel",
    "RecoveryKeyRepository",
    "RecoverySessionModel",
    "RecoverySessionRepository",
    "RecoveryVerification",
    "SubjectLookup",
]
