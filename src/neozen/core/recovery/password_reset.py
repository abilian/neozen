"""Password reset service for NeoZen.

Provides secure password reset functionality with token-based verification.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any, Protocol

from anyio import to_thread

from neozen.core.api_tokens.models import ApiTokenRevoker
from neozen.core.crypto import generate_token_hash_pair, get_token_hash
from neozen.core.factors.password import subject_is_active
from neozen.core.factors.password_policy import (
    PasswordPolicy,
    PasswordPolicyValidator,
    PasswordPolicyViolation,
)
from neozen.core.single_use import TokenState, token_state


@dataclass(frozen=True)
class PasswordResetConfig:
    """Configuration for password reset.

    Attributes:
        token_lifetime: How long reset tokens are valid.
        max_pending_requests: Maximum pending reset requests per subject.
        rate_limit_window: Time window for rate limiting requests.
        token_prefix: Prefix for generated tokens.
    """

    token_lifetime: timedelta = timedelta(hours=1)
    max_pending_requests: int = 3
    rate_limit_window: timedelta = timedelta(hours=24)
    token_prefix: str = "nz_pr_"


@dataclass(frozen=True)
class PasswordResetResult:
    """Result of password reset request or completion.

    Attributes:
        success: Whether the operation succeeded.
        message: User-facing message.
        token_sent: Whether an email was sent (only for request).
        error_code: Error code if failed.
    """

    success: bool
    message: str
    token_sent: bool = False
    error_code: str | None = None


_UNKNOWN_TOKEN = PasswordResetResult(
    success=False,
    message="Invalid or expired reset link.",
    error_code="invalid_token",
)
_REFUSED_TOKEN = {
    TokenState.USED: PasswordResetResult(
        success=False,
        message="This reset link has already been used.",
        error_code="token_used",
    ),
    TokenState.EXPIRED: PasswordResetResult(
        success=False,
        message="This reset link has expired.",
        error_code="token_expired",
    ),
}


class PasswordResetToken(Protocol):
    """Base model for password reset tokens.

    Read-only, so a storage model whose columns are typed otherwise
    (SQLAlchemy's ``Mapped``) still matches.

    Attributes:
        id: Unique identifier.
        subject_id: Subject requesting reset.
        token_hash: HMAC-SHA256 hash of the token.
        created_at: When the token was created.
        expires_at: When the token expires.
        used_at: When the token was used (None if unused).
        ip_address: IP address of the requester.
    """

    @property
    def id(self) -> str: ...

    @property
    def subject_id(self) -> str: ...

    @property
    def token_hash(self) -> str: ...

    @property
    def created_at(self) -> datetime: ...

    @property
    def expires_at(self) -> datetime: ...

    @property
    def used_at(self) -> datetime | None: ...

    @property
    def ip_address(self) -> str | None: ...


class PasswordResetTokenRepository(Protocol):
    """Repository protocol for password reset tokens."""

    async def create(self, **kwargs: Any) -> PasswordResetToken:
        """Create a new reset token.

        With `email`, the address the link goes to: a token that keeps it as
        an `email` attribute is refused once the subject's address changed.
        """
        ...

    async def get_by_hash(self, token_hash: str) -> PasswordResetToken | None:
        """Get token by hash."""
        ...

    async def mark_used(self, token_id: str, used_at: datetime) -> bool:
        """Mark token as used; False if it already was.

        Decided in the database: of two concurrent calls, one gets True.
        """
        ...

    async def count_pending(
        self,
        subject_id: str,
        since: datetime,
    ) -> int:
        """Count the subject's unused tokens created since `since`.

        Expired ones too: otherwise each expiry makes room for another
        email, and the limit on requests is not one.
        """
        ...

    async def invalidate_all(self, subject_id: str) -> int:
        """Invalidate all pending tokens for subject."""
        ...


class RecoverableSubject(Protocol):
    """What recovery needs of a subject."""

    @property
    def id(self) -> Any: ...

    @property
    def email(self) -> str | None: ...


class SubjectLookup(Protocol):
    """Protocol for looking up subjects, by email or by ID."""

    async def get_by_email(self, email: str) -> RecoverableSubject | None:
        """Get subject by email address."""
        ...

    async def get_by_id(self, subject_id: str) -> RecoverableSubject | None:
        """Get subject by ID; None if unknown."""
        ...


class PasswordChanger(Protocol):
    """Protocol for changing passwords."""

    async def change_password(
        self,
        subject_id: str,
        new_password: str,
    ) -> bool:
        """Change password for subject."""
        ...


class PasswordValidator(Protocol):
    """The app's password rules: `PasswordPolicyValidator` is one."""

    async def validate(self, password: str, subject_id: str | None = None) -> None:
        """Raise `PasswordPolicyViolation` if `password` breaks the rules."""
        ...


class SessionRevoker(Protocol):
    """What a reset needs of sessions: `SessionService` is one."""

    async def revoke_all_sessions(self, subject_id: Any) -> int:
        """Revoke every session of a subject."""
        ...


class OAuthTokenRevoker(Protocol):
    """What a reset needs of OAuth tokens: `OAuthTokenRevokerFactory`, on the
    SQL storage, is one."""

    async def revoke_all_oauth_tokens(self, subject_id: Any) -> int:
        """Revoke every OAuth access and refresh token of a subject."""
        ...


def default_password_validator() -> PasswordPolicyValidator[Any]:
    """The rules a reset or recovery applies when the app gives none."""
    return PasswordPolicyValidator(PasswordPolicy())


async def remember_password(
    validator: PasswordValidator, subject_id: str, password: str
) -> None:
    """Add a new password to the validator's history, if it keeps one.

    Without it, the history the validator checks against stays empty.
    """
    if not isinstance(validator, PasswordPolicyValidator):
        return
    if validator.hasher is None or validator.policy.password_history_count <= 0:
        return
    hashed = await to_thread.run_sync(validator.hasher.hash, password)
    await validator.record_password(subject_id, hashed)


class EmailSender(Protocol):
    """Protocol for sending password reset emails."""

    async def send_reset_email(
        self,
        email: str,
        token: str,
        expires_at: datetime,
    ) -> bool:
        """Send password reset email."""
        ...


class PasswordResetService:
    """Service for password reset flow.

    Handles:
    - Reset request with token generation
    - Token validation
    - Password reset completion, which signs the subject out everywhere
    - Rate limiting of requests

    Example:
        service = PasswordResetService(
            config=PasswordResetConfig(),
            token_repository=token_repo,
            subject_lookup=subject_service,
            password_changer=password_factor,
            token_hash_key="secret",
            sessions=session_service,
            api_tokens=None,  # or ApiTokenServiceFactory(...), if it issues any
            oauth_tokens=None,  # or OAuthTokenRevokerFactory(...), for a provider
        )

        # Request reset (always returns success to prevent enumeration)
        result = await service.request_reset("user@example.com")

        # Validate token
        is_valid = await service.validate_token(token)

        # Reset password
        result = await service.reset_password(token, "new_password")
    """

    def __init__(
        self,
        config: PasswordResetConfig,
        token_repository: PasswordResetTokenRepository,
        subject_lookup: SubjectLookup,
        password_changer: PasswordChanger,
        token_hash_key: str,
        *,
        sessions: SessionRevoker,
        api_tokens: ApiTokenRevoker | None,
        oauth_tokens: OAuthTokenRevoker | None,
        password_validator: PasswordValidator | None = None,
        email_sender: EmailSender | None = None,
        active_attribute: str | None = "is_active",
    ) -> None:
        """Initialize password reset service.

        Args:
            config: Reset configuration.
            token_repository: Repository for reset tokens.
            subject_lookup: Service to look up subjects by email.
            password_changer: Service to change passwords.
            token_hash_key: Key for hashing tokens.
            sessions: Sessions to revoke once the password is reset.
            api_tokens: The API tokens to revoke then too: whoever held the
                old password may have made one. `None` if the host issues
                none, said rather than left out.
            oauth_tokens: The OAuth tokens to revoke then too: they may hold
                a client's refresh token. `None` if the host is no OAuth
                provider.
            password_validator: The rules a new password must meet,
                checked before the token is spent. The default policy
                (`PasswordPolicy()`) when None.
            email_sender: Optional email sender for reset emails.
            active_attribute: The subject's "account enabled" attribute, as
                for `PasswordFactor`: a disabled account gets no link, and
                the answer is the one an unknown address gets. `None` skips
                the check.
        """
        self.config = config
        self.token_repository = token_repository
        self.subject_lookup = subject_lookup
        self.password_changer = password_changer
        self.token_hash_key = token_hash_key
        self.sessions = sessions
        self.api_tokens = api_tokens
        self.oauth_tokens = oauth_tokens
        self.password_validator = password_validator or default_password_validator()
        self.active_attribute = active_attribute
        self.email_sender = email_sender

    async def request_reset(
        self,
        email: str,
        *,
        ip_address: str | None = None,
    ) -> PasswordResetResult:
        """Request password reset.

        Always returns success to prevent email enumeration.
        Only sends email if account exists and rate limit not exceeded.

        Args:
            email: Email address for reset.
            ip_address: Client IP address.

        Returns:
            PasswordResetResult (always success for security).
        """
        # Always return success to prevent enumeration
        success_result = PasswordResetResult(
            success=True,
            message="If an account exists with this email, a reset link has been sent.",
            token_sent=True,
        )

        # Look up subject
        subject = await self.subject_lookup.get_by_email(email)
        if subject is None or not subject_is_active(
            subject, self.active_attribute, "PasswordResetService"
        ):
            return success_result

        subject_id = subject.id

        now = datetime.now(UTC)
        token, token_hash = generate_token_hash_pair(
            self.token_hash_key,
            prefix=self.config.token_prefix,
        )
        expires_at = now + self.config.token_lifetime
        record = await self.token_repository.create(
            subject_id=subject_id,
            token_hash=token_hash,
            email=subject.email,
            created_at=now,
            expires_at=expires_at,
            used_at=None,
            ip_address=ip_address,
        )

        # Counted once stored, so that requests at once count one another.
        # Refused, it still answers success: nothing tells the limit.
        since = now - self.config.rate_limit_window
        pending = await self.token_repository.count_pending(subject_id, since)
        if pending > self.config.max_pending_requests:
            await self.token_repository.mark_used(record.id, now)  # never sent
            return success_result

        # To the stored address, not the one typed: a lookup that folds
        # case or Unicode would otherwise send it to a look-alike.
        if self.email_sender and subject.email:
            await self.email_sender.send_reset_email(subject.email, token, expires_at)

        return success_result

    async def validate_token(self, token: str) -> bool:
        """Validate a reset token.

        Args:
            token: The reset token to validate.

        Returns:
            True if token is valid and unused.
        """
        token_hash = get_token_hash(token, self.token_hash_key)
        token_record = await self.token_repository.get_by_hash(token_hash)
        if token_record is None:
            return False
        return token_state(token_record, datetime.now(UTC)) is TokenState.USABLE

    async def reset_password(
        self,
        token: str,
        new_password: str,
    ) -> PasswordResetResult:
        """Reset password using token.

        Args:
            token: The reset token.
            new_password: The new password.

        Returns:
            PasswordResetResult indicating success or failure.
        """
        token_hash = get_token_hash(token, self.token_hash_key)
        token_record = await self.token_repository.get_by_hash(token_hash)
        if token_record is None:
            return _UNKNOWN_TOKEN
        now = datetime.now(UTC)
        state = token_state(token_record, now)
        if state is not TokenState.USABLE:
            return _REFUSED_TOKEN[state]

        # An account disabled, or whose address changed (the old mailbox may
        # be someone else's now), since the link was sent: refused as an
        # unknown link, as the request was.
        subject = await self.subject_lookup.get_by_id(token_record.subject_id)
        if (
            subject is None
            or not subject_is_active(
                subject, self.active_attribute, "PasswordResetService"
            )
            or getattr(token_record, "email", None) not in {None, subject.email}
        ):
            return _UNKNOWN_TOKEN

        # Before the claim: a refused password must not spend the link.
        try:
            await self.password_validator.validate(
                new_password, token_record.subject_id
            )
        except PasswordPolicyViolation as e:
            return PasswordResetResult(
                success=False, message=str(e), error_code="weak_password"
            )

        # Claim the token first: of two concurrent requests, one gets through.
        if not await self.token_repository.mark_used(token_record.id, now):
            return _REFUSED_TOKEN[TokenState.USED]

        # Change password
        changed = await self.password_changer.change_password(
            token_record.subject_id,
            new_password,
        )

        if not changed:
            return PasswordResetResult(
                success=False,
                message="Failed to change password.",
                error_code="change_failed",
            )

        await remember_password(
            self.password_validator, token_record.subject_id, new_password
        )

        # Invalidate all other pending tokens for this subject
        await self.token_repository.invalidate_all(token_record.subject_id)

        # Whoever held the old password may hold a session or a token too.
        await self.sessions.revoke_all_sessions(token_record.subject_id)
        if self.api_tokens is not None:
            await self.api_tokens.revoke_all(
                token_record.subject_id, actor_id=token_record.subject_id
            )
        if self.oauth_tokens is not None:
            await self.oauth_tokens.revoke_all_oauth_tokens(token_record.subject_id)

        return PasswordResetResult(
            success=True,
            message="Your password has been reset successfully.",
        )

    async def get_token_subject_id(self, token: str) -> str | None:
        """Get the subject ID associated with a token.

        Useful for displaying user info on reset page.

        Args:
            token: The reset token.

        Returns:
            Subject ID if token is valid, None otherwise.
        """
        if not await self.validate_token(token):
            return None

        token_hash = get_token_hash(token, self.token_hash_key)
        token_record = await self.token_repository.get_by_hash(token_hash)

        return token_record.subject_id if token_record else None


__all__ = [
    "EmailSender",
    "OAuthTokenRevoker",
    "PasswordChanger",
    "PasswordResetConfig",
    "PasswordResetResult",
    "PasswordResetService",
    "PasswordResetToken",
    "PasswordResetTokenRepository",
    "PasswordValidator",
    "RecoverableSubject",
    "SessionRevoker",
    "SubjectLookup",
]
