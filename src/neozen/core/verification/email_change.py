"""Changing a subject's email address, confirmed from the new one."""

from __future__ import annotations

import typing
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta

from neozen.core.repository import ClaimingRepositoryProtocol, RepositoryProtocol
from neozen.core.utils import ensure_utc
from neozen.core.verification.email import (
    EmailVerificationError,
    EmailVerificationService,
    EmailVerificationTokenModel,
    VerificationCooldownError,
)


class EmailOwner(typing.Protocol):
    """What an email change needs of a subject."""

    @property
    def id(self) -> typing.Any: ...

    @property
    def email(self) -> str: ...


class EmailChangeSender(typing.Protocol):
    """The two emails of a change: `NotificationService` sends both."""

    async def send_email_change_email(
        self, email: str, token: str, expires_at: datetime
    ) -> bool:
        """Send the confirmation link to the new address."""
        ...

    async def send_email_changed_email(self, email: str, new_email: str) -> bool:
        """Tell the old address that the account moved to `new_email`."""
        ...


class EmailTakenError(EmailVerificationError):
    """Raised on confirmation when another subject has the address now."""

    def __init__(self) -> None:
        super().__init__("This email address is already in use.")


@dataclass(frozen=True)
class EmailChange:
    """A confirmed change, for the application to follow (its own user
    table, an audit entry)."""

    subject_id: str
    old_email: str
    new_email: str


class EmailChangeService[T: EmailVerificationTokenModel, S: EmailOwner]:
    """Change a subject's email once the new address confirms it.

    `request_change` sends a single-use link to the new address; the
    stored email changes only when `confirm_change` gets that link's
    token, and the old address is then told. Its tokens need their own
    store, not the email verification one: a change token must not pass
    for a verification of the subject's current address.

    Example:
        service = EmailChangeService(
            tokens=EmailChangeTokenRepository(session=session),
            subjects=SubjectRepository(session=session),
            hash_key=secret_key,
            email_sender=notifications,
        )
        await service.request_change(subject.id, "new@example.com")
        # Later, from the link:
        change = await service.confirm_change(token)
    """

    def __init__(
        self,
        tokens: ClaimingRepositoryProtocol[T],
        subjects: RepositoryProtocol[S],
        hash_key: str,
        *,
        email_sender: EmailChangeSender,
        expiration: timedelta = timedelta(hours=24),
        cooldown: timedelta = timedelta(seconds=60),
    ) -> None:
        """Initialize the service.

        Args:
            tokens: Storage for change tokens (`EmailChangeTokenRepository`).
            subjects: The subjects whose email changes.
            hash_key: Secret key for HMAC hashing of tokens.
            email_sender: Sends the link and the notice to the old address.
            expiration: How long a link lasts (default: 24 hours).
            cooldown: Time between two requests of a subject (default: 60
                seconds).
        """
        self.tokens = tokens
        self.subjects = subjects
        self.email_sender = email_sender
        self.expiration = expiration
        self.cooldown = cooldown
        self._links = EmailVerificationService(
            tokens, hash_key, token_prefix="nz_ec_", expiration=expiration
        )

    async def request_change(self, subject_id: str, new_email: str) -> None:
        """Send a link to `new_email` that moves the subject's account there.

        An address another subject has gets the same answer, and a link
        nobody receives: the requester can't tell which addresses have
        accounts. The subject's current email doesn't change yet.

        Raises:
            VerificationCooldownError: The subject asked less than
                `cooldown` ago.
        """
        now = datetime.now(UTC)
        await self._check_cooldown(subject_id, now)
        # Stored either way, so a taken address answers as a free one,
        # cooldown included.
        token = await self._links.create_token(
            new_email, subject_id, skip_cooldown=True
        )
        if not await self.subjects.exists(email=new_email):
            await self.email_sender.send_email_change_email(
                new_email, token, now + self.expiration
            )

    async def confirm_change(self, token: str) -> EmailChange:
        """Set the subject's email to the address the link was sent to.

        Spends the link and the subject's other pending ones, then tells
        the old address.

        Raises:
            EmailVerificationTokenNotFoundError: Unknown or used link.
            EmailVerificationTokenExpiredError: Expired link.
            EmailTakenError: Another subject took the address meanwhile.
        """
        record = await self._links.verify_token(token)
        if await self.subjects.exists(email=record.email):
            raise EmailTakenError
        subject = await self.subjects.get_one_by(id=record.subject_id)
        old_email = subject.email
        await self.subjects.update_obj(subject, email=record.email)
        now = datetime.now(UTC)
        for pending in await self.tokens.get_many_by(
            subject_id=record.subject_id, used_at=None
        ):
            await self.tokens.update_obj(pending, used_at=now)
        await self.email_sender.send_email_changed_email(old_email, record.email)
        return EmailChange(record.subject_id, old_email, record.email)

    async def _check_cooldown(self, subject_id: str, now: datetime) -> None:
        """Per subject, not per address: it limits the emails one subject
        sends, and tells nothing of another subject's requests."""
        # ponytail: loads the subject's every token, spent ones too; the
        # repository protocol has no "created since", add one if it grows.
        tokens = await self.tokens.get_many_by(subject_id=subject_id)
        if not tokens:
            return
        end = max(ensure_utc(t.created_at) for t in tokens) + self.cooldown
        if now < end:
            raise VerificationCooldownError(int((end - now).total_seconds()))


__all__ = [
    "EmailChange",
    "EmailChangeSender",
    "EmailChangeService",
    "EmailOwner",
    "EmailTakenError",
]
