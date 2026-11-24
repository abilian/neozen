"""Invitation system for group/role assignment.

Allows admins to send invitations to email addresses with pre-assigned
groups and roles. Invitations are token-based with expiration and can
be accepted or declined.
"""

from __future__ import annotations

import json
import secrets
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from enum import StrEnum
from typing import Any, Protocol

from neozen.core.crypto import generate_token_hash_pair, get_token_hash
from neozen.core.groups.models import GroupRepository
from neozen.core.groups.service import require_keeper
from neozen.core.utils import ensure_utc


class InvitationStatus(StrEnum):
    """Invitation status."""

    PENDING = "pending"
    ACCEPTED = "accepted"
    DECLINED = "declined"
    EXPIRED = "expired"
    REVOKED = "revoked"


@dataclass(frozen=True)
class InvitationConfig:
    """Configuration for the invitation system.

    Attributes:
        token_lifetime: How long invitation tokens are valid.
        token_prefix: Prefix for invitation tokens.
        accept_url_template: URL template with {token} placeholder.
    """

    token_lifetime: timedelta = timedelta(days=7)
    token_prefix: str = "nz_inv_"
    accept_url_template: str = ""


class Invitation(Protocol):
    """A pending invitation to join the system or a group.

    Attributes:
        id: Unique identifier
        token_hash: HMAC-SHA256 hash of the invitation token
        email: Recipient email address
        invited_by: Subject ID of the inviter
        group_ids_json: JSON array of group IDs to add the user to
        role_names_json: JSON array of role names to assign
        message: Optional personal message from the inviter
        status: Invitation status
        created_at: When the invitation was created
        expires_at: When the invitation expires
        accepted_at: When accepted (None if pending)
        accepted_by: Subject ID created/used on acceptance
    """

    @property
    def id(self) -> str: ...

    @property
    def token_hash(self) -> str: ...

    @property
    def email(self) -> str: ...

    @property
    def invited_by(self) -> str | None: ...

    @property
    def group_ids_json(self) -> str: ...

    @property
    def role_names_json(self) -> str: ...

    @property
    def message(self) -> str: ...

    @property
    def status(self) -> str: ...

    @property
    def created_at(self) -> datetime: ...

    @property
    def expires_at(self) -> datetime: ...

    @property
    def accepted_at(self) -> datetime | None: ...

    @property
    def accepted_by(self) -> str | None: ...


class InvitationRepository[I: Invitation](Protocol):
    """Repository protocol for invitations, of the store's own model `I`."""

    async def create(self, **data: Any) -> I: ...

    async def get_by_id(self, invitation_id: str) -> I | None: ...

    async def get_by_hash(self, token_hash: str) -> I | None: ...

    async def list_pending_for_email(self, email: str) -> list[I]: ...

    async def list_pending(self) -> list[I]: ...

    async def update_obj(self, obj: I, **data: Any) -> I: ...

    async def settle(self, obj: I, status: str) -> bool:
        """Set `status` if the invitation is still pending, in one write.

        Of two concurrent changes (an accept and a revoke), one wins.
        """
        ...

    async def delete(self, obj: I) -> None: ...


@dataclass(frozen=True)
class InvitationDetails:
    """Details extracted from a valid invitation."""

    invitation_id: str
    email: str
    group_ids: list[str]
    role_names: list[str]
    invited_by: str | None
    message: str
    expires_at: datetime


class InvitationError(Exception):
    """Base exception for invitation operations."""


class InvitationNotFoundError(InvitationError):
    """Raised when an invitation is not found."""


class InvitationExpiredError(InvitationError):
    """Raised when an invitation has expired."""


class InvitationAlreadyUsedError(InvitationError):
    """Raised when an invitation has already been accepted/declined."""


class InvitationService[I: Invitation]:
    """Service for invitation lifecycle.

    Handles:
    - Creating invitations with pre-assigned groups and roles
    - Token generation and validation
    - Acceptance and decline flows
    - Cleanup of expired invitations

    Application code is responsible for:
    - Sending the invitation email (via NotificationService or similar)
    - Actually creating the user / adding to groups / assigning roles
      after `accept_invitation()` returns details

    With a `group_repository`, an invitation to a group that administrators
    don't keep is refused. `GroupService.add_member` refuses it anyway when
    the invitation is accepted.

    Example:
        service = InvitationService(
            config=InvitationConfig(
                accept_url_template="https://app.com/invite?token={token}",
            ),
            repository=invitation_repo,
            token_hash_key="secret",
        )

        # Create invitation
        invitation, token = await service.create_invitation(
            email="newuser@example.com",
            invited_by="admin_1",
            group_ids=["grp_engineering"],
            role_names=["user"],
        )
        # Send email with the URL: config.accept_url_template.format(token=token)

        # Accept invitation
        details = await service.accept_invitation(token, accepted_by="user_42")
    """

    def __init__(
        self,
        config: InvitationConfig,
        repository: InvitationRepository[I],
        token_hash_key: str,
        *,
        group_repository: GroupRepository[Any] | None = None,
    ) -> None:
        self.config = config
        self.repository = repository
        self.token_hash_key = token_hash_key
        self.group_repository = group_repository

    @staticmethod
    def _new_id() -> str:
        return f"inv_{secrets.token_hex(8)}"

    async def create_invitation(
        self,
        email: str,
        *,
        invited_by: str | None = None,
        group_ids: list[str] | None = None,
        role_names: list[str] | None = None,
        message: str = "",
    ) -> tuple[I, str]:
        """Create a new invitation.

        Returns the invitation record and the plain-text token to send
        in the email. Only the hash is stored.

        Raises:
            ManagedGroupError: A directory, or a rule, keeps one of the groups.
        """
        if self.group_repository is not None:
            for group_id in group_ids or []:
                group = await self.group_repository.get_by_id(group_id)
                if group is not None:
                    require_keeper(group, None)
        token, token_hash = generate_token_hash_pair(
            self.token_hash_key,
            prefix=self.config.token_prefix,
        )

        now = datetime.now(UTC)
        invitation = await self.repository.create(
            id=self._new_id(),
            token_hash=token_hash,
            email=email.lower(),
            invited_by=invited_by,
            group_ids_json=json.dumps(group_ids or []),
            role_names_json=json.dumps(role_names or []),
            message=message,
            status=InvitationStatus.PENDING.value,
            created_at=now,
            expires_at=now + self.config.token_lifetime,
            accepted_at=None,
            accepted_by=None,
        )

        return invitation, token

    async def get_invitation_by_token(self, token: str) -> I:
        """Look up an invitation by its plain-text token."""
        token_hash = get_token_hash(token, self.token_hash_key)
        invitation = await self.repository.get_by_hash(token_hash)
        if invitation is None:
            msg = "Invitation not found"
            raise InvitationNotFoundError(msg)
        return invitation

    async def validate_token(self, token: str) -> I:
        """Check that an invitation token is valid and pending."""
        invitation = await self.get_invitation_by_token(token)

        if invitation.status != InvitationStatus.PENDING.value:
            msg = f"Invitation already {invitation.status}"
            raise InvitationAlreadyUsedError(msg)

        if datetime.now(UTC) > ensure_utc(invitation.expires_at):
            await self.repository.settle(invitation, InvitationStatus.EXPIRED.value)
            msg = "Invitation has expired"
            raise InvitationExpiredError(msg)

        return invitation

    async def accept_invitation(
        self,
        token: str,
        *,
        accepted_by: str,
    ) -> InvitationDetails:
        """Mark an invitation as accepted and return the details.

        The caller is responsible for actually creating the subject
        and applying the group memberships and role assignments.
        """
        invitation = await self.validate_token(token)

        # Of an accept and a concurrent accept, revoke or decline, one wins.
        if not await self.repository.settle(
            invitation, InvitationStatus.ACCEPTED.value
        ):
            msg = f"Invitation {invitation.id} is no longer pending."
            raise InvitationAlreadyUsedError(msg)
        await self.repository.update_obj(
            invitation, accepted_at=datetime.now(UTC), accepted_by=accepted_by
        )

        return InvitationDetails(
            invitation_id=invitation.id,
            email=invitation.email,
            group_ids=json.loads(invitation.group_ids_json or "[]"),
            role_names=json.loads(invitation.role_names_json or "[]"),
            invited_by=invitation.invited_by,
            message=invitation.message,
            expires_at=invitation.expires_at,
        )

    async def decline_invitation(self, token: str) -> None:
        """Mark an invitation as declined."""
        invitation = await self.validate_token(token)
        if not await self.repository.settle(
            invitation, InvitationStatus.DECLINED.value
        ):
            msg = f"Invitation {invitation.id} is no longer pending."
            raise InvitationAlreadyUsedError(msg)

    async def revoke_invitation(self, invitation_id: str) -> None:
        """Revoke a pending invitation by its ID."""
        invitation = await self.repository.get_by_id(invitation_id)
        if invitation is None:
            msg = "Invitation not found"
            raise InvitationNotFoundError(msg)
        # Settled already (accepted, say): nothing to do.
        await self.repository.settle(invitation, InvitationStatus.REVOKED.value)

    async def list_pending_for_email(self, email: str) -> list[I]:
        return await self.repository.list_pending_for_email(email.lower())

    async def list_pending(self) -> list[I]:
        return await self.repository.list_pending()


__all__ = [
    "Invitation",
    "InvitationAlreadyUsedError",
    "InvitationConfig",
    "InvitationDetails",
    "InvitationError",
    "InvitationExpiredError",
    "InvitationNotFoundError",
    "InvitationRepository",
    "InvitationService",
    "InvitationStatus",
]
