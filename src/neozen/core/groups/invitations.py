"""Invitation system for group/role assignment.

Allows admins to send invitations to email addresses with pre-assigned
groups and roles. Invitations are token-based with expiration and can
be accepted or declined.
"""

from __future__ import annotations

import json
import secrets
from collections.abc import Collection
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from enum import StrEnum
from typing import TYPE_CHECKING, Any, Protocol

from neozen.core.authz.exceptions import AuthorizationError, PermissionDenied
from neozen.core.crypto import generate_token_hash_pair, get_token_hash
from neozen.core.deprecation import deprecated
from neozen.core.groups.models import GroupRepository
from neozen.core.groups.service import require_keeper
from neozen.core.organizations.exceptions import OrganizationError
from neozen.core.organizations.models import (
    APPLICATION,
    Actor,
    Grant,
    Invited,
    subject_of,
)
from neozen.core.organizations.service import INVITE, OrganizationService
from neozen.core.repository import DoesNotExist, ReadableRepositoryProtocol
from neozen.core.utils import ensure_utc

if TYPE_CHECKING:
    from neozen.core.groups.grants import InvitationGrants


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
        organization_id: The organization on whose authority it is
        as_member: Whether it makes a member of that organization
        by_application: Whether the application itself invites. Not told by
            `invited_by`, which a deleted inviter leaves empty too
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

    @property
    def organization_id(self) -> str | None: ...

    @property
    def as_member(self) -> bool: ...

    @property
    def by_application(self) -> bool: ...


class InvitationRepository[I: Invitation](Protocol):
    """Repository protocol for invitations, of the store's own model `I`."""

    async def create(self, **data: Any) -> I: ...

    async def get_by_id(self, invitation_id: str) -> I | None:
        """The invitation as it is now, if it was read before."""
        ...

    async def get_by_hash(self, token_hash: str) -> I | None: ...

    async def list_pending_for_email(self, email: str) -> list[I]: ...

    async def list_pending(self) -> list[I]: ...

    async def list_pending_for_organization(self, organization_id: str) -> list[I]:
        """Those on the organization's authority."""
        ...

    async def list_pending_for_subject(self, subject_id: str) -> list[I]:
        """Those sent to the subject's address."""
        ...

    async def update_obj(self, obj: I, **data: Any) -> I: ...

    async def settle(self, obj: I, status: str) -> bool:
        """Set `status` if the invitation is still pending, in one write.

        Of two concurrent changes (an accept and a revoke), one wins. If it
        was renewed since it was read, with another token, it isn't set.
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
    organization_id: str | None = None
    as_member: bool = False
    grants: frozenset[Grant] = frozenset()


class InvitationError(Exception):
    """Base exception for invitation operations."""


class InvitationNotFoundError(InvitationError):
    """Raised when an invitation is not found."""


class InvitationExpiredError(InvitationError):
    """Raised when an invitation has expired."""


class InvitationAlreadyUsedError(InvitationError):
    """Raised when an invitation has already been accepted/declined."""


class InvitationEmailError(InvitationError):
    """Raised when an invitation was sent to another address, or one that
    isn't verified."""


class InvitationNotAllowedError(InvitationError):
    """Raised when the inviter may no longer give what the invitation does."""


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

    With `organizations` and `subjects`, an invitation also gives a membership
    of an organization, and roles in it or on resources. `accept()` adds them.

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
        organizations: OrganizationService[Any, Any] | None = None,
        subjects: ReadableRepositoryProtocol[Any] | None = None,
    ) -> None:
        """Initialize the service.

        Args:
            config: Lifetime, prefix and URL of the tokens
            repository: The invitations
            token_hash_key: The key the tokens are hashed with
            group_repository: To refuse invitations to managed groups
            organizations: To invite to an organization; made with
                `invitation_grants`
            subjects: The accounts, with their `email`, `is_verified` and
                `is_active`, for `accept`
        """
        self.config = config
        self.repository = repository
        self.token_hash_key = token_hash_key
        self.group_repository = group_repository
        self.organizations = organizations
        self.subjects = subjects

    @staticmethod
    def _new_id() -> str:
        return f"inv_{secrets.token_hex(8)}"

    async def create_invitation(
        self,
        email: str,
        *,
        invited_by: Actor | None = None,
        group_ids: list[str] | None = None,
        role_names: list[str] | None = None,
        message: str = "",
        organization_id: str | None = None,
        as_member: bool = False,
        grants: Collection[Grant] = (),
    ) -> tuple[I, str]:
        """Create a new invitation.

        Returns the invitation record and the plain-text token to send
        in the email. Only the hash is stored.

        Asked again for the same email, organization, membership and scopes,
        the pending one is renewed: another token and expiry, and the roles
        asked now. The first email's link stops working. One that the inviter
        couldn't send, as it gives more than they may, stays as it is.

        Args:
            email: Whom it is sent to
            invited_by: Who invites: a subject's id, or `APPLICATION`, the
                application itself. To be said for a membership or grants
            group_ids: Groups, for the application to add the subject to
            role_names: Global roles, for the application to assign
            message: A message from the inviter
            organization_id: On whose authority; **the resources' own**, from
                their rows
            as_member: Make a member of the organization; without, a guest
            grants: Roles in the organization, or on resources

        Raises:
            ManagedGroupError: A directory, or a rule, keeps one of the groups.
            OrganizationNotFoundError: There is no such organization.
            PermissionDenied: The inviter may not give this.
            SystemRoleError: A built-in role.
            TypeError: A membership or grants, and not who invites.
        """
        invited = Invited(organization_id, as_member, frozenset(grants))
        if organization_id is not None and not invited:
            msg = "Say what the invitation gives: a membership, or grants"
            raise ValueError(msg)
        if group_ids:
            deprecated(
                "create_invitation(group_ids=…)",
                "invite to an organization, and add to its groups on acceptance",
            )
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
        content: dict[str, Any] = {
            "token_hash": token_hash,
            "invited_by": None if invited_by is None else subject_of(invited_by),
            "group_ids_json": json.dumps(group_ids or []),
            "role_names_json": json.dumps(role_names or []),
            "message": message,
            "created_at": now,
            "expires_at": now + self.config.token_lifetime,
        }
        if not invited:
            return await self._create(email, content), token

        organizations, stored_grants = self._organizations()
        if invited_by is None:
            msg = "Say who invites: invited_by, a subject's id or APPLICATION"
            raise TypeError(msg)
        await organizations.require_power_to_invite(invited, actor_id=invited_by)
        content["by_application"] = invited_by is APPLICATION
        pending = await self._pending_for(email, invited, invited_by)
        if pending:
            invitation = await self.repository.update_obj(pending[0], **content)
        else:
            content |= {"organization_id": organization_id, "as_member": as_member}
            invitation = await self._create(email, content)
        for other in pending[1:]:
            await self.repository.settle(other, InvitationStatus.REVOKED.value)
        await stored_grants.replace(invitation.id, invited.grants)
        return invitation, token

    async def _create(self, email: str, content: dict[str, Any]) -> I:
        return await self.repository.create(
            id=self._new_id(),
            email=email.lower(),
            status=InvitationStatus.PENDING.value,
            accepted_at=None,
            accepted_by=None,
            **content,
        )

    def _organizations(
        self,
    ) -> tuple[OrganizationService[Any, Any], InvitationGrants]:
        if self.organizations is None or self.organizations.invitation_grants is None:
            msg = (
                "Memberships and grants need InvitationService(organizations=...), "
                "an OrganizationService with invitation_grants"
            )
            raise ValueError(msg)
        return self.organizations, self.organizations.invitation_grants

    async def _pending_for(
        self, email: str, invited: Invited, invited_by: Actor
    ) -> list[I]:
        """The pending invitations to the same thing, whatever their roles,
        that the inviter may take back."""
        return [
            invitation
            for invitation in await self.repository.list_pending_for_email(
                email.lower()
            )
            if invitation.organization_id == invited.organization_id
            and invitation.as_member == invited.as_member
            and (other := await self._invited(invitation))
            and other.scopes == invited.scopes
            and await self._may_send(other, invited_by)
        ]

    async def _invited(self, invitation: I) -> Invited:
        """What an invitation gives, besides what the application applies."""
        _, stored_grants = self._organizations()
        # `as_member` of an organization deleted since gives nothing.
        return Invited(
            invitation.organization_id,
            invitation.as_member and invitation.organization_id is not None,
            await stored_grants.of(invitation.id),
        )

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

        Raises:
            InvitationError: It gives a membership or grants, which `accept`
                adds: they would be lost.
        """
        invitation = await self.validate_token(token)
        if self.organizations is not None and (
            await self._invited(invitation) or invitation.organization_id is not None
        ):
            msg = "This invitation gives a membership or roles: use accept()"
            raise InvitationError(msg)
        await self._settle_accepted(invitation, accepted_by)
        return _details(invitation, Invited())

    async def accept(
        self, token: str, *, subject_id: str, any_email: bool = False
    ) -> InvitationDetails:
        """Give a subject what they were invited to, in the caller's transaction.

        The membership and the grants are added. The groups and global roles
        of the details, if any, are the application's to apply.

        Opening the link proves the address: an application that makes the
        account from it marks the address verified first.

        Args:
            token: The invitation's
            subject_id: Who accepts
            any_email: Accept another address than the invitation's

        Raises:
            InvitationEmailError: The subject's email isn't the invitation's,
                or isn't verified.
            InvitationError: The subject's account is disabled.
            InvitationNotAllowedError: The inviter may no longer give this;
                the invitation is revoked. Commit, or it is pending again.
        """
        organizations, _ = self._organizations()
        invitation = await self.validate_token(token)
        subject = await self._subject(subject_id)
        if subject is not None and not subject.is_active:
            msg = "A disabled account accepts no invitation"
            raise InvitationError(msg)
        if subject is None or not (
            any_email
            or (
                subject.is_verified
                and (subject.email or "").lower() == invitation.email.lower()
            )
        ):
            msg = "This invitation was sent to another address, or yours isn't verified"
            raise InvitationEmailError(msg)
        invited = await self._invited(invitation)
        if not await self._still_allowed(invitation, invited):
            await self.repository.settle(invitation, InvitationStatus.REVOKED.value)
            msg = "The inviter may no longer give this: the invitation is revoked"
            raise InvitationNotAllowedError(msg)
        await self._settle_accepted(invitation, subject_id)
        # Again: what was withdrawn meanwhile isn't given, and nothing is
        # withdrawn from now on.
        invited = await self._invited(invitation)
        await organizations.admit(subject_id, invited, invited_by=invitation.invited_by)
        return _details(invitation, invited)

    async def _still_allowed(self, invitation: I, invited: Invited) -> bool:
        """Whether the inviter could still send it: someone removed or demoted
        doesn't come back through an invitation sent earlier."""
        if invitation.as_member and invitation.organization_id is None:
            return False  # the organization was deleted
        if not invited and invitation.organization_id is None:
            return True  # it gives what the application applies
        _, stored_grants = self._organizations()
        if not await stored_grants.gives_something(invitation):
            return False  # the role it gave was deleted
        if invitation.by_application:
            return await self._may_send(invited, APPLICATION)
        if invitation.invited_by is None:
            return False  # their account was deleted
        inviter = await self._subject(invitation.invited_by)
        if inviter is None or not inviter.is_active:
            return False
        return await self._may_send(invited, invitation.invited_by)

    async def _may_send(self, invited: Invited, actor_id: Actor) -> bool:
        organizations, _ = self._organizations()
        try:
            await organizations.require_power_to_invite(invited, actor_id=actor_id)
        except (AuthorizationError, OrganizationError):
            return False
        return True

    async def _subject(self, subject_id: str) -> Any:
        if self.subjects is None:
            msg = "accept() needs InvitationService(subjects=...)"
            raise ValueError(msg)
        try:
            return await self.subjects.get_one_by(id=subject_id)
        except DoesNotExist:
            return None

    async def _settle_accepted(self, invitation: I, accepted_by: str) -> None:
        # Of an accept and a concurrent accept, revoke or decline, one wins.
        if not await self.repository.settle(
            invitation, InvitationStatus.ACCEPTED.value
        ):
            msg = f"Invitation {invitation.id} is no longer pending."
            raise InvitationAlreadyUsedError(msg)
        await self.repository.update_obj(
            invitation, accepted_at=datetime.now(UTC), accepted_by=accepted_by
        )

    async def decline_invitation(self, token: str) -> None:
        """Mark an invitation as declined."""
        invitation = await self.validate_token(token)
        if not await self.repository.settle(
            invitation, InvitationStatus.DECLINED.value
        ):
            msg = f"Invitation {invitation.id} is no longer pending."
            raise InvitationAlreadyUsedError(msg)

    async def revoke_invitation(
        self, invitation_id: str, *, actor_id: Actor = APPLICATION
    ) -> None:
        """Revoke a pending invitation by its ID, renewed meanwhile or not.

        Args:
            invitation_id: The invitation
            actor_id: Who asks: whoever may send it may take it back. The
                application itself is refused nothing: **an id that comes from
                a form may be another organization's**

        Raises:
            InvitationError: It is renewed each time it is read.
            InvitationNotFoundError: There is no such invitation.
            PermissionDenied: The actor may not send it. One that gives neither
                a membership nor grants is the application's.
        """
        actor = subject_of(actor_id)
        invitation = await self.repository.get_by_id(invitation_id)
        if invitation is None:
            msg = "Invitation not found"
            raise InvitationNotFoundError(msg)
        # Twice: it may have been renewed between the read and the lock that
        # the check takes, and give other roles, to be checked too.
        for _ in range(2):
            if actor is not None:
                await self._require_power_to_revoke(invitation, actor)
            if await self.repository.settle(invitation, InvitationStatus.REVOKED.value):
                return
            now = await self.repository.get_by_id(invitation_id)
            if now is None or now.status != InvitationStatus.PENDING.value:
                return  # settled already (accepted, say): nothing to do
            invitation = now
        msg = "The invitation was renewed meanwhile: revoke it again"
        raise InvitationError(msg)

    async def _require_power_to_revoke(self, invitation: I, actor: str) -> None:
        organizations, _ = self._organizations()
        invited = await self._invited(invitation)
        if not invited and invitation.organization_id is None:
            raise PermissionDenied(INVITE, actor)
        await organizations.require_power_to_invite(invited, actor_id=actor)

    async def list_pending_for_email(self, email: str) -> list[I]:
        return _unexpired(await self.repository.list_pending_for_email(email.lower()))

    async def list_pending(self) -> list[I]:
        return _unexpired(await self.repository.list_pending())

    async def list_pending_for_organization(self, organization_id: str) -> list[I]:
        return _unexpired(
            await self.repository.list_pending_for_organization(organization_id)
        )

    async def grants_of(self, invitation: I) -> frozenset[Grant]:
        """The roles an invitation gives, and where."""
        _, stored_grants = self._organizations()
        return await stored_grants.of(invitation.id)


def _details(invitation: Invitation, invited: Invited) -> InvitationDetails:
    return InvitationDetails(
        invitation_id=invitation.id,
        email=invitation.email,
        group_ids=json.loads(invitation.group_ids_json or "[]"),
        role_names=json.loads(invitation.role_names_json or "[]"),
        invited_by=invitation.invited_by,
        message=invitation.message,
        expires_at=invitation.expires_at,
        organization_id=invited.organization_id,
        as_member=invited.as_member,
        grants=invited.grants,
    )


def _unexpired[I: Invitation](invitations: list[I]) -> list[I]:
    """An expired one is only marked so when its link is opened."""
    now = datetime.now(UTC)
    return [i for i in invitations if ensure_utc(i.expires_at) >= now]


__all__ = [
    "Invitation",
    "InvitationAlreadyUsedError",
    "InvitationConfig",
    "InvitationDetails",
    "InvitationEmailError",
    "InvitationError",
    "InvitationExpiredError",
    "InvitationNotAllowedError",
    "InvitationNotFoundError",
    "InvitationRepository",
    "InvitationService",
    "InvitationStatus",
]
