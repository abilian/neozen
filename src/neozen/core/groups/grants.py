"""The roles that come with an invitation, until it is accepted."""

from __future__ import annotations

import json
from collections.abc import Collection, Iterable
from contextlib import suppress
from typing import Any, Protocol

from neozen.core.authz.models import Scope, ScopeType, organization
from neozen.core.authz.services import RoleService
from neozen.core.groups.invitations import (
    Invitation,
    InvitationRepository,
    InvitationStatus,
)
from neozen.core.organizations.models import Grant
from neozen.core.repository import DoesNotExist, RepositoryProtocol
from neozen.core.utils import generate_id


class InvitationGrant(Protocol):
    """A role that an invitation gives in a scope."""

    @property
    def id(self) -> str: ...

    @property
    def invitation_id(self) -> str: ...

    @property
    def role_id(self) -> str: ...

    @property
    def scope_type(self) -> str: ...  # ScopeType value

    @property
    def scope_id(self) -> str: ...

    @property
    def resource_type(self) -> str | None: ...


class InvitationGrantRepository[G: InvitationGrant](RepositoryProtocol[G], Protocol):
    """Grants, of the store's own model `G`."""

    async def pending_in(self, scope: Scope) -> list[G]:
        """The grants in a scope, of invitations that are pending.

        These can't be accepted before the end of the transaction: their rows
        are locked first, then the grants are read.
        """
        ...


class InvitationGrants:
    """The grants of invitations, as rows: removing a scope finds them."""

    def __init__(
        self,
        repository: InvitationGrantRepository[Any],
        invitations: InvitationRepository[Any],
        roles: RoleService[Any, Any],
    ) -> None:
        self.repository = repository
        self.invitations = invitations
        self.roles = roles

    async def of(self, invitation_id: str) -> frozenset[Grant]:
        """What an invitation grants: not a role that was deleted since."""
        rows = await self.repository.get_many_by(invitation_id=invitation_id)
        if not rows:
            return frozenset()
        names = {role.id: role.name for role in await self.roles.list_roles()}
        return frozenset(
            Grant(
                names[row.role_id],
                Scope(ScopeType(row.scope_type), row.scope_id, row.resource_type),
            )
            for row in rows
            if row.role_id in names
        )

    async def replace(self, invitation_id: str, grants: Collection[Grant]) -> None:
        """Make an invitation grant these, and nothing else."""
        for row in await self.repository.get_many_by(invitation_id=invitation_id):
            await self.repository.delete(row)
        for grant in grants:
            await self.repository.create(
                id=generate_id(),
                invitation_id=invitation_id,
                role_id=(await self.roles.get_role(grant.role)).id,
                scope_type=grant.scope.type.value,
                scope_id=grant.scope.id,
                resource_type=grant.scope.resource_type,
            )

    async def withdraw_in(self, scope: Scope) -> None:
        """Take what is pending in a scope off the invitations.

        One that gives nothing more is revoked. So is every invitation on the
        authority of an organization, when the scope is the organization.
        """
        await self._take_off(await self.repository.pending_in(scope))
        if scope.type != ScopeType.ORGANIZATION:
            return
        for invitation in await self.invitations.list_pending_for_organization(
            scope.id
        ):
            await self.invitations.settle(invitation, InvitationStatus.REVOKED)

    async def withdraw_from(self, organization_id: str, subject_id: str) -> None:
        """Take an organization's invitations from someone who leaves it: they
        don't come back through another one."""
        theirs = {
            invitation.id: invitation
            for invitation in await self.invitations.list_pending_for_subject(
                subject_id
            )
        }
        if not theirs:
            return
        pending = await self.repository.pending_in(organization(organization_id))
        await self._take_off([row for row in pending if row.invitation_id in theirs])
        for invitation in theirs.values():
            if invitation.organization_id == organization_id:
                await self.invitations.settle(invitation, InvitationStatus.REVOKED)

    async def _take_off(self, rows: Iterable[InvitationGrant]) -> None:
        rows = list(rows)
        for row in rows:
            with suppress(DoesNotExist):  # taken off meanwhile: it is gone
                await self.repository.delete(row)
        for invitation_id in {row.invitation_id for row in rows}:
            invitation = await self.invitations.get_by_id(invitation_id)
            if invitation is not None and not await self.gives_something(invitation):
                await self.invitations.settle(invitation, InvitationStatus.REVOKED)

    async def gives_something(self, invitation: Invitation) -> bool:
        return (
            invitation.as_member
            or bool(json.loads(invitation.group_ids_json or "[]"))
            or bool(json.loads(invitation.role_names_json or "[]"))
            or bool(await self.of(invitation.id))
        )


__all__ = [
    "InvitationGrant",
    "InvitationGrantRepository",
    "InvitationGrants",
]
