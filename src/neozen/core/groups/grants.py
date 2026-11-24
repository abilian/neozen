"""The roles that come with an invitation, until it is accepted."""

from __future__ import annotations

import json
from collections.abc import Collection
from typing import Any, Protocol

from neozen.core.authz.models import Scope, ScopeType
from neozen.core.authz.services import RoleService
from neozen.core.groups.invitations import (
    Invitation,
    InvitationRepository,
    InvitationStatus,
)
from neozen.core.organizations.models import Grant
from neozen.core.repository import RepositoryProtocol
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
        """The grants in a scope, of invitations that are pending."""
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
        """What an invitation grants."""
        return frozenset([
            Grant(
                (await self.roles.get_role_by_id(row.role_id)).name,
                Scope(ScopeType(row.scope_type), row.scope_id, row.resource_type),
            )
            for row in await self.repository.get_many_by(invitation_id=invitation_id)
        ])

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
        rows = await self.repository.pending_in(scope)
        for row in rows:
            await self.repository.delete(row)
        for invitation_id in {row.invitation_id for row in rows}:
            invitation = await self.invitations.get_by_id(invitation_id)
            if invitation is not None and not await self._gives_something(invitation):
                await self.invitations.settle(invitation, InvitationStatus.REVOKED)
        if scope.type != ScopeType.ORGANIZATION:
            return
        for invitation in await self.invitations.list_pending_for_organization(
            scope.id
        ):
            await self.invitations.settle(invitation, InvitationStatus.REVOKED)

    async def _gives_something(self, invitation: Invitation) -> bool:
        return (
            invitation.as_member
            or bool(json.loads(invitation.group_ids_json or "[]"))
            or bool(json.loads(invitation.role_names_json or "[]"))
            or await self.repository.exists(invitation_id=invitation.id)
        )


__all__ = [
    "InvitationGrant",
    "InvitationGrantRepository",
    "InvitationGrants",
]
