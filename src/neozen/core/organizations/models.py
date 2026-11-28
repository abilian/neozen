"""Organizations and who belongs to them."""

from __future__ import annotations

from collections.abc import Collection
from dataclasses import dataclass
from datetime import datetime
from enum import Enum
from typing import Final, Protocol

from neozen.core.authz.models import Scope, ScopeType
from neozen.core.repository import RepositoryProtocol


class Application(Enum):
    """The type of `APPLICATION`."""

    ITSELF = "application"


# Who asks, when it is the application itself and not a person. It is said so:
# None is what a view without a signed-in user passes.
APPLICATION: Final = Application.ITSELF

type Actor = str | Application


def subject_of(actor_id: object) -> str | None:
    """The person who asks, from an `Actor`; None if it is the application.

    Raises:
        TypeError: Neither said: the id of an anonymous user, for instance.
    """
    if actor_id is APPLICATION:
        return None
    if not isinstance(actor_id, str):
        msg = (
            "Say who asks: a subject's id, or APPLICATION for the application "
            f"itself, not {actor_id!r}"
        )
        raise TypeError(msg)
    return actor_id


@dataclass(frozen=True)
class Grant:
    """A role, by name, and where it is given."""

    role: str
    scope: Scope


@dataclass(frozen=True)
class Invited:
    """What an invitation gives in an organization, and on resources.

    Attributes:
        organization_id: On whose authority: the organization's that the
            resources belong to
        as_member: Whether it makes a member of it. Without, a guest
        grants: The roles it gives
    """

    organization_id: str | None = None
    as_member: bool = False
    grants: frozenset[Grant] = frozenset()

    def __post_init__(self) -> None:
        if self.as_member and self.organization_id is None:
            msg = "A member is one of an organization: give its organization_id"
            raise ValueError(msg)
        for grant in self.grants:
            if grant.scope.type not in {ScopeType.ORGANIZATION, ScopeType.RESOURCE}:
                msg = f"An invitation gives no role in a {grant.scope.type}"
                raise ValueError(msg)
            if (
                grant.scope.type == ScopeType.ORGANIZATION
                and self.organization_id not in {None, grant.scope.id}
            ):
                msg = "An invitation of an organization gives no role in another"
                raise ValueError(msg)

    def __bool__(self) -> bool:
        return self.as_member or bool(self.grants)

    @property
    def scopes(self) -> frozenset[Scope]:
        return frozenset(grant.scope for grant in self.grants)


class Organization(Protocol):
    """A unit people belong to, with roles in it."""

    @property
    def id(self) -> str: ...

    @property
    def name(self) -> str: ...

    @property
    def slug(self) -> str: ...


class OrganizationMembership(Protocol):
    """Someone belongs to an organization. What they may do there is roles'."""

    @property
    def organization_id(self) -> str: ...

    @property
    def subject_id(self) -> str: ...

    @property
    def joined_at(self) -> datetime: ...

    @property
    def added_by(self) -> str | None: ...


class OrganizationRepository[O: Organization](RepositoryProtocol[O], Protocol):
    """Organizations, of the store's own model `O`."""

    async def lock(self, organization_id: str) -> bool:
        """Make other changes of the organization wait for the transaction.

        Returns:
            Whether there is such an organization.
        """
        ...

    async def with_member(self, subject_id: str) -> list[O]:
        """The organizations a subject belongs to."""
        ...


class OrganizationMembershipRepository[M: OrganizationMembership](
    RepositoryProtocol[M], Protocol
):
    """Memberships, of the store's own model `M`."""

    async def active_members(self, organization_id: str) -> frozenset[str]:
        """The ids of the members whose account is active."""
        ...


class GroupsOfOrganizations(Protocol):
    """The memberships of organizations' groups, which end with the
    membership of the organization."""

    async def leave_groups_of(self, organization_id: str, subject_id: str) -> None:
        """Take the subject out of the organization's groups."""
        ...


class ResourcesIn(Protocol):
    """Which of these resources belong to the organization?

    The application answers it, from its own rows: when a membership ends,
    the roles its holder has on those go too. `held` is the resources the
    person holds a role on, so the question is as small as that.
    """

    async def __call__(
        self, organization_id: str, held: Collection[Scope], /
    ) -> Collection[Scope]: ...


__all__ = [
    "APPLICATION",
    "Actor",
    "Application",
    "Grant",
    "GroupsOfOrganizations",
    "Invited",
    "Organization",
    "OrganizationMembership",
    "OrganizationMembershipRepository",
    "OrganizationRepository",
    "ResourcesIn",
    "subject_of",
]
