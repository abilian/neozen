"""Organizations and who belongs to them."""

from __future__ import annotations

from collections.abc import Collection
from datetime import datetime
from typing import Protocol

from neozen.core.authz.models import Scope
from neozen.core.repository import RepositoryProtocol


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


class ResourcesIn(Protocol):
    """Which of these resources belong to the organization?

    The application answers it, from its own rows: when a membership ends,
    the roles its holder has on those go too. `held` is the resources the
    person holds a role on, so the question is as small as that.
    """

    async def __call__(
        self, organization_id: str, held: Collection[Scope]
    ) -> Collection[Scope]: ...


__all__ = [
    "Organization",
    "OrganizationMembership",
    "OrganizationMembershipRepository",
    "OrganizationRepository",
    "ResourcesIn",
]
