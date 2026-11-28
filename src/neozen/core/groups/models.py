"""Group domain models."""

from __future__ import annotations

from collections.abc import Collection
from dataclasses import dataclass
from datetime import datetime
from enum import StrEnum
from typing import Any, Protocol


class GroupRole(StrEnum):
    """Membership role within a group.

    - OWNER: full control of the group, can manage members and delete
    - ADMIN: manage members and group settings
    - MEMBER: regular member, no management rights
    """

    OWNER = "owner"
    ADMIN = "admin"
    MEMBER = "member"


class Group(Protocol):
    """A named collection of subjects.

    Attributes:
        id: Unique identifier
        name: Group name (unique among the groups of its keeper)
        description: Free-form description
        created_at: When the group was created
        created_by: Subject ID of the creator (optional)
        managed_by: The directory, or the application's rule, that keeps the
            group; None for administrators
        external_id: The directory's own id for it
        organization_id: The organization it belongs to, if any
    """

    @property
    def id(self) -> str: ...

    @property
    def name(self) -> str: ...

    @property
    def description(self) -> str: ...

    @property
    def created_at(self) -> datetime: ...

    @property
    def created_by(self) -> str | None: ...

    @property
    def managed_by(self) -> str | None: ...

    @property
    def external_id(self) -> str | None: ...

    @property
    def organization_id(self) -> str | None: ...


class GroupMembership(Protocol):
    """A subject's membership in a group.

    Attributes:
        id: Unique identifier
        group_id: Group ID
        subject_id: Subject ID
        role: Membership role (owner/admin/member)
        joined_at: When the subject joined
    """

    @property
    def id(self) -> str: ...

    @property
    def group_id(self) -> str: ...

    @property
    def subject_id(self) -> str: ...

    @property
    def role(self) -> str: ...  # GroupRole value

    @property
    def joined_at(self) -> datetime: ...


@dataclass(frozen=True)
class MembersChange:
    """Who a change of a group's members added to it, and removed from it."""

    came: frozenset[str] = frozenset()
    left: frozenset[str] = frozenset()


class GroupRepository[G: Group](Protocol):
    """Repository protocol for groups, of the store's own model `G`."""

    async def create(self, **data: Any) -> G: ...

    async def get_by_id(self, group_id: str) -> G | None: ...

    async def get_by_name(
        self,
        name: str,
        managed_by: str | None = None,
        organization_id: str | None = None,
    ) -> G | None:
        """The group of that name kept by `managed_by` (None for
        administrators), in that organization (None for none)."""
        ...

    async def list_all(self) -> list[G]: ...

    async def lock(self, group_id: str) -> bool:
        """Hold the group until the transaction ends, so that its members and
        its roles change one at a time; False if there is no such group."""
        ...

    async def update_obj(self, obj: G, **data: Any) -> G: ...

    async def delete(self, obj: G) -> None: ...


class GroupMembershipRepository[M: GroupMembership](Protocol):
    """Repository protocol for group memberships, of the store's model `M`."""

    async def create(self, **data: Any) -> M: ...

    async def get_membership(self, group_id: str, subject_id: str) -> M | None: ...

    async def list_for_group(self, group_id: str) -> list[M]: ...

    async def list_for_subject(self, subject_id: str) -> list[M]: ...

    async def update_obj(self, obj: M, **data: Any) -> M: ...

    async def delete(self, obj: M) -> None: ...

    async def change_members(
        self, group_id: str, *, add: Collection[str], remove: Collection[str]
    ) -> MembersChange:
        """Add plain members and remove others, whoever is one already or isn't.

        Two changes of one group at once wait for each other.

        Raises:
            DoesNotExist: The group was deleted.
        """
        ...

    async def set_members(
        self, group_id: str, subject_ids: Collection[str]
    ) -> MembersChange:
        """Make these the group's members, and nobody else.

        Two changes of one group at once wait for each other.

        Raises:
            DoesNotExist: The group was deleted.
        """
        ...

    async def active_groups(
        self, subject_ids: Collection[str]
    ) -> dict[str, frozenset[str]]:
        """The ids of each subject's active groups, for the active subjects."""
        ...


__all__ = [
    "Group",
    "GroupMembership",
    "GroupMembershipRepository",
    "GroupRepository",
    "GroupRole",
    "MembersChange",
]
