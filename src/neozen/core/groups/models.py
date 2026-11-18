"""Group domain models."""

from __future__ import annotations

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
        name: Group name (unique)
        description: Free-form description
        created_at: When the group was created
        created_by: Subject ID of the creator (optional)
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


class GroupRepository[G: Group](Protocol):
    """Repository protocol for groups, of the store's own model `G`."""

    async def create(self, **data: Any) -> G: ...

    async def get_by_id(self, group_id: str) -> G | None: ...

    async def get_by_name(self, name: str) -> G | None: ...

    async def list_all(self) -> list[G]: ...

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


__all__ = [
    "Group",
    "GroupMembership",
    "GroupMembershipRepository",
    "GroupRepository",
    "GroupRole",
]
