"""Group management service."""

from __future__ import annotations

import secrets
from collections.abc import Collection
from datetime import UTC, datetime
from typing import TYPE_CHECKING, Any

from neozen.core.authz.models import MANAGE_GROUP, group_scope
from neozen.core.groups.models import (
    Group,
    GroupMembership,
    GroupMembershipRepository,
    GroupRepository,
    MembersChange,
)
from neozen.core.organizations.exceptions import OrganizationNotFoundError
from neozen.core.organizations.models import Actor, subject_of
from neozen.core.repository import DoesNotExist
from neozen.core.utils import generate_id

if TYPE_CHECKING:
    from neozen.core.authz.services import AuthorizationService
    from neozen.core.organizations.service import OrganizationService


class GroupError(Exception):
    """Base exception for group operations."""


class GroupNotFoundError(GroupError):
    """Raised when a group is not found."""


class GroupAlreadyExistsError(GroupError):
    """Raised when a group with the given name already exists."""


class NotAMemberError(GroupError):
    """Raised when a subject is not a member of a group."""


class InsufficientPermissionsError(GroupError):
    """Raised when an actor lacks permissions for an operation."""


class ManagedGroupError(GroupError):
    """Raised when a group is changed by someone else than its keeper."""

    def __init__(self, group: Group) -> None:
        keeper = group.managed_by or "administrators"
        super().__init__(f"The group '{group.name}' is kept by {keeper}")


def _not_found(group_id: str) -> str:
    return f"Group not found: {group_id}"


def require_keeper(group: Group, managed_by: str | None) -> None:
    """Refuse a change to a group by anyone but its keeper.

    `managed_by` is who asks: a directory or a rule of the application's,
    None for administrators.

    Raises:
        ManagedGroupError: Someone else keeps the group.
    """
    if group.managed_by != managed_by:
        raise ManagedGroupError(group)


class GroupService[G: Group, M: GroupMembership]:
    """Service for group management.

    Handles:
    - Group CRUD
    - Adding/removing members, by whoever holds `group:manage` on the group

    A group is kept by administrators, or by the directory or rule of the
    application's that `managed_by` names. Only its keeper changes it, with
    `managed_by=`.

    A group of an organization (`organization_id`) has members of the
    organization only, who leave it with the organization. Its name is
    unique there; elsewhere, among its keeper's groups without one.

    Example:
        service = GroupService(
            group_repository=group_repo,
            membership_repository=membership_repo,
        )

        group = await service.create_group(
            name="engineering",
            description="Engineering team",
        )

        await service.add_member(group.id, "user_456", actor_id=APPLICATION)
    """

    def __init__(
        self,
        group_repository: GroupRepository[G],
        membership_repository: GroupMembershipRepository[M],
        *,
        organizations: OrganizationService[Any, Any] | None = None,
        authorization: AuthorizationService | None = None,
    ) -> None:
        """Initialize the service.

        Args:
            group_repository: The groups
            membership_repository: Who is in them
            organizations: Who belongs to the organizations, for their groups;
                None if no group is an organization's
            authorization: Who holds `group:manage` on a group, and so chooses
                its members; that of `organizations` without it
        """
        self.group_repository = group_repository
        self.membership_repository = membership_repository
        self.organizations = organizations
        self.authorization = authorization or (
            organizations.authorization if organizations is not None else None
        )

    @staticmethod
    def _new_id(prefix: str) -> str:
        return f"{prefix}_{secrets.token_hex(8)}"

    # ----- Group CRUD -----

    async def create_group(
        self,
        name: str,
        *,
        description: str = "",
        managed_by: str | None = None,
        external_id: str | None = None,
        organization_id: str | None = None,
    ) -> G:
        """Create a new group.

        With `managed_by`, the directory or rule of that name keeps the
        group; `external_id` is the directory's id for it. With
        `organization_id`, it is that organization's.

        Raises:
            GroupAlreadyExistsError: The name is taken, in the organization.
            GroupError: An organization, for a kept group.
            OrganizationNotFoundError: There is no such organization.
        """
        if managed_by is not None and organization_id is not None:
            msg = f"A group kept by {managed_by} is no organization's"
            raise GroupError(msg)
        if organization_id is not None:
            await self._lock_organization(organization_id)
        existing = await self.group_repository.get_by_name(
            name, managed_by, organization_id
        )
        if existing is not None:
            msg = f"Group '{name}' already exists"
            raise GroupAlreadyExistsError(msg)

        now = datetime.now(UTC)
        group = await self.group_repository.create(
            id=generate_id(),
            name=name,
            description=description,
            created_at=now,
            managed_by=managed_by,
            external_id=external_id or None,
            organization_id=organization_id,
        )
        return group

    async def get_group(self, group_id: str) -> G:
        group = await self.group_repository.get_by_id(group_id)
        if group is None:
            raise GroupNotFoundError(_not_found(group_id))
        return group

    async def get_group_by_name(
        self,
        name: str,
        *,
        managed_by: str | None = None,
        organization_id: str | None = None,
    ) -> G | None:
        return await self.group_repository.get_by_name(
            name, managed_by, organization_id
        )

    async def list_groups(self) -> list[G]:
        return await self.group_repository.list_all()

    async def update_group(
        self,
        group_id: str,
        *,
        name: str | None = None,
        description: str | None = None,
        external_id: str | None = None,
        managed_by: str | None = None,
    ) -> G:
        """Change what is given; an empty `external_id` removes it."""
        group = await self._kept_group(group_id, managed_by)
        updates: dict[str, str | None] = {}
        if name is not None:
            existing = await self.group_repository.get_by_name(
                name, managed_by, group.organization_id
            )
            if existing is not None and existing.id != group_id:
                msg = f"Group '{name}' already exists"
                raise GroupAlreadyExistsError(msg)
            updates["name"] = name
        if description is not None:
            updates["description"] = description
        if external_id is not None:
            updates["external_id"] = external_id or None
        if updates:
            group = await self.group_repository.update_obj(group, **updates)
        return group

    async def delete_group(
        self, group_id: str, *, managed_by: str | None = None
    ) -> None:
        group = await self._kept_group(group_id, managed_by)
        # Remove all memberships first
        if managed_by is not None:
            await self.set_members(group_id, (), managed_by=managed_by)
        else:
            memberships = await self.membership_repository.list_for_group(group_id)
            for m in memberships:
                await self.membership_repository.delete(m)
        await self.group_repository.delete(group)

    # ----- Membership operations -----

    async def add_member(
        self,
        group_id: str,
        subject_id: str,
        *,
        actor_id: Actor,
    ) -> M:
        """Add a subject to a group.

        The actor holds `group:manage` on the group; `actor_id=APPLICATION`
        is the application itself.

        Raises:
            InsufficientPermissionsError: The actor may not.
            NotAMemberError: Of an organization's group, the subject doesn't
                belong to the organization (`neozen.core.organizations`).
            TypeError: Not said who asks.
        """
        group = await self._kept_group(group_id)
        if group.organization_id is not None:
            await self._organizations().require_member(
                group.organization_id, subject_id
            )

        if (actor := subject_of(actor_id)) is not None:
            await self._require_in_charge(group, actor)

        existing = await self.membership_repository.get_membership(group_id, subject_id)
        if existing is not None:
            return existing

        return await self.membership_repository.create(
            id=self._new_id("mem"),
            group_id=group_id,
            subject_id=subject_id,
            joined_at=datetime.now(UTC),
        )

    async def remove_member(
        self,
        group_id: str,
        subject_id: str,
        *,
        actor_id: Actor,
    ) -> None:
        """Remove a subject from a group: oneself, or as one in charge of it.

        `actor_id=APPLICATION` is the application itself.

        Raises:
            InsufficientPermissionsError: The actor may not.
            NotAMemberError: The subject isn't a member.
            TypeError: Not said who asks.
        """
        group = await self._kept_group(group_id)
        actor = subject_of(actor_id)
        # A user removing someone else, rather than themselves.
        other_actor = actor if actor != subject_id else None
        if other_actor is not None:
            await self._require_in_charge(group, other_actor)

        membership = await self.membership_repository.get_membership(
            group_id, subject_id
        )
        if membership is None:
            msg = f"Subject {subject_id} is not a member of {group_id}"
            raise NotAMemberError(msg)
        await self.membership_repository.delete(membership)

    async def set_members(
        self, group_id: str, subject_ids: Collection[str], *, managed_by: str
    ) -> MembersChange:
        """Make these subjects the members of a group that `managed_by` keeps.

        Returns who came and who left, so that the application can react,
        to a computed list that empties the group for instance.
        """
        await self._kept_group(group_id, managed_by)
        try:
            return await self.membership_repository.set_members(group_id, subject_ids)
        except DoesNotExist as e:
            raise GroupNotFoundError(_not_found(group_id)) from e

    async def change_members(
        self,
        group_id: str,
        *,
        add: Collection[str] = (),
        remove: Collection[str] = (),
        managed_by: str,
    ) -> MembersChange:
        """Add and remove members of a group that `managed_by` keeps.

        Someone already a member, or not one, changes nothing. Unlike a
        `set_members` of what was read before, it keeps what another change
        does meanwhile.
        """
        await self._kept_group(group_id, managed_by)
        try:
            return await self.membership_repository.change_members(
                group_id, add=add, remove=remove
            )
        except DoesNotExist as e:
            raise GroupNotFoundError(_not_found(group_id)) from e

    async def principals_of(
        self, subject_ids: Collection[str]
    ) -> dict[str, frozenset[str]]:
        """What each subject acts as: its own id and its active groups'.

        For an application's access control lists. Every id asked for is a
        key; a disabled subject, or an id that is no subject, acts as nobody.
        """
        groups = await self.membership_repository.active_groups(subject_ids)
        return {
            subject_id: groups[subject_id] | {subject_id}
            if subject_id in groups
            else frozenset()
            for subject_id in subject_ids
        }

    async def list_members(self, group_id: str) -> list[M]:
        await self.get_group(group_id)
        return await self.membership_repository.list_for_group(group_id)

    async def list_groups_for_subject(self, subject_id: str) -> list[M]:
        return await self.membership_repository.list_for_subject(subject_id)

    async def is_member(self, group_id: str, subject_id: str) -> bool:
        membership = await self.membership_repository.get_membership(
            group_id, subject_id
        )
        return membership is not None

    def _organizations(self) -> OrganizationService[Any, Any]:
        if self.organizations is None:
            msg = "This GroupService has no organizations: pass organizations="
            raise TypeError(msg)
        return self.organizations

    async def _lock_organization(self, organization_id: str) -> None:
        repository = self._organizations().organization_repository
        if not await repository.lock(organization_id):
            raise OrganizationNotFoundError(organization_id)

    async def _kept_group(self, group_id: str, managed_by: str | None = None) -> G:
        """The group, if `managed_by` keeps it (None: administrators)."""
        group = await self.get_group(group_id)
        require_keeper(group, managed_by)
        return group

    async def _require_in_charge(self, group: G, actor_id: str) -> None:
        """Someone who holds `group:manage` on the group: given on the group,
        whose roles were checked then (`OrganizationService.grant`), or
        everywhere."""
        if self.authorization is None or not await self.authorization.has_permission(
            actor_id, MANAGE_GROUP, scopes=[group_scope(group.id)]
        ):
            msg = "Operation requires group:manage on the group"
            raise InsufficientPermissionsError(msg)


__all__ = [
    "GroupAlreadyExistsError",
    "GroupError",
    "GroupNotFoundError",
    "GroupService",
    "InsufficientPermissionsError",
    "ManagedGroupError",
    "NotAMemberError",
    "require_keeper",
]
