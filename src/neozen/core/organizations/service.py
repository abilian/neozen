"""Organizations: members, owners, and roles in them."""

from __future__ import annotations

from collections.abc import Collection
from contextlib import suppress
from datetime import UTC, datetime
from typing import TYPE_CHECKING, Any

from neozen.core.authz.exceptions import (
    PermissionDenied,
    RoleAssignmentNotFound,
    SystemRoleError,
)
from neozen.core.authz.models import (
    GROUP_RESOURCE,
    MANAGE_GROUP,
    OWNER_ROLE,
    Permission,
    Scope,
    ScopeType,
    first_not_held,
    organization,
)
from neozen.core.authz.services import (
    AuthorizationService,
    RoleAssignmentModelProtocol,
    assignment_scope,
    in_force,
)
from neozen.core.organizations.exceptions import (
    ForeignGroupError,
    GroupNotFoundError,
    KeptGroupError,
    LastOwnerError,
    NotAMemberError,
    OrganizationExistsError,
    OrganizationNotFoundError,
    ResourcesUnknownError,
)
from neozen.core.organizations.models import (
    Actor,
    GroupsOfOrganizations,
    Invited,
    Organization,
    OrganizationMembership,
    OrganizationMembershipRepository,
    OrganizationRepository,
    ResourcesIn,
    subject_of,
)
from neozen.core.repository import DoesNotExist
from neozen.core.utils import generate_id

if TYPE_CHECKING:
    from neozen.core.groups.grants import InvitationGrants
    from neozen.core.groups.models import GroupRepository

DELETE = "organization:delete"
OWN = "organization:own"
INVITE = "member:invite"
REMOVE = "member:remove"
GRANT = "access:grant"
REVOKE = "access:revoke"


class _NoResources:
    """For an application that gives no role on resources (`ResourcesIn`)."""

    async def __call__(
        self, organization_id: str, held: Collection[Scope]
    ) -> Collection[Scope]:
        _ = organization_id, held
        return ()


class _ResourcesUnknown:
    """For a process that doesn't run the application, and can't ask it.

    The command line, `neozen serve`, a console started alone. Ending a
    membership is refused there while the person holds roles on resources.
    """

    async def __call__(
        self, organization_id: str, held: Collection[Scope]
    ) -> Collection[Scope]:
        _ = organization_id
        if held:
            raise ResourcesUnknownError
        return ()


no_resources: ResourcesIn = _NoResources()
resources_unknown: ResourcesIn = _ResourcesUnknown()


class OrganizationService[O: Organization, M: OrganizationMembership]:
    """Organizations, their members, and the roles given in them.

    A membership says who belongs; roles say who may do what. Someone may
    hold a role in an organization without belonging to it, as a guest does.

    `actor_id` is who asks: a subject's id, or `APPLICATION`, the application
    itself, which is refused nothing but what would break an organization (its
    last owner leaving). None is nobody, and refused (TypeError).

    Every change first locks the organization, so that two can't each check
    before the other writes: two owners leaving at once, for instance.

    Example:
        organizations = OrganizationService(
            organization_repository,
            membership_repository,
            AuthorizationService(role_service),
            resources_in=projects_in,
        )
        agency = await organizations.create("Agency", "agency", owner_id=ann.id)
        await organizations.add_member(
            agency.id, bob.id, actor_id=ann.id, roles=["editor"]
        )
    """

    def __init__(
        self,
        organization_repository: OrganizationRepository[O],
        membership_repository: OrganizationMembershipRepository[M],
        authorization: AuthorizationService,
        *,
        resources_in: ResourcesIn,
        invitation_grants: InvitationGrants | None = None,
        groups: GroupRepository[Any] | None = None,
        group_memberships: GroupsOfOrganizations | None = None,
    ) -> None:
        """Initialize the service.

        Args:
            organization_repository: The organizations
            membership_repository: Who belongs to them
            authorization: Checks what an actor may do; its `role_service`
                holds the roles
            resources_in: Which of the resources someone holds a role on are
                an organization's; `no_resources` if the application gives no
                role on resources
            invitation_grants: What pending invitations give, to be withdrawn
                with a scope; None if none of them gives any
            groups: The groups, to give them roles; None without groups
            group_memberships: Who is in the organizations' groups, which
                they leave with the organization; None if no group is one's
        """
        self.organization_repository = organization_repository
        self.membership_repository = membership_repository
        self.authorization = authorization
        self.roles = authorization.role_service
        self.resources_in = resources_in
        self.invitation_grants = invitation_grants
        self.groups = groups
        self.group_memberships = group_memberships

    # ----- Organizations -----

    async def create(self, name: str, slug: str, *, owner_id: str) -> O:
        """Create an organization, with its first owner.

        Who may is the application's to decide: nothing is checked.

        Raises:
            OrganizationExistsError: Another has the slug.
            RoleNotFound: `ensure_builtin_roles` wasn't called.
        """
        if await self.organization_repository.exists(slug=slug):
            raise OrganizationExistsError(slug)
        created = await self.organization_repository.create(
            id=generate_id(), name=name, slug=slug
        )
        await self._add(created.id, owner_id, added_by=owner_id)
        await self._make_owner(created.id, owner_id, granted_by=None)
        return created

    async def delete(self, organization_id: str, *, actor_id: Actor) -> None:
        """Delete an organization: its memberships end, and every role in it.

        Roles on its resources that are held by people who don't belong to it
        go when the application deletes those (`revoke_in`).
        """
        await self._lock(organization_id)
        await self._require(actor_id, DELETE, [organization(organization_id)])
        members = await self.members(organization_id)
        # All asked before anything is written: nothing is half removed.
        ending = [
            (m, await self.held_through(organization_id, m.subject_id)) for m in members
        ]
        await self.withdraw_in(organization(organization_id))
        for membership, held in ending:
            await self._end(membership, held)
        await self.revoke_in(organization(organization_id))
        found = await self.organization_repository.get_one_by(id=organization_id)
        await self.organization_repository.delete(found)

    async def members(self, organization_id: str) -> list[M]:
        return await self.membership_repository.get_many_by(
            organization_id=organization_id
        )

    async def organizations_of(self, subject_id: str) -> list[O]:
        return await self.organization_repository.with_member(subject_id)

    async def is_member(self, organization_id: str, subject_id: str) -> bool:
        return await self._membership(organization_id, subject_id) is not None

    # ----- Members -----

    async def add_member(
        self,
        organization_id: str,
        subject_id: str,
        *,
        actor_id: Actor,
        roles: Collection[str] = (),
    ) -> M:
        """Make someone a member, with roles in the organization.

        Someone who is one already stays one, and gets the roles.

        Raises:
            PermissionDenied: The actor may not invite, or grants more than
                they hold.
        """
        actor = subject_of(actor_id)
        scope = organization(organization_id)
        await self._lock(organization_id)
        await self._require(actor_id, INVITE, [scope])
        for role_name in roles:
            await self._require_power_to_give(actor_id, role_name, [scope])
        membership = await self._membership(organization_id, subject_id)
        if membership is None:
            membership = await self._add(organization_id, subject_id, added_by=actor)
        for role_name in roles:
            await self.roles.assign_role(
                subject_id, role_name, scope=scope, granted_by=actor
            )
        return membership

    async def remove_member(
        self, organization_id: str, subject_id: str, *, actor_id: Actor
    ) -> None:
        """End someone's membership: oneself's, or another's.

        With it go their roles in the organization, and on its resources, and
        the organization's pending invitations to their address.

        Raises:
            LastOwnerError: They are the last active owner.
            NotAMemberError: They don't belong to it.
            PermissionDenied: The actor may not remove them. Only an owner
                removes an owner.
        """
        await self._lock(organization_id)
        if subject_of(actor_id) not in {None, subject_id}:
            await self._require(actor_id, REMOVE, [organization(organization_id)])
            if subject_id in await self.owners(organization_id):
                await self._require_owner(organization_id, actor_id)
        membership = await self._membership(organization_id, subject_id)
        if membership is None:
            raise NotAMemberError(subject_id, organization_id)
        await self._keep_an_owner(organization_id, subject_id)
        await self._end(
            membership, await self.held_through(organization_id, subject_id)
        )

    # ----- Owners -----

    async def require_member(self, organization_id: str, subject_id: str) -> None:
        """Refuse someone who doesn't belong to the organization.

        It stays locked until the transaction ends, so that their membership
        doesn't end meanwhile: as before adding them to its group.

        Raises:
            NotAMemberError: They don't belong to it.
            OrganizationNotFoundError: There is no such organization.
        """
        await self._lock(organization_id)
        if await self._membership(organization_id, subject_id) is None:
            raise NotAMemberError(subject_id, organization_id)

    async def owners(self, organization_id: str) -> frozenset[str]:
        """The ids of the owners, active or not."""
        role = await self.roles.get_role(OWNER_ROLE)
        return frozenset(
            a.subject_id
            for a in in_force(
                await self.roles.role_assignment_repository.get_many_by(
                    role_id=role.id,
                    scope_type=ScopeType.ORGANIZATION,
                    scope_id=organization_id,
                )
            )
        )

    async def add_owner(
        self, organization_id: str, subject_id: str, *, actor_id: Actor
    ) -> None:
        """Make someone an owner, and a member if they weren't."""
        actor = subject_of(actor_id)
        await self._lock(organization_id)
        await self._require_owner(organization_id, actor_id)
        if await self._membership(organization_id, subject_id) is None:
            await self._add(organization_id, subject_id, added_by=actor)
        await self._make_owner(organization_id, subject_id, granted_by=actor)

    async def remove_owner(
        self, organization_id: str, subject_id: str, *, actor_id: Actor
    ) -> None:
        """Make an owner a member like others.

        Raises:
            LastOwnerError: They are the last active owner.
            RoleAssignmentNotFound: They don't own it.
        """
        await self._lock(organization_id)
        await self._require_owner(organization_id, actor_id)
        if subject_id not in await self.owners(organization_id):
            raise RoleAssignmentNotFound(subject_id, OWNER_ROLE)
        await self._keep_an_owner(organization_id, subject_id)
        role = await self.roles.get_role(OWNER_ROLE)
        await self._delete_assignments([
            a
            for a in await self._assignments(subject_id)
            if a.role_id == role.id
            and assignment_scope(a) == organization(organization_id)
        ])

    # ----- Roles in it -----

    async def grant(
        self,
        scope: Scope,
        subject_id: str,
        role_name: str,
        *,
        actor_id: Actor,
        within: Collection[Scope] = (),
    ) -> None:
        """Give someone a role in an organization, or on a resource.

        Args:
            scope: Where the role applies
            subject_id: Who gets it, member or not
            role_name: The role
            actor_id: Who gives it
            within: For a resource, the scopes a check on it would take: its
                organization's, **from the resource's row**. The actor needs
                `access:grant` in one of them

        Raises:
            PermissionDenied: The actor may not grant there, or grants more
                than they hold. An owner of the organization needn't hold it.
            SystemRoleError: A built-in role.
        """
        place = await self._lock_place(scope, within)
        await self._require(
            actor_id, INVITE if _is_organization(scope) else GRANT, place
        )
        await self._require_power_to_give(actor_id, role_name, place)
        await self._require_power_over_group(actor_id, role_name, scope)
        await self.roles.assign_role(
            subject_id, role_name, scope=scope, granted_by=subject_of(actor_id)
        )

    async def revoke(
        self,
        scope: Scope,
        subject_id: str,
        role_name: str,
        *,
        actor_id: Actor,
        within: Collection[Scope] = (),
    ) -> None:
        """Take a role from someone in an organization, or on a resource.

        As `grant`, with `access:revoke`, or `member:remove` in an organization.
        """
        place = await self._lock_place(scope, within)
        await self._require(
            actor_id, REMOVE if _is_organization(scope) else REVOKE, place
        )
        await self._require_power_over(actor_id, role_name, place)
        await self.roles.revoke_role(subject_id, role_name, scope=scope)

    async def grant_to_group(
        self,
        scope: Scope,
        group_id: str,
        role_name: str,
        *,
        actor_id: Actor,
        within: Collection[Scope] = (),
    ) -> None:
        """Give a group a role in an organization, or on a resource.

        As `grant`. Its members hold it while they belong to the group, so it
        goes to people to come. A role in an organization, or on a resource
        that `within` places in one, goes to that organization's groups only:
        leaving the organization then takes it, as it takes direct roles. A
        resource outside every organization takes any group.

        Raises:
            ForeignGroupError: The group isn't the organization's.
            GroupNotFoundError: There is no such group.
            GroupRoleError: A role a group can't hold.
            PermissionDenied: As for `grant`.
            SystemRoleError: A built-in role.
        """
        place = await self._lock_place(scope, within)
        await self._require_its_group(group_id, place)
        await self._require(
            actor_id, INVITE if _is_organization(scope) else GRANT, place
        )
        await self._require_power_to_give(actor_id, role_name, place)
        await self.roles.assign_role_to_group(
            group_id, role_name, scope=scope, granted_by=subject_of(actor_id)
        )

    async def revoke_from_group(
        self,
        scope: Scope,
        group_id: str,
        role_name: str,
        *,
        actor_id: Actor,
        within: Collection[Scope] = (),
    ) -> None:
        """Take a role from a group in an organization, or on a resource.

        As `revoke`.
        """
        place = await self._lock_place(scope, within)
        await self._require(
            actor_id, REMOVE if _is_organization(scope) else REVOKE, place
        )
        await self._require_power_over(actor_id, role_name, place)
        await self.roles.revoke_role_from_group(group_id, role_name, scope=scope)

    async def _require_its_group(self, group_id: str, place: Collection[Scope]) -> None:
        if self.groups is None:
            msg = "This OrganizationService has no groups"
            raise TypeError(msg)
        # Its members change one at a time with its roles (`GroupRepository`).
        group = await self.groups.get_by_id(group_id)
        if group is None or not await self.groups.lock(group_id):
            raise GroupNotFoundError(group_id)
        for scope in place:
            if _is_organization(scope) and group.organization_id != scope.id:
                raise ForeignGroupError(group_id, scope.id)

    async def withdraw_in(self, scope: Scope) -> None:
        """Take what is pending in a scope off the invitations.

        The application calls it when a resource moves to another
        organization: the inviter's holds it no more.
        """
        if self.invitation_grants is not None:
            await self.invitation_grants.withdraw_in(scope)

    async def revoke_in(self, scope: Scope) -> None:
        """Take every role given in a scope, from everyone, and what is pending.

        The application calls it when it deletes a resource, guests' roles
        included: an id used again would otherwise inherit them.
        """
        await self.withdraw_in(scope)
        found = await self.roles.role_assignment_repository.get_many_by(
            scope_type=scope.type, scope_id=scope.id
        )
        await self._delete_assignments([
            a for a in found if assignment_scope(a) == scope
        ])
        if (groups := self.roles.group_role_repository) is not None:
            for given in await groups.get_many_by(
                scope_type=scope.type, scope_id=scope.id
            ):
                if assignment_scope(given) == scope:
                    with suppress(DoesNotExist):  # taken meanwhile: it is gone
                        await groups.delete(given)

    # ----- Invitations -----

    async def require_power_to_invite(
        self, invited: Invited, *, actor_id: Actor
    ) -> None:
        """Refuse an invitation that gives what the actor couldn't.

        Raises:
            OrganizationNotFoundError: There is no such organization.
            PermissionDenied: The actor may not invite or grant there, or
                gives more than they hold.
            RoleNotFound: There is no such role.
            SystemRoleError: A built-in role.
        """
        its: list[Scope] = []
        if invited.organization_id is not None:
            await self._lock(invited.organization_id)
            its = [organization(invited.organization_id)]
        if invited.as_member or not invited.grants:
            await self._require(actor_id, INVITE, its)
        for grant in invited.grants:
            if _is_organization(grant.scope):
                await self._require(actor_id, INVITE, [grant.scope])
                await self._require_power_to_give(actor_id, grant.role, [grant.scope])
            else:
                place = [grant.scope, *its]
                await self._require(actor_id, GRANT, place)
                await self._require_power_to_give(actor_id, grant.role, place)
                await self._require_power_over_group(actor_id, grant.role, grant.scope)

    async def admit(
        self, subject_id: str, invited: Invited, *, invited_by: str | None
    ) -> None:
        """Give someone what they were invited to. It checks nothing."""
        if (
            invited.as_member
            and invited.organization_id is not None
            and await self._membership(invited.organization_id, subject_id) is None
        ):
            await self._add(invited.organization_id, subject_id, added_by=invited_by)
        for grant in invited.grants:
            await self.roles.assign_role(
                subject_id, grant.role, scope=grant.scope, granted_by=invited_by
            )

    # ----- Rules -----

    async def _lock(self, organization_id: str) -> None:
        if not await self.organization_repository.lock(organization_id):
            raise OrganizationNotFoundError(organization_id)

    async def _lock_place(self, scope: Scope, within: Collection[Scope]) -> list[Scope]:
        """The scopes a grant is checked in, with their organizations locked.

        Someone who is being removed can't grant, or be granted, meanwhile.
        """
        if _is_organization(scope):
            await self._lock(scope.id)
            return [scope]
        place = {scope, *within}
        # In one order, for two grants not to wait for each other. An
        # application's own tenants aren't NeoZen's to lock.
        for organization_id in sorted(s.id for s in place if _is_organization(s)):
            await self.organization_repository.lock(organization_id)
        return list(place)

    async def _require(
        self, actor_id: Actor, permission: str, scopes: Collection[Scope]
    ) -> None:
        if (actor := subject_of(actor_id)) is not None:
            await self.authorization.require_permission(
                actor, permission, scopes=scopes
            )

    async def _require_owner(self, organization_id: str, actor_id: Actor) -> None:
        actor = subject_of(actor_id)
        if actor is not None and actor not in await self.owners(organization_id):
            raise PermissionDenied(OWNER_ROLE, actor, "organization", organization_id)
        # Owners hold it; a policy may deny it.
        await self._require(actor_id, OWN, [organization(organization_id)])

    async def _require_power_to_give(
        self, actor_id: Actor, role_name: str, scopes: Collection[Scope]
    ) -> None:
        """What one holds until a date isn't theirs to give: it would be given
        without an end, to oneself for instance."""
        await self._require_power_over(actor_id, role_name, scopes, lasting=True)

    async def _require_power_over(
        self,
        actor_id: Actor,
        role_name: str,
        scopes: Collection[Scope],
        *,
        lasting: bool = False,
    ) -> None:
        """Nobody gives or takes more than they hold there, but an owner."""
        role = await self.roles.get_role(role_name)
        if role.is_system:
            raise SystemRoleError(role_name, "grant")
        await self._require_holds(
            actor_id, role.get_permissions_list(), scopes, lasting=lasting
        )

    async def _require_holds(
        self,
        actor_id: Actor,
        permissions: Collection[str],
        scopes: Collection[Scope],
        *,
        lasting: bool,
    ) -> None:
        actor = subject_of(actor_id)
        if actor is None:
            return
        for scope in scopes:
            if _is_organization(scope) and actor in await self.owners(scope.id):
                return
        held = [
            Permission.parse(permission)
            for mine in await self.roles.roles_applying(actor, scopes, lasting=lasting)
            for permission in mine.permissions
        ]
        wanted = map(Permission.parse, permissions)
        if (missing := first_not_held(wanted, held)) is not None:
            raise PermissionDenied(str(missing), actor)

    async def _require_power_over_group(
        self, actor_id: Actor, role_name: str, scope: Scope
    ) -> None:
        """Whoever is put in charge of a group chooses who holds its roles:
        who puts them there holds those, where the group holds them.

        Nobody is in charge of a group that a directory keeps.
        """
        if scope.resource_type != GROUP_RESOURCE:
            return
        role = await self.roles.get_role(role_name)
        grants = [Permission.parse(p) for p in role.get_permissions_list()]
        if first_not_held([Permission.parse(MANAGE_GROUP)], grants) is not None:
            return
        group = await self.groups.get_by_id(scope.id) if self.groups else None
        if group is None:
            raise GroupNotFoundError(scope.id)
        if group.managed_by is not None:
            raise KeptGroupError(group.name, group.managed_by)
        given = self.roles.group_role_repository
        for its in await given.get_many_by(group_id=group.id) if given else []:
            its_role = await self.roles.get_role_by_id(its.role_id)
            where = assignment_scope(its)
            await self._require_holds(
                actor_id,
                its_role.get_permissions_list(),
                [where] if where else [],
                lasting=True,
            )

    async def _keep_an_owner(self, organization_id: str, leaving: str) -> None:
        active = await self.membership_repository.active_members(organization_id)
        if await self.owners(organization_id) & active == {leaving}:
            raise LastOwnerError

    # ----- Rows -----

    async def _membership(self, organization_id: str, subject_id: str) -> M | None:
        found = await self.membership_repository.get_many_by(
            organization_id=organization_id, subject_id=subject_id
        )
        return found[0] if found else None

    async def _add(
        self, organization_id: str, subject_id: str, *, added_by: str | None
    ) -> M:
        return await self.membership_repository.create(
            organization_id=organization_id,
            subject_id=subject_id,
            joined_at=datetime.now(UTC),
            added_by=added_by,
        )

    async def _make_owner(
        self, organization_id: str, subject_id: str, *, granted_by: str | None
    ) -> None:
        if subject_id in await self.owners(organization_id):
            return
        role = await self.roles.get_role(OWNER_ROLE)
        await self.roles.role_assignment_repository.create(
            id=generate_id(),
            subject_id=subject_id,
            role_id=role.id,
            scope_type=ScopeType.ORGANIZATION,
            scope_id=organization_id,
            granted_by=granted_by,
            granted_at=datetime.now(UTC),
            expires_at=None,
        )

    async def _assignments(self, subject_id: str) -> list[RoleAssignmentModelProtocol]:
        return await self.roles.get_subject_role_assignments(subject_id)

    async def held_through(
        self, organization_id: str, subject_id: str
    ) -> list[RoleAssignmentModelProtocol]:
        """The roles someone holds in an organization, and on its resources:
        what they lose with their membership."""
        assignments = await self._assignments(subject_id)
        on_resources = {
            scope
            for a in assignments
            if (scope := assignment_scope(a)) is not None
            and scope.type == ScopeType.RESOURCE
        }
        its = {organization(organization_id)}
        if on_resources:
            its |= on_resources & set(
                await self.resources_in(organization_id, on_resources)
            )
        return [a for a in assignments if assignment_scope(a) in its]

    async def _end(
        self, membership: M, held: list[RoleAssignmentModelProtocol]
    ) -> None:
        """The one way for a membership to end.

        Invitations first, then roles, as everywhere: in one order, two of
        these don't wait for each other.
        """
        if self.invitation_grants is not None:
            await self.invitation_grants.withdraw_from(
                membership.organization_id, membership.subject_id
            )
        await self._delete_assignments(held)
        if self.group_memberships is not None:
            await self.group_memberships.leave_groups_of(
                membership.organization_id, membership.subject_id
            )
        await self.membership_repository.delete(membership)

    async def _delete_assignments(self, assignments: list[Any]) -> None:
        for assignment in assignments:
            with suppress(DoesNotExist):  # taken meanwhile: it is gone
                await self.roles.role_assignment_repository.delete(assignment)


def _is_organization(scope: Scope) -> bool:
    return scope.type == ScopeType.ORGANIZATION


__all__ = [
    "OrganizationService",
    "no_resources",
    "resources_unknown",
]
